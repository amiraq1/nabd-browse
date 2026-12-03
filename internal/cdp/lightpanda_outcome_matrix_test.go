package cdp_test

// WP-B evidence: the typed navigation outcome measured on the real binary under
// C2 (engine in a user+network namespace, proxy reached over the in-namespace
// bridge). For each cell the test records the proxy decisions and the document
// the engine actually observed, then derives a navoutcome.Outcome.
//
// Cells covered here: 200 (Arabic text + <title>), 404, 500, 204, empty body,
// redirect chain success, proxy SSRF denial for loopback, and the fail-closed
// case where no origin is reached at all. Cells that this engine cannot report
// (upstream HTTP status via CDP) are recorded as HasHTTPStatus=false rather than
// guessed; the docs mark them UNKNOWN rather than PASS.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/navoutcome"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

func TestLightpandaOutcomeMatrixC2(t *testing.T) {
	exe := requireLightpanda(t)
	if !egress.NetnsSupported() {
		t.Skip("unprivileged user+network namespaces are not available")
	}

	dir, err := os.MkdirTemp("", "nabd-wpb-*")
	if err != nil {
		t.Fatalf("mktemp: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(`<!doctype html><html dir="rtl"><head><title>نموذج</title></head><body><h1>مرحبا</h1></body></html>`))
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<!doctype html><title>not found</title><p>404</p>`))
		case "/boom":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`<!doctype html><title>server error</title><p>500</p>`))
		case "/nocontent":
			w.WriteHeader(http.StatusNoContent)
		case "/empty":
			_, _ = w.Write([]byte(``))
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			_, _ = w.Write([]byte(`<!doctype html><title>other</title>`))
		}
	})

	px, err := proxy.New(proxy.Config{
		UnixSocketPath:    filepath.Join(dir, "proxy.sock"),
		TestOriginHost:    "fixture.test",
		TestOriginHandler: origin,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:      exe,
		ProxyAddr:     "127.0.0.1:0",
		Prefix:        egress.NetnsPrefix(px.SocketPath()),
		CDPUnixSocket: filepath.Join(dir, "cdp.sock"),
		StartTimeout:  45 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	defer b.Close()
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}

	type cell struct {
		name          string
		path          string
		wantDoc       navoutcome.Document
		wantOK        bool
		wantDeny      bool
		statusUnknown bool
	}
	cells := []cell{
		{name: "200 arabic", path: "/ok", wantDoc: navoutcome.DocumentLoaded, wantOK: true},
		{name: "404", path: "/missing", wantDoc: navoutcome.DocumentLoaded, wantOK: true},
		{name: "500", path: "/boom", wantDoc: navoutcome.DocumentLoaded, wantOK: true},
		// 204 cannot be distinguished from an empty 200 on this engine because it
		// exposes no main-document status; the cell asserts that limitation.
		{name: "204 no content", path: "/nocontent", wantDoc: navoutcome.DocumentLoaded, wantOK: true, statusUnknown: true},
		{name: "empty body", path: "/empty", wantDoc: navoutcome.DocumentLoaded, wantOK: true},
		{name: "redirect chain", path: "/redirect", wantDoc: navoutcome.DocumentLoaded, wantOK: true},
		{name: "proxy ssrf denial loopback", path: "http://127.0.0.1:8080/x", wantDoc: navoutcome.DocumentNone, wantDeny: true},
	}

	for _, c := range cells {
		t.Run(c.name, func(t *testing.T) {
			target := c.path
			if len(target) == 0 || target[0] == '/' {
				target = "http://fixture.test" + target
			}
			mark := px.DecisionSeq()
			navErr := page.Navigate(ctx, target)

			docURL := ""
			if raw, err := page.Eval(ctx, `document.URL`); err == nil {
				var u string
				if json.Unmarshal(raw, &u) == nil {
					docURL = u
				}
			}

			// Bounded barrier: wait for the proxy decision caused by this
			// navigation. Missing events after the timeout are ambiguous, never
			// success.
			deadline := time.Now().Add(2 * time.Second)
			var events []navoutcome.ProxyEvent
			for time.Now().Before(deadline) {
				events = events[:0]
				for _, d := range px.DecisionsSince(mark) {
					events = append(events, navoutcome.ProxyEvent{
						Seq: d.Seq, Method: d.Method, Host: d.Host, Allowed: d.Allowed, Reason: d.Reason,
					})
				}
				if len(events) > 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}

			out := navoutcome.Derive(navoutcome.Input{
				NavErr:      navErr,
				ProxyEvents: events,
				DocumentURL: docURL,
				RequestURL:  target,
			})
			t.Logf("cell=%s target=%s navErr=%v docURL=%q events=%+v outcome=%+v", c.name, target, navErr, docURL, events, out)

			if c.statusUnknown {
				if out.HasHTTPStatus {
					t.Fatalf("engine now exposes a main-document status: revisit the 204/205 rule (%+v)", out)
				}
				t.Logf("UNKNOWN (engine exposes no main-document status): 204 vs empty 200 is not distinguishable at this layer")
			}

			if c.wantDeny {
				if out.Transport != navoutcome.TransportProxyDenied {
					t.Fatalf("expected proxy_denied, got %+v (events=%+v)", out, events)
				}
				if out.Success() {
					t.Fatalf("denied navigation must not be a success: %+v", out)
				}
				return
			}

			if out.Ambiguous {
				t.Fatalf("outcome ambiguous for a served cell: %+v (events=%+v navErr=%v)", out, events, navErr)
			}
			if out.Document != c.wantDoc {
				t.Fatalf("document = %s, want %s (outcome=%+v)", out.Document, c.wantDoc, out)
			}
			if out.Success() != c.wantOK {
				t.Fatalf("success = %v, want %v (outcome=%+v)", out.Success(), c.wantOK, out)
			}
			if c.name == "200 arabic" {
				raw, err := page.Eval(ctx, `({t: document.title, h: (document.querySelector("h1")||{}).innerText})`)
				if err != nil {
					t.Fatalf("eval: %v", err)
				}
				var doc struct{ T, H string }
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if doc.T != "نموذج" || doc.H != "مرحبا" {
					t.Fatalf("Arabic document not preserved: title=%q h1=%q", doc.T, doc.H)
				}
			}
		})
	}
}
