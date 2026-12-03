package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

func TestLightpandaLiveCDPAudit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live lightpanda CDP audit in -short mode")
	}
	res, err := engine.ResolveConfig(engine.Config{}, engine.DefaultKind)
	if err != nil {
		t.Fatal(err)
	}
	lpBin, err := engine.FindLightpanda(res)
	if err != nil {
		t.Skip("set NABD_LIGHTPANDA to run live Lightpanda CDP audit")
	}
	if err := engine.ValidateLightpandaBinary(lpBin); err != nil {
		t.Fatalf("ValidateLightpandaBinary: %v", err)
	}

	pagesDir := filepath.Join("..", "..", "testdata", "pages")
	if _, err := os.Stat(pagesDir); err != nil {
		t.Fatal(err)
	}
	fs := http.FileServer(http.Dir(pagesDir))

	px, err := proxy.New(proxy.Config{
		AuthToken:         "tok123",
		TestOriginHost:    "e2e.test",
		TestOriginHandler: fs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	adapter := engine.NewLightpandaAdapter()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	proc, err := adapter.Launch(ctx, engine.LaunchOptions{
		ExecPath:     lpBin,
		ProxyAddr:    px.Addr(),
		StartTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Stop(context.Background())

	pg, err := proc.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sid := pg.SessionID()

	fg, err := safety.NewFetchGuard(proc, safety.FetchGuardConfig{
		SessionID:                 sid,
		Mode:                      safety.ModeInteractiveApproval,
		TrustedProxyAddr:          px.Addr(),
		ProxyAuthUser:             "nabd",
		ProxyAuthToken:            "tok123",
		AllowEmptyProxyAuthOrigin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fg.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer fg.Close()

	var evalRes struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	_ = proc.Call(ctx, sid, "Runtime.evaluate", map[string]any{
		"expression":    `({hasRTC: typeof RTCPeerConnection, hasWS: typeof WebSocket, hasFetch: typeof fetch})`,
		"returnByValue": true,
	}, &evalRes)
	t.Logf("1. JS globals: val=%v exc=%s", evalRes.Result.Value, string(evalRes.Exception))

	if err := pg.Navigate(ctx, "http://e2e.test/rtl-arabic.html"); err != nil {
		t.Fatalf("navigate rtl-arabic: %v", err)
	}
	var hist map[string]any
	_ = proc.Call(ctx, sid, "Page.getNavigationHistory", nil, &hist)
	t.Logf("2a. Page.getNavigationHistory: %v", hist)

	_ = proc.Call(ctx, sid, "Runtime.evaluate", map[string]any{
		"expression":    `({title: document.title, dir: document.documentElement.dir, h1: document.querySelector('h1')?.textContent})`,
		"returnByValue": true,
	}, &evalRes)
	t.Logf("2b. Runtime doc info: %v", evalRes.Result.Value)

	// Check #fragment navigation events & whether loadEventFired fires on Lightpanda 1.0.6.
	navEventsCh, unsubNavEv := proc.Subscribe("Page.loadEventFired")
	wdCh, unsubWD := proc.Subscribe("Page.navigatedWithinDocument")
	var fragNav map[string]any
	_ = proc.Call(ctx, sid, "Page.navigate", map[string]any{"url": "http://e2e.test/rtl-arabic.html#step2"}, &fragNav)
	fragLoad := false
	fragWithin := false
	select {
	case <-navEventsCh:
		fragLoad = true
	case <-wdCh:
		fragWithin = true
	case <-time.After(300 * time.Millisecond):
	}
	unsubNavEv()
	unsubWD()
	t.Logf("2c. Fragment navigate response: %v loadEventFired=%v navigatedWithinDoc=%v", fragNav, fragLoad, fragWithin)

	var shot struct {
		Data string `json:"data"`
	}
	if err := proc.Call(ctx, sid, "Page.captureScreenshot", map[string]any{"format": "png"}, &shot); err != nil {
		t.Logf("3. Screenshot error: %v", err)
	} else {
		rawPNG, decErr := base64.StdEncoding.DecodeString(shot.Data)
		img, pngErr := png.Decode(bytes.NewReader(rawPNG))
		nonWhite := 0
		var bounds string
		if img != nil {
			b := img.Bounds()
			bounds = b.String()
			for y := b.Min.Y; y < b.Max.Y; y += 4 {
				for x := b.Min.X; x < b.Max.X; x += 4 {
					r, g, bl, _ := img.At(x, y).RGBA()
					if r != 0xffff || g != 0xffff || bl != 0xffff {
						nonWhite++
					}
				}
			}
		}
		t.Logf("3. Screenshot PNG: bytes=%d decErr=%v pngErr=%v bounds=%s nonWhiteSampled=%d", len(rawPNG), decErr, pngErr, bounds, nonWhite)
	}

	if err := pg.Navigate(ctx, "http://e2e.test/obscured-button.html"); err != nil {
		t.Fatalf("navigate obscured-button: %v", err)
	}
	_ = proc.Call(ctx, sid, "Accessibility.enable", nil, nil)
	var ax struct {
		Nodes []struct {
			Role             map[string]any `json:"role"`
			Name             map[string]any `json:"name"`
			BackendDOMNodeID int64          `json:"backendDOMNodeId"`
		} `json:"nodes"`
	}
	_ = proc.Call(ctx, sid, "Accessibility.getFullAXTree", nil, &ax)
	t.Logf("4a. obscured-button AX nodes=%d", len(ax.Nodes))
	for _, n := range ax.Nodes {
		if r, _ := n.Role["value"].(string); r == "button" {
			var quads any
			qErr := proc.Call(ctx, sid, "DOM.getContentQuads", map[string]any{"backendNodeId": n.BackendDOMNodeID}, &quads)
			var resObj struct {
				Object struct {
					ObjectID string `json:"objectId"`
				} `json:"object"`
			}
			_ = proc.Call(ctx, sid, "DOM.resolveNode", map[string]any{"backendNodeId": n.BackendDOMNodeID}, &resObj)
			var hit any
			if resObj.Object.ObjectID != "" {
				_ = proc.Call(ctx, sid, "Runtime.callFunctionOn", map[string]any{
					"objectId": resObj.Object.ObjectID,
					"functionDeclaration": `function(){
						const doc=this.ownerDocument||document;
						const cs=getComputedStyle(this);
						const rect=this.getBoundingClientRect();
						const px=rect.left+rect.width/2, py=rect.top+rect.height/2;
						const topHit=doc.elementFromPoint(px, py);
						return {id:this.id, disabled:!!this.disabled, display:cs.display, pe:cs.pointerEvents, w:rect.width, h:rect.height, topHitID: topHit?topHit.id:"null", same: topHit===this};
					}`,
					"returnByValue": true,
				}, &hit)
			}
			t.Logf("4b. button name=%v backendID=%d quads=%v(err=%v) hit=%v", n.Name["value"], n.BackendDOMNodeID, quads, qErr, hit)
		}
	}

	var ssrfNav map[string]any
	ssrfErr := proc.Call(ctx, sid, "Page.navigate", map[string]any{"url": "http://169.254.169.254/latest"}, &ssrfNav)
	var blocked []string
	for _, d := range px.Decisions() {
		if !d.Allowed {
			blocked = append(blocked, fmt.Sprintf("%s %s (%s)", d.Method, d.Host, d.Reason))
		}
	}
	t.Logf("5. SSRF metadata Page.navigate result=%v err=%v blocked=%v", ssrfNav, ssrfErr, blocked)

	// 7. Direct WS canary listener check (unconfined loopback -> does Lightpanda WS bypass --http-proxy?)
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	var wsCanaryHits atomic.Int64
	go func() {
		for {
			c, err := wsLn.Accept()
			if err != nil {
				return
			}
			wsCanaryHits.Add(1)
			_ = c.Close()
		}
	}()

	wsCh, unsubWS := proc.Subscribe("Network.webSocketCreated")
	defer unsubWS()
	_ = proc.Call(ctx, sid, "Network.enable", nil, nil)
	wsExpr := fmt.Sprintf(`(() => { try { const w = new WebSocket('ws://%s/sock'); window.__w = w; return 'created'; } catch(e) { return String(e); } })()`, wsLn.Addr().String())
	_ = proc.Call(ctx, sid, "Runtime.evaluate", map[string]any{
		"expression":    wsExpr,
		"returnByValue": true,
	}, &evalRes)
	time.Sleep(400 * time.Millisecond)
	wsEvents := 0
	for len(wsCh) > 0 {
		<-wsCh
		wsEvents++
	}
	var allDecs []string
	for _, d := range px.Decisions() {
		allDecs = append(allDecs, fmt.Sprintf("%s %s allowed=%v (%s)", d.Method, d.Host, d.Allowed, d.Reason))
	}
	t.Logf("7. WebSocket canary test: js=%v wsCanaryDirectHits=%d Network.webSocketCreated=%d proxyDecisions=[%s]",
		evalRes.Result.Value, wsCanaryHits.Load(), wsEvents, strings.Join(allDecs, "; "))
}
