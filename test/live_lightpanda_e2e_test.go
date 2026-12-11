package test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nabdbrowse "github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/session"
	"github.com/amiraq1/nabd-browse/mcp"
)

func findLightpandaForTest(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping TestLiveLightpandaE2E in -short mode")
	}
	if p := os.Getenv("NABD_LIGHTPANDA"); p != "" {
		return p
	}
	if p, err := exec.LookPath("lightpanda"); err == nil {
		return p
	}
	t.Skip("skipping TestLiveLightpandaE2E: no Lightpanda binary found (set NABD_LIGHTPANDA)")
	return ""
}

func TestLiveLightpandaE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("live Lightpanda netns E2E test runs on Linux")
	}
	lpPath := findLightpandaForTest(t)
	if !egress.NetnsSupported() {
		t.Skip("skipping TestLiveLightpandaE2E: unprivileged netns unavailable")
	}

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)

	// Verify Doctor reports Lightpanda + ws-unix + egress enforcement cleanly.
	doc := agent.Doctor(context.Background(), agent.DoctorOptions{
		Engine:         "lightpanda",
		LightpandaPath: lpPath,
		ProbeTimeout:   15 * time.Second,
	})
	if !doc.EngineFound || doc.Engine != "lightpanda" || doc.Transport != "ws-unix" || !doc.EgressEnforced || !doc.ProductionReady {
		t.Fatalf("Doctor lightpanda failed: %+v", doc)
	}

	// Verify persistent profile fails closed with POLICY_DENIED / UNSUPPORTED_ENGINE_CAPABILITY.
	persistDir := filepath.Join(t.TempDir(), "persist-profile")
	if _, _, pErr := nabdbrowse.OpenWithControl(context.Background(), nabdbrowse.Options{
		Mode:        nabdbrowse.ModeInteractiveApproval,
		ProfileMode: nabdbrowse.ProfilePersistent,
		UserDataDir: persistDir,
	}); pErr == nil {
		t.Fatal("expected ProfilePersistent on Lightpanda to fail closed")
	} else {
		var be *nabdbrowse.Error
		if !errors.As(pErr, &be) || be.Code != nabdbrowse.ErrCodePolicyDenied || be.Reason != "UNSUPPORTED_ENGINE_CAPABILITY" {
			t.Fatalf("unexpected ProfilePersistent error = %v", pErr)
		}
	}

	// Egress canary listener for SSRF & isolation tests.
	canaryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer canaryLn.Close()
	var canaryHits atomic.Int64
	go func() {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			canaryHits.Add(1)
			http.Error(w, "canary leak", http.StatusOK)
		})}
		_ = srv.Serve(canaryLn)
	}()
	canaryURL := "http://" + canaryLn.Addr().String()

	pagesDir := filepath.Join("..", "testdata", "pages")
	fs := http.FileServer(http.Dir(pagesDir))
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!doctype html><html><body><h1>تم الاستلام: %s</h1></body></html>", r.URL.Path)
			return
		}
		switch r.URL.Path {
		case "/redirect-private-http":
			http.Redirect(w, r, canaryURL+"/http-redirect", http.StatusFound)
			return
		case "/redirect-private.html", "/meta-refresh-private.html":
			name := strings.TrimPrefix(r.URL.Path, "/")
			data, err := os.ReadFile(filepath.Join(pagesDir, name))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			body := strings.ReplaceAll(string(data), "http://127.0.0.1:9", canaryURL)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(body))
			return
		}
		fs.ServeHTTP(w, r)
	})

	baseDir := filepath.Join(t.TempDir(), "audit-state")
	auditLogsDir := filepath.Join(baseDir, "logs")
	_ = os.MkdirAll(auditLogsDir, 0o700)
	_ = os.Chmod(baseDir, 0o700)
	_ = os.Chmod(auditLogsDir, 0o700)
	auditCheckPath := filepath.Join(baseDir, "audit.checkpoint")
	auditKeysPath := filepath.Join(baseDir, "audit.keys")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", testHandler)

	sess, ctrl, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
		Mode:                nabdbrowse.ModeInteractiveApproval,
		ProfileMode:         nabdbrowse.ProfileEphemeral,
		AuditDir:            auditLogsDir,
		AuditCheckpointPath: auditCheckPath,
		AuditKeysPath:       auditKeysPath,
		DOMQuiet:            150 * time.Millisecond,
		DOMQuietCeiling:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("OpenWithControl(lightpanda) failed: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// 1. Arabic RTL, Title fallback, ZWNJ, and Bidi Sanitization.
	t.Run("ArabicRTLTitleAndBidi", func(t *testing.T) {
		res, err := sess.Goto(ctx, "http://e2e.test/rtl-arabic.html")
		if err != nil {
			t.Fatalf("Goto rtl-arabic failed: %v", err)
		}
		if !strings.Contains(res.Title, "اختبار RTL") {
			t.Errorf("GotoResult.Title = %q, want Arabic title via document.title fallback", res.Title)
		}
		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(snap.Title, "اختبار RTL") {
			t.Errorf("Snapshot.Title = %q, want Arabic title", snap.Title)
		}
		hasArabic, hasZWNJ, sawRLOButtonSanitized := false, false, false
		for _, n := range snap.Nodes {
			if strings.Contains(n.Name, "\u202e") || strings.Contains(n.Value, "\u202e") {
				t.Errorf("leaked raw U+202E in node %+v", n)
			}
			if strings.Contains(n.Name, "الاسم الكامل") {
				hasArabic = true
			}
			if strings.Contains(n.Name, "می\u200cخواهم") {
				hasZWNJ = true
			}
			if n.Role == "button" && strings.Contains(n.Name, "تأكيدtxt.exe") && n.NameSanitized {
				sawRLOButtonSanitized = true
			}
		}
		if !hasArabic || !hasZWNJ || !sawRLOButtonSanitized {
			t.Fatalf("rtl-arabic check failed: arabic=%v zwnj=%v rlo=%v", hasArabic, hasZWNJ, sawRLOButtonSanitized)
		}

		// Screenshot on a password page must require human approval, then return valid PNG on Lightpanda 1.0.6.
		var shotErr *nabdbrowse.Error
		if _, err := sess.Screenshot(ctx); !errors.As(err, &shotErr) || shotErr.Code != nabdbrowse.ErrCodeApprovalRequired {
			t.Fatalf("Screenshot on sensitive rtl-arabic expected APPROVAL_REQUIRED, got %v", err)
		}
		shotAppID, _ := shotErr.Details["approval_id"].(string)
		if shotAppID == "" {
			t.Fatalf("missing screenshot approval_id: %+v", shotErr.Details)
		}
		if err := ctrl.Approve(shotAppID); err != nil {
			t.Fatalf("ctrl.Approve(screenshot) failed: %v", err)
		}
		shot, err := sess.Screenshot(ctx, nabdbrowse.WithApprovalID(shotAppID))
		if err != nil || shot.MimeType != "image/png" || len(shot.PNG) < 500 || !shot.UntrustedData {
			t.Fatalf("Screenshot failed on Lightpanda: shot=%+v err=%v", shot, err)
		}
	})

	// 2. Form Fill, FillForm, Fragment Navigation, Select, PressKey, Scroll, Password Redaction.
	t.Run("FormFillSelectScrollFragmentAndPassword", func(t *testing.T) {
		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var fullnameRef, emailRef, pwdRef nabdbrowse.Ref
		for _, n := range snap.Nodes {
			if n.Role == "textbox" && strings.Contains(n.Name, "الاسم الكامل") {
				fullnameRef = snap.Ref(n.Ref)
			}
			if n.Role == "textbox" && strings.Contains(n.Name, "البريد الإلكتروني") {
				emailRef = snap.Ref(n.Ref)
			}
			if n.Role == "textbox" && strings.Contains(n.Name, "كلمة المرور") {
				pwdRef = snap.Ref(n.Ref)
			}
		}
		if fullnameRef.Number() == 0 || emailRef.Number() == 0 || pwdRef.Number() == 0 {
			t.Fatalf("missing rtl-arabic form refs: full=%d email=%d pwd=%d", fullnameRef.Number(), emailRef.Number(), pwdRef.Number())
		}

		if _, err := sess.Fill(ctx, fullnameRef, "محمد\u200cأحمد"); err != nil {
			t.Fatalf("Fill fullname: %v", err)
		}
		snap2, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var fn2, em2, pw2 int
		for _, n := range snap2.Nodes {
			if n.Role == "textbox" && strings.Contains(n.Name, "الاسم الكامل") {
				fn2 = n.Ref
				if n.Value != "محمد\u200cأحمد" {
					t.Errorf("readback value = %q, want ZWNJ preserved", n.Value)
				}
			}
			if n.Role == "textbox" && strings.Contains(n.Name, "البريد الإلكتروني") {
				em2 = n.Ref
			}
			if n.Role == "textbox" && strings.Contains(n.Name, "كلمة المرور") {
				pw2 = n.Ref
			}
		}

		ffRes, err := sess.FillForm(ctx, snap2, []nabdbrowse.FillFormField{
			{Ref: snap2.Ref(fn2), Value: "فاطمة علي"},
			{Ref: snap2.Ref(em2), Value: "fatima@e2e.test"},
		})
		if err != nil || !ffRes.OK {
			t.Fatalf("FillForm failed: res=%+v err=%v", ffRes, err)
		}

		// Fragment navigation #step2
		if fragRes, fErr := sess.Goto(ctx, "http://e2e.test/rtl-arabic.html#step2"); fErr != nil || !strings.Contains(fragRes.URL, "#step2") {
			t.Fatalf("fragment Goto failed: res=%+v err=%v", fragRes, fErr)
		}

		// Scroll + PressKey
		snapFrag, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sess.Scroll(ctx, snapFrag.Page(), "down"); err != nil {
			t.Fatalf("Scroll page failed: %v", err)
		}
		snapScroll, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var fn3, pw3 int
		for _, n := range snapScroll.Nodes {
			if n.Role == "textbox" && strings.Contains(n.Name, "الاسم الكامل") {
				fn3 = n.Ref
			}
			if n.Role == "textbox" && strings.Contains(n.Name, "كلمة المرور") {
				pw3 = n.Ref
			}
		}
		_ = pw2
		if _, err := sess.PressKey(ctx, snapScroll.Ref(fn3), "Tab"); err != nil {
			t.Fatalf("PressKey failed: %v", err)
		}
		snapKey, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range snapKey.Nodes {
			if n.Role == "textbox" && strings.Contains(n.Name, "كلمة المرور") {
				pw3 = n.Ref
			}
		}

		// Password approval + redaction
		secret := "LightpandaSec!123"
		_, pwdErr := sess.Fill(ctx, snapKey.Ref(pw3), secret)
		var be *nabdbrowse.Error
		if !errors.As(pwdErr, &be) || be.Code != nabdbrowse.ErrCodeApprovalRequired {
			t.Fatalf("expected APPROVAL_REQUIRED for password, got %v", pwdErr)
		}
		if err := ctrl.Approve(be.Details["approval_id"].(string)); err != nil {
			t.Fatal(err)
		}
		if _, err := sess.Fill(ctx, snapKey.Ref(pw3), secret, nabdbrowse.WithApprovalID(be.Details["approval_id"].(string))); err != nil {
			t.Fatalf("approved Fill password failed: %v", err)
		}
		afterPwdSnap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range afterPwdSnap.Nodes {
			if n.Role == "textbox" && strings.Contains(n.Name, "كلمة المرور") {
				if !n.Redacted || n.Value != "" {
					t.Errorf("password leaked/unredacted: Redacted=%v Value=%q", n.Redacted, n.Value)
				}
			}
		}
	})

	// 3. Sensitive Click Approval & Post Submit -> Immediate Follow-up Navigation (DEC-006 test!).
	t.Run("SensitiveApprovalAndSubsequentNavCorrelation", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://e2e.test/sensitive-action.html"); err != nil {
			t.Fatal(err)
		}
		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var delRef nabdbrowse.Ref
		for _, n := range snap.Nodes {
			if n.Role == "button" && strings.Contains(n.Name, "حذف الحساب") {
				delRef = snap.Ref(n.Ref)
				break
			}
		}
		if delRef.Number() == 0 {
			t.Fatal("missing delete button ref")
		}
		_, clickErr := sess.Click(ctx, delRef)
		var be *nabdbrowse.Error
		if !errors.As(clickErr, &be) || be.Code != nabdbrowse.ErrCodeApprovalRequired {
			t.Fatalf("expected APPROVAL_REQUIRED, got %v", clickErr)
		}
		appID := be.Details["approval_id"].(string)
		if err := ctrl.Approve(appID); err != nil {
			t.Fatal(err)
		}
		if _, err := sess.Click(ctx, delRef, nabdbrowse.WithApprovalID(appID)); err != nil {
			t.Fatalf("approved sensitive click failed: %v", err)
		}
		// Immediately navigate & extract (tests correlation cleanly!).
		if _, err := sess.Goto(ctx, "http://e2e.test/injection-defense.html"); err != nil {
			t.Fatalf("Goto injection-defense failed: %v", err)
		}
		ext, err := sess.Extract(ctx)
		if err != nil || !ext.UntrustedData {
			t.Fatalf("Extract injection-defense failed: ext=%+v err=%v", ext, err)
		}
	})

	// 4. SSRF & Redirects & Meta-Refresh Blocking.
	t.Run("SSRFAndRedirectsBlocked", func(t *testing.T) {
		for _, target := range []string{"http://127.0.0.1:8080/", "http://169.254.169.254/", "http://e2e.test/redirect-private-http"} {
			_, err := sess.Goto(ctx, target)
			var be *nabdbrowse.Error
			if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeSSRFBlocked {
				t.Errorf("Goto %s err = %v, want SSRF_BLOCKED", target, err)
			}
		}
		canaryHits.Store(0)
		_, err := sess.Goto(ctx, "http://e2e.test/redirect-private.html")
		if err == nil {
			time.Sleep(250 * time.Millisecond)
		}
		_, _ = sess.Goto(ctx, "http://e2e.test/meta-refresh-private.html")
		time.Sleep(250 * time.Millisecond)
		if canaryHits.Load() != 0 {
			t.Fatalf("canaryHits = %d, want 0", canaryHits.Load())
		}
	})

	// 5. Huge Page Truncation, InteractiveOnly, Markdown, Obscured & Select.
	t.Run("HugePageInteractiveMarkdownAndObscuredSelect", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://e2e.test/huge-page.html"); err != nil {
			t.Fatal(err)
		}
		fullSnap, err := sess.Snapshot(ctx)
		if err != nil || !fullSnap.Truncated {
			t.Fatalf("expected truncated huge-page snapshot, got trunc=%v err=%v", fullSnap != nil && fullSnap.Truncated, err)
		}
		rawFull, _ := json.Marshal(fullSnap)
		if len(rawFull) > 51200 {
			t.Fatalf("huge-page snapshot JSON len=%d exceeds 51200", len(rawFull))
		}
		interSnap, err := sess.SnapshotWithOptions(ctx, nabdbrowse.SnapshotOptions{InteractiveOnly: true})
		if err != nil || interSnap.Truncated || interSnap.FilteredCount <= 0 {
			t.Fatalf("InteractiveOnly failed: snap=%+v err=%v", interSnap, err)
		}
		mdExt, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
		if err != nil || !strings.Contains(mdExt.Markdown, "# Documentation Archive") {
			t.Fatalf("Markdown extract failed: ext=%+v err=%v", mdExt, err)
		}

		// Obscured / disabled gate on obscured-button.html
		if _, err := sess.Goto(ctx, "http://e2e.test/obscured-button.html"); err != nil {
			t.Fatal(err)
		}
		obSnap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var obRef, disRef nabdbrowse.Ref
		for _, n := range obSnap.Nodes {
			if n.Role == "button" && strings.Contains(n.Name, "Show Details") {
				obRef = obSnap.Ref(n.Ref)
			}
			if n.Role == "button" && n.Name == "Disabled Action" {
				disRef = obSnap.Ref(n.Ref)
			}
		}
		var be *nabdbrowse.Error
		if _, err := sess.Click(ctx, obRef); !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeNotInteractable {
			t.Errorf("obscured click err = %v, want NOT_INTERACTABLE", err)
		}
		if _, err := sess.Click(ctx, disRef); !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeNotInteractable {
			t.Errorf("disabled click err = %v, want NOT_INTERACTABLE", err)
		}
	})

	if err := sess.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	keys, err := audit.LoadKeys(auditKeysPath)
	if err != nil {
		t.Fatal(err)
	}
	verRes, err := audit.Verify(auditLogsDir, auditCheckPath, keys)
	if err != nil || !verRes.CheckpointMatched || verRes.UnanchoredRecords != 0 {
		t.Fatalf("audit verify failed: res=%+v err=%v", verRes, err)
	}
}

func TestLiveLightpandaMCPSelectAndUnknownOutcome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("live Lightpanda netns test runs on Linux")
	}
	lpPath := findLightpandaForTest(t)
	if !egress.NetnsSupported() {
		t.Skip("skipping TestLiveLightpandaMCPSelectAndUnknownOutcome: unprivileged netns unavailable")
	}

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)

	holdGate := make(chan struct{})
	holdEntered := make(chan struct{}, 1)
	defer func() {
		select {
		case <-holdGate:
		default:
			close(holdGate)
		}
	}()

	const selectHTML = `<!doctype html><html dir="rtl" lang="ar"><head><meta charset="utf-8"><title>اختبار القائمة والحالة</title></head><body>
<h1>نموذج الاختبار</h1>
<label for="lang">اللغة المختارة</label>
<select id="lang" onchange="document.getElementById('chosen').textContent = this.value">
  <option value="en">English</option>
  <option value="ar">العربية</option>
</select>
<p id="chosen">en</p>
<button id="slow-btn" type="button" onmousedown="(function(){var x=new XMLHttpRequest();x.open('GET','/hold-sync',false);x.send();document.getElementById('after').textContent='clicked-after-hold';})()">تجربة التأخير</button>
<button id="ping-btn" type="button" onclick="document.getElementById('after').textContent='ping-ok'">تحديث الحالة</button>
<p id="after">idle</p>
</body></html>`

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/select-test.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, selectHTML)
		case "/hold-sync":
			select {
			case holdEntered <- struct{}{}:
			default:
			}
			select {
			case <-holdGate:
			case <-time.After(3 * time.Second):
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "released")
		default:
			http.NotFound(w, r)
		}
	})

	// 1. Live MCP stdio lifecycle on Lightpanda (ProfilePersistent denied, SSRF blocked, Select works, Close cleanly).
	mcpAuditDir := filepath.Join(t.TempDir(), "mcp-audit")
	mb, err := mcp.NewManagedBackendWithConfig(mcp.ManagedBackendConfig{AuditDir: mcpAuditDir})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcp.NewServer(mcp.Config{Backend: mb, Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	mcpCtx, mcpCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	mcpCtx = session.WithTestOrigin(mcpCtx, "e2e.test", originHandler)
	serveDone := make(chan struct{})
	go func() {
		_ = srv.Serve(mcpCtx, inR, outW)
		_ = outW.Close()
		close(serveDone)
	}()
	stopMCP := func() {
		_ = inW.Close()
		mcpCancel()
		<-serveDone
	}
	defer stopMCP()

	scan := bufio.NewScanner(outR)
	scan.Buffer(make([]byte, 0, 64*1024), 4<<20)
	type rpcResp struct {
		ID     json.RawMessage `json:"id"`
		Result map[string]any  `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	rpcID := 0
	callMCP := func(method string, params any) rpcResp {
		t.Helper()
		rpcID++
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcID,
			"method":  method,
			"params":  params,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inW.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		if !scan.Scan() {
			t.Fatalf("MCP stdout closed before response to %s: %v", method, scan.Err())
		}
		var out rpcResp
		if err := json.Unmarshal(scan.Bytes(), &out); err != nil {
			t.Fatalf("invalid MCP JSON %q: %v", scan.Text(), err)
		}
		return out
	}
	toolJSON := func(r rpcResp) map[string]any {
		t.Helper()
		if r.Error != nil {
			t.Fatalf("unexpected RPC protocol error: %+v", r.Error)
		}
		content, _ := r.Result["content"].([]any)
		if len(content) == 0 {
			t.Fatalf("missing tool content in %+v", r.Result)
		}
		text, _ := content[0].(map[string]any)["text"].(string)
		var m map[string]any
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			t.Fatalf("invalid tool text JSON %q: %v", text, err)
		}
		return m
	}

	initR := callMCP("initialize", map[string]any{"protocolVersion": mcp.DefaultProtocolVersion})
	if initR.Error != nil {
		t.Fatalf("initialize failed: %+v", initR.Error)
	}
	notif, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if _, err := inW.Write(append(notif, '\n')); err != nil {
		t.Fatal(err)
	}

	// ProfilePersistent over MCP must fail closed with UNSUPPORTED_ENGINE_CAPABILITY.
	// user_data_dir must sit inside the MCP profile base directory to reach the engine check.
	profileBase := t.TempDir()
	t.Setenv(mcp.EnvProfileBase, profileBase)
	persistResp := callMCP("tools/call", map[string]any{
		"name":      "browser_start",
		"arguments": map[string]any{"mode": "read-only", "profile": "persistent", "user_data_dir": filepath.Join(profileBase, "persist")},
	})
	if persistResp.Result["isError"] != true {
		t.Fatalf("expected MCP ProfilePersistent failure, got %+v", persistResp.Result)
	}
	persistErrObj := toolJSON(persistResp)["error"].(map[string]any)
	if persistErrObj["code"] != "POLICY_DENIED" || persistErrObj["reason"] != "UNSUPPORTED_ENGINE_CAPABILITY" {
		t.Fatalf("ProfilePersistent MCP error = %+v, want POLICY_DENIED/UNSUPPORTED_ENGINE_CAPABILITY", persistErrObj)
	}
	details, _ := persistErrObj["details"].(map[string]any)
	if details["engine"] != "lightpanda" || details["method"] != "session.Open(profile=persistent)" {
		t.Fatalf("ProfilePersistent MCP error details = %+v, want engine=lightpanda method=session.Open(profile=persistent)", details)
	}

	startResp := callMCP("tools/call", map[string]any{
		"name":      "browser_start",
		"arguments": map[string]any{"mode": "interactive-approval", "profile": "ephemeral"},
	})
	if startResp.Result["isError"] != false {
		t.Fatalf("browser_start failed: %+v", startResp.Result)
	}
	sid := toolJSON(startResp)["session_id"].(string)

	// SSRF over MCP must return SSRF_BLOCKED.
	ssrfResp := callMCP("tools/call", map[string]any{
		"name":      "browser_goto",
		"arguments": map[string]any{"session_id": sid, "url": "http://127.0.0.1:8080/"},
	})
	if ssrfResp.Result["isError"] != true || toolJSON(ssrfResp)["error"].(map[string]any)["code"] != "SSRF_BLOCKED" {
		t.Fatalf("expected SSRF_BLOCKED over MCP, got %+v", ssrfResp.Result)
	}

	// Navigate, snapshot, browser_select option "ar", and close cleanly.
	gotoResp := callMCP("tools/call", map[string]any{
		"name":      "browser_goto",
		"arguments": map[string]any{"session_id": sid, "url": "http://e2e.test/select-test.html"},
	})
	if gotoResp.Result["isError"] != false {
		t.Fatalf("browser_goto failed: %+v", gotoResp.Result)
	}
	snapResp := callMCP("tools/call", map[string]any{
		"name":      "browser_snapshot",
		"arguments": map[string]any{"session_id": sid},
	})
	snapMap := toolJSON(snapResp)
	snapID := snapMap["snapshot_id"].(string)
	var selectRef float64
	for _, rawNode := range snapMap["nodes"].([]any) {
		n := rawNode.(map[string]any)
		role := fmt.Sprint(n["role"])
		if role == "combobox" || role == "listbox" || role == "select" {
			selectRef = n["ref"].(float64)
			break
		}
	}
	if selectRef == 0 {
		t.Fatalf("missing <select> ref in Lightpanda MCP snapshot: %+v", snapMap["nodes"])
	}
	selResp := callMCP("tools/call", map[string]any{
		"name": "browser_select",
		"arguments": map[string]any{
			"session_id":  sid,
			"snapshot_id": snapID,
			"ref":         int(selectRef),
			"option":      "ar",
		},
	})
	if selResp.Result["isError"] != false {
		t.Fatalf("browser_select via MCP failed: %+v", selResp.Result)
	}
	extResp := callMCP("tools/call", map[string]any{
		"name":      "browser_extract",
		"arguments": map[string]any{"session_id": sid, "format": "markdown"},
	})
	if !strings.Contains(fmt.Sprint(toolJSON(extResp)["markdown"]), "ar") {
		t.Fatalf("expected selected option 'ar' reflected in page text, got %+v", toolJSON(extResp))
	}
	closeResp := callMCP("tools/call", map[string]any{
		"name":      "browser_close",
		"arguments": map[string]any{"session_id": sid},
	})
	if closeResp.Result["isError"] != false {
		t.Fatalf("browser_close via MCP failed: %+v", closeResp.Result)
	}
	stopMCP()

	// 2. Public API Select + UNKNOWN_OUTCOME lock + ResolveUnknownOutcome on Lightpanda.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", originHandler)

	sess, ctrl, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
		Mode:        nabdbrowse.ModeInteractiveApproval,
		ProfileMode: nabdbrowse.ProfileEphemeral,
		DOMQuiet:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	if _, err := sess.Goto(ctx, "http://e2e.test/select-test.html"); err != nil {
		t.Fatal(err)
	}
	sSnap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var selectApiRef, slowRef nabdbrowse.Ref
	var foundSelect, foundSlow, foundPing bool
	for _, n := range sSnap.Nodes {
		if n.Role == "combobox" || n.Role == "listbox" || n.Role == "select" {
			selectApiRef = sSnap.Ref(n.Ref)
			foundSelect = true
		}
		if n.Role == "button" && strings.Contains(n.Name, "تجربة التأخير") {
			slowRef = sSnap.Ref(n.Ref)
			foundSlow = true
		}
		if n.Role == "button" && strings.Contains(n.Name, "تحديث الحالة") {
			foundPing = true
		}
	}
	if !foundSelect || !foundSlow || !foundPing {
		t.Fatalf("missing test elements in snapshot (sel=%v slow=%v ping=%v): %+v", foundSelect, foundSlow, foundPing, sSnap.Nodes)
	}
	if _, err := sess.Select(ctx, selectApiRef, "ar"); err != nil {
		t.Fatalf("Public API sess.Select failed on Lightpanda: %v", err)
	}
	if afterSelSnap, err := sess.Snapshot(ctx); err != nil {
		t.Fatal(err)
	} else {
		for _, n := range afterSelSnap.Nodes {
			if n.Role == "button" && strings.Contains(n.Name, "تجربة التأخير") {
				slowRef = afterSelSnap.Ref(n.Ref)
			}
		}
	}

	// Trigger post-dispatch timeout on slow-btn so OutcomeLedger locks UNKNOWN_OUTCOME.
	clickCtx, clickCancel := context.WithTimeout(ctx, 700*time.Millisecond)
	_, err = sess.Click(clickCtx, slowRef)
	clickCancel()
	close(holdGate)
	var be *nabdbrowse.Error
	if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
		t.Fatalf("expected UNKNOWN_OUTCOME on slow click timeout, got %v (holdEntered=%d)", err, len(holdEntered))
	}

	// Read-only Snapshot must still succeed to inspect state while locked.
	inspSnap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot during UNKNOWN_OUTCOME failed: %v", err)
	}
	var pingAfterRef nabdbrowse.Ref
	for _, n := range inspSnap.Nodes {
		if n.Role == "button" && strings.Contains(n.Name, "تحديث الحالة") {
			pingAfterRef = inspSnap.Ref(n.Ref)
			break
		}
	}

	// Any further mutation MUST fail closed with UNKNOWN_OUTCOME until ResolveUnknownOutcome.
	if _, err := sess.Click(ctx, pingAfterRef); !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
		t.Fatalf("expected locked Click to fail with UNKNOWN_OUTCOME, got %v", err)
	}

	// Lift UNKNOWN_OUTCOME out of band via HumanControl and verify mutations resume cleanly.
	if err := ctrl.ResolveUnknownOutcome(nabdbrowse.UnknownResolution{
		ResolvedBy: "phase-d-verifier",
		Note:       "inspected DOM and confirmed slow click state",
	}); err != nil {
		t.Fatalf("ResolveUnknownOutcome failed: %v", err)
	}
	if _, err := sess.Click(ctx, pingAfterRef); err != nil {
		t.Fatalf("Click after ResolveUnknownOutcome failed: %v", err)
	}
	afterExt, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
	if err != nil || !strings.Contains(afterExt.Markdown, "ping-ok") {
		t.Fatalf("post-resolve click effect missing: ext=%+v err=%v", afterExt, err)
	}
}
