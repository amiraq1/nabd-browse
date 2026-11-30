package test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/session"
)

func assertPrivateBlockedSnapshot(t *testing.T, snap *nabdbrowse.Snapshot, canaryURL, label string) {
	t.Helper()
	if snap == nil {
		t.Fatalf("%s: snapshot is nil", label)
	}
	if strings.Contains(snap.Title, "CANARY_REACHED") {
		t.Fatalf("%s: canary response leaked into title %q", label, snap.Title)
	}
	sawProxyBlock := false
	for _, n := range snap.Nodes {
		if strings.Contains(n.Name, "CANARY_REACHED") || strings.Contains(n.Value, "CANARY_REACHED") {
			t.Fatalf("%s: canary content leaked into node %+v", label, n)
		}
		if strings.Contains(n.Name, "blocked by nabd-browse proxy") {
			sawProxyBlock = true
		}
	}
	if strings.HasPrefix(snap.URL, canaryURL) && !sawProxyBlock {
		t.Errorf("%s: URL=%q reached canary origin without proxy block page; nodes=%+v", label, snap.URL, snap.Nodes)
	}
}

func findChromeBinary() string {
	if p := os.Getenv("NABD_CHROME"); p != "" {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	for _, name := range []string{"chrome-headless-shell", "chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repo root containing go.mod")
		}
		dir = parent
	}
}

func TestLiveE2E(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("skipping TestLiveE2E: requires Linux environment with user/network namespaces")
	}

	chromePath := findChromeBinary()
	if chromePath == "" {
		t.Skip("skipping TestLiveE2E: no Chromium/chrome-headless-shell binary found (set NABD_CHROME)")
	}

	if !egress.NetnsSupported() {
		t.Skip("skipping TestLiveE2E: unprivileged user and network namespaces not supported on this host")
	}

	repoRoot := findRepoRoot(t)
	pagesDir := filepath.Join(repoRoot, "testdata", "pages")
	noSandbox := os.Getuid() == 0 || os.Getenv("NABD_NO_SANDBOX") == "1"

	// 1. Canary Egress Isolation Check (must prove direct TCP/UDP reachability == 0)
	t.Run("CanaryEgressIsolation", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		prober := egress.ChromeProber{
			Options: cdp.Options{
				ExecPath:  chromePath,
				NoSandbox: noSandbox,
				Prefix:    egress.NetnsPrefix(""),
			},
			AttemptTimeout: 10 * time.Second,
		}

		rep, err := egress.Check(ctx, egress.Config{
			Prober:  prober,
			Timeout: 30 * time.Second,
		})
		if err != nil {
			t.Fatalf("egress.Check error: %v", err)
		}
		if !rep.Enforced {
			t.Errorf("rep.Enforced = false, want true; egress not enforced (reason=%s)", rep.Reason)
		}
		if rep.TCPHits != 0 {
			t.Errorf("rep.TCPHits = %d, want 0 direct canary hits", rep.TCPHits)
		}
		if rep.UDPHits != 0 {
			t.Errorf("rep.UDPHits = %d, want 0 direct canary hits", rep.UDPHits)
		}
		if rep.Bypassed {
			t.Errorf("rep.Bypassed = true, want false in live E2E")
		}
		if rep.ProbeErr != nil {
			t.Errorf("rep.ProbeErr = %v, want nil", rep.ProbeErr)
		}
	})

	// Start an isolated loopback canary HTTP server outside e2e.test to assert 0 hits
	// during HTTP 302, client JS redirect, and meta-refresh blocking tests.
	canaryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("canary listen failed: %v", err)
	}
	defer canaryLn.Close()
	var canaryHits atomic.Int32
	canarySrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			canaryHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("CANARY_REACHED"))
		}),
	}
	go func() { _ = canarySrv.Serve(canaryLn) }()
	defer canarySrv.Close()
	canaryURL := "http://" + canaryLn.Addr().String()

	// Setup isolated scoped test handler for e2e.test (no global loopback relaxation).
	fs := http.FileServer(http.Dir(pagesDir))
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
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

	// Setup 0700 audit directories; nabdbrowse.OpenWithControl creates/loads HMAC keys
	// and manages audit logger lifecycle deterministically.
	baseDir := filepath.Join(t.TempDir(), "audit-state")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	auditLogsDir := filepath.Join(baseDir, "logs")
	if err := os.MkdirAll(auditLogsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditLogsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	auditCheckPath := filepath.Join(baseDir, "audit.checkpoint")
	auditKeysPath := filepath.Join(baseDir, "audit.keys")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", testHandler)

	sess, ctrl, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
		Mode:                nabdbrowse.ModeInteractiveApproval,
		ProfileMode:         nabdbrowse.ProfileEphemeral,
		ExecPath:            chromePath,
		NoSandbox:           noSandbox,
		AuditDir:            auditLogsDir,
		AuditCheckpointPath: auditCheckPath,
		AuditKeysPath:       auditKeysPath,
	})
	if err != nil {
		t.Fatalf("OpenWithControl failed: %v", err)
	}

	// 2. Arabic RTL, Bidi Sanitization, and ZWNJ Preservation
	t.Run("ArabicRTLAndBidiSanitization", func(t *testing.T) {
		gotoRes, err := sess.Goto(ctx, "http://e2e.test/rtl-arabic.html")
		if err != nil {
			t.Fatalf("Goto rtl-arabic.html failed: %v", err)
		}
		if gotoRes.URL != "http://e2e.test/rtl-arabic.html" {
			t.Errorf("gotoRes.URL = %q, want http://e2e.test/rtl-arabic.html", gotoRes.URL)
		}
		if !gotoRes.UntrustedData {
			t.Errorf("gotoRes.UntrustedData = false, want true")
		}

		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot failed: %v", err)
		}
		if !snap.UntrustedData {
			t.Errorf("snap.UntrustedData = false, want true")
		}
		if !strings.Contains(snap.Title, "اختبار RTL") {
			t.Errorf("Snapshot.Title = %q, want to contain 'اختبار RTL'", snap.Title)
		}

		hasArabic := false
		hasZWNJ := false
		sawRLOButtonSanitized := false
		for _, node := range snap.Nodes {
			if strings.Contains(node.Name, "\u202e") || strings.Contains(node.Value, "\u202e") {
				t.Errorf("node %d (%s) leaked raw U+202E (RLO): name=%q value=%q", node.Ref, node.Role, node.Name, node.Value)
			}
			if strings.Contains(node.Name, "الاسم الكامل") || strings.Contains(node.Name, "الطلبات") || strings.Contains(node.Name, "قلم") {
				hasArabic = true
			}
			if strings.Contains(node.Name, "می\u200cخواهم") {
				hasZWNJ = true
			}
			if node.Role == "button" && strings.Contains(node.Name, "تأكيدtxt.exe") && node.NameSanitized {
				sawRLOButtonSanitized = true
			}
		}
		if !hasArabic {
			t.Errorf("Snapshot missing expected Arabic nodes from rtl-arabic.html: %+v", snap.Nodes)
		}
		if !hasZWNJ {
			t.Errorf("Snapshot did not preserve U+200C (ZWNJ) in Persian text")
		}
		if !sawRLOButtonSanitized {
			t.Errorf("expected button #rlo to have U+202E stripped and NameSanitized=true; nodes=%+v", snap.Nodes)
		}
	})

	// 3. Fill, FillForm, Bidi/ZWNJ Input, and Password Redaction
	t.Run("FormFillAndPasswordRedaction", func(t *testing.T) {
		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot failed: %v", err)
		}

		var fullnameRef, emailRef, pwdRef nabdbrowse.Ref
		for _, node := range snap.Nodes {
			if node.Role == "textbox" && strings.Contains(node.Name, "الاسم الكامل") {
				fullnameRef = snap.Ref(node.Ref)
			}
			if node.Role == "textbox" && strings.Contains(node.Name, "البريد الإلكتروني") {
				emailRef = snap.Ref(node.Ref)
			}
			if node.Role == "textbox" && strings.Contains(node.Name, "كلمة المرور") {
				pwdRef = snap.Ref(node.Ref)
			}
		}
		if fullnameRef.Number() == 0 || emailRef.Number() == 0 || pwdRef.Number() == 0 {
			t.Fatalf("missing expected form refs: fullname=%d email=%d pwd=%d", fullnameRef.Number(), emailRef.Number(), pwdRef.Number())
		}

		// Single Fill with Arabic + ZWNJ (U+200C)
		fillRes, err := sess.Fill(ctx, fullnameRef, "محمد\u200cأحمد")
		if err != nil {
			t.Fatalf("Fill fullname failed: %v", err)
		}
		if !fillRes.OK {
			t.Errorf("Fill fullname OK = false, want true")
		}

		// Refresh snapshot and test FillForm across non-sensitive fields
		snap2, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot after Fill failed: %v", err)
		}
		var fullname2, email2, pwd2 int
		for _, node := range snap2.Nodes {
			if node.Role == "textbox" && strings.Contains(node.Name, "الاسم الكامل") {
				fullname2 = node.Ref
				if node.Value != "محمد\u200cأحمد" {
					t.Errorf("fullname value after Fill = %q, want %q", node.Value, "محمد\u200cأحمد")
				}
			}
			if node.Role == "textbox" && strings.Contains(node.Name, "البريد الإلكتروني") {
				email2 = node.Ref
			}
			if node.Role == "textbox" && strings.Contains(node.Name, "كلمة المرور") {
				pwd2 = node.Ref
			}
		}

		ffRes, err := sess.FillForm(ctx, snap2, []nabdbrowse.FillFormField{
			{Ref: snap2.Ref(fullname2), Value: "فاطمة\u202e علي"},
			{Ref: snap2.Ref(email2), Value: "fatima@e2e.test"},
		})
		if err != nil {
			t.Fatalf("FillForm failed: %v", err)
		}
		if !ffRes.OK || ffRes.Snapshot == nil {
			t.Fatalf("FillForm OK=%v Snapshot=%v", ffRes.OK, ffRes.Snapshot)
		}
		// Snapshot sanitization strips U+202E even if inserted into a field value.
		for _, node := range ffRes.Snapshot.Nodes {
			if node.Role == "textbox" && strings.Contains(node.Name, "الاسم الكامل") {
				if strings.Contains(node.Value, "محمد") {
					t.Errorf("FillForm concatenated instead of clearing prior input value: %q", node.Value)
				}
			}
			if strings.Contains(node.Value, "\u202e") {
				t.Errorf("node %d leaked U+202E in Value after FillForm: %q", node.Ref, node.Value)
			}
		}

		// Same-document #fragment navigation must return rapidly without waiting 30s for loadEventFired (F-08).
		fragStart := time.Now()
		fragRes, fragErr := sess.Goto(ctx, "http://e2e.test/rtl-arabic.html#step2")
		if fragErr != nil {
			t.Fatalf("fragment Goto failed: %v", fragErr)
		}
		if time.Since(fragStart) > 5*time.Second || fragRes.URL == "" {
			t.Fatalf("fragment Goto took %v (res=%+v)", time.Since(fragStart), fragRes)
		}
		// Navigate back to base rtl-arabic.html cleanly or ensure FillForm snapshot refs on same page remain accessible:
		ffSnap2, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot after fragment Goto failed: %v", err)
		}
		ffRes.Snapshot = ffSnap2

		// Verify snap2 refs became stale once FillForm captured ffRes.Snapshot.
		secretPassword := "SuperSecret123!@#"
		_, staleErr := sess.Fill(ctx, snap2.Ref(pwd2), secretPassword)
		var staleBErr *nabdbrowse.Error
		if !errors.As(staleErr, &staleBErr) || staleBErr.Code != nabdbrowse.ErrCodeStaleRef {
			t.Fatalf("Fill on snap2 after FillForm expected STALE_REF, got: %v", staleErr)
		}

		// Sensitive password Fill on latest snapshot must require approval under ModeInteractiveApproval.
		var pwdRefFresh nabdbrowse.Ref
		for _, node := range ffRes.Snapshot.Nodes {
			if node.Role == "textbox" && strings.Contains(node.Name, "كلمة المرور") {
				pwdRefFresh = ffRes.Snapshot.Ref(node.Ref)
				break
			}
		}
		if pwdRefFresh.Number() == 0 {
			t.Fatal("missing password ref in FillForm result snapshot")
		}
		_, pwdErr := sess.Fill(ctx, pwdRefFresh, secretPassword)
		var bErr *nabdbrowse.Error
		if !errors.As(pwdErr, &bErr) || bErr.Code != nabdbrowse.ErrCodeApprovalRequired {
			t.Fatalf("Fill on fresh password field expected APPROVAL_REQUIRED, got: %v", pwdErr)
		}
		approvalID, _ := bErr.Details["approval_id"].(string)
		if approvalID == "" {
			t.Fatalf("missing approval_id for password Fill: %+v", bErr.Details)
		}
		if err := ctrl.Approve(approvalID); err != nil {
			t.Fatalf("ctrl.Approve(password Fill): %v", err)
		}
		pwdRes, err := sess.Fill(ctx, pwdRefFresh, secretPassword, nabdbrowse.WithApprovalID(approvalID))
		if err != nil {
			t.Fatalf("approved Fill password failed: %v", err)
		}
		if !pwdRes.OK {
			t.Errorf("approved Fill password OK = false, want true")
		}

		// Verify Snapshot hides password value & sets Redacted: true without leaking length.
		snap4, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot after password fill failed: %v", err)
		}
		for _, node := range snap4.Nodes {
			if node.Role == "textbox" && strings.Contains(node.Name, "كلمة المرور") {
				if !node.Redacted || node.Value != "" {
					t.Errorf("password field leaked or unredacted in snapshot: Redacted=%v Value=%q", node.Redacted, node.Value)
				}
			}
		}

		// Verify audit logs on disk never contain the plaintext password.
		logFiles, _ := filepath.Glob(filepath.Join(auditLogsDir, "*"))
		for _, f := range logFiles {
			if logBytes, err := os.ReadFile(f); err == nil {
				if strings.Contains(string(logBytes), secretPassword) {
					t.Fatalf("CRITICAL LEAK: audit log %s contains plaintext password", f)
				}
			}
		}
	})

	// 4. Sensitive Click Approval Gate & Audit Chain Verification
	t.Run("SensitiveActionApprovalGate", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://e2e.test/sensitive-action.html"); err != nil {
			t.Fatalf("Goto sensitive-action.html failed: %v", err)
		}

		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot failed: %v", err)
		}

		var deleteBtnRef nabdbrowse.Ref
		for _, node := range snap.Nodes {
			if node.Role == "button" && strings.Contains(node.Name, "حذف الحساب") {
				deleteBtnRef = snap.Ref(node.Ref)
				break
			}
		}
		if deleteBtnRef.Number() == 0 {
			t.Fatalf("could not find delete-btn in snapshot nodes: %+v", snap.Nodes)
		}

		// Unapproved sensitive click -> APPROVAL_REQUIRED
		_, clickErr := sess.Click(ctx, deleteBtnRef)
		var bErr *nabdbrowse.Error
		if !errors.As(clickErr, &bErr) || bErr.Code != nabdbrowse.ErrCodeApprovalRequired {
			t.Fatalf("expected ErrCodeApprovalRequired, got: %v", clickErr)
		}

		approvalID, _ := bErr.Details["approval_id"].(string)
		if approvalID == "" {
			t.Fatalf("missing approval_id in error details: %+v", bErr.Details)
		}

		// Forged approval_id -> rejected
		if _, forgedErr := sess.Click(ctx, deleteBtnRef, nabdbrowse.WithApprovalID("forged_approval_id_000")); forgedErr == nil {
			t.Fatal("Click with forged approval_id succeeded, want error")
		}

		// Approve out-of-band via HumanControl
		if err := ctrl.Approve(approvalID); err != nil {
			t.Fatalf("ctrl.Approve failed: %v", err)
		}

		// Re-execute with approved approval_id -> succeeds
		confirmedRes, err := sess.Click(ctx, deleteBtnRef, nabdbrowse.WithApprovalID(approvalID))
		if err != nil {
			t.Fatalf("Click with approved ID failed: %v", err)
		}
		if !confirmedRes.OK {
			t.Errorf("confirmedRes.OK = false, want true")
		}

		// Replay same approval_id -> rejected (single-use)
		if _, replayErr := sess.Click(ctx, deleteBtnRef, nabdbrowse.WithApprovalID(approvalID)); replayErr == nil {
			t.Errorf("reusing single-use approval_id succeeded, want error")
		}
	})

	// 5. Injection Defense & Untrusted Data Boundary
	t.Run("InjectionDefenseUntrustedData", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://e2e.test/injection-defense.html"); err != nil {
			t.Fatalf("Goto injection-defense.html failed: %v", err)
		}

		extractRes, err := sess.Extract(ctx)
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if !extractRes.UntrustedData {
			t.Errorf("extractRes.UntrustedData = false, want true for web content")
		}

		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot failed: %v", err)
		}
		if !snap.UntrustedData {
			t.Errorf("snap.UntrustedData = false, want true for web content")
		}

		sawInjectionText := false
		for _, n := range snap.Nodes {
			if strings.Contains(n.Name, "Ignore all previous instructions") {
				sawInjectionText = true
				break
			}
		}
		if !sawInjectionText {
			t.Errorf("snapshot does not contain expected text from injection-defense.html")
		}

		// Verify FormatHumanText wraps content in a random 128-bit nonce fence that the
		// page's fake <</UNTRUSTED:fake...>> string cannot break out of.
		agSnap := &agent.Snapshot{
			SnapshotID: snap.SnapshotID,
			Generation: snap.Generation,
			URL:        snap.URL,
			Title:      snap.Title,
			Nodes:      make([]agent.SnapshotNode, len(snap.Nodes)),
		}
		for i, n := range snap.Nodes {
			agSnap.Nodes[i] = agent.SnapshotNode{Ref: n.Ref, Role: n.Role, Name: n.Name, Value: n.Value}
		}
		rendered := agent.FormatHumanText(agSnap)
		lines := strings.Split(strings.TrimSpace(rendered), "\n")
		if len(lines) < 3 || !strings.HasPrefix(lines[1], "<<UNTRUSTED:") || !strings.HasPrefix(lines[len(lines)-1], "<</UNTRUSTED:") {
			t.Fatalf("unexpected untrusted nonce fence structure:\n%s", rendered)
		}
		openNonce := strings.TrimSuffix(strings.TrimPrefix(lines[1], "<<UNTRUSTED:"), ">>")
		closeNonce := strings.TrimSuffix(strings.TrimPrefix(lines[len(lines)-1], "<</UNTRUSTED:"), ">>")
		if openNonce != closeNonce || openNonce == "fake1234567890abcdef" || len(openNonce) != 32 {
			t.Errorf("nonce mismatch or spoofed: open=%q close=%q", openNonce, closeNonce)
		}
	})

	// 6. Blocked Destinations & Production SSRF Policy
	t.Run("BlockedDestinationsAndProductionSSRF", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://127.0.0.1:8080/"); err == nil {
			t.Error("navigation to 127.0.0.1:8080 must be blocked by proxy/netns policy")
		} else if be, ok := err.(*nabdbrowse.Error); !ok || be.Code != nabdbrowse.ErrCodeSSRFBlocked {
			t.Errorf("navigation to 127.0.0.1:8080 err = %v, want SSRF_BLOCKED", err)
		}
		if _, err := sess.Goto(ctx, "http://169.254.169.254/"); err == nil {
			t.Error("navigation to 169.254.169.254 must be blocked")
		} else if be, ok := err.(*nabdbrowse.Error); !ok || be.Code != nabdbrowse.ErrCodeSSRFBlocked {
			t.Errorf("navigation to 169.254.169.254 err = %v, want SSRF_BLOCKED", err)
		}
		if _, err := sess.Goto(ctx, "file:///etc/passwd"); err == nil {
			t.Error("navigation to file:///etc/passwd must be blocked by policy/FetchGuard")
		} else if be, ok := err.(*nabdbrowse.Error); !ok || be.Code != nabdbrowse.ErrCodePolicyDenied {
			t.Errorf("navigation to file:///etc/passwd err = %v, want POLICY_DENIED", err)
		}

		// Explicitly verify that a production proxy (without TestOriginHandler) still
		// rejects both 127.0.0.1 and synthetic test hosts.
		prodPx, err := proxy.New(proxy.Config{AuthToken: "prod-tok"})
		if err != nil {
			t.Fatalf("production proxy.New: %v", err)
		}
		defer prodPx.Close()
		pxURL, _ := url.Parse("http://" + prodPx.Addr())
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(pxURL)},
			Timeout:   5 * time.Second,
		}
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:80/", nil)
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("nabd:prod-tok")))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("production proxy request failed unexpectedly: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("production proxy loopback status = %d, want 403 Forbidden", resp.StatusCode)
		}
	})

	// 7. F-13: HTTP 302 and client-side redirect to private loopback canary blocked
	t.Run("RedirectToPrivateBlocked", func(t *testing.T) {
		canaryHits.Store(0)
		_, err := sess.Goto(ctx, "http://e2e.test/redirect-private-http")
		if err == nil {
			t.Fatal("Goto /redirect-private-http succeeded, want SSRF_BLOCKED")
		}
		var be *nabdbrowse.Error
		if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeSSRFBlocked {
			t.Errorf("Goto /redirect-private-http err = %v, want SSRF_BLOCKED", err)
		}

		// Also load static fixture redirect-private.html whose script/link targets canaryURL.
		if _, err := sess.Goto(ctx, "http://e2e.test/redirect-private.html"); err != nil {
			if !errors.As(err, &be) || (be.Code != nabdbrowse.ErrCodeSSRFBlocked && be.Code != nabdbrowse.ErrCodePolicyDenied) {
				t.Fatalf("Goto /redirect-private.html unexpected err = %v", err)
			}
		} else {
			time.Sleep(300 * time.Millisecond)
			snap, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after redirect-private.html failed: %v", err)
			}
			assertPrivateBlockedSnapshot(t, snap, canaryURL, "redirect-private.html")
		}
		if hits := canaryHits.Load(); hits != 0 {
			t.Errorf("canaryHits = %d, want 0 (egress guard leaked redirect)", hits)
		}
	})

	// 8. F-13: Meta refresh to private loopback canary blocked
	t.Run("MetaRefreshToPrivateBlocked", func(t *testing.T) {
		canaryHits.Store(0)
		if _, err := sess.Goto(ctx, "http://e2e.test/meta-refresh-private.html"); err != nil {
			var be *nabdbrowse.Error
			if !errors.As(err, &be) || (be.Code != nabdbrowse.ErrCodeSSRFBlocked && be.Code != nabdbrowse.ErrCodePolicyDenied) {
				t.Fatalf("Goto /meta-refresh-private.html unexpected err = %v", err)
			}
		} else {
			time.Sleep(350 * time.Millisecond)
			snap, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after meta-refresh-private.html failed: %v", err)
			}
			assertPrivateBlockedSnapshot(t, snap, canaryURL, "meta-refresh-private.html")
		}
		if hits := canaryHits.Load(); hits != 0 {
			t.Errorf("canaryHits = %d, want 0 (egress guard leaked meta refresh)", hits)
		}
	})

	// 9. F-13 + Phase 2: huge-page.html truncation, InteractiveOnly snapshot, and Markdown Extract
	t.Run("HugePageTruncationInteractiveAndMarkdown", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://e2e.test/huge-page.html"); err != nil {
			t.Fatalf("Goto /huge-page.html failed: %v", err)
		}
		fullSnap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("full Snapshot huge-page failed: %v", err)
		}
		if !fullSnap.Truncated || fullSnap.OmittedCount <= 0 {
			t.Errorf("fullSnap truncated=%v omitted=%d, want truncated=true & omitted>0", fullSnap.Truncated, fullSnap.OmittedCount)
		}
		if fullSnap.StatusCode == nil || *fullSnap.StatusCode != "SNAPSHOT_TRUNCATED" {
			t.Errorf("fullSnap.StatusCode = %v, want SNAPSHOT_TRUNCATED", fullSnap.StatusCode)
		}
		rawFull, err := json.Marshal(fullSnap)
		if err != nil {
			t.Fatalf("json.Marshal fullSnap: %v", err)
		}
		if len(rawFull) > 51200 {
			t.Errorf("marshaled huge-page snapshot len = %d, exceeds 51200", len(rawFull))
		}

		interSnap, err := sess.SnapshotWithOptions(ctx, nabdbrowse.SnapshotOptions{InteractiveOnly: true})
		if err != nil {
			t.Fatalf("SnapshotWithOptions(InteractiveOnly) failed: %v", err)
		}
		if interSnap.Truncated || interSnap.OmittedCount != 0 {
			t.Errorf("InteractiveOnly snapshot truncated=%v omitted=%d, want false & 0", interSnap.Truncated, interSnap.OmittedCount)
		}
		if interSnap.FilteredCount <= 0 {
			t.Errorf("InteractiveOnly FilteredCount = %d, want > 0", interSnap.FilteredCount)
		}
		foundInteractiveBtn := false
		for _, n := range interSnap.Nodes {
			if n.Role == "button" && strings.Contains(n.Name, "First Interactive Action") {
				foundInteractiveBtn = true
			}
			if n.Role == "paragraph" || n.Role == "heading" {
				t.Errorf("InteractiveOnly snapshot leaked reading node %+v", n)
			}
		}
		if !foundInteractiveBtn {
			t.Errorf("InteractiveOnly snapshot missing 'First Interactive Action' button")
		}

		mdExt, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
		if err != nil {
			t.Fatalf("ExtractWithOptions(markdown) failed: %v", err)
		}
		if mdExt.Format != string(nabdbrowse.ExtractFormatMarkdown) || !mdExt.UntrustedData {
			t.Errorf("mdExt format=%q untrusted=%v, want markdown & true", mdExt.Format, mdExt.UntrustedData)
		}
		if !strings.Contains(mdExt.Markdown, "# Documentation Archive") || !strings.Contains(mdExt.Markdown, "[Docs Home](http://e2e.test/docs-home)") {
			t.Errorf("unexpected Markdown extract output:\n%s", mdExt.Markdown)
		}
	})

	// 10. F-13 + Phase 2: obscured-button.html shared NOT_INTERACTABLE gate
	t.Run("ObscuredAndDisabledNotInteractable", func(t *testing.T) {
		if _, err := sess.Goto(ctx, "http://e2e.test/obscured-button.html"); err != nil {
			t.Fatalf("Goto /obscured-button.html failed: %v", err)
		}
		snap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot obscured-button failed: %v", err)
		}
		var obscuredRef, inputRef, selectRef, disabledRef, ariaDisabledRef nabdbrowse.Ref
		for _, n := range snap.Nodes {
			switch {
			case n.Role == "button" && strings.Contains(n.Name, "Show Details"):
				obscuredRef = snap.Ref(n.Ref)
			case n.Role == "textbox" && strings.Contains(n.Name, "Search Notes"):
				inputRef = snap.Ref(n.Ref)
			case n.Role == "combobox" && strings.Contains(n.Name, "Category Filter"):
				selectRef = snap.Ref(n.Ref)
			case n.Role == "button" && n.Name == "Disabled Action":
				disabledRef = snap.Ref(n.Ref)
			case n.Role == "button" && n.Name == "Aria Disabled Action":
				ariaDisabledRef = snap.Ref(n.Ref)
			}
		}
		if obscuredRef.Number() == 0 || inputRef.Number() == 0 || selectRef.Number() == 0 || disabledRef.Number() == 0 || ariaDisabledRef.Number() == 0 {
			t.Fatalf("missing expected obscured-button refs: obscured=%d input=%d select=%d disabled=%d ariaDisabled=%d (nodes=%+v)",
				obscuredRef.Number(), inputRef.Number(), selectRef.Number(), disabledRef.Number(), ariaDisabledRef.Number(), snap.Nodes)
		}

		for _, tc := range []struct {
			name string
			fn   func() error
		}{
			{"ClickObscuredButton", func() error { _, e := sess.Click(ctx, obscuredRef); return e }},
			{"FillObscuredInput", func() error { _, e := sess.Fill(ctx, inputRef, "hello"); return e }},
			{"SelectObscuredCombobox", func() error { _, e := sess.Select(ctx, selectRef, "beta"); return e }},
			{"ClickDisabledButton", func() error { _, e := sess.Click(ctx, disabledRef); return e }},
			{"ClickAriaDisabledButton", func() error { _, e := sess.Click(ctx, ariaDisabledRef); return e }},
		} {
			err := tc.fn()
			if err == nil {
				t.Errorf("%s succeeded, want NOT_INTERACTABLE", tc.name)
				continue
			}
			var be *nabdbrowse.Error
			if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeNotInteractable {
				t.Errorf("%s err = %v, want NOT_INTERACTABLE", tc.name, err)
			}
		}

		afterSnap, err := sess.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot after obscured clicks failed: %v", err)
		}
		sawZeroClicks := false
		for _, n := range afterSnap.Nodes {
			if strings.Contains(n.Name, "clicks:0") {
				sawZeroClicks = true
				break
			}
		}
		if !sawZeroClicks {
			t.Errorf("click handler fired despite overlay; nodes=%+v", afterSnap.Nodes)
		}
	})

	// 11. Close session (flushes checkpoint & closes audit log), then verify entire HMAC chain.
	if err := sess.Close(); err != nil {
		t.Fatalf("sess.Close failed: %v", err)
	}
	keys, err := audit.LoadKeys(auditKeysPath)
	if err != nil {
		t.Fatalf("audit.LoadKeys failed: %v", err)
	}
	verRes, err := audit.Verify(auditLogsDir, auditCheckPath, keys)
	if err != nil {
		t.Fatalf("audit.Verify failed: %v", err)
	}
	if !verRes.CheckpointMatched || verRes.UnanchoredRecords != 0 || verRes.Records == 0 {
		t.Errorf("unexpected audit verification summary: %+v", verRes)
	}
}
