package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nabdbrowse "github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

func TestExitCodes0To5Mapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, 0},
		{"SNAPSHOT_TRUNCATED", safety.NewError(safety.ErrCodeSnapshotTruncated, "SNAPSHOT_TRUNCATED", "partial", "scroll", true, nil), 0},
		{"usage", errors.New("bad usage"), 1},
		{"SESSION_DEAD", safety.NewError(safety.ErrCodeSessionDead, "ENGINE_CRASH", "dead", "start", false, nil), 2},
		{"NAV_TIMEOUT", safety.NewError(safety.ErrCodeNavTimeout, "NAV_TIMEOUT", "timeout", "goto", true, nil), 2},
		{"NOT_INTERACTABLE", safety.NewError(safety.ErrCodeNotInteractable, "NOT_INTERACTABLE", "hidden", "scroll", true, nil), 2},
		{"POLICY_DENIED", safety.NewPolicyDenied("DENY", "denied"), 3},
		{"SSRF_BLOCKED", safety.NewSSRFBlocked("SSRF", "blocked"), 3},
		{"APPROVAL_REQUIRED", safety.NewApprovalRequired("apr_1", "REQ", "approve", nil), 3},
		{"APPROVAL_STALE", safety.NewApprovalStale("STALE", "stale"), 3},
		{"STALE_REF", safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale ref", "snapshot", true, nil), 4},
		{"UNKNOWN_OUTCOME", safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "unknown", "resolve", false, nil), 5},
	}
	for _, tc := range cases {
		if got := ExitCodeForError(tc.err); got != tc.want {
			t.Errorf("%s: got exit %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestSessionSnapshotPrecedenceAndFillRules(t *testing.T) {
	var sentOps []string
	var sentPayloads []map[string]any
	depsWithStub := func(env map[string]string, stdin string) (cliDeps, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return cliDeps{
			runDirFn:     func() (string, error) { return t.TempDir(), nil },
			ensureDaemon: func(string, time.Duration) error { return nil },
			sendIPC: func(sock, op string, payload any) (json.RawMessage, error) {
				sentOps = append(sentOps, sock+":"+op)
				b, _ := json.Marshal(payload)
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				sentPayloads = append(sentPayloads, m)
				return json.RawMessage(`{"ok":true}`), nil
			},
			lookupEnv: func(k string) string { return env[k] },
			stdin:     strings.NewReader(stdin),
			stdout:    &out,
			stderr:    &errBuf,
		}, &out, &errBuf
	}

	// Missing --session & NBROWSE_SESSION -> exit 1.
	d, _, errBuf := depsWithStub(map[string]string{}, "")
	if code := runCLI(context.Background(), []string{"click", "--snapshot", "snap_1", "2"}, d); code != 1 {
		t.Fatalf("missing session exit=%d, want 1 (%s)", code, errBuf.String())
	}

	// Missing --snapshot -> exit 1 (implicit snapshot forbidden).
	d, _, errBuf = depsWithStub(map[string]string{"NBROWSE_SESSION": "s_env"}, "")
	if code := runCLI(context.Background(), []string{"click", "2"}, d); code != 1 {
		t.Fatalf("missing snapshot exit=%d, want 1 (%s)", code, errBuf.String())
	}

	// --session overrides NBROWSE_SESSION.
	sentOps, sentPayloads = nil, nil
	d, out, errBuf := depsWithStub(map[string]string{"NBROWSE_SESSION": "s_env"}, "")
	if code := runCLI(context.Background(), []string{"click", "--session", "s_flag", "--snapshot", "snap_1", "2"}, d); code != 0 {
		t.Fatalf("click exit=%d (%s)", code, errBuf.String())
	}
	if sentPayloads[0]["session_id"] != "s_flag" || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("unexpected click payload/out: %+v / %s", sentPayloads[0], out.String())
	}

	// Inline fill value via CLI argument MUST be denied (exit 3) without calling daemon.
	sentPayloads = nil
	d, _, errBuf = depsWithStub(map[string]string{"NBROWSE_SESSION": "s_env"}, "")
	if code := runCLI(context.Background(), []string{"fill", "--snapshot", "snap_1", "2", "mysecret"}, d); code != 3 {
		t.Fatalf("inline fill exit=%d, want 3 (%s)", code, errBuf.String())
	}
	if len(sentPayloads) != 0 || strings.Contains(errBuf.String(), "mysecret") {
		t.Fatalf("inline secret should not reach IPC or stderr: %s", errBuf.String())
	}

	// fill --stdin reads cleanly and passes value without printing it to stdout/stderr.
	sentPayloads = nil
	d, out, errBuf = depsWithStub(map[string]string{"NBROWSE_SESSION": "s_env"}, "TopSecretValue\n")
	if code := runCLI(context.Background(), []string{"fill", "--snapshot", "snap_1", "--stdin", "2"}, d); code != 0 {
		t.Fatalf("fill --stdin exit=%d (%s)", code, errBuf.String())
	}
	if sentPayloads[0]["value"] != "TopSecretValue" {
		t.Fatalf("expected trimmed stdin secret in payload, got %+v", sentPayloads[0]["value"])
	}
	if strings.Contains(out.String(), "TopSecretValue") || strings.Contains(errBuf.String(), "TopSecretValue") {
		t.Fatal("fill secret leaked to stdout/stderr")
	}

	// Aliases stop -> close, press-key -> press, approve/reject/resolve-unknown -> admin.sock.
	sentOps = nil
	d, _, _ = depsWithStub(map[string]string{"NBROWSE_SESSION": "s_env"}, "")
	_ = runCLI(context.Background(), []string{"stop"}, d)
	_ = runCLI(context.Background(), []string{"press-key", "--snapshot", "snap_1", "3", "Enter"}, d)
	if !strings.HasSuffix(sentOps[0], ":close") || !strings.HasSuffix(sentOps[1], ":press") {
		t.Fatalf("unexpected alias ops: %v", sentOps)
	}
}

func TestApprovalSummaryFlatteningStripsControlAndANSI(t *testing.T) {
	line := FormatApprovalPromptOneLine(
		"click\r\nFAKE",
		"https://evil.com/\x1b[31mred\x1b[0m",
		"button\nrole",
		"Pay \u202Enow\r\nALLOW",
		"claim\x1b]0;title\x07\nnewline",
		"apr_123",
		"AB12CD",
	)
	if strings.ContainsAny(line, "\r\n\x1b\x07") || strings.ContainsRune(line, 0x202E) {
		t.Fatalf("sanitized prompt still contains unsafe chars: %q", line)
	}
	if !strings.Contains(line, `challenge="AB12CD"`) || !strings.Contains(line, "agent_claim_unverified=") {
		t.Fatalf("missing challenge or claim marker: %q", line)
	}
}

func TestCLIAuditVerifyDoctorAndSkill(t *testing.T) {
	base := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(base, 0o700)
	logDir := filepath.Join(base, "logs")
	cpPath := filepath.Join(base, "checkpoint.json")
	keysPath := filepath.Join(base, "keys.json")

	keys, err := audit.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.SaveKeys(keysPath, keys); err != nil {
		t.Fatal(err)
	}
	logger, err := audit.Open(audit.Config{
		Dir:            logDir,
		CheckpointPath: cpPath,
		KeysPath:       keysPath,
		Keys:           keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(audit.Entry{
		SessionID: "s_1", Action: "goto", URL: "https://example.com/", Decision: audit.DecisionAllow, Outcome: audit.OutcomeConfirmed,
	}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	deps := cliDeps{lookupEnv: func(string) string { return "" }, stdout: &out, stderr: &errBuf}
	if code := runCLI(context.Background(), []string{"audit", "verify", "--dir", logDir, "--checkpoint", cpPath, "--keys", keysPath}, deps); code != 0 {
		t.Fatalf("audit verify failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("expected ok:true, got %s", out.String())
	}

	// Tampered audit log must cause non-zero failure.
	logFile := filepath.Join(logDir, "audit.log")
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(rawLog), "https://example.com", "https://evil.example", 1)
	if err := os.WriteFile(logFile, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"audit", "verify", "--dir", logDir, "--checkpoint", cpPath, "--keys", keysPath}, deps); code == 0 {
		t.Fatalf("expected tampered audit verify to fail, got exit 0 (%s)", out.String())
	}

	// Doctor (--skip-egress keeps unit test fast without Chromium).
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"doctor", "--skip-egress"}, deps); code != 0 {
		t.Fatalf("doctor failed: %d %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"pipe_supported"`) {
		t.Fatalf("unexpected doctor JSON: %s", out.String())
	}

	// Skill matches root embedded SKILL.md.
	out.Reset()
	if code := runCLI(context.Background(), []string{"skill"}, deps); code != 0 {
		t.Fatalf("skill failed: %d", code)
	}
	if out.String() != nabdbrowse.SkillMarkdown() {
		t.Fatal("nbrowse skill output does not match nabdbrowse.SkillMarkdown()")
	}
}

func TestCLIDoesNotImportCDPSessionOrChromedp(t *testing.T) {
	fset := token.NewFileSet()
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range matches {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "internal/cdp") || strings.Contains(p, "internal/session") || strings.Contains(p, "chromedp") {
				t.Fatalf("%s illegally imports %q (violates design §4.2)", file, p)
			}
		}
	}
}

func TestF03AndF04CLIFillFormSecretMCPAndAudit(t *testing.T) {
	var sentOps []string
	var sentPayloads []map[string]any
	mkDeps := func(env map[string]string, stdin string) (cliDeps, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return cliDeps{
			runDirFn:     func() (string, error) { return t.TempDir(), nil },
			ensureDaemon: func(string, time.Duration) error { return nil },
			sendIPC: func(sock, op string, payload any) (json.RawMessage, error) {
				sentOps = append(sentOps, op)
				b, _ := json.Marshal(payload)
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				sentPayloads = append(sentPayloads, m)
				return json.RawMessage(`{"ok":true}`), nil
			},
			lookupEnv: func(k string) string { return env[k] },
			stdin:     strings.NewReader(stdin),
			stdout:    &out,
			stderr:    &errBuf,
		}, &out, &errBuf
	}

	// fill --secret-ref resolves env secret and marks inline_value=false.
	d, _, errBuf := mkDeps(map[string]string{"NBROWSE_SESSION": "s_1", "NBROWSE_SECRET_USER_PASS": "hunter2!"}, "")
	if code := runCLI(context.Background(), []string{"fill", "--snapshot", "snap_1", "--secret-ref", "user.pass", "2"}, d); code != 0 {
		t.Fatalf("fill --secret-ref exit=%d (%s)", code, errBuf.String())
	}
	if sentPayloads[0]["value"] != "hunter2!" || sentPayloads[0]["inline_value"] != false {
		t.Fatalf("fill --secret-ref payload = %+v", sentPayloads[0])
	}

	// fill-form rejects ref < 1, both value+secret_ref, and empty secret_ref.
	for i, badJSON := range []string{
		`[{"ref":0,"value":"x"}]`,
		`[{"ref":1,"value":"x","secret_ref":"otp"}]`,
		`[{"ref":1,"secret_ref":" "}]`,
	} {
		sentPayloads = nil
		d, _, _ = mkDeps(map[string]string{"NBROWSE_SESSION": "s_1"}, badJSON)
		if code := runCLI(context.Background(), []string{"fill-form", "--snapshot", "snap_1", "--stdin"}, d); code != 1 {
			t.Fatalf("fill-form invalid case %d exit=%d, want 1", i, code)
		}
		if len(sentPayloads) != 0 {
			t.Fatalf("invalid fill-form case %d sent IPC: %+v", i, sentPayloads)
		}
	}

	// fill-form preserves literal value (inline_value=true) AND resolves secret_ref (inline_value=false).
	sentPayloads = nil
	formJSON := `[{"ref":1,"value":"Alice"},{"ref":2,"secret_ref":"otp-code"}]`
	d, _, errBuf = mkDeps(map[string]string{"NBROWSE_SESSION": "s_1", "NBROWSE_SECRET_OTP_CODE": "445566"}, formJSON)
	if code := runCLI(context.Background(), []string{"fill-form", "--snapshot", "snap_1", "--stdin"}, d); code != 0 {
		t.Fatalf("fill-form exit=%d (%s)", code, errBuf.String())
	}
	fields := sentPayloads[0]["fields"].([]any)
	f0 := fields[0].(map[string]any)
	f1 := fields[1].(map[string]any)
	if f0["value"] != "Alice" || f0["inline_value"] != true {
		t.Fatalf("field 0 = %+v, want value=Alice inline_value=true", f0)
	}
	if f1["value"] != "445566" || f1["inline_value"] != false {
		t.Fatalf("field 1 = %+v, want value=445566 inline_value=false", f1)
	}

	// nbrowse mcp prints standalone Approver notice in interactive-approval and honors --audit-dir & --default-mode read-only.
	auditDir := filepath.Join(t.TempDir(), "cli-mcp-audit")
	var mcpOut, mcpErr bytes.Buffer
	dMCP := cliDeps{
		stdin:  strings.NewReader(""),
		stdout: &mcpOut,
		stderr: &mcpErr,
	}
	if code := runCLI(context.Background(), []string{"mcp", "--audit-dir", auditDir}, dMCP); code != 0 {
		t.Fatalf("nbrowse mcp exit=%d (%s)", code, mcpErr.String())
	}
	if !strings.Contains(mcpErr.String(), "without a host Approver") {
		t.Fatalf("expected standalone approver notice on stderr, got %q", mcpErr.String())
	}
	if _, err := os.Stat(filepath.Join(auditDir, "keys.json")); err != nil {
		t.Fatalf("mcp audit keys missing: %v", err)
	}
}

func TestPhase2CLISnapshotInteractiveAndExtractMarkdown(t *testing.T) {
	var sentOps []string
	var sentPayloads []map[string]any
	var errBuf bytes.Buffer
	d := cliDeps{
		runDirFn:     func() (string, error) { return t.TempDir(), nil },
		ensureDaemon: func(string, time.Duration) error { return nil },
		stdin:        strings.NewReader(""),
		stdout:       &bytes.Buffer{},
		stderr:       &errBuf,
		lookupEnv: func(k string) string {
			if k == "NBROWSE_SESSION" {
				return "s_1"
			}
			return ""
		},
		sendIPC: func(_ string, op string, payload any) (json.RawMessage, error) {
			sentOps = append(sentOps, op)
			b, _ := json.Marshal(payload)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			sentPayloads = append(sentPayloads, m)
			if op == "snapshot" {
				return json.RawMessage(`{"ok":true,"result":{"snapshot_id":"snap_i","url":"https://shop.example/","title":"Shop","untrusted_data":true,"filtered_count":2,"nodes":[]}}`), nil
			}
			return json.RawMessage(`{"ok":true,"result":{"url":"https://shop.example/","untrusted_data":true,"format":"markdown","markdown":"# Shop"}}`), nil
		},
	}

	for _, args := range [][]string{
		{"snapshot", "-i"},
		{"snapshot", "--interactive-only"},
	} {
		if code := runCLI(context.Background(), args, d); code != 0 {
			t.Fatalf("%v exit=%d (%s)", args, code, errBuf.String())
		}
		last := sentPayloads[len(sentPayloads)-1]
		if last["interactive_only"] != true {
			t.Fatalf("%v sent payload=%+v, want interactive_only=true", args, last)
		}
	}

	for _, tc := range []struct {
		args       []string
		wantFormat string
	}{
		{[]string{"extract"}, "text"},
		{[]string{"extract", "--markdown"}, "markdown"},
		{[]string{"extract", "--format", "markdown"}, "markdown"},
		{[]string{"extract", "--format=text"}, "text"},
	} {
		if code := runCLI(context.Background(), tc.args, d); code != 0 {
			t.Fatalf("%v exit=%d (%s)", tc.args, code, errBuf.String())
		}
		last := sentPayloads[len(sentPayloads)-1]
		if last["format"] != tc.wantFormat {
			t.Fatalf("%v format=%v, want %q", tc.args, last["format"], tc.wantFormat)
		}
	}

	// Unsupported format & conflicting flags fail with exit 1 without sending IPC.
	before := len(sentPayloads)
	for _, bad := range [][]string{
		{"extract", "--format", "html"},
		{"extract", "--markdown", "--format", "text"},
	} {
		errBuf.Reset()
		if code := runCLI(context.Background(), bad, d); code != 1 {
			t.Fatalf("%v exit=%d, want 1", bad, code)
		}
	}
	if len(sentPayloads) != before {
		t.Fatalf("invalid extract flags sent IPC requests")
	}
}
