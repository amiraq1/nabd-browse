package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

type ipcCall struct {
	sock    string
	op      string
	payload map[string]any
}

// cliHarness runs runCLI against stubbed IPC and TTY dependencies, so command
// parsing and error mapping are tested without a daemon or a browser.
type cliHarness struct {
	runDir  string
	calls   []ipcCall
	prompts []string
	out     bytes.Buffer
	errOut  bytes.Buffer
	reply   func(op string) (json.RawMessage, error)
	tty     func(prompt string) error
}

func newCLIHarness(t *testing.T) *cliHarness {
	t.Helper()
	return &cliHarness{
		runDir: t.TempDir(),
		reply:  func(string) (json.RawMessage, error) { return json.RawMessage(`{"ok":true}`), nil },
		tty:    func(string) error { return nil },
	}
}

func (h *cliHarness) run(env map[string]string, args ...string) int {
	deps := cliDeps{
		runDirFn:     func() (string, error) { return h.runDir, nil },
		ensureDaemon: func(string, time.Duration) error { return nil },
		sendIPC: func(sock, op string, payload any) (json.RawMessage, error) {
			b, _ := json.Marshal(payload)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			h.calls = append(h.calls, ipcCall{sock: sock, op: op, payload: m})
			return h.reply(op)
		},
		confirmTTY: func(p string) error { h.prompts = append(h.prompts, p); return h.tty(p) },
		lookupEnv:  func(k string) string { return env[k] },
		stdout:     &h.out,
		stderr:     &h.errOut,
	}
	return runCLI(context.Background(), args, deps)
}

func (h *cliHarness) errorCode(t *testing.T) string {
	t.Helper()
	var env cliErrorEnvelope
	if err := json.Unmarshal(h.errOut.Bytes(), &env); err != nil || env.Error == nil {
		t.Fatalf("stderr is not an error envelope: %q (%v)", h.errOut.String(), err)
	}
	return string(env.Error.Code)
}

func TestCLIUsageErrorsNeverReachTheDaemon(t *testing.T) {
	env := map[string]string{"NBROWSE_SESSION": "s_env"}
	tests := []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"no subcommand", nil, nil},
		{"unknown subcommand", nil, []string{"frobnicate"}},
		{"goto without session", nil, []string{"goto", "https://example.com"}},
		{"goto without url", env, []string{"goto"}},
		{"goto with two urls", env, []string{"goto", "https://a.example", "https://b.example"}},
		{"select without snapshot", env, []string{"select", "2", "opt"}},
		{"select with missing option", env, []string{"select", "--snapshot", "snap_1", "2"}},
		{"select ref zero", env, []string{"select", "--snapshot", "snap_1", "0", "opt"}},
		{"select ref negative", env, []string{"select", "--snapshot", "snap_1", "--", "-3", "opt"}},
		{"select ref not a number", env, []string{"select", "--snapshot", "snap_1", "abc", "opt"}},
		{"press without snapshot", env, []string{"press", "2", "Enter"}},
		{"press with missing key", env, []string{"press", "--snapshot", "snap_1", "2"}},
		{"press bad ref", env, []string{"press-key", "--snapshot", "snap_1", "x", "Enter"}},
		{"scroll without snapshot", env, []string{"scroll", "down"}},
		{"scroll without direction", env, []string{"scroll", "--snapshot", "snap_1"}},
		{"scroll with three positionals", env, []string{"scroll", "--snapshot", "snap_1", "1", "2", "down"}},
		{"scroll bad ref", env, []string{"scroll", "--snapshot", "snap_1", "zero", "down"}},
		{"approve without id", nil, []string{"approve"}},
		{"reject with two ids", nil, []string{"reject", "apr_1", "apr_2"}},
		{"resolve-unknown without session", nil, []string{"resolve-unknown", "--note", "checked"}},
		{"resolve-unknown without note", env, []string{"resolve-unknown"}},
		{"resolve-unknown with blank note", env, []string{"resolve-unknown", "--note", "   "}},
		{"close without session", nil, []string{"close"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			if code := h.run(tc.env, tc.args...); code != exitUsage {
				t.Fatalf("exit = %d, want %d (stderr %s)", code, exitUsage, h.errOut.String())
			}
			if len(h.calls) != 0 {
				t.Fatalf("daemon was contacted: %+v", h.calls)
			}
			if got := h.errorCode(t); got != "USAGE_ERROR" {
				t.Fatalf("error code = %q, want USAGE_ERROR", got)
			}
		})
	}
}

func TestCLICommandsSendExpectedPayloads(t *testing.T) {
	env := map[string]string{"NBROWSE_SESSION": "s_env"}
	tests := []struct {
		name     string
		args     []string
		wantOp   string
		wantSock string // agent.sock or admin.sock
		want     map[string]any
	}{
		{"goto", []string{"goto", "--approval-id", "apr_9", "--intent", "open", "https://example.com/x"}, "goto", agentSocketName,
			map[string]any{"session_id": "s_env", "url": "https://example.com/x", "approval_id": "apr_9", "intent": "open"}},
		{"select", []string{"select", "--snapshot", "snap_1", "4", "Egypt"}, "select", agentSocketName,
			map[string]any{"session_id": "s_env", "snapshot_id": "snap_1", "ref": float64(4), "option": "Egypt"}},
		{"press", []string{"press", "--session", "s_flag", "--snapshot", "snap_1", "4", "Enter"}, "press", agentSocketName,
			map[string]any{"session_id": "s_flag", "ref": float64(4), "key": "Enter"}},
		{"press-key alias", []string{"press-key", "--snapshot", "snap_1", "4", "Tab"}, "press", agentSocketName,
			map[string]any{"key": "Tab"}},
		{"scroll page", []string{"scroll", "--snapshot", "snap_1", "down"}, "scroll", agentSocketName,
			map[string]any{"ref": float64(0), "direction": "down"}},
		{"scroll element", []string{"scroll", "--snapshot", "snap_1", "7", "up"}, "scroll", agentSocketName,
			map[string]any{"ref": float64(7), "direction": "up"}},
		{"stop alias", []string{"stop"}, "close", agentSocketName,
			map[string]any{"session_id": "s_env"}},
		{"start defaults", []string{"start"}, "start", agentSocketName,
			map[string]any{"mode": "interactive-approval", "profile": "ephemeral", "no_sandbox": false}},
		{"start options", []string{"start", "--mode", "read-only", "--profile", "persistent", "--user-data-dir", "/p", "--idle-timeout", "2m", "--no-sandbox"}, "start", agentSocketName,
			map[string]any{"mode": "read-only", "profile": "persistent", "user_data_dir": "/p", "idle_timeout": "2m0s", "no_sandbox": true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			if code := h.run(env, tc.args...); code != exitOK {
				t.Fatalf("exit = %d (stderr %s)", code, h.errOut.String())
			}
			if len(h.calls) != 1 {
				t.Fatalf("IPC calls = %+v, want exactly one", h.calls)
			}
			c := h.calls[0]
			if c.op != tc.wantOp || c.sock != filepath.Join(h.runDir, tc.wantSock) {
				t.Fatalf("call = %s on %s, want %s on %s", c.op, c.sock, tc.wantOp, tc.wantSock)
			}
			for k, v := range tc.want {
				if c.payload[k] != v {
					t.Errorf("payload[%q] = %#v, want %#v (payload %+v)", k, c.payload[k], v, c.payload)
				}
			}
			if !strings.Contains(h.out.String(), `"ok":true`) {
				t.Fatalf("stdout = %q", h.out.String())
			}
		})
	}
}

func TestCLIMapsDaemonErrorsToExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantExit int
		wantCode string
	}{
		{"session dead", safety.NewError(safety.ErrCodeSessionDead, "ENGINE_CRASH", "dead", "start again", false, nil), 2, string(safety.ErrCodeSessionDead)},
		{"policy denied", safety.NewPolicyDenied("DENY", "no"), 3, string(safety.ErrCodePolicyDenied)},
		{"stale ref", safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale", "snapshot", true, nil), 4, string(safety.ErrCodeStaleRef)},
		{"unknown outcome", safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "unknown", "resolve", false, nil), 5, string(safety.ErrCodeUnknownOutcome)},
	}
	commands := [][]string{
		{"goto", "--session", "s", "https://example.com"},
		{"select", "--session", "s", "--snapshot", "snap_1", "1", "o"},
		{"press", "--session", "s", "--snapshot", "snap_1", "1", "Enter"},
		{"scroll", "--session", "s", "--snapshot", "snap_1", "down"},
		{"close", "--session", "s"},
		{"start"},
	}
	for _, tc := range tests {
		for _, args := range commands {
			t.Run(tc.name+"/"+args[0], func(t *testing.T) {
				h := newCLIHarness(t)
				h.reply = func(string) (json.RawMessage, error) { return nil, tc.err }
				if code := h.run(nil, args...); code != tc.wantExit {
					t.Fatalf("exit = %d, want %d (stderr %s)", code, tc.wantExit, h.errOut.String())
				}
				if got := h.errorCode(t); got != tc.wantCode {
					t.Fatalf("error code = %q, want %q", got, tc.wantCode)
				}
				if h.out.Len() != 0 {
					t.Fatalf("stdout must stay empty on failure, got %q", h.out.String())
				}
			})
		}
	}
}

func TestCLIStartStopsWhenDaemonCannotBeStarted(t *testing.T) {
	h := newCLIHarness(t)
	boom := errors.New("daemon launch failed")
	var gotAudit string
	deps := cliDeps{
		runDirFn:     func() (string, error) { return h.runDir, nil },
		ensureDaemon: func(string, time.Duration) error { return boom },
		ensureDaemonAudit: func(_, auditDir string, _ time.Duration) error {
			gotAudit = auditDir
			return boom
		},
		sendIPC: func(string, string, any) (json.RawMessage, error) {
			t.Fatal("sendIPC must not run when the daemon failed to start")
			return nil, nil
		},
		lookupEnv: func(string) string { return "" },
		stdout:    &h.out,
		stderr:    &h.errOut,
	}
	if code := runCLI(context.Background(), []string{"start"}, deps); code == exitOK {
		t.Fatal("start succeeded although the daemon could not be started")
	}
	if code := runCLI(context.Background(), []string{"start", "--audit-dir", "/audit"}, deps); code == exitOK || gotAudit != "/audit" {
		t.Fatalf("audit-dir path: exit=%d audit=%q", code, gotAudit)
	}
}

func TestCLIApproveAndRejectFlow(t *testing.T) {
	inspect := json.RawMessage(`{"action":"click","origin":"https://shop.example","role":"button","name":"Pay","challenge":"chal-1"}`)
	tests := []struct {
		name     string
		op       string
		reply    func(op string) (json.RawMessage, error)
		tty      func(string) error
		wantExit int
		wantCode string   // expected error code on stderr, empty for success
		wantOps  []string // IPC ops in order
	}{
		{"approve ok", "approve", func(op string) (json.RawMessage, error) {
			if op == "inspect_approval" {
				return inspect, nil
			}
			return json.RawMessage(`{"approved":true}`), nil
		}, nil, exitOK, "", []string{"inspect_approval", "approve"}},
		{"reject ok", "reject", func(op string) (json.RawMessage, error) {
			if op == "inspect_approval" {
				return inspect, nil
			}
			return json.RawMessage(`{"rejected":true}`), nil
		}, nil, exitOK, "", []string{"inspect_approval", "reject"}},
		{"inspect fails", "approve", func(string) (json.RawMessage, error) {
			return nil, safety.NewPolicyDenied("UNKNOWN_APPROVAL", "unknown approval_id")
		}, nil, 3, string(safety.ErrCodePolicyDenied), []string{"inspect_approval"}},
		{"inspect returns garbage", "approve", func(string) (json.RawMessage, error) {
			return json.RawMessage(`not json`), nil
		}, nil, 1, "", []string{"inspect_approval"}},
		{"missing challenge", "approve", func(string) (json.RawMessage, error) {
			return json.RawMessage(`{"action":"click"}`), nil
		}, nil, 3, string(safety.ErrCodePolicyDenied), []string{"inspect_approval"}},
		{"tty refuses", "approve", func(string) (json.RawMessage, error) { return inspect, nil },
			func(string) error { return errors.New("no /dev/tty") }, 3, string(safety.ErrCodePolicyDenied), []string{"inspect_approval"}},
		{"final call fails", "reject", func(op string) (json.RawMessage, error) {
			if op == "inspect_approval" {
				return inspect, nil
			}
			return nil, safety.NewApprovalStale("STALE", "approval expired")
		}, nil, 3, string(safety.ErrCodeApprovalStale), []string{"inspect_approval", "reject"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			h.reply = tc.reply
			if tc.tty != nil {
				h.tty = tc.tty
			}
			code := h.run(nil, tc.op, "apr_1")
			if code != tc.wantExit {
				t.Fatalf("exit = %d, want %d (stderr %s)", code, tc.wantExit, h.errOut.String())
			}
			var ops []string
			for _, c := range h.calls {
				ops = append(ops, c.op)
				if c.sock != filepath.Join(h.runDir, adminSocketName) {
					t.Fatalf("%s must use admin.sock, used %s", c.op, c.sock)
				}
			}
			if strings.Join(ops, ",") != strings.Join(tc.wantOps, ",") {
				t.Fatalf("ops = %v, want %v", ops, tc.wantOps)
			}
			if tc.wantCode != "" {
				if got := h.errorCode(t); got != tc.wantCode {
					t.Fatalf("error code = %q, want %q", got, tc.wantCode)
				}
			}
			if tc.wantExit == exitOK {
				last := h.calls[len(h.calls)-1]
				if last.payload["challenge"] != "chal-1" || last.payload["approval_id"] != "apr_1" {
					t.Fatalf("final payload = %+v", last.payload)
				}
				if len(h.prompts) != 1 || strings.ContainsAny(h.prompts[0], "\r\n") {
					t.Fatalf("TTY prompt must be exactly one line: %q", h.prompts)
				}
			}
		})
	}
}

func TestCLIResolveUnknownFlow(t *testing.T) {
	tests := []struct {
		name     string
		reply    func(op string) (json.RawMessage, error)
		tty      func(string) error
		wantExit int
		wantOps  []string
	}{
		{"ok", func(op string) (json.RawMessage, error) {
			if op == "begin_resolve_unknown" {
				return json.RawMessage(`{"challenge":"c-9"}`), nil
			}
			return json.RawMessage(`{"resolved":true}`), nil
		}, nil, exitOK, []string{"begin_resolve_unknown", "resolve_unknown"}},
		{"begin fails", func(string) (json.RawMessage, error) {
			return nil, safety.NewPolicyDenied("NOT_LOCKED", "session is not in UNKNOWN_OUTCOME")
		}, nil, 3, []string{"begin_resolve_unknown"}},
		{"begin returns garbage", func(string) (json.RawMessage, error) { return json.RawMessage(`[`), nil }, nil, 1, []string{"begin_resolve_unknown"}},
		{"missing challenge", func(string) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }, nil, 3, []string{"begin_resolve_unknown"}},
		{"tty refuses", func(string) (json.RawMessage, error) { return json.RawMessage(`{"challenge":"c-9"}`), nil },
			func(string) error { return errors.New("declined") }, 3, []string{"begin_resolve_unknown"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			h.reply = tc.reply
			if tc.tty != nil {
				h.tty = tc.tty
			}
			code := h.run(nil, "resolve-unknown", "--session", "s_1", "--note", "page unchanged", "--resolved-by", "alice")
			if code != tc.wantExit {
				t.Fatalf("exit = %d, want %d (stderr %s)", code, tc.wantExit, h.errOut.String())
			}
			var ops []string
			for _, c := range h.calls {
				ops = append(ops, c.op)
			}
			if strings.Join(ops, ",") != strings.Join(tc.wantOps, ",") {
				t.Fatalf("ops = %v, want %v", ops, tc.wantOps)
			}
			if tc.wantExit == exitOK {
				p := h.calls[1].payload
				if p["session_id"] != "s_1" || p["resolved_by"] != "alice" || p["note"] != "page unchanged" || p["challenge"] != "c-9" {
					t.Fatalf("resolve payload = %+v", p)
				}
			}
		})
	}
}
