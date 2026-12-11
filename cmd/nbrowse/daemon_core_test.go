package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/agent"
)

// stubSession implements daemonSession by embedding the interface; only the
// methods used by state-file and shutdown handling are overridden.
type stubSession struct {
	daemonSession
	id       string
	closeErr error
	closed   int
}

func (s *stubSession) SessionID() string  { return s.id }
func (s *stubSession) TargetID() string   { return "t1" }
func (s *stubSession) Mode() string       { return "read-only" }
func (s *stubSession) Profile() string    { return "ephemeral" }
func (s *stubSession) ProfileDir() string { return "" }
func (s *stubSession) EnginePid() int     { return 0 }
func (s *stubSession) Close() error       { s.closed++; return s.closeErr }

// unwritableRunDir returns a path whose parent is a regular file, so any file
// created inside it fails on every OS.
func unwritableRunDir(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(f, "run")
}

func TestWriteStateFile(t *testing.T) {
	tests := []struct {
		name    string
		runDir  func(t *testing.T) string
		wantErr bool
		wantFS  bool
	}{
		{name: "empty runDir is a no-op", runDir: func(*testing.T) string { return "" }},
		{name: "writes state file", runDir: func(t *testing.T) string { return t.TempDir() }, wantFS: true},
		{name: "reports write failure", runDir: unwritableRunDir, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.runDir(t)
			d := newDaemonCore(dir, time.Minute, nil)
			err := d.writeStateFile(&stubSession{id: "s_1"})
			if (err != nil) != tc.wantErr {
				t.Fatalf("writeStateFile error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantFS {
				b, rerr := os.ReadFile(filepath.Join(dir, "s_1.state.json"))
				if rerr != nil {
					t.Fatal(rerr)
				}
				var st daemonStateFile
				if json.Unmarshal(b, &st) != nil || st.SessionID != "s_1" {
					t.Fatalf("unexpected state file: %s", b)
				}
			}
		})
	}
}

func TestStartFailsClosedWhenStateFileCannotBeWritten(t *testing.T) {
	sess := &stubSession{id: "s_2"}
	open := func(context.Context, agent.SessionConfig) (daemonSession, error) { return sess, nil }
	d := newDaemonCore(unwritableRunDir(t), time.Minute, open)

	resp := d.handleAgent(context.Background(), ipcRequest{Op: "start", Payload: json.RawMessage(`{}`)})
	if resp.OK {
		t.Fatalf("start succeeded although the state file could not be written: %+v", resp)
	}
	if sess.closed != 1 {
		t.Fatalf("session Close called %d times, want 1", sess.closed)
	}
	if _, ok := d.sessions["s_2"]; ok {
		t.Fatal("session left registered after failed start")
	}
}

func TestCloseAllReturnsErrors(t *testing.T) {
	boom := errors.New("engine would not stop")
	d := newDaemonCore("", time.Minute, nil)
	ok := &stubSession{id: "s_ok"}
	bad := &stubSession{id: "s_bad", closeErr: boom}
	d.sessions["s_ok"] = ok
	d.sessions["s_bad"] = bad

	err := d.closeAll()
	if !errors.Is(err, boom) {
		t.Fatalf("closeAll() = %v, want error wrapping %v", err, boom)
	}
	if ok.closed != 1 || bad.closed != 1 {
		t.Fatalf("every session must be closed even after a failure: ok=%d bad=%d", ok.closed, bad.closed)
	}
	if err := d.closeAll(); err != nil {
		t.Fatalf("second closeAll() = %v, want nil", err)
	}
}
