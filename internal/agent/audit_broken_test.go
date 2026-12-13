package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/internal/session"
)

// TestDocumentedGapActionsRunAfterAuditLoggerBreaks documents the current
// behaviour of AUDIT.md Q-08. audit.Logger.Append documents that after an I/O
// failure "every later Append returns ErrBroken, so callers fail closed", but
// Agent.auditEntry discards Append's error. This test breaks a real
// audit.Logger, runs agent actions, and records for each one whether the
// browser side effect still ran and whether any audit line was written.
//
// It intentionally does not fail on the gap: it asserts only the preconditions
// (the logger really is broken) and logs the observed outcome so the owner can
// decide between the options listed in AUDIT.md. When the gap is closed this
// test must be updated to assert refusal instead.
func TestDocumentedGapActionsRunAfterAuditLoggerBreaks(t *testing.T) {
	root := t.TempDir()
	keys, err := audit.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(root, "log")
	logger, err := audit.Open(audit.Config{
		Dir:            logDir,
		CheckpointPath: filepath.Join(root, "state", "audit.checkpoint"),
		Keys:           keys,
	})
	if err != nil {
		t.Fatal(err)
	}

	fc := newFakeClient()
	sess, err := session.Open(context.Background(), session.Options{
		Mode: safety.ModeInteractiveApproval,
		EgressCheck: func(context.Context, egress.Config) (egress.Report, error) {
			return egress.Report{Enforced: true}, nil
		},
		StartProxy: func(proxy.Config) (session.ProxyInstance, error) {
			return stubProxy{addr: "127.0.0.1:45001"}, nil
		},
		Launcher: func(context.Context, cdp.Options) (session.Engine, error) {
			return newStubEngine(), nil
		},
		MemoryReader: session.MemoryReaderFunc(func(context.Context, int) (session.MemorySample, error) {
			return session.MemorySample{Bytes: 100, Source: "pss", Procs: 1}, nil
		}),
		AuditLogger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })

	store := safety.NewApprovalStore(safety.ApprovalConfig{})
	ag, err := New(sess, Config{
		Gate:            store.Gate(),
		DOMQuiet:        10 * time.Millisecond,
		DOMQuietCeiling: 50 * time.Millisecond,
		testClient:      fc,
	})
	if err != nil {
		t.Fatal(err)
	}

	snap, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Break the logger the same way a lost file handle would: Close drops the
	// file, so the next Append fails and the logger latches ErrBroken.
	if err := logger.Close(); err != nil {
		t.Fatalf("closing logger: %v", err)
	}
	if _, err := logger.Append(audit.Entry{SessionID: "probe", Action: "probe", Decision: audit.DecisionAllow, Outcome: audit.OutcomeConfirmed}); !errors.Is(err, audit.ErrBroken) {
		t.Fatalf("precondition: logger must be broken, Append err = %v", err)
	}

	logLines := func() int {
		b, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Count(b, []byte("\n"))
	}

	var clicks atomic.Int32
	fc.mu.Lock()
	fc.clickHook = func() { clicks.Add(1) }
	fc.mu.Unlock()

	before := logLines()
	// Ref 3 is the benign "Next" button: Allow in interactive-approval mode.
	res, clickErr := ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 3, Intent: "next page"})
	after := logLines()

	executed := clicks.Load() > 0
	t.Logf("Q-08 observed: click with broken audit logger -> executed=%v err=%v ok=%v audit_lines_before=%d audit_lines_after=%d",
		executed, clickErr, res != nil && res.OK, before, after)
	if executed && after == before {
		t.Logf("Q-08 GAP CONFIRMED: a mutating action executed and left no audit record")
	}
	if !executed && clickErr == nil {
		t.Fatalf("inconsistent: click reported success but did not run")
	}
}
