package safety

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func sampleTuple() Tuple {
	return Tuple{
		SessionID:   "s_1",
		TargetID:    "t_1",
		SnapshotID:  "snap_0001",
		Action:      ActionClick,
		Ref:         12,
		Fingerprint: "fp_abc",
		URL:         "https://example.com/checkout",
	}
}

func TestApprovalLifecycleAndTupleBinding(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	store := NewApprovalStore(ApprovalConfig{Now: func() time.Time { return now }})
	gate := store.Gate()
	approver := store.Approver()

	tuple := sampleTuple()
	pending, sErr := gate.Request(tuple, Summary{Role: "button", Name: "Pay", Reasons: []string{"sensitive_keyword"}})
	if !strings.HasPrefix(pending.ID, "apr_") || len(pending.ID) < 20 {
		t.Fatalf("unexpected approval id %q", pending.ID)
	}
	if sErr == nil || sErr.Code != ErrCodeApprovalRequired {
		t.Fatalf("Request err = %v, want APPROVAL_REQUIRED", sErr)
	}
	if pending.ExpiresAt.Sub(now) != DefaultApprovalTTL {
		t.Fatalf("ttl = %v, want %v", pending.ExpiresAt.Sub(now), DefaultApprovalTTL)
	}

	// Unapproved consume stays APPROVAL_REQUIRED.
	if err := gate.Consume(pending.ID, tuple); err == nil || err.(*SafetyError).Code != ErrCodeApprovalRequired {
		t.Fatalf("pending consume err = %v, want APPROVAL_REQUIRED", err)
	}

	// Out-of-band inspection & approval.
	sum, ok := approver.Inspect(pending.ID)
	if !ok || sum.Name != "Pay" || sum.Action != ActionClick {
		t.Fatalf("Inspect = %+v, %v", sum, ok)
	}
	if err := approver.Approve(pending.ID); err != nil {
		t.Fatal(err)
	}

	// Valid consume within 120s succeeds once, then becomes APPROVAL_STALE.
	now = now.Add(DefaultApprovalTTL - time.Second)
	if err := gate.Consume(pending.ID, tuple); err != nil {
		t.Fatalf("valid Consume failed: %v", err)
	}
	if err := gate.Consume(pending.ID, tuple); err == nil || err.(*SafetyError).Code != ErrCodeApprovalStale {
		t.Fatalf("replay Consume err = %v, want APPROVAL_STALE", err)
	}
}

func TestApprovalTupleMismatchInvalidatesImmediately(t *testing.T) {
	base := sampleTuple()
	mutations := []struct {
		name string
		mod  func(Tuple) Tuple
	}{
		{"fingerprint", func(x Tuple) Tuple { x.Fingerprint = "fp_changed"; return x }},
		{"url", func(x Tuple) Tuple { x.URL = "https://evil.example/checkout"; return x }},
		{"ref", func(x Tuple) Tuple { x.Ref = 99; return x }},
		{"action", func(x Tuple) Tuple { x.Action = ActionFill; return x }},
		{"snapshot_id", func(x Tuple) Tuple { x.SnapshotID = "snap_0002"; return x }},
		{"target_id", func(x Tuple) Tuple { x.TargetID = "t_2"; return x }},
		{"session_id", func(x Tuple) Tuple { x.SessionID = "s_2"; return x }},
	}

	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
			store := NewApprovalStore(ApprovalConfig{Now: func() time.Time { return now }})
			pending, _ := store.Gate().Request(base, Summary{})
			if err := store.Approver().Approve(pending.ID); err != nil {
				t.Fatal(err)
			}
			// Mismatch must return APPROVAL_STALE AND burn the approval.
			err := store.Gate().Consume(pending.ID, m.mod(base))
			if err == nil || err.(*SafetyError).Code != ErrCodeApprovalStale {
				t.Fatalf("mismatch err = %v, want APPROVAL_STALE", err)
			}
			err2 := store.Gate().Consume(pending.ID, base)
			if err2 == nil || err2.(*SafetyError).Code != ErrCodeApprovalStale {
				t.Fatalf("subsequent consume with original tuple must also fail APPROVAL_STALE, got %v", err2)
			}
		})
	}
}

func TestApprovalExpiryRejectionAndEntropyFailure(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	store := NewApprovalStore(ApprovalConfig{Now: func() time.Time { return now }})
	tuple := sampleTuple()

	// Expiry at exact 120s boundary.
	p1, _ := store.Gate().Request(tuple, Summary{})
	if err := store.Approver().Approve(p1.ID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DefaultApprovalTTL)
	if err := store.Gate().Consume(p1.ID, tuple); err == nil || err.(*SafetyError).Code != ErrCodeApprovalStale {
		t.Fatalf("expired Consume err = %v, want APPROVAL_STALE", err)
	}

	// Rejection makes Consume return APPROVAL_STALE.
	p2, _ := store.Gate().Request(tuple, Summary{})
	if err := store.Approver().Reject(p2.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Gate().Consume(p2.ID, tuple); err == nil || err.(*SafetyError).Code != ErrCodeApprovalStale {
		t.Fatalf("rejected Consume err = %v, want APPROVAL_STALE", err)
	}

	// Unknown / empty ID returns APPROVAL_REQUIRED (never nil).
	if err := store.Gate().Consume("apr_fabricated", tuple); err == nil || err.(*SafetyError).Code != ErrCodeApprovalRequired {
		t.Fatalf("fabricated Consume err = %v, want APPROVAL_REQUIRED", err)
	}

	// Random ID generation failure fails closed.
	badStore := NewApprovalStore(ApprovalConfig{Rand: errReader{}})
	_, sErr := badStore.Gate().Request(tuple, Summary{})
	if sErr == nil || sErr.Code != ErrCodePolicyDenied {
		t.Fatalf("entropy failure err = %v, want POLICY_DENIED", sErr)
	}
}

func TestApprovalConcurrentSingleUse(t *testing.T) {
	store := NewApprovalStore(ApprovalConfig{})
	tuple := sampleTuple()
	pending, _ := store.Gate().Request(tuple, Summary{})
	if err := store.Approver().Approve(pending.ID); err != nil {
		t.Fatal(err)
	}

	const workers = 32
	var wg sync.WaitGroup
	var wins atomic.Int32
	var stale atomic.Int32
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := store.Gate().Consume(pending.ID, tuple)
			if err == nil {
				wins.Add(1)
				return
			}
			if se, ok := err.(*SafetyError); ok && se.Code == ErrCodeApprovalStale {
				stale.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || stale.Load() != workers-1 {
		t.Fatalf("wins=%d stale=%d, want 1 win and %d stale", wins.Load(), stale.Load(), workers-1)
	}
}

func TestF12ApprovalStorePrunesExpiredAndConsumedBoundsMemory(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	store := NewApprovalStore(ApprovalConfig{
		TTL: 10 * time.Second,
		Now: func() time.Time { return now },
	})
	tuple := sampleTuple()

	// Within [ttl, 2*ttl) an expired approval still reports APPROVAL_STALE rather than vanishing.
	p1, _ := store.Gate().Request(tuple, Summary{})
	now = now.Add(12 * time.Second)
	if err := store.Gate().Consume(p1.ID, tuple); err == nil || err.(*SafetyError).Code != ErrCodeApprovalStale {
		t.Fatalf("Consume just after ttl = %v, want APPROVAL_STALE", err)
	}

	// Once past 2*ttl grace, requesting a new approval prunes old expired records.
	now = now.Add(15 * time.Second)
	_, _ = store.Gate().Request(tuple, Summary{})
	store.mu.Lock()
	_, stillPresent := store.records[p1.ID]
	store.mu.Unlock()
	if stillPresent {
		t.Fatalf("expected expired record %s past grace TTL to be pruned", p1.ID)
	}

	// Verify high-throughput approvals stay capped below maxApprovalRecords.
	for i := 0; i < maxApprovalRecords+100; i++ {
		p, sErr := store.Gate().Request(tuple, Summary{})
		if sErr == nil {
			t.Fatal("expected approval request")
		}
		_ = store.Approver().Reject(p.ID)
	}
	store.mu.Lock()
	n := len(store.records)
	store.mu.Unlock()
	if n > maxApprovalRecords {
		t.Fatalf("approval store records = %d, exceeded bound %d", n, maxApprovalRecords)
	}
}
