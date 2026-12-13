package session

import (
	"errors"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type recordingAppender struct {
	entries []audit.Entry
	err     error
}

func (r *recordingAppender) Append(e audit.Entry) (audit.Record, error) {
	r.entries = append(r.entries, e)
	return audit.Record{}, r.err
}

func TestGuardFailureAuditor(t *testing.T) {
	fail := func(reason string) safety.Violation {
		return safety.Violation{Kind: safety.ViolationFetchCallFailed, Reason: reason, Origin: "https://example.com"}
	}
	tests := []struct {
		name string
		in   []safety.Violation
		want int
	}{
		{name: "other kinds are ignored", in: []safety.Violation{{Kind: "fetch_blocked", Reason: "x"}, {Kind: "websocket_observed", Reason: "y"}}, want: 0},
		{name: "one failure is recorded", in: []safety.Violation{fail(safety.ReasonContinueRequestFailed)}, want: 1},
		{name: "repeats of a reason are dropped", in: []safety.Violation{fail(safety.ReasonContinueRequestFailed), fail(safety.ReasonContinueRequestFailed), fail(safety.ReasonContinueRequestFailed)}, want: 1},
		{name: "distinct reasons are each recorded", in: []safety.Violation{fail(safety.ReasonContinueRequestFailed), fail(safety.ReasonFailRequestFailed)}, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingAppender{}
			hook := guardFailureAuditor(rec, "s_1", "t_1")
			for _, v := range tc.in {
				hook(v)
			}
			if len(rec.entries) != tc.want {
				t.Fatalf("entries = %d, want %d: %+v", len(rec.entries), tc.want, rec.entries)
			}
			for _, e := range rec.entries {
				if e.Action != "fetch_guard_error" || e.Decision != audit.DecisionDeny || e.Outcome != string(safety.ErrCodePolicyDenied) ||
					e.SessionID != "s_1" || e.TargetID != "t_1" || e.URL != "https://example.com" {
					t.Fatalf("unexpected entry %+v", e)
				}
			}
		})
	}
}

func TestGuardFailureAuditorToleratesAppendErrorAndNilLogger(t *testing.T) {
	rec := &recordingAppender{err: errors.New("disk full")}
	guardFailureAuditor(rec, "s", "t")(safety.Violation{Kind: safety.ViolationFetchCallFailed, Reason: "r"})
	if len(rec.entries) != 1 {
		t.Fatalf("expected the append attempt, got %d", len(rec.entries))
	}
	guardFailureAuditor(nil, "s", "t")(safety.Violation{Kind: safety.ViolationFetchCallFailed, Reason: "r"})
}
