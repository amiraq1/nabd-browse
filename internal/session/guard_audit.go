package session

import (
	"sync"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// auditAppender is the part of *audit.Logger used to record guard failures.
type auditAppender interface {
	Append(audit.Entry) (audit.Record, error)
}

// guardFailureAuditor returns an OnViolation hook that appends an audit entry
// the first time each kind of FetchGuard CDP-call failure is seen in a session.
// Repeats are dropped so a dead connection cannot flood the log. Other
// violation kinds are ignored here. A failed Append breaks the audit logger,
// which makes every later audited action fail closed.
func guardFailureAuditor(l auditAppender, sessionID, targetID string) func(safety.Violation) {
	var seen sync.Map
	return func(v safety.Violation) {
		if l == nil || v.Kind != safety.ViolationFetchCallFailed {
			return
		}
		if _, dup := seen.LoadOrStore(v.Reason, struct{}{}); dup {
			return
		}
		_, _ = l.Append(audit.Entry{
			SessionID: sessionID,
			TargetID:  targetID,
			Action:    "fetch_guard_error",
			URL:       v.Origin,
			Decision:  audit.DecisionDeny,
			Outcome:   string(safety.ErrCodePolicyDenied),
		})
	}
}
