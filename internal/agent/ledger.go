package agent

import (
	"errors"
	"sync"
	"time"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

// UnknownResolution records the explicit human/host decision required to lift
// an UNKNOWN_OUTCOME mutation lock.
type UnknownResolution struct {
	ResolvedBy string
	Note       string
}

// OutcomeLedger tracks in-flight mutating intent and enforces the session-level
// UNKNOWN_OUTCOME lock. Mutating operations are serialized through opMu so no
// concurrent mutation can slip in between an ambiguous failure and locking.
type OutcomeLedger struct {
	opMu sync.Mutex

	mu         sync.Mutex
	locked     bool
	lockedAt   time.Time
	lastAction string
	lastDetail string
	now        func() time.Time
}

// NewOutcomeLedger constructs an OutcomeLedger.
func NewOutcomeLedger(now func() time.Time) *OutcomeLedger {
	if now == nil {
		now = time.Now
	}
	return &OutcomeLedger{now: now}
}

// IsLocked reports whether mutating actions are currently locked by UNKNOWN_OUTCOME.
func (l *OutcomeLedger) IsLocked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.locked
}

// AcquireMutation serializes mutating actions, checks that the UNKNOWN_OUTCOME
// lock is not active, and returns a commit function that either releases the
// lock on known outcome or activates UNKNOWN_OUTCOME lock atomically before
// another mutating action can execute.
func (l *OutcomeLedger) AcquireMutation(action string) (finish func(unknown bool, detail string), err error) {
	l.opMu.Lock()

	l.mu.Lock()
	if l.locked {
		prevAction := l.lastAction
		l.mu.Unlock()
		l.opMu.Unlock()
		return nil, unknownOutcomeError(prevAction)
	}
	l.lastAction = action
	l.mu.Unlock()

	var once sync.Once
	return func(unknown bool, detail string) {
		once.Do(func() {
			if unknown {
				l.mu.Lock()
				l.locked = true
				l.lockedAt = l.now()
				l.lastAction = action
				l.lastDetail = detail
				l.mu.Unlock()
			}
			l.opMu.Unlock()
		})
	}, nil
}

// Resolve explicitly lifts the UNKNOWN_OUTCOME lock after inspection.
// Reading the page or retrying an action never lifts the lock automatically.
func (l *OutcomeLedger) Resolve(res UnknownResolution) error {
	if res.ResolvedBy == "" || res.Note == "" {
		return errors.New("agent: ResolveUnknownOutcome requires non-empty ResolvedBy and Note")
	}
	l.opMu.Lock()
	defer l.opMu.Unlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.locked {
		return errors.New("agent: session is not in UNKNOWN_OUTCOME state")
	}
	l.locked = false
	l.lastDetail = ""
	return nil
}

func unknownOutcomeError(action string) *safety.SafetyError {
	return safety.NewError(
		safety.ErrCodeUnknownOutcome,
		"UNKNOWN_OUTCOME",
		"outcome of previous mutating action ("+action+") is unknown; mutating actions are locked",
		"inspect page state with snapshot or extract and call ResolveUnknownOutcome explicitly before mutating",
		false,
		map[string]any{"locked_action": action},
	)
}
