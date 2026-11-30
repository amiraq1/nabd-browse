package safety

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// DefaultApprovalTTL is the single-use approval lifetime from docs/design.md §6.1.
const DefaultApprovalTTL = 120 * time.Second

// Tuple is the 7-tuple that binds an approval to one exact action context
// (docs/design.md §8.4 item 5).
type Tuple struct {
	SessionID   string
	TargetID    string
	SnapshotID  string
	Action      string
	Ref         int
	Fingerprint string
	URL         string
}

// Summary is the human-facing context shown out-of-band during approval.
// System fields must come from verified state; AgentIntent is untrusted claim.
type Summary struct {
	Action      string    `json:"action"`
	Origin      string    `json:"origin,omitempty"`
	Role        string    `json:"role,omitempty"`
	Name        string    `json:"name,omitempty"`
	Reasons     []string  `json:"reasons,omitempty"`
	AgentIntent string    `json:"agent_intent,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// PendingApproval is returned to the caller when an action requires approval.
type PendingApproval struct {
	ID        string    `json:"approval_id"`
	Summary   Summary   `json:"summary"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AgentGate is the interface exposed to the agent execution path. It intentionally
// omits Approve and Reject methods so the agent cannot self-approve.
type AgentGate interface {
	Request(tuple Tuple, summary Summary) (PendingApproval, *SafetyError)
	Consume(id string, current Tuple) error
}

// Approver is the out-of-band human decision interface (docs/design.md §8.4).
//
// Security boundary note: separating Approver from AgentGate in Go types
// prevents accidental API exposure, but does NOT by itself prove OS or process
// isolation. In Phase 1 integration, Approve/Reject must only be bound to a
// verified human channel (e.g., /dev/tty with random challenge, host UI, or
// operator-allowlisted MCP elicitation) outside the agent's control.
type Approver interface {
	Approve(id string) error
	Reject(id string) error
	Inspect(id string) (Summary, bool)
}

// ApprovalConfig configures NewApprovalStore.
type ApprovalConfig struct {
	// TTL bounds approval lifetime; capped at DefaultApprovalTTL (120s).
	TTL  time.Duration
	Now  func() time.Time
	Rand io.Reader
}

type approvalRecord struct {
	tuple     Tuple
	summary   Summary
	expiresAt time.Time
	approved  bool
	rejected  bool
	consumed  bool
}

// ApprovalStore implements both AgentGate and Approver over a shared mutex-protected map.
type ApprovalStore struct {
	ttl  time.Duration
	now  func() time.Time
	rand io.Reader

	mu      sync.Mutex
	records map[string]*approvalRecord
}

// NewApprovalStore constructs a concurrency-safe approval store.
func NewApprovalStore(cfg ApprovalConfig) *ApprovalStore {
	ttl := cfg.TTL
	if ttl <= 0 || ttl > DefaultApprovalTTL {
		ttl = DefaultApprovalTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rnd := cfg.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	return &ApprovalStore{
		ttl:     ttl,
		now:     nowFn,
		rand:    rnd,
		records: map[string]*approvalRecord{},
	}
}

// Gate returns the agent-facing view (Request and Consume only).
func (s *ApprovalStore) Gate() AgentGate { return &gateView{s: s} }

// Approver returns the human-facing out-of-band approval view.
func (s *ApprovalStore) Approver() Approver { return &approverView{s: s} }

type gateView struct{ s *ApprovalStore }

func (g *gateView) Request(tuple Tuple, summary Summary) (PendingApproval, *SafetyError) {
	return g.s.request(tuple, summary)
}

func (g *gateView) Consume(id string, current Tuple) error {
	return g.s.consume(id, current)
}

type approverView struct{ s *ApprovalStore }

func (a *approverView) Approve(id string) error           { return a.s.approve(id) }
func (a *approverView) Reject(id string) error            { return a.s.reject(id) }
func (a *approverView) Inspect(id string) (Summary, bool) { return a.s.inspect(id) }

func (s *ApprovalStore) newID() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(s.rand, raw[:]); err != nil {
		return "", err
	}
	return "apr_" + hex.EncodeToString(raw[:]), nil
}

func (s *ApprovalStore) request(tuple Tuple, summary Summary) (PendingApproval, *SafetyError) {
	id, err := s.newID()
	if err != nil {
		return PendingApproval{}, NewPolicyDenied("APPROVAL_ID_GENERATION_FAILED", fmt.Sprintf("cannot generate approval id: %v", err))
	}
	now := s.now()
	exp := now.Add(s.ttl)
	summary.ExpiresAt = exp
	if summary.Action == "" {
		summary.Action = tuple.Action
	}
	if summary.Origin == "" {
		summary.Origin = originOf(tuple.URL)
	}

	s.mu.Lock()
	s.pruneLocked(now)
	s.records[id] = &approvalRecord{
		tuple:     tuple,
		summary:   summary,
		expiresAt: exp,
	}
	s.mu.Unlock()

	pending := PendingApproval{ID: id, Summary: summary, ExpiresAt: exp}
	sErr := NewApprovalRequired(id, "HUMAN_APPROVAL_REQUIRED", "action requires out-of-band human approval", map[string]any{
		"summary":    summary,
		"expires_at": exp.UTC().Format(time.RFC3339),
	})
	return pending, sErr
}

const maxApprovalRecords = 2048

// pruneLocked removes records well past expiry (past an extra grace TTL) and,
// if the map still grows large under high throughput, drops oldest inactive entries.
func (s *ApprovalStore) pruneLocked(now time.Time) {
	grace := s.ttl
	for id, rec := range s.records {
		if !now.Before(rec.expiresAt.Add(grace)) {
			delete(s.records, id)
		}
	}
	if len(s.records) < maxApprovalRecords {
		return
	}
	for id, rec := range s.records {
		if rec.consumed || rec.rejected || !now.Before(rec.expiresAt) {
			delete(s.records, id)
			if len(s.records) < maxApprovalRecords {
				return
			}
		}
	}
}

func (s *ApprovalStore) approve(id string) error {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return errors.New("safety: unknown approval id")
	}
	if rec.consumed || rec.rejected || !now.Before(rec.expiresAt) {
		rec.consumed = true
		return NewApprovalStale("APPROVAL_UNUSABLE", "approval has expired or already been invalidated")
	}
	rec.approved = true
	return nil
}

func (s *ApprovalStore) reject(id string) error {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return errors.New("safety: unknown approval id")
	}
	rec.rejected = true
	rec.consumed = true
	s.pruneLocked(now)
	return nil
}

func (s *ApprovalStore) inspect(id string) (Summary, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return Summary{}, false
	}
	return rec.summary, true
}

func (s *ApprovalStore) consume(id string, current Tuple) error {
	if id == "" {
		return NewApprovalRequired("", "MISSING_APPROVAL_ID", "approval_id is required", nil)
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return NewApprovalRequired("", "UNKNOWN_APPROVAL_ID", "approval_id is not recognized", nil)
	}
	if rec.rejected || rec.consumed {
		return NewApprovalStale("APPROVAL_ALREADY_USED", "approval has already been consumed or rejected")
	}
	if !now.Before(rec.expiresAt) {
		rec.consumed = true
		return NewApprovalStale("APPROVAL_EXPIRED", "approval ttl elapsed")
	}
	if !rec.approved {
		return NewApprovalRequired(id, "APPROVAL_PENDING", "approval has not yet been granted by a human", nil)
	}
	if rec.tuple != current {
		// Invalidate immediately upon any 7-tuple mismatch (§8.4 item 6).
		rec.consumed = true
		return NewApprovalStale("APPROVAL_TUPLE_MISMATCH", "target fingerprint, url, ref, or action changed after approval")
	}
	rec.consumed = true
	s.pruneLocked(now)
	return nil
}
