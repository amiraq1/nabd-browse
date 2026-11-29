// Package safety implements the cross-cutting security controls of
// docs/design.md §6.5, §6.7 and §8.2–§8.5: structured safety errors,
// operating modes, risk classification, single-use human approval gate,
// and CDP Fetch/Auth interception guard.
package safety

import (
	"fmt"
	"maps"
)

// ErrorCode is a stable error code defined in docs/design.md §6.7.
type ErrorCode string

// Error codes from docs/design.md §6.7.
const (
	ErrCodeStaleRef          ErrorCode = "STALE_REF"
	ErrCodeSessionDead       ErrorCode = "SESSION_DEAD"
	ErrCodePolicyDenied      ErrorCode = "POLICY_DENIED"
	ErrCodeApprovalRequired  ErrorCode = "APPROVAL_REQUIRED"
	ErrCodeApprovalStale     ErrorCode = "APPROVAL_STALE"
	ErrCodeSSRFBlocked       ErrorCode = "SSRF_BLOCKED"
	ErrCodeNavTimeout        ErrorCode = "NAV_TIMEOUT"
	ErrCodeSnapshotTruncated ErrorCode = "SNAPSHOT_TRUNCATED"
	ErrCodeNotInteractable   ErrorCode = "NOT_INTERACTABLE"
	ErrCodeUnknownOutcome    ErrorCode = "UNKNOWN_OUTCOME"
)

// SafetyError is the structured error returned across layers (docs/design.md §6.7).
// Message must be system-generated and must never embed raw untrusted page text.
type SafetyError struct {
	Code      ErrorCode      `json:"code"`
	Message   string         `json:"message"`
	Reason    string         `json:"reason,omitempty"`
	Retryable bool           `json:"retryable"`
	NextStep  string         `json:"next_step"`
	Details   map[string]any `json:"details,omitempty"`
}

func (e *SafetyError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Reason, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// NewError builds a SafetyError with optional cloned details.
func NewError(code ErrorCode, reason, message, nextStep string, retryable bool, details map[string]any) *SafetyError {
	var d map[string]any
	if len(details) > 0 {
		d = maps.Clone(details)
	}
	return &SafetyError{
		Code:      code,
		Message:   message,
		Reason:    reason,
		Retryable: retryable,
		NextStep:  nextStep,
		Details:   d,
	}
}

// NewPolicyDenied constructs a non-retryable POLICY_DENIED error.
func NewPolicyDenied(reason, message string) *SafetyError {
	return NewError(
		ErrCodePolicyDenied,
		reason,
		message,
		"modify the request or change the operating mode via a human decision; policy cannot be bypassed",
		false,
		nil,
	)
}

// NewSSRFBlocked constructs a non-retryable SSRF_BLOCKED error.
func NewSSRFBlocked(reason, message string) *SafetyError {
	return NewError(
		ErrCodeSSRFBlocked,
		reason,
		message,
		"use a public destination; private, loopback, link-local and metadata addresses are blocked",
		false,
		nil,
	)
}

// NewApprovalRequired constructs a retryable APPROVAL_REQUIRED error.
func NewApprovalRequired(approvalID, reason, message string, details map[string]any) *SafetyError {
	d := maps.Clone(details)
	if d == nil {
		d = map[string]any{}
	}
	if approvalID != "" {
		d["approval_id"] = approvalID
	}
	return NewError(
		ErrCodeApprovalRequired,
		reason,
		message,
		"obtain out-of-band human approval for approval_id and resubmit the identical request",
		true,
		d,
	)
}

// NewApprovalStale constructs a retryable APPROVAL_STALE error.
func NewApprovalStale(reason, message string) *SafetyError {
	return NewError(
		ErrCodeApprovalStale,
		reason,
		message,
		"take a new snapshot and resubmit the action to request a fresh approval_id",
		true,
		nil,
	)
}
