package safety

import "strings"

// Mode is an operating mode defined in docs/design.md §6.5 and §8.4.
type Mode string

// Operating modes.
const (
	ModeReadOnly            Mode = "read-only"
	ModeInteractiveApproval Mode = "interactive-approval"
	ModeCustom              Mode = "custom"
)

// ParseMode validates s against the known operating modes (fail-closed).
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.TrimSpace(s)) {
	case ModeReadOnly:
		return ModeReadOnly, nil
	case ModeInteractiveApproval:
		return ModeInteractiveApproval, nil
	case ModeCustom:
		return ModeCustom, nil
	default:
		return "", NewPolicyDenied("UNKNOWN_MODE", "unknown operating mode")
	}
}

// Valid reports whether m is one of the known operating modes.
func (m Mode) Valid() bool {
	_, err := ParseMode(string(m))
	return err == nil
}

// DecisionLevel is the three-tier risk verdict of docs/design.md §6.5.
type DecisionLevel string

// Decision levels ordered from least restrictive to most restrictive.
const (
	DecisionAllow   DecisionLevel = "allow"
	DecisionApprove DecisionLevel = "approve"
	DecisionDeny    DecisionLevel = "deny"
)

func rankLevel(l DecisionLevel) int {
	switch l {
	case DecisionAllow:
		return 1
	case DecisionApprove:
		return 2
	case DecisionDeny:
		return 3
	default:
		// Unknown levels fail closed as Deny.
		return 3
	}
}

// tighten combines base and override without ever relaxing restrictions:
// Allow -> Approve/Deny is permitted; Deny -> Approve/Allow is impossible.
func tighten(base, override DecisionLevel) DecisionLevel {
	if rankLevel(override) > rankLevel(base) {
		return override
	}
	return base
}

// CustomPolicy is a human-configured local policy (docs/design.md §6.5).
// It may only tighten decisions (Allow -> Approve/Deny, Approve -> Deny) and
// must never relax hard blocks.
type CustomPolicy struct {
	ActionOverrides  map[string]DecisionLevel
	SensitiveOrigins []string
	ExtraKeywords    []string
}
