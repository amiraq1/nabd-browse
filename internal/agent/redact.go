package agent

import (
	"strings"
	"sync"
	"unicode"
)

// SanitizeText removes bidirectional control characters (U+202A-U+202E,
// U+2066-U+2069, U+061C), replaces Unicode Cc control characters other than
// \n and \t with spaces, preserves U+200C (ZWNJ) and U+200D (ZWJ), and caps
// output at maxRunes (when maxRunes > 0).
func SanitizeText(s string, maxRunes int) (out string, sanitized bool, truncated bool) {
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for _, r := range s {
		switch {
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C:
			sanitized = true
			continue
		case r == 0x200C || r == 0x200D:
			// Explicitly preserve ZWNJ/ZWJ for Arabic/Persian script integrity (§6.3 item 3).
		case unicode.IsControl(r) && r != '\n' && r != '\t':
			r = ' '
			sanitized = true
		}
		if maxRunes > 0 && n >= maxRunes {
			truncated = true
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String(), sanitized, truncated
}

// IsSensitiveDOM reports whether DOM tag and attributes classify the node as
// sensitive (docs/design.md §6.5 & docs/spike-report.md §5.2).
func IsSensitiveDOM(tag string, attrs map[string]string) bool {
	if tag != "input" && tag != "textarea" && tag != "select" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(attrs["type"]), "password") {
		return true
	}
	ac := strings.ToLower(strings.TrimSpace(attrs["autocomplete"]))
	for _, tok := range strings.Fields(ac) {
		if strings.HasPrefix(tok, "cc-") || tok == "one-time-code" || tok == "current-password" || tok == "new-password" {
			return true
		}
	}
	return false
}

// StickyRedactor remembers sensitive backendNodeIDs for the current document
// lifetime so toggling <input type="password"> to type="text" never leaks its
// value across intra-document generations. ResetDocument clears the set on
// navigation so reused backendNodeIDs in a new document do not leak across docs.
type StickyRedactor struct {
	mu       sync.Mutex
	docEpoch uint64
	nodes    map[int64]bool
}

// NewStickyRedactor returns an initialized StickyRedactor.
func NewStickyRedactor() *StickyRedactor {
	return &StickyRedactor{docEpoch: 1, nodes: map[int64]bool{}}
}

// ResetDocument clears sticky node markings when navigating to a new document.
func (r *StickyRedactor) ResetDocument() {
	r.mu.Lock()
	r.docEpoch++
	r.nodes = map[int64]bool{}
	r.mu.Unlock()
}

// DocEpoch returns the current document epoch.
func (r *StickyRedactor) DocEpoch() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.docEpoch
}

// MarkSensitive marks backendNodeID as sticky-sensitive for the current document.
func (r *StickyRedactor) MarkSensitive(backendNodeID int64) {
	if backendNodeID <= 0 {
		return
	}
	r.mu.Lock()
	r.nodes[backendNodeID] = true
	r.mu.Unlock()
}

// IsStickySensitive reports whether backendNodeID was marked sensitive in the current document.
func (r *StickyRedactor) IsStickySensitive(backendNodeID int64) bool {
	if backendNodeID <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nodes[backendNodeID]
}
