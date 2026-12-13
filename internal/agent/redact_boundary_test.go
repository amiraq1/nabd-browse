package agent

import (
	"testing"
	"unicode"
)

// TestSanitizeTextEveryRune checks the full Unicode range against an
// independently written table of SEC-02 stripped ranges, so an off-by-one at a
// range edge or an accidental widening (which would corrupt Arabic/Persian
// text) fails here.
func TestSanitizeTextEveryRune(t *testing.T) {
	type span struct{ lo, hi rune }
	stripped := []span{
		{0x00AD, 0x00AD},   // soft hyphen
		{0x061C, 0x061C},   // Arabic letter mark
		{0x180E, 0x180E},   // Mongolian vowel separator
		{0x200B, 0x200B},   // zero width space
		{0x202A, 0x202E},   // bidi embeddings and overrides
		{0x2060, 0x2064},   // word joiner, invisible operators
		{0x2066, 0x2069},   // bidi isolates
		{0xFEFF, 0xFEFF},   // BOM / zero width no-break space
		{0xE0000, 0xE01EF}, // Tag block and Variation Selectors Supplement
	}
	// Characters that must survive untouched for Arabic/Persian text.
	mustKeep := map[rune]string{
		0x200C: "ZWNJ", 0x200D: "ZWJ", 0x200E: "LRM", 0x200F: "RLM",
	}

	inStripped := func(r rune) bool {
		for _, s := range stripped {
			if r >= s.lo && r <= s.hi {
				return true
			}
		}
		return false
	}

	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // surrogates are not valid in Go strings
		}
		in := "a" + string(r) + "b"
		got, sanitized, truncated := SanitizeText(in, 0)

		var want string
		var wantSanitized bool
		switch {
		case inStripped(r):
			want, wantSanitized = "ab", true
		case unicode.IsControl(r) && r != '\n' && r != '\t':
			want, wantSanitized = "a b", true
		default:
			want = in
		}
		if got != want || sanitized != wantSanitized || truncated {
			t.Fatalf("U+%04X: SanitizeText = (%q, %v, %v), want (%q, %v, false)",
				r, got, sanitized, truncated, want, wantSanitized)
		}
	}

	for r, name := range mustKeep {
		in := "a" + string(r) + "b"
		if got, _, _ := SanitizeText(in, 0); got != in {
			t.Errorf("%s (U+%04X) must be preserved, got %q", name, r, got)
		}
	}
}
