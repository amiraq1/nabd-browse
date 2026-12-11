package agent

import "testing"

func TestSanitizeText(t *testing.T) {
	tests := []struct {
		name          string
		in            string
		maxRunes      int
		want          string
		wantSanitized bool
		wantTruncated bool
	}{
		{name: "plain ascii", in: "hello", want: "hello"},
		{name: "arabic untouched", in: "مرحبا بالعالم", want: "مرحبا بالعالم"},
		{name: "ZWNJ preserved", in: "می\u200cخواهم", want: "می\u200cخواهم"},
		{name: "ZWJ preserved", in: "a\u200db", want: "a\u200db"},
		{name: "LRM and RLM preserved", in: "a\u200eb\u200fc", want: "a\u200eb\u200fc"},
		{name: "bidi override removed", in: "a\u202eb", want: "ab", wantSanitized: true},
		{name: "bidi isolate removed", in: "a\u2066b\u2069", want: "ab", wantSanitized: true},
		{name: "arabic letter mark removed", in: "a\u061cb", want: "ab", wantSanitized: true},
		{name: "zero width space removed", in: "del\u200bete", want: "delete", wantSanitized: true},
		{name: "word joiner removed", in: "a\u2060b", want: "ab", wantSanitized: true},
		{name: "invisible operators removed", in: "a\u2061\u2062\u2063\u2064b", want: "ab", wantSanitized: true},
		{name: "BOM removed", in: "\ufeffabc", want: "abc", wantSanitized: true},
		{name: "soft hyphen removed", in: "pass\u00adword", want: "password", wantSanitized: true},
		{name: "mongolian vowel separator removed", in: "a\u180eb", want: "ab", wantSanitized: true},
		{name: "tag characters removed", in: "hi\U000E0049\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065", want: "hi", wantSanitized: true},
		{name: "tag block edges removed", in: "a\U000E0000b\U000E007Fc", want: "abc", wantSanitized: true},
		{name: "variation selector supplement removed", in: "a\U000E0100b\U000E01EFc", want: "abc", wantSanitized: true},
		{name: "rune just past supplement kept", in: "a\U000E01F0b", want: "a\U000E01F0b"},
		{name: "emoji variation selector kept", in: "a\ufe0f", want: "a\ufe0f"},
		{name: "control becomes space", in: "a\x07b", want: "a b", wantSanitized: true},
		{name: "newline and tab kept", in: "a\nb\tc", want: "a\nb\tc"},
		{name: "truncated by runes", in: "abcdef", maxRunes: 3, want: "abc", wantTruncated: true},
		{name: "removed runes do not count toward cap", in: "a\u200bb\u200bc", maxRunes: 3, want: "abc", wantSanitized: true},
		{name: "empty", in: "", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, sanitized, truncated := SanitizeText(tc.in, tc.maxRunes)
			if got != tc.want || sanitized != tc.wantSanitized || truncated != tc.wantTruncated {
				t.Fatalf("SanitizeText(%q, %d) = (%q, %v, %v), want (%q, %v, %v)",
					tc.in, tc.maxRunes, got, sanitized, truncated, tc.want, tc.wantSanitized, tc.wantTruncated)
			}
		})
	}
}
