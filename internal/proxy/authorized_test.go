package proxy

import (
	"encoding/base64"
	"net/http"
	"testing"
)

// TestAuthorizedTable pins Proxy.authorized. The empty-token row documents the
// intentional "no auth configured" behaviour (see the comment on authorized);
// every non-empty-token row must stay closed.
func TestAuthorizedTable(t *testing.T) {
	basic := func(userpass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(userpass))
	}
	cases := []struct {
		name   string
		token  string
		header string
		want   bool
	}{
		{"empty token, no header (documented open mode)", "", "", true},
		{"empty token, any header", "", "Bearer x", true},

		{"token set, no header", "t0k", "", false},
		{"token set, scheme only", "t0k", "Basic", false},
		{"token set, scheme and space only", "t0k", "Basic ", false},
		{"token set, wrong scheme", "t0k", "Bearer t0k", false},
		{"token set, invalid base64", "t0k", "Basic !!!not-base64!!!", false},
		{"token set, no colon in credentials", "t0k", "Basic " + base64.StdEncoding.EncodeToString([]byte("t0k")), false},
		{"token set, wrong password", "t0k", basic("u:wrong"), false},
		{"token set, empty password", "t0k", basic("u:"), false},
		{"token set, token used as username only", "t0k", basic("t0k:"), false},
		{"token set, correct password", "t0k", basic("u:t0k"), true},
		{"token set, empty username", "t0k", basic(":t0k"), true},
		{"token set, scheme is case-insensitive", "t0k", "basic " + base64.StdEncoding.EncodeToString([]byte("u:t0k")), true},
		{"token with colon, split at first colon only", "a:b", basic("u:a:b"), true},
		{"token with colon, truncated password rejected", "a:b", basic("u:a"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Proxy{cfg: Config{AuthToken: c.token}}
			r, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if c.header != "" {
				r.Header.Set("Proxy-Authorization", c.header)
			}
			if got := p.authorized(r); got != c.want {
				t.Fatalf("authorized(token=%q, header=%q) = %v, want %v", c.token, c.header, got, c.want)
			}
		})
	}
}
