package proxy

import (
	"net/netip"
	"testing"
)

// TestClassifyReservedRanges covers documentation, deprecated and translated
// ranges that must never be dialed, plus neighbors that must stay reachable.
func TestClassifyReservedRanges(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
	}{
		// RFC 5737 documentation ranges and 6to4 relay anycast.
		{"192.0.2.0", true}, {"192.0.2.255", true},
		{"198.51.100.0", true}, {"198.51.100.255", true},
		{"203.0.113.0", true}, {"203.0.113.9", true}, {"203.0.113.255", true},
		{"::ffff:203.0.113.9", true},
		{"192.88.99.1", true},
		// Neighbors just outside the blocked blocks stay public.
		{"192.0.3.1", false}, {"198.51.101.1", false}, {"192.88.100.1", false}, {"192.88.98.1", false},
		{"203.0.112.255", false}, {"203.0.114.0", false},
		// IPv6 documentation, discard-only, site-local, IPv4-translated.
		{"2001:db8::1", true}, {"2001:db8:ffff::1", true},
		{"100::1", true}, {"100::ffff", true},
		{"fec0::1", true}, {"feff::1", true},
		{"::ffff:0:7f00:1", true}, {"::ffff:0:808:808", true},
		// Neighbors that stay public.
		{"2001:db9::1", false}, {"100:0:0:1::1", false}, {"2606:4700:4700::1111", false},
		// Existing behavior is unchanged.
		{"8.8.8.8", false}, {"::ffff:8.8.8.8", false},
	}
	for _, c := range cases {
		blocked, why := Classify(netip.MustParseAddr(c.ip))
		if blocked != c.blocked {
			t.Errorf("Classify(%s) blocked=%v (%s), want %v", c.ip, blocked, why, c.blocked)
		}
	}
}
