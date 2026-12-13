// Package proxy implements the local SSRF-guarding HTTP/CONNECT proxy
// described in docs/design.md §8.5: it resolves DNS itself, verifies every
// returned address, and then dials the verified IP (DNS pinning).
package proxy

import (
	"net/netip"
	"strings"
)

var (
	blockedV4 = mustPrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		// Documentation and deprecated anycast ranges (RFC 5737, RFC 7526), including
		// TEST-NET-3 (203.0.113.0/24). Tests use testPublicHost (8.8.8.8) as the stand-in public IP.
		"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "192.88.99.0/24")
	blockedV6 = mustPrefixes(
		"::/96", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2002::/16", "2001::/32",
		// Documentation (RFC 3849), discard-only (RFC 6666), deprecated site-local (RFC 3879)
		// and IPv4-translated (RFC 2765) ranges.
		"2001:db8::/32", "100::/64", "fec0::/10", "::ffff:0:0:0/96")
	// NAT64 العام: يُستخرج الـ IPv4 المضمَّن ويُفحص.
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	// NAT64 المحلي (RFC 8215): يُحجَب كاملاً (fail-closed) لأن موضع الـ IPv4 فيه غير ثابت.
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	metaIPs    = mustPrefixes("169.254.169.254/32", "fd00:ec2::254/128", "100.100.100.200/32")
	metaHosts  = map[string]bool{"metadata.google.internal": true, "metadata": true}
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s))
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// Classify reports whether the address must be blocked and why.
func Classify(a netip.Addr) (blocked bool, reason string) {
	if !a.IsValid() {
		return true, "invalid address"
	}
	a = a.Unmap() // ::ffff:a.b.c.d -> a.b.c.d
	if a.Zone() != "" {
		return true, "zoned address"
	}
	for _, p := range metaIPs {
		if p.Contains(a) {
			return true, "metadata " + p.String()
		}
	}
	if loopbackAllowedForTests && a.IsLoopback() {
		return false, ""
	}
	if a.Is6() {
		if nat64Local.Contains(a) {
			return true, "NAT64 local-use 64:ff9b:1::/48 (blocked whole, fail-closed)"
		}
		if nat64WellKnown.Contains(a) {
			b := a.As16()
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if bl, why := Classify(v4); bl {
				return true, "NAT64 64:ff9b::/96 -> " + why
			}
			return false, ""
		}
		for _, p := range blockedV6 {
			if p.Contains(a) {
				return true, "v6 " + p.String()
			}
		}
		return false, ""
	}
	for _, p := range blockedV4 {
		if p.Contains(a) {
			return true, "v4 " + p.String()
		}
	}
	return false, ""
}

// HostEndsInNumber implements the WHATWG "ends in a number" rule: the last
// dot-separated label is all ASCII digits or a 0x-prefixed hex number.
func HostEndsInNumber(host string) bool {
	h := strings.TrimSuffix(host, ".")
	i := strings.LastIndexByte(h, '.')
	last := h[i+1:]
	if last == "" {
		return false
	}
	if allDigits(last) {
		return true
	}
	if len(last) >= 2 && (last[:2] == "0x" || last[:2] == "0X") {
		for _, c := range last[2:] {
			if !isHex(c) {
				return false
			}
		}
		return true
	}
	return false
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func isHex(c rune) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
