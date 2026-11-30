package proxy

import (
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
	}{
		{"8.8.8.8", false}, {"1.1.1.1", false}, {"2606:4700:4700::1111", false}, {"172.32.0.1", false},
		{"127.0.0.1", true}, {"127.8.8.8", true}, {"10.1.2.3", true}, {"172.16.0.1", true}, {"172.31.255.255", true},
		{"192.168.1.1", true}, {"169.254.169.254", true}, {"169.254.1.1", true}, {"100.64.0.1", true},
		{"100.100.100.200", true}, {"192.0.0.1", true}, {"198.18.0.1", true}, {"224.0.0.1", true},
		{"240.0.0.1", true}, {"0.0.0.0", true}, {"0.1.2.3", true},
		{"::", true}, {"::1", true}, {"fc00::1", true}, {"fd12:3456::1", true}, {"fe80::1", true},
		{"ff02::1", true}, {"fd00:ec2::254", true},
		{"::ffff:127.0.0.1", true}, {"::ffff:10.0.0.1", true}, {"::ffff:169.254.169.254", true}, {"::ffff:8.8.8.8", false},
		// NAT64 العام: يُستخرج الـ IPv4
		{"64:ff9b::7f00:1", true}, {"64:ff9b::a00:1", true}, {"64:ff9b::808:808", false},
		// NAT64 المحلي: يُحجَب كاملاً حتى لو كان IPv4 المضمَّن عاماً ظاهرياً
		{"64:ff9b:1::1", true}, {"64:ff9b:1::808:808", true}, {"64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true},
		{"2002:7f00:1::", true}, {"2001:0:4136:e378:8000:63bf:3fff:fdd2", true},
	}
	loopbackCases := map[string]bool{"127.0.0.1": true, "127.8.8.8": true, "::1": true, "::ffff:127.0.0.1": true, "64:ff9b::7f00:1": true}
	for _, c := range cases {
		if loopbackAllowedForTests && loopbackCases[c.ip] {
			continue // مسموح عمداً في بناء nbrowse_testloopback فقط
		}
		got, why := Classify(netip.MustParseAddr(c.ip))
		if got != c.blocked {
			t.Errorf("Classify(%s) = %v (%s), want %v", c.ip, got, why, c.blocked)
		}
	}
}

func TestClassifyInvalidAndZoned(t *testing.T) {
	if b, _ := Classify(netip.Addr{}); !b {
		t.Error("zero Addr must be blocked")
	}
	if b, _ := Classify(netip.MustParseAddr("fe80::1%eth0")); !b {
		t.Error("zoned address must be blocked")
	}
}

func TestLoopbackBlockedInDefaultBuild(t *testing.T) {
	if loopbackAllowedForTests {
		t.Skip("built with nbrowse_testloopback")
	}
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "::127.0.0.1"} {
		if b, _ := Classify(netip.MustParseAddr(ip)); !b {
			t.Errorf("%s must be blocked in a default build", ip)
		}
	}
}

func TestHostEndsInNumber(t *testing.T) {
	yes := []string{"2130706433", "0177.0.0.1", "0x7f.1", "127.1", "1.2.3", "0x7f000001", "1.2.3.4", "example.1", "a.0xFF", "1."}
	no := []string{"example.com", "2.cafe", "a.b", "cafe", "x1", "a.0xZZ", "metadata", "1e100.com"}
	for _, h := range yes {
		if !HostEndsInNumber(h) {
			t.Errorf("%q should end in a number", h)
		}
	}
	for _, h := range no {
		if HostEndsInNumber(h) {
			t.Errorf("%q should not end in a number", h)
		}
	}
}
