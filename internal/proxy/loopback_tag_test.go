//go:build nbrowse_testloopback

package proxy

import (
	"net/netip"
	"testing"
)

func TestLoopbackAllowedOnlyWithTag(t *testing.T) {
	if b, _ := Classify(netip.MustParseAddr("127.0.0.1")); b {
		t.Error("loopback must be allowed in the nbrowse_testloopback build")
	}
	// metadata وما شابه يبقى محجوباً حتى في بناء الاختبار
	if b, _ := Classify(netip.MustParseAddr("169.254.169.254")); !b {
		t.Error("metadata must stay blocked")
	}
	if b, _ := Classify(netip.MustParseAddr("10.0.0.1")); !b {
		t.Error("private ranges must stay blocked")
	}
}
