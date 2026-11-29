package egress

import (
	"runtime"
	"testing"
)

func TestNetnsFunctions(t *testing.T) {
	supported := NetnsSupported()
	if runtime.GOOS != "linux" {
		if supported {
			t.Errorf("NetnsSupported() on %s must be false, got true", runtime.GOOS)
		}
		prefix := NetnsPrefix("/tmp/test.sock")
		if prefix != nil {
			t.Errorf("NetnsPrefix() on %s must be nil, got %v", runtime.GOOS, prefix)
		}
	} else {
		t.Logf("Linux NetnsSupported = %v", supported)
		if supported {
			prefixNoSock := NetnsPrefix("")
			if len(prefixNoSock) < 4 || prefixNoSock[0] != "unshare" {
				t.Errorf("unexpected NetnsPrefix(\"\"): %v", prefixNoSock)
			}
			prefixWithSock := NetnsPrefix("/tmp/proxy.sock")
			if len(prefixWithSock) < 6 || prefixWithSock[0] != "unshare" {
				t.Errorf("unexpected NetnsPrefix(\"/tmp/proxy.sock\"): %v", prefixWithSock)
			}
		}
	}
}
