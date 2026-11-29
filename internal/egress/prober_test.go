package egress

import (
	"slices"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

func TestProbeOptionsClearsUserDataDirAndProxy(t *testing.T) {
	in := cdp.Options{
		ExecPath:    "/usr/bin/chrome-headless-shell",
		UserDataDir: "/var/lib/nbrowse/persistent-profile",
		ProxyAddr:   "127.0.0.1:4444",
		NoSandbox:   true,
		Prefix:      []string{"unshare", "-Urn", "--"},
	}
	got := probeOptions(in)
	if got.UserDataDir != "" {
		t.Errorf("UserDataDir = %q, want empty ephemeral profile", got.UserDataDir)
	}
	if got.ProxyAddr != "" {
		t.Errorf("ProxyAddr = %q, want empty", got.ProxyAddr)
	}
	if !got.ProbeNoProxy {
		t.Error("ProbeNoProxy must be true")
	}
	if got.ExecPath != in.ExecPath || got.NoSandbox != in.NoSandbox || !slices.Equal(got.Prefix, in.Prefix) {
		t.Errorf("confinement options were not preserved: got=%+v want=%+v", got, in)
	}
}
