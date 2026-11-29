//go:build nbrowse_dev_bypass

package session

import (
	"context"
	"errors"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

func TestOpenHonorsDevBypassOnlyWithBuildTag(t *testing.T) {
	eng := newFakeEngine()
	px := &fakeProxy{addr: "127.0.0.1:43001"}
	s, err := Open(context.Background(), Options{
		DevBypass: true,
		EgressProber: probeFunc(func(context.Context, egress.Target) error {
			return errors.New("unenforced in dev")
		}),
		StartProxy:   func(proxy.Config) (ProxyInstance, error) { return px, nil },
		Launcher:     func(context.Context, cdp.Options) (Engine, error) { return eng, nil },
		MemoryReader: okMemReader(100),
	})
	if err != nil {
		t.Fatalf("expected DevBypass to succeed with nbrowse_dev_bypass tag: %v", err)
	}
	defer s.Close()
	if s.State() != StateRunning {
		t.Fatalf("State = %s, want running", s.State())
	}
}
