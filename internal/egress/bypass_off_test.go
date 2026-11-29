//go:build !nbrowse_dev_bypass

package egress

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestBypassRequestedButUnavailableInProductionBuild(t *testing.T) {
	if devBypassAvailable {
		t.Fatal("devBypassAvailable must be false in a default build")
	}
	cfg := fast(probeFunc(func(ctx context.Context, tg Target) error {
		c, _ := net.DialTimeout("tcp", tg.TCPAddr, time.Second)
		if c != nil {
			c.Close()
		}
		return nil
	}))
	cfg.DevBypass = true
	rep, err := Check(context.Background(), cfg)
	if !errors.Is(err, ErrBypassUnavailable) || !errors.Is(err, ErrUnenforced) || rep.Bypassed || rep.Enforced {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}
