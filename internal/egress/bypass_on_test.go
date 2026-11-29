//go:build nbrowse_dev_bypass

package egress

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestBypassHonoredOnlyWithTagAndIsReported(t *testing.T) {
	cfg := fast(probeFunc(func(ctx context.Context, tg Target) error {
		c, _ := net.DialTimeout("tcp", tg.TCPAddr, time.Second)
		if c != nil {
			c.Close()
		}
		return nil
	}))
	cfg.DevBypass = true
	rep, err := Check(context.Background(), cfg)
	if err != nil || !rep.Bypassed || rep.Enforced || rep.TCPHits < 1 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	// بلا طلب صريح لا تجاوز حتى في بناء التطوير
	cfg.DevBypass = false
	if _, err := Check(context.Background(), cfg); err == nil {
		t.Fatal("bypass must require an explicit request even in the dev build")
	}
}
