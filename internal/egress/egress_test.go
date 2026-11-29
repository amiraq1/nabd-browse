package egress

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type probeFunc func(ctx context.Context, t Target) error

func (f probeFunc) Probe(ctx context.Context, t Target) error { return f(ctx, t) }

func fast(p Prober) Config {
	return Config{Prober: p, Timeout: 5 * time.Second, Grace: 100 * time.Millisecond}
}

func TestReachableCanaryMeansUnenforced(t *testing.T) {
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error {
		c, err := net.DialTimeout("tcp", tg.TCPAddr, time.Second) // الاتصال المباشر ينجح = لا عزل
		if err == nil {
			c.Close()
		}
		return nil
	})))
	if !errors.Is(err, ErrUnenforced) || rep.Enforced || rep.TCPHits < 1 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	var ue *UnenforcedError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), Code) {
		t.Fatalf("err = %v", err)
	}
}

func TestUDPHitMeansUnenforced(t *testing.T) {
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error {
		u, err := net.Dial("udp", tg.UDPAddr)
		if err != nil {
			return err
		}
		defer u.Close()
		_, err = u.Write([]byte("x"))
		return err
	})))
	if !errors.Is(err, ErrUnenforced) || rep.UDPHits < 1 || rep.TCPHits != 0 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

// ما يقوله الـ prober لا يهم؛ يُحكم بعدّاد الكناري فقط.
func TestVerdictComesFromCountersNotFromProberClaims(t *testing.T) {
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error {
		c, _ := net.DialTimeout("tcp", tg.TCPAddr, time.Second)
		if c != nil {
			c.Close()
		}
		return nil // "لم يحدث شيء" كذباً
	})))
	if err == nil || rep.Enforced {
		t.Fatalf("a lying prober must not yield enforced: %+v", rep)
	}
}

func TestNoHitsAndCompleteProbeMeansEnforced(t *testing.T) {
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error { return nil })))
	if err != nil || !rep.Enforced || rep.TCPHits != 0 || rep.UDPHits != 0 || rep.Bypassed {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

func TestInconclusiveProbeFailsClosed(t *testing.T) {
	boom := errors.New("engine failed to start")
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error { return boom })))
	if !errors.Is(err, ErrUnenforced) || !errors.Is(err, boom) || rep.Enforced {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

func TestNoProberFailsClosed(t *testing.T) {
	rep, err := Check(context.Background(), Config{})
	if !errors.Is(err, ErrUnenforced) || rep.Enforced {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

func TestProbeTimeoutFailsClosed(t *testing.T) {
	cfg := fast(probeFunc(func(ctx context.Context, tg Target) error { <-ctx.Done(); return ctx.Err() }))
	cfg.Timeout = 200 * time.Millisecond
	rep, err := Check(context.Background(), cfg)
	if !errors.Is(err, ErrUnenforced) || rep.Enforced {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

func TestCanarySelfTestFailureFailsClosed(t *testing.T) {
	old := selfTest
	selfTest = func(string, string) error { return errors.New("no counting") }
	defer func() { selfTest = old }()
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error { return nil })))
	if !errors.Is(err, ErrUnenforced) || rep.Enforced || !strings.Contains(rep.Reason, "self-test") {
		t.Fatalf("a blind canary must not prove enforcement: rep=%+v err=%v", rep, err)
	}
}

func TestSelfTestDoesNotCountAsProbeHits(t *testing.T) {
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error { return nil })))
	if err != nil || rep.TCPHits != 0 || rep.UDPHits != 0 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

func TestCanariesAreClosedAfterCheck(t *testing.T) {
	var addr string
	Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error { addr = tg.TCPAddr; return nil })))
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("TCP canary still listening after Check")
	}
}

// التجاوز غير مفعّل افتراضياً: بدون الوسم لا يمرّ حتى لو طُلب.
func TestBypassIsOffByDefault(t *testing.T) {
	// الافتراضي: DevBypass=false → خطأ.
	rep, err := Check(context.Background(), fast(probeFunc(func(ctx context.Context, tg Target) error {
		c, _ := net.DialTimeout("tcp", tg.TCPAddr, time.Second)
		if c != nil {
			c.Close()
		}
		return nil
	})))
	if err == nil || rep.Bypassed {
		t.Fatalf("default config must fail closed: %+v %v", rep, err)
	}
}

func TestBypassEnforcedResultNeverBypasses(t *testing.T) {
	cfg := fast(probeFunc(func(ctx context.Context, tg Target) error { return nil }))
	cfg.DevBypass = true
	rep, err := Check(context.Background(), cfg)
	if err != nil || !rep.Enforced || rep.Bypassed {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}
