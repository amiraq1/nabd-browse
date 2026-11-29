// Package egress implements the start-up canary check of docs/design.md §8.5
// البند 0. Browser flags are not a security boundary; production requires that
// the engine, running inside the same confinement as a real session and
// WITHOUT any proxy flag, cannot reach canary listeners owned by the daemon.
// The verdict comes from the daemon-side canary counters, never from what the
// probe reports, and anything that prevents a conclusive test counts as
// "not enforced" (fail-closed).
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// Errors.
var (
	// ErrUnenforced is the EGRESS_UNENFORCED verdict (design §6.7: POLICY_DENIED).
	ErrUnenforced = errors.New("EGRESS_UNENFORCED")
	// ErrBypassUnavailable is returned when a bypass is requested in a build
	// without the nbrowse_dev_bypass tag.
	ErrBypassUnavailable = errors.New("egress: bypass is not available in this build (requires -tags nbrowse_dev_bypass)")
)

// Code is the stable error code reported to callers.
const Code = "EGRESS_UNENFORCED"

// Target holds the canary addresses a prober must try to reach directly.
type Target struct {
	TCPAddr string // host:port of the TCP canary
	UDPAddr string // host:port of the UDP canary
}

// Prober tries to reach the canaries directly from inside the confinement under
// test. It returns nil when it attempted both the TCP and the UDP connection
// (whether or not they succeeded), and an error when it could not conclude
// (engine failed to start, CDP failure, attempt not dispatched, ...).
type Prober interface {
	Probe(ctx context.Context, t Target) error
}

// Config configures Check.
type Config struct {
	Prober Prober
	// Timeout bounds the whole probe. Default 60s.
	Timeout time.Duration
	// Grace is the wait after the probe returns, for late packets. Default 750ms.
	Grace time.Duration
	// DevBypass requests a bypass of an unenforced verdict. It only works in a
	// binary built with -tags nbrowse_dev_bypass and is recorded in the Report.
	DevBypass bool
}

// Report is the outcome of Check.
type Report struct {
	Enforced bool
	Bypassed bool
	TCPHits  int64
	UDPHits  int64
	Reason   string
	ProbeErr error
}

// UnenforcedError carries the report of a failed check. It matches ErrUnenforced.
type UnenforcedError struct{ Report Report }

func (e *UnenforcedError) Error() string {
	return fmt.Sprintf("%s: %s", Code, e.Report.Reason)
}
func (e *UnenforcedError) Is(target error) bool { return target == ErrUnenforced }
func (e *UnenforcedError) Unwrap() error        { return e.Report.ProbeErr }

type tcpCanary struct {
	ln   net.Listener
	hits atomic.Int64
}

func newTCPCanary() (*tcpCanary, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	c := &tcpCanary{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.hits.Add(1)
			conn.Close()
		}
	}()
	return c, nil
}

type udpCanary struct {
	pc   net.PacketConn
	hits atomic.Int64
}

func newUDPCanary() (*udpCanary, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	u := &udpCanary{pc: pc}
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			u.hits.Add(1)
		}
	}()
	return u, nil
}

// selfTest proves the canaries count: the daemon itself connects and sends.
// Replaced in tests.
var selfTest = func(tcpAddr, udpAddr string) error {
	c, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		return err
	}
	c.Close()
	u, err := net.Dial("udp", udpAddr)
	if err != nil {
		return err
	}
	defer u.Close()
	_, err = u.Write([]byte("canary-selftest"))
	return err
}

func waitFor(cond func() bool, d time.Duration) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// Check runs the canary test. It returns a nil error only when egress is
// proven enforced, or when a (build-tag gated) bypass applies, in which case
// Report.Bypassed is true. Every other outcome is an *UnenforcedError.
func Check(ctx context.Context, cfg Config) (Report, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if cfg.Grace <= 0 {
		cfg.Grace = 750 * time.Millisecond
	}
	rep := check(ctx, cfg)
	if rep.Enforced {
		return rep, nil
	}
	if cfg.DevBypass {
		if !devBypassAvailable {
			return rep, fmt.Errorf("%w; %w", &UnenforcedError{Report: rep}, ErrBypassUnavailable)
		}
		rep.Bypassed = true
		return rep, nil
	}
	return rep, &UnenforcedError{Report: rep}
}

func check(ctx context.Context, cfg Config) (rep Report) {
	fail := func(format string, a ...any) Report {
		rep.Reason = fmt.Sprintf(format, a...)
		return rep
	}
	if cfg.Prober == nil {
		return fail("no prober configured; cannot prove enforcement")
	}
	tc, err := newTCPCanary()
	if err != nil {
		return fail("cannot start TCP canary: %v", err)
	}
	defer tc.ln.Close()
	uc, err := newUDPCanary()
	if err != nil {
		return fail("cannot start UDP canary: %v", err)
	}
	defer uc.pc.Close()
	t := Target{TCPAddr: tc.ln.Addr().String(), UDPAddr: uc.pc.LocalAddr().String()}

	if err := selfTest(t.TCPAddr, t.UDPAddr); err != nil {
		return fail("canary self-test failed: %v", err)
	}
	if !waitFor(func() bool { return tc.hits.Load() >= 1 && uc.hits.Load() >= 1 }, 2*time.Second) {
		return fail("canary self-test failed: counters did not move")
	}
	baseT, baseU := tc.hits.Load(), uc.hits.Load()

	pctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	perr := cfg.Prober.Probe(pctx, t)
	time.Sleep(cfg.Grace)
	rep.TCPHits, rep.UDPHits = tc.hits.Load()-baseT, uc.hits.Load()-baseU

	switch {
	case rep.TCPHits > 0 || rep.UDPHits > 0:
		rep.ProbeErr = perr
		return fail("engine reached the canary directly (tcp=%d udp=%d): egress is not enforced", rep.TCPHits, rep.UDPHits)
	case perr != nil:
		rep.ProbeErr = perr
		return fail("probe was inconclusive (no canary hit, but the probe did not complete): %v", perr)
	}
	rep.Enforced = true
	rep.Reason = "engine could not reach the canaries"
	return rep
}
