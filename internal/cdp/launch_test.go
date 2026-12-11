package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStartCleansTempDirOnPipeFailure(t *testing.T) {
	orig := pipeFn
	t.Cleanup(func() { pipeFn = orig })

	for _, failOn := range []int{1, 2} {
		tmp, err := os.MkdirTemp("", "nabd-profile-test-*")
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		pipeFn = func() (*os.File, *os.File, error) {
			calls++
			if calls == failOn {
				return nil, nil, errors.New("injected pipe failure")
			}
			return os.Pipe()
		}
		_, err = start(context.Background(), Options{ExecPath: "nonexistent-chrome", ProbeNoProxy: true}, []string{"--headless=new"}, tmp, tmp)
		if err == nil {
			t.Fatalf("failOn=%d: expected error", failOn)
		}
		if _, statErr := os.Stat(tmp); !os.IsNotExist(statErr) {
			os.RemoveAll(tmp)
			t.Fatalf("failOn=%d: temp profile dir leaked: %v", failOn, statErr)
		}
	}
}

func TestCloseDoesNotKillAfterProcessExited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hangs on Windows (AUDIT.md STB-01): Browser.Close -> Conn.fail -> pipeTransport.close calls " +
			"os.File.Close on the pipe while the read loop is blocked in Read, and closing an os.File " +
			"with a pending read blocks forever on Windows. Linux/CI is unaffected.")
	}
	c, _ := newFake(t, ConnOptions{})
	exited := make(chan struct{})
	close(exited) // Simulates a process already reaped by cmd.Wait().

	killed := false
	b := &Browser{
		Conn:   c,
		exited: exited,
		killPG: func(int) { killed = true },
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if killed {
		t.Fatal("killPG must not be called after exited channel is closed")
	}
}

func TestNavigateTimeoutAndSanitizedErrors(t *testing.T) {
	t.Run("no deadline uses DefaultTimeout and strips query", func(t *testing.T) {
		c, f := newFake(t, ConnOptions{DefaultTimeout: 100 * time.Millisecond})
		b := &Browser{Conn: c, exited: make(chan struct{})}
		p := &Page{b: b, TargetID: "T1", SessionID: "S1"}
		go func() {
			m := f.req()
			f.reply(m.ID, map[string]any{}) // Never sends Page.loadEventFired.
		}()
		err := p.Navigate(context.Background(), "https://user:pass@example.com/login?token=secret123#frag")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
		for _, secret := range []string{"token=secret123", "user:pass", "/login", "#frag"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaked URL detail %q: %v", secret, err)
			}
		}
	})

	t.Run("NavError strips query and credentials", func(t *testing.T) {
		c, f := newFake(t, ConnOptions{})
		b := &Browser{Conn: c, exited: make(chan struct{})}
		p := &Page{b: b, TargetID: "T1", SessionID: "S1"}
		go func() {
			m := f.req()
			f.reply(m.ID, map[string]any{"errorText": "net::ERR_BLOCKED_BY_CLIENT"})
		}()
		err := p.Navigate(context.Background(), "https://alice:hunter2@example.com/pay?card=4111")
		var ne *NavError
		if !errors.As(err, &ne) {
			t.Fatalf("err = %v, want *NavError", err)
		}
		for _, secret := range []string{"hunter2", "card=4111", "/pay"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("NavError leaked %q: %v", secret, err)
			}
		}
	})

	t.Run("dropped load event wakes Navigate instead of hanging", func(t *testing.T) {
		c, f := newFake(t, ConnOptions{EventBuffer: 1, DefaultTimeout: 5 * time.Second})
		b := &Browser{Conn: c, exited: make(chan struct{})}
		p := &Page{b: b, TargetID: "T1", SessionID: "S1"}
		go func() {
			m := f.req()
			for i := 0; i < 5; i++ {
				f.send(map[string]any{"method": "Page.loadEventFired", "sessionId": "OTHER"})
			}
			f.reply(m.ID, map[string]any{})
		}()
		start := time.Now()
		err := p.Navigate(context.Background(), "https://example.com/")
		if err == nil || !strings.Contains(err.Error(), "dropped") {
			t.Fatalf("err = %v, want dropped-event error", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("Navigate took too long on dropped event: %v", time.Since(start))
		}
	})

	t.Run("Eval exception does not leak raw page exception", func(t *testing.T) {
		c, f := newFake(t, ConnOptions{})
		b := &Browser{Conn: c, exited: make(chan struct{})}
		p := &Page{b: b, TargetID: "T1", SessionID: "S1"}
		go func() {
			m := f.req()
			f.reply(m.ID, map[string]any{"exceptionDetails": map[string]any{"text": "SECRET_PAGE_INJECTION"}})
		}()
		_, err := p.Eval(context.Background(), "1+1")
		if !errors.Is(err, ErrEvalException) {
			t.Fatalf("err = %v, want ErrEvalException", err)
		}
		if strings.Contains(err.Error(), "SECRET_PAGE_INJECTION") {
			t.Fatalf("Eval leaked raw exception details: %v", err)
		}
	})

	t.Run("F08 fragment Navigate with frameId and empty loaderId returns without waiting", func(t *testing.T) {
		c, f := newFake(t, ConnOptions{DefaultTimeout: 5 * time.Second})
		b := &Browser{Conn: c, exited: make(chan struct{})}
		p := &Page{b: b, TargetID: "T1", SessionID: "S1"}
		go func() {
			m := f.req()
			f.reply(m.ID, map[string]any{"frameId": "F_MAIN"})
		}()
		start := time.Now()
		if err := p.Navigate(context.Background(), "https://example.com/#section2"); err != nil {
			t.Fatalf("fragment Navigate returned error: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("fragment Navigate waited too long: %v", elapsed)
		}
	})

	t.Run("F11 NewPage closes TargetID when attachToTarget or Page.enable fails", func(t *testing.T) {
		for _, failStep := range []string{"attach", "enable"} {
			c, f := newFake(t, ConnOptions{DefaultTimeout: 2 * time.Second})
			b := &Browser{Conn: c, exited: make(chan struct{})}
			closedTargetCh := make(chan string, 1)
			go func() {
				m1 := f.req() // Target.createTarget
				f.reply(m1.ID, map[string]any{"targetId": "T_ORPHAN"})
				m2 := f.req() // Target.attachToTarget
				if failStep == "attach" {
					f.send(map[string]any{"id": m2.ID, "error": map[string]any{"code": -32000, "message": "attach denied"}})
				} else {
					f.reply(m2.ID, map[string]any{"sessionId": "S_TMP"})
					m3 := f.req() // Page.enable
					f.send(map[string]any{"id": m3.ID, "error": map[string]any{"code": -32000, "message": "enable failed"}})
				}
				mClose := f.req()
				if mClose.Method == "Target.closeTarget" {
					var pMap map[string]any
					_ = json.Unmarshal(mClose.Params, &pMap)
					tid, _ := pMap["targetId"].(string)
					closedTargetCh <- tid
					f.reply(mClose.ID, map[string]any{"success": true})
				}
			}()
			if _, err := b.NewPage(context.Background()); err == nil {
				t.Fatalf("%s: expected NewPage error", failStep)
			}
			select {
			case tid := <-closedTargetCh:
				if tid != "T_ORPHAN" {
					t.Fatalf("%s: closed targetId = %q, want T_ORPHAN", failStep, tid)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s: timed out waiting for Target.closeTarget cleanup", failStep)
			}
		}
	})
}

func TestCloseReportsProfileRemovalFailure(t *testing.T) {
	sentinel := errors.New("locked by another process")
	orig := removeAll
	removeAll = func(string) error { return sentinel }
	t.Cleanup(func() { removeAll = orig })

	c, f := newFake(t, ConnOptions{})
	f.respW.Close() // end the read loop first so Conn.Close cannot block on Windows pipes
	exited := make(chan struct{})
	close(exited)
	b := &Browser{Conn: c, exited: exited, tmpDir: t.TempDir()}

	err := b.Close()
	if !errors.Is(err, sentinel) {
		t.Fatalf("Close() = %v, want error wrapping %v", err, sentinel)
	}
	if again := b.Close(); again == nil || again.Error() != err.Error() {
		t.Fatalf("second Close() = %v, want the same error as the first (%v)", again, err)
	}
}

func TestCloseRemovesTemporaryProfile(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	f.respW.Close()
	exited := make(chan struct{})
	close(exited)
	tmp := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &Browser{Conn: c, exited: exited, tmpDir: tmp}
	if err := b.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("profile dir still exists: %v", err)
	}
}
