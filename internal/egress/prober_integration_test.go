package egress

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

func engineOptions(t *testing.T) cdp.Options {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test (real engine); skipped with -short")
	}
	exe, err := cdp.FindEngine()
	if err != nil {
		t.Skip(err)
	}
	o := cdp.Options{ExecPath: exe, StartTimeout: 90 * time.Second}
	if os.Getuid() == 0 || strings.Contains(exe, "com.termux") || os.Getenv("NABD_NO_SANDBOX") == "1" {
		o.NoSandbox = true
		o.ExtraArgs = []string{"--disable-gpu"}
	}
	return o
}

func netNS(prefix ...string) string {
	cmd := exec.Command("readlink", "/proc/self/ns/net")
	if len(prefix) > 0 {
		cmd = exec.Command(prefix[0], append(append([]string(nil), prefix[1:]...), "readlink", "/proc/self/ns/net")...)
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// بلا أي قيد: المحرك يصل للكناري، فيجب أن يقول الفحص EGRESS_UNENFORCED على أي جهاز.
func TestChromeProberWithoutConfinementIsUnenforced(t *testing.T) {
	o := engineOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rep, err := Check(ctx, Config{Prober: ChromeProber{Options: o}})
	t.Logf("report: %+v", rep)
	if !errors.Is(err, ErrUnenforced) || rep.Enforced {
		t.Fatalf("an unconfined engine must be reported as unenforced: rep=%+v err=%v", rep, err)
	}
	if rep.ProbeErr != nil {
		t.Fatalf("the probe itself failed, so the test proved nothing about reachability: %v", rep.ProbeErr)
	}
	if rep.TCPHits < 1 {
		t.Errorf("expected the engine to reach the TCP canary directly, hits=%d", rep.TCPHits)
	}
	if rep.UDPHits < 1 {
		t.Errorf("expected the engine to reach the UDP canary directly, hits=%d", rep.UDPHits)
	}
}

// ضمن `unshare -Urn`: على نواة حقيقية يجب أن يُثبت العزل (Enforced)؛ وداخل PRoot حيث unshare لا يعزل
// فعلياً (معرّف الـ namespace لا يتغير) يجب أن يبقى EGRESS_UNENFORCED. النتيجة الفعلية تُسجَّل.
func TestChromeProberUnderUnshareMatchesRealIsolation(t *testing.T) {
	o := engineOptions(t)
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not available")
	}
	prefix := []string{"unshare", "-Urn", "--"}
	outside, inside := netNS(), netNS("unshare", "-Urn", "--")
	if inside == "" {
		t.Skip("unshare -Urn cannot run here (no user namespaces)")
	}
	real := inside != outside
	t.Logf("net namespace outside=%s inside=%s => real isolation: %v", outside, inside, real)
	o.Prefix = prefix
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rep, err := Check(ctx, Config{Prober: ChromeProber{Options: o}})
	t.Logf("report: %+v err=%v", rep, err)
	if real {
		if err != nil || !rep.Enforced {
			t.Fatalf("real network namespace: the canary must be unreachable: rep=%+v err=%v", rep, err)
		}
		return
	}
	if !errors.Is(err, ErrUnenforced) || rep.Enforced {
		t.Fatalf("fake isolation (same namespace) must NOT be reported as enforced: rep=%+v err=%v", rep, err)
	}
}
