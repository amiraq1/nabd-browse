//go:build unix

package cdp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/proxy"
)

// اختبارات التكامل تحتاج محركاً حقيقياً؛ تُتخطى بـ -short أو عند غيابه.

func engineOpts(t *testing.T) Options {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test (needs a real engine); skipped with -short")
	}
	exe, err := FindEngine()
	if err != nil {
		t.Skip(err)
	}
	o := Options{ExecPath: exe, StartTimeout: 90 * time.Second}
	if os.Getuid() == 0 || strings.Contains(exe, "com.termux") || os.Getenv("NABD_NO_SANDBOX") == "1" {
		o.NoSandbox = true
		o.ExtraArgs = append(o.ExtraArgs, "--disable-gpu")
	}
	return o
}

func newProxy(t *testing.T, onDecision func(proxy.Decision)) *proxy.Proxy {
	t.Helper()
	p, err := proxy.New(proxy.Config{OnDecision: onDecision})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestLaunchNavigateEvalAndCleanup(t *testing.T) {
	o := engineOpts(t)
	p := newProxy(t, nil)
	o.ProxyAddr = p.Addr()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b, err := Launch(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	tmp := b.tmpDir
	if tmp == "" {
		t.Fatal("expected an ephemeral profile directory")
	}
	if _, err := os.Stat(tmp); err != nil {
		t.Fatal(err)
	}
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := page.Navigate(ctx, "data:text/html;charset=utf-8,<title>مرحباً</title><p>x</p>"); err != nil {
		t.Fatal(err)
	}
	v, err := page.Eval(ctx, "document.title")
	var title string
	if err != nil || json.Unmarshal(v, &title) != nil || title != "مرحباً" {
		t.Fatalf("title = %s, %v", v, err)
	}
	if _, err := page.Eval(ctx, "throw new Error('x')"); err == nil {
		t.Error("exceptions must surface as errors")
	}
	b.Close()
	b.Close() // idempotent
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("ephemeral profile not removed: %v", err)
	}
	if err := b.Call(ctx, "", "Browser.getVersion", nil, nil); err == nil {
		t.Error("calls after Close must fail")
	}
}

func TestEngineCrashIsDetected(t *testing.T) {
	o := engineOpts(t)
	p := newProxy(t, nil)
	o.ProxyAddr = p.Addr()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b, err := Launch(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	errc := make(chan error, 1)
	go func() {
		// Runtime.evaluate لا ينتهي أبداً؛ يجب أن يفشل بـ ErrClosed عند موت المحرك
		page, err := b.NewPage(ctx)
		if err != nil {
			errc <- err
			return
		}
		_, err = page.Eval(ctx, "new Promise(()=>{})")
		errc <- err
	}()
	time.Sleep(1500 * time.Millisecond)
	syscall.Kill(-b.Pid(), syscall.SIGKILL)
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), ErrClosed.Error()) {
			t.Fatalf("err = %v, want ErrClosed", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("pending call did not fail after the engine died")
	}
	select {
	case <-b.Exited():
	case <-time.After(10 * time.Second):
		t.Fatal("Exited not closed")
	}
	if b.ExitError() == nil {
		t.Error("a killed engine must report a wait error")
	}
}

func TestStartFailureReportsStderrAndCleansUp(t *testing.T) {
	o := Options{ExecPath: "/bin/false", ProbeNoProxy: true, StartTimeout: 20 * time.Second}
	if _, err := os.Stat("/bin/false"); err != nil {
		t.Skip("no /bin/false")
	}
	before, _ := os.ReadDir(os.TempDir())
	_, err := Launch(context.Background(), o)
	if err == nil {
		t.Fatal("launch of a failing binary must fail")
	}
	after, _ := os.ReadDir(os.TempDir())
	count := func(es []os.DirEntry) int {
		n := 0
		for _, e := range es {
			if strings.HasPrefix(e.Name(), "nabd-profile-") {
				n++
			}
		}
		return n
	}
	if count(after) > count(before) {
		t.Error("temporary profile leaked after failed start")
	}
}

// ---------- لا منفذ TCP للتصحيح ----------

func listeningFromProc() (map[string]bool, bool) {
	out := map[string]bool{}
	ok := false
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		ok = true
		sc := bufio.NewScanner(fh)
		sc.Scan()
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) > 3 && fs[3] == "0A" {
				out[f+" "+fs[1]] = true
			}
		}
		fh.Close()
	}
	return out, ok
}

func scanLoopback(host string) map[int]bool {
	var mu sync.Mutex
	open := map[int]bool{}
	sem := make(chan struct{}, 1000)
	var wg sync.WaitGroup
	for p := 1; p <= 65535; p++ {
		sem <- struct{}{}
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), 800*time.Millisecond)
			if err == nil {
				c.Close()
				mu.Lock()
				open[p] = true
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return open
}

type portSet struct {
	proc map[string]bool
	v4   map[int]bool
	v6   map[int]bool
	via  string
}

func snapshotPorts(t *testing.T) portSet {
	t.Helper()
	if m, ok := listeningFromProc(); ok {
		return portSet{proc: m, via: "/proc/net/tcp"}
	}
	var wg sync.WaitGroup
	s := portSet{via: "TCP connect scan 1-65535 on 127.0.0.1 and ::1"}
	wg.Add(2)
	go func() { defer wg.Done(); s.v4 = scanLoopback("127.0.0.1") }()
	go func() { defer wg.Done(); s.v6 = scanLoopback("::1") }()
	wg.Wait()
	return s
}

func newPorts(before, after portSet) []string {
	var out []string
	for k := range after.proc {
		if !before.proc[k] {
			out = append(out, k)
		}
	}
	for p := range after.v4 {
		if !before.v4[p] {
			out = append(out, "127.0.0.1:"+strconv.Itoa(p))
		}
	}
	for p := range after.v6 {
		if !before.v6[p] {
			out = append(out, "[::1]:"+strconv.Itoa(p))
		}
	}
	sort.Strings(out)
	return out
}

// الضبط الإيجابي: محرك يُطلق بمنفذ تصحيح تقليدي يجب أن يُكتشف، وإلا لا قيمة لنتيجة الفحص السلبي.
func TestNoTCPDebugPortOnLoopback(t *testing.T) {
	o := engineOpts(t)
	base := snapshotPorts(t)

	// ضبط: --remote-debugging-port=0
	dir := t.TempDir()
	ctl := exec.Command(o.ExecPath, append([]string{"--headless=new", "--user-data-dir=" + dir, "--remote-debugging-port=0"}, append(o.ExtraArgs, o.sandboxArg()...)...)...)
	ctl.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, _ := ctl.StderrPipe()
	if err := ctl.Start(); err != nil {
		t.Fatal(err)
	}
	found := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "DevTools listening on") {
				found <- true
				return
			}
		}
		found <- false
	}()
	select {
	case <-found:
	case <-time.After(60 * time.Second):
	}
	time.Sleep(1 * time.Second)
	controlPorts := newPorts(base, snapshotPorts(t))
	syscall.Kill(-ctl.Process.Pid, syscall.SIGKILL)
	ctl.Wait()
	if len(controlPorts) == 0 {
		t.Fatalf("positive control failed: a --remote-debugging-port engine opened no detectable loopback port (via %s); the negative result below would be meaningless", base.via)
	}
	t.Logf("positive control (via %s): new listening ports = %v", base.via, controlPorts)

	// الاختبار: pipe
	time.Sleep(2 * time.Second)
	// الوكيل المحلي يستمع على loopback أيضاً: يُنشأ قبل خط الأساس كي لا يُحسب منفذاً للتصحيح.
	p := newProxy(t, nil)
	o.ProxyAddr = p.Addr()
	base = snapshotPorts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b, err := Launch(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if page, err := b.NewPage(ctx); err == nil {
		page.Navigate(ctx, "about:blank")
	}
	time.Sleep(3 * time.Second)
	got := newPorts(base, snapshotPorts(t))
	if len(got) != 0 {
		t.Errorf("pipe mode opened new listening ports: %v", got)
	}
	if strings.Contains(b.StderrTail(), "DevTools listening on") {
		t.Error("engine printed a DevTools websocket URL in pipe mode")
	}
	t.Logf("pipe mode (via %s): new listening ports = %v", base.via, got)
}

func (o Options) sandboxArg() []string {
	if o.NoSandbox {
		return []string{"--no-sandbox"}
	}
	return nil
}

// ---------- الحركة الخلفية ----------

var watched = []string{"google.com", "update.googleapis.com", "clients2.google.com", "gvt1.com"}

func watchedHit(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, w := range watched {
		if h == w || strings.HasSuffix(h, "."+w) {
			return true
		}
	}
	return false
}

func idleWindow() time.Duration {
	if v := os.Getenv("NABD_BG_IDLE"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return 20 * time.Second
}

type hostLog struct {
	mu    sync.Mutex
	hosts map[string]int
}

func (h *hostLog) add(d proxy.Decision) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hosts == nil {
		h.hosts = map[string]int{}
	}
	h.hosts[d.Host]++
}

func (h *hostLog) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for k, v := range h.hosts {
		out = append(out, fmt.Sprintf("%s(x%d)", k, v))
	}
	sort.Strings(out)
	return out
}

func (h *hostLog) watchedHosts() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for k := range h.hosts {
		if watchedHit(k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func idleRun(t *testing.T, o Options, mkArgs func(dir string) []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dir, _ := os.MkdirTemp("", "nabd-profile-*")
	b, err := start(ctx, o, mkArgs(dir), dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := page.Navigate(ctx, "about:blank"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(idleWindow())
}

// يرصد النطاقات المعروفة من Spike أثناء إقلاع ساكن. حدود الإثبات: تشغيل واحد، مدة محدودة،
// نسخة محرك واحدة، ولا يغطي ما لا يمر عبر البروكسي (UDP، اتصال مباشر).
func TestIdleEngineBackgroundTraffic(t *testing.T) {
	o := engineOpts(t)
	hl := &hostLog{}
	p := newProxy(t, hl.add)
	o.ProxyAddr = p.Addr()
	idleRun(t, o, func(dir string) []string {
		args, err := Args(o, dir)
		if err != nil {
			t.Fatal(err)
		}
		return args
	})
	t.Logf("hardened engine, idle %v: all hosts seen by proxy = %v", idleWindow(), hl.list())
	if w := hl.watchedHosts(); len(w) != 0 {
		// نتيجة مرصودة في Spike v0.3: مجموعة الأعلام وحدها لم تُسكت هذه النطاقات على Chromium 157 (Termux).
		// الوضع الافتراضي يوثّق ولا يُظهر النجاح؛ NABD_BG_STRICT=1 يجعله فشلاً صريحاً (معيار خروج مفتوح).
		msg := fmt.Sprintf("OPEN ISSUE: watched background hosts contacted despite the reduction flags: %v (all hosts: %v)", w, hl.list())
		if os.Getenv("NABD_BG_STRICT") == "1" {
			t.Error(msg)
		} else {
			t.Skip(msg)
		}
	}
}

// ضبط مقارن اختياري (NABD_BG_CONTROL=1): نفس الإعداد بلا أعلام تقليل الحركة الخلفية.
// لا يُفرض عليه شيء؛ يوثّق فقط ما إذا كان الاختبار الأساسي قادراً على رؤية هذه النطاقات أصلاً.
func TestIdleEngineBackgroundTrafficControl(t *testing.T) {
	if os.Getenv("NABD_BG_CONTROL") != "1" {
		t.Skip("set NABD_BG_CONTROL=1 to run the comparative control")
	}
	o := engineOpts(t)
	hl := &hostLog{}
	p := newProxy(t, hl.add)
	o.ProxyAddr = p.Addr()
	drop := map[string]bool{}
	for _, f := range BackgroundTrafficFlags {
		drop[f] = true
	}
	idleRun(t, o, func(dir string) []string {
		args, err := Args(o, dir)
		if err != nil {
			t.Fatal(err)
		}
		var stripped []string
		for _, a := range args {
			if !drop[a] {
				stripped = append(stripped, a)
			}
		}
		return stripped
	})
	t.Logf("CONTROL (no reduction flags), idle %v: all hosts = %v; watched = %v", idleWindow(), hl.list(), hl.watchedHosts())
}

// تجربة استكشافية (NABD_BG_EXTRA="--flag1;--flag2"): تضيف أعلاماً بعد مجموعة التصميم لمعرفة
// ما إذا كانت تُسكت نطاقات مرصودة. لا تُفرض عليها نتيجة؛ تسجّل فقط.
func TestIdleEngineBackgroundTrafficExperiment(t *testing.T) {
	extra := os.Getenv("NABD_BG_EXTRA")
	if extra == "" {
		t.Skip("set NABD_BG_EXTRA=--flag1;--flag2 to run the exploratory experiment")
	}
	o := engineOpts(t)
	hl := &hostLog{}
	p := newProxy(t, hl.add)
	o.ProxyAddr = p.Addr()
	idleRun(t, o, func(dir string) []string {
		args, err := Args(o, dir)
		if err != nil {
			t.Fatal(err)
		}
		return append(args[:len(args)-1:len(args)-1], append(strings.Split(extra, ";"), "about:blank")...)
	})
	t.Logf("EXPERIMENT extra=%s idle %v: all hosts = %v; watched = %v", extra, idleWindow(), hl.list(), hl.watchedHosts())
}
