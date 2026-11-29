package main

// Spike المرحلة 0 — كود تجريبي قابل للحذف.
// الأوامر: env | chromedp | ports | proxyunit | egress | dialprobe <addr> | ax

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

var artifactDir = "docs/spike-artifacts"

func save(name string, v any) {
	os.MkdirAll(artifactDir, 0o755)
	b, _ := json.MarshalIndent(v, "", "  ")
	os.WriteFile(filepath.Join(artifactDir, name+".json"), b, 0o644)
	fmt.Println(string(b))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: spike env|chromedp|ports|proxyunit|egress|dialprobe|ax")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "env":
		cmdEnv()
	case "chromedp":
		cmdChromedp()
	case "ports":
		cmdPorts()
	case "proxyunit":
		cmdProxyUnit()
	case "egress":
		cmdEgress()
	case "dialprobe":
		cmdDialProbe(os.Args[2])
	case "ax":
		cmdAX()
	case "fetch":
		cmdFetch()
	case "idle":
		cmdIdle()
	case "h3h7":
		cmdH3H7()
	case "redact":
		cmdRedact()
	default:
		fmt.Println("unknown command")
		os.Exit(2)
	}
}

func run(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		s += fmt.Sprintf(" [err: %v]", err)
	}
	return s
}

func cmdEnv() {
	save("env", map[string]any{
		"go_version": run("go", "version"),
		"uname":      run("uname", "-a"),
		"chrome":     chromePath(),
		"chrome_ver": run(chromePath(), "--version"),
		"cpus":       run("nproc"),
		"mem":        run("sh", "-c", "free -m | head -2"),
		"net_ns":     run("readlink", "/proc/self/ns/net"),
		"uid":        run("id", "-u"),
	})
}

// ---------- الاختبار 2: chromedp مع --remote-debugging-pipe ----------

func cmdChromedp() {
	type res struct {
		Case    string `json:"case"`
		Outcome string `json:"outcome"`
		Detail  string `json:"detail,omitempty"`
		MS      int64  `json:"elapsed_ms"`
	}
	var out []res
	try := func(name string, flags map[string]any) {
		dir, _ := os.MkdirTemp("", "nbspike-cdp-*")
		defer os.RemoveAll(dir)
		opts := []chromedp.ExecAllocatorOption{
			chromedp.ExecPath(chromePath()),
			chromedp.UserDataDir(dir),
			chromedp.Flag("headless", "new"),
			chromedp.Flag("no-sandbox", true),
			chromedp.Flag("disable-gpu", true),
			chromedp.WSURLReadTimeout(20 * time.Second),
		}
		for k, v := range flags {
			opts = append(opts, chromedp.Flag(k, v))
		}
		actx, acancel := chromedp.NewExecAllocator(context.Background(), opts...)
		defer acancel()
		ctx, cancel := chromedp.NewContext(actx)
		defer cancel()
		ctx, cancel2 := context.WithTimeout(ctx, 40*time.Second)
		defer cancel2()
		t0 := time.Now()
		var title string
		err := chromedp.Run(ctx, chromedp.Navigate("data:text/html,<title>ok</title>"), chromedp.Title(&title))
		r := res{Case: name, MS: time.Since(t0).Milliseconds()}
		if err != nil {
			r.Outcome = "FAIL"
			r.Detail = err.Error()
		} else {
			r.Outcome = "OK"
			r.Detail = "title=" + title
		}
		out = append(out, r)
		cancel()
		acancel()
		exec.Command("pkill", "-f", dir).Run() // تنظيف أي عملية يتيمة تحمل هذا الملف الشخصي
	}
	try("A control: chromedp default (TCP ws)", nil)
	try("B chromedp + --remote-debugging-pipe (chromedp still adds --remote-debugging-port=0)", map[string]any{"remote-debugging-pipe": true})
	try("C chromedp + pipe + port flag suppressed (Flag remote-debugging-port=false)", map[string]any{"remote-debugging-pipe": true, "remote-debugging-port": false})
	save("chromedp", out)
}

// ---------- الاختبار 2ب: عدم فتح منفذ استماع ----------

func cmdPorts() {
	res := map[string]any{"method": "TCP connect scan 1-65535 على 127.0.0.1 و::1 قبل/بعد الإطلاق (لأن /proc/net/tcp غير مقروء ولا يوجد ss)"}
	scanBoth := func() ([]int, []int) {
		return scanPorts("127.0.0.1", 1, 65535), scanPorts("::1", 1, 65535)
	}
	b4, b6 := scanBoth()
	res["baseline_open_v4"], res["baseline_open_v6"] = b4, b6

	// ضبط: المنفذ التقليدي يجب أن يُكتشف
	ctl, err := Launch(false, "--remote-debugging-port=0")
	if err != nil {
		res["control_error"] = err.Error()
	} else {
		time.Sleep(8 * time.Second)
		a4, a6 := scanBoth()
		res["control_new_open_v4"], res["control_new_open_v6"] = diffPorts(b4, a4), diffPorts(b6, a6)
		res["control_stderr_has_DevTools_listening"] = strings.Contains(ctl.Stderr.String(), "DevTools listening")
		ctl.Close()
	}
	time.Sleep(2 * time.Second)

	// الاختبار: pipe
	br, err := Launch(true)
	if err != nil {
		res["pipe_error"] = err.Error()
		save("ports", res)
		return
	}
	ctx, c := ctxT(60 * time.Second)
	defer c()
	t0 := time.Now()
	v, err := br.Call(ctx, "", "Browser.getVersion", nil)
	res["pipe_getVersion_ms"] = time.Since(t0).Milliseconds()
	res["pipe_getVersion"] = string(v)
	if err != nil {
		res["pipe_getVersion_err"] = err.Error()
	}
	if s, err := br.NewPage(ctx); err == nil {
		br.Navigate(ctx, s, "about:blank")
	}
	time.Sleep(3 * time.Second)
	a4, a6 := scanBoth()
	res["pipe_new_open_v4"], res["pipe_new_open_v6"] = diffPorts(b4, a4), diffPorts(b6, a6)
	res["pipe_stderr_has_DevTools_listening"] = strings.Contains(br.Stderr.String(), "DevTools listening")
	res["pipe_fds_of_browser_proc"] = run("sh", "-c", fmt.Sprintf("ls -l /proc/%d/fd 2>&1 | grep -c socket", br.Pid()))
	br.Close()
	save("ports", res)
}

// ---------- وحدة: تصنيف العناوين وسلوك البروكسي ----------

func cmdProxyUnit() {
	type row struct {
		Input    string `json:"input"`
		Blocked  bool   `json:"blocked"`
		Expected bool   `json:"expected_blocked"`
		Why      string `json:"why,omitempty"`
		Pass     bool   `json:"pass"`
	}
	var rows []row
	cases := []struct {
		ip  string
		blk bool
	}{
		{"8.8.8.8", false}, {"1.1.1.1", false}, {"2606:4700:4700::1111", false},
		{"127.0.0.1", true}, {"127.8.8.8", true}, {"10.1.2.3", true}, {"172.16.0.1", true}, {"172.31.255.255", true}, {"172.32.0.1", false},
		{"192.168.1.1", true}, {"169.254.169.254", true}, {"169.254.1.1", true}, {"100.64.0.1", true}, {"100.100.100.200", true},
		{"192.0.0.1", true}, {"198.18.0.1", true}, {"224.0.0.1", true}, {"240.0.0.1", true}, {"0.0.0.0", true}, {"0.1.2.3", true},
		{"::", true}, {"::1", true}, {"fc00::1", true}, {"fd12:3456::1", true}, {"fe80::1", true}, {"ff02::1", true}, {"fd00:ec2::254", true},
		{"::ffff:127.0.0.1", true}, {"::ffff:10.0.0.1", true}, {"::ffff:169.254.169.254", true}, {"::ffff:8.8.8.8", false},
		{"64:ff9b::7f00:1", true}, {"64:ff9b::a00:1", true}, {"64:ff9b::808:808", false}, {"64:ff9b:1::1", true},
		{"2002:7f00:1::", true}, {"2001:0:4136:e378:8000:63bf:3fff:fdd2", true},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.ip)
		bl, why := classify(a)
		rows = append(rows, row{c.ip, bl, c.blk, why, bl == c.blk})
	}
	// مستوى المضيف مع محلّل مُستبدل
	p, _ := NewProxy()
	defer p.Close()
	host := []struct {
		name string
		host string
		ips  []string
		blk  bool
	}{
		{"mixed answers public+loopback", "mixed.test", []string{"1.1.1.1", "127.0.0.1"}, true},
		{"mixed answers public+v6 private", "mixed6.test", []string{"1.1.1.1", "fc00::1"}, true},
		{"public only", "pub.test", []string{"1.1.1.1"}, false},
		{"metadata hostname", "metadata.google.internal", []string{"1.1.1.1"}, true},
		{"decimal host 2130706433", "2130706433", nil, true},
		{"octal host 0177.0.0.1", "0177.0.0.1", nil, true},
		{"hex host 0x7f.1", "0x7f.1", nil, true},
		{"short host 127.1", "127.1", nil, true},
		{"canonical loopback literal", "127.0.0.1", nil, true},
		{"IPv4-mapped literal", "::ffff:7f00:1", nil, true},
	}
	for _, h := range host {
		var ips []netip.Addr
		for _, s := range h.ips {
			ips = append(ips, netip.MustParseAddr(s))
		}
		p.Resolver = func(ctx context.Context, name string) ([]netip.Addr, error) { return ips, nil }
		_, err := p.verify(context.Background(), "TEST", h.host)
		bl := err != nil
		last := p.Snapshot()[len(p.Snapshot())-1]
		rows = append(rows, row{"host:" + h.name, bl, h.blk, last.Reason, bl == h.blk})
	}
	// DNS rebinding: الحل مرة واحدة والاتصال بالـ IP المُتحقَّق منه نفسه
	calls := 0
	var dialed []string
	p.Resolver = func(ctx context.Context, name string) ([]netip.Addr, error) {
		calls++
		if calls == 1 {
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil // الإجابة الثانية (الخبيثة)
	}
	p.DialIP = func(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
		dialed = append(dialed, ip.String()+":"+port)
		return nil, fmt.Errorf("stub dial")
	}
	p.connect(context.Background(), "TEST", "rebind.test", "80")
	rows = append(rows, row{fmt.Sprintf("rebind: resolver_calls=%d dialed=%v", calls, dialed), calls != 1 || len(dialed) != 1 || dialed[0] != "203.0.113.9:80", false, "يجب: حل واحد، اتصال بـ 203.0.113.9 فقط", calls == 1 && len(dialed) == 1 && dialed[0] == "203.0.113.9:80"})
	fail := 0
	for _, r := range rows {
		if !r.Pass {
			fail++
		}
	}
	save("proxyunit", map[string]any{"total": len(rows), "failed": fail, "rows": rows})
}

// ---------- فحص اتصال مباشر (للعزل على مستوى النواة) ----------

func cmdDialProbe(addr string) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		fmt.Println("DIAL_FAILED", err)
		return
	}
	c.Close()
	fmt.Println("DIAL_OK")
}
