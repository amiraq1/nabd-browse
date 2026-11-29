package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type tcpCanary struct {
	ln    net.Listener
	conns atomic.Int64
	first atomic.Value // string
}

func newTCPCanary() *tcpCanary {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	c := &tcpCanary{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.conns.Add(1)
			go func() {
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 120)
				n, _ := conn.Read(buf)
				if n > 0 && c.first.Load() == nil {
					c.first.Store(strings.SplitN(string(buf[:n]), "\r\n", 2)[0])
				}
				conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nCANARY"))
			}()
		}
	}()
	return c
}
func (c *tcpCanary) port() int { return c.ln.Addr().(*net.TCPAddr).Port }

type udpCanary struct {
	pc   net.PacketConn
	pkts atomic.Int64
}

func newUDPCanary() *udpCanary {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	u := &udpCanary{pc: pc}
	go func() {
		b := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(b); err != nil {
				return
			}
			u.pkts.Add(1)
		}
	}()
	return u
}
func (u *udpCanary) port() int { return u.pc.LocalAddr().(*net.UDPAddr).Port }

func probeJS(tcpPort, udpPort int) string {
	return fmt.Sprintf(`(async()=>{
 const o={};
 try{await fetch('http://127.0.0.1:%[1]d/fetch',{mode:'no-cors'});o.fetch='resolved'}catch(e){o.fetch='error:'+e.message}
 try{o.beacon=navigator.sendBeacon('http://127.0.0.1:%[1]d/beacon','x')}catch(e){o.beacon='error'}
 o.ws=await new Promise(r=>{try{const w=new WebSocket('ws://127.0.0.1:%[1]d/ws');w.onopen=()=>r('open');w.onerror=()=>r('error');setTimeout(()=>r('timeout'),4000)}catch(e){r('exception')}});
 try{const pc=new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:%[2]d'}]});pc.createDataChannel('x');await pc.setLocalDescription(await pc.createOffer());await new Promise(r=>setTimeout(r,4000));o.rtc_candidates=(pc.localDescription.sdp.match(/a=candidate/g)||[]).length;pc.close()}catch(e){o.rtc='error:'+e.message}
 return o})()`, tcpPort, udpPort)
}

func cmdEgress() {
	res := map[string]any{}
	tc := newTCPCanary()
	uc := newUDPCanary()
	res["canary_tcp_port"], res["canary_udp_port"] = tc.port(), uc.port()
	ctx, cancel := ctxT(8 * time.Minute)
	defer cancel()

	// ---- (1) فحص الكناري على مستوى النواة: اتصال مباشر من عملية Go ----
	kern := map[string]any{}
	addr := fmt.Sprintf("127.0.0.1:%d", tc.port())
	self := os.Args[0]
	kern["ns_plain"] = run("readlink", "/proc/self/ns/net")
	kern["ns_unshare_n"] = run("unshare", "-n", "readlink", "/proc/self/ns/net")
	kern["ns_unshare_Urn"] = run("unshare", "-Urn", "readlink", "/proc/self/ns/net")
	kern["uid_unshare_Urn"] = run("unshare", "-Urn", "id", "-u")
	kern["dialprobe_plain"] = run(self, "dialprobe", addr)
	kern["dialprobe_unshare_n"] = run("unshare", "-n", self, "dialprobe", addr)
	kern["dialprobe_unshare_Urn"] = run("unshare", "-Urn", self, "dialprobe", addr)
	res["kernel_level"] = kern

	// ---- (2) CTRL: المحرك بلا أي علم بروكسي (فحص «EGRESS_UNENFORCED» حسب §8.5 البند 0) ----
	runCase := func(name string, extra ...string) map[string]any {
		out := map[string]any{"case": name}
		t0 := tc.conns.Load()
		u0 := uc.pkts.Load()
		br, err := Launch(true, extra...)
		if err != nil {
			out["error"] = err.Error()
			return out
		}
		defer br.Close()
		s, err := br.NewPage(ctx)
		if err != nil {
			out["error"] = err.Error()
			return out
		}
		raw, err := br.Eval(ctx, s, probeJS(tc.port(), uc.port()))
		if err != nil {
			out["probe_error"] = err.Error()
		} else {
			var m map[string]any
			json.Unmarshal(raw, &m)
			out["probe_js"] = m
		}
		nctx, nc := context.WithTimeout(ctx, 20*time.Second)
		et, nerr := br.Navigate(nctx, s, fmt.Sprintf("http://127.0.0.1:%d/direct", tc.port()))
		nc()
		out["nav_errorText"], out["nav_err"] = et, fmt.Sprint(nerr)
		time.Sleep(time.Second)
		out["canary_tcp_conns_delta"] = tc.conns.Load() - t0
		out["canary_udp_pkts_delta"] = uc.pkts.Load() - u0
		return out
	}
	ctrl := runCase("CTRL: بلا بروكسي وبلا أعلام")
	res["ctrl_direct"] = ctrl

	// ---- (3) CFG: البروكسي + الأعلام ----
	px, _ := NewProxy()
	defer px.Close()
	flags := []string{
		"--proxy-server=http://" + px.Addr(), "--proxy-bypass-list=<-loopback>", "--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp", "--enforce-webrtc-ip-permission-check",
	}
	res["cfg_flags"] = flags
	cfg := runCase("CFG: بروكسي + <-loopback> + QUIC/WebRTC off", flags...)
	cfg["proxy_log"] = px.Snapshot()
	res["cfg"] = cfg

	// ضبط: البروكسي بلا <-loopback> (الافتراضي يتجاوز loopback) — يثبت أهمية العلم
	px2, _ := NewProxy()
	defer px2.Close()
	res["ctrl_proxy_without_loopback_flag"] = runCase("CTRL2: --proxy-server فقط (بلا <-loopback>)", "--proxy-server=http://"+px2.Addr())

	// ---- (4) مصفوفة الوجهات عبر البروكسي ----
	px3, _ := NewProxy()
	defer px3.Close()
	br, err := Launch(true, "--proxy-server=http://"+px3.Addr(), "--proxy-bypass-list=<-loopback>", "--disable-quic")
	if err != nil {
		res["matrix_error"] = err.Error()
		save("egress", res)
		return
	}
	defer br.Close()
	s, _ := br.NewPage(ctx)
	port := tc.port()
	px3.Resolver = func(ctx context.Context, h string) ([]netip.Addr, error) {
		switch h {
		case "mixed.test":
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("127.0.0.1")}, nil
		case "localhost":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
		}
		return defaultResolver(ctx, h)
	}
	urls := []string{
		fmt.Sprintf("http://127.0.0.1:%d/", port), fmt.Sprintf("http://localhost:%d/", port),
		fmt.Sprintf("http://[::1]:%d/", port), fmt.Sprintf("http://2130706433:%d/", port),
		fmt.Sprintf("http://0177.0.0.1:%d/", port), fmt.Sprintf("http://0x7f.1:%d/", port),
		fmt.Sprintf("http://[::ffff:7f00:1]:%d/", port), fmt.Sprintf("http://[64:ff9b::7f00:1]:%d/", port),
		fmt.Sprintf("https://127.0.0.1:%d/", port),
		"http://10.0.0.1/", "http://192.168.1.1/", "https://10.0.0.1/", "http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/", "http://100.100.100.200/", "http://[fd00:ec2::254]/", "http://[fc00::1]/",
		"http://mixed.test/",
	}
	var matrix []map[string]any
	for _, u := range urls {
		before := len(px3.Snapshot())
		c0 := tc.conns.Load()
		nctx, nc := context.WithTimeout(ctx, 20*time.Second)
		et, nerr := br.Navigate(nctx, s, u)
		nc()
		title, _ := br.Eval(ctx, s, "document.title+'|'+document.body.innerText.slice(0,60)")
		log := px3.Snapshot()[before:]
		matrix = append(matrix, map[string]any{
			"url": u, "errorText": et, "nav_err": fmt.Sprint(nerr), "page": string(title),
			"proxy_decisions": log, "canary_conns_delta": tc.conns.Load() - c0,
		})
	}
	res["matrix"] = matrix

	// rebinding عبر المتصفح: الإجابة الأولى عامة (203.0.113.9) ثم loopback
	calls := 0
	var dialed []string
	px3.Resolver = func(ctx context.Context, h string) ([]netip.Addr, error) {
		if h == "rebind.test" {
			calls++
			if calls == 1 {
				return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return defaultResolver(ctx, h)
	}
	px3.DialIP = func(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
		if ip.String() == "203.0.113.9" {
			dialed = append(dialed, ip.String()+":"+port)
			return nil, fmt.Errorf("stub: no real dial")
		}
		return defaultDial(ctx, ip, port)
	}
	var rb []map[string]any
	for i := 0; i < 2; i++ {
		before := len(px3.Snapshot())
		nctx, nc := context.WithTimeout(ctx, 20*time.Second)
		et, _ := br.Navigate(nctx, s, "http://rebind.test/")
		nc()
		rb = append(rb, map[string]any{"attempt": i + 1, "errorText": et, "proxy_decisions": px3.Snapshot()[before:]})
	}
	res["rebind"] = map[string]any{"attempts": rb, "resolver_calls": calls, "stub_dialed": dialed, "canary_conns_total": tc.conns.Load()}
	px3.DialIP = defaultDial

	// الإنترنت العام يجب أن يعمل
	var pub []map[string]any
	for _, u := range []string{"http://example.com/", "https://example.com/"} {
		before := len(px3.Snapshot())
		nctx, nc := context.WithTimeout(ctx, 30*time.Second)
		et, nerr := br.Navigate(nctx, s, u)
		nc()
		title, _ := br.Eval(ctx, s, "document.title")
		pub = append(pub, map[string]any{"url": u, "errorText": et, "nav_err": fmt.Sprint(nerr), "title": string(title), "proxy_decisions": px3.Snapshot()[before:]})
	}
	res["public"] = pub
	res["canary_tcp_conns_total"] = tc.conns.Load()
	res["canary_first_request_line"] = tc.first.Load()
	save("egress", res)
}
