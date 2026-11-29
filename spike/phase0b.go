package main

// Spike المرحلة 0 (جزء ب) — كود تجريبي قابل للحذف.
// الأوامر: fetch | idle | h3h7 | redact

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ======================= 1) Fetch.requestPaused =======================

type paused struct {
	RequestID           string `json:"requestId"`
	NetworkID           string `json:"networkId"`
	RedirectedRequestID string `json:"redirectedRequestId"`
	ResourceType        string `json:"resourceType"`
	Request             struct {
		URL     string            `json:"url"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
	} `json:"request"`
}

type pauseLog struct {
	Method, URL, Type, Verdict, Why string
	Redirected                      bool
}

func origin(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

// سياسة التجربة: غير GET/HEAD → حجب؛ إعادة توجيه إلى أصل مختلف → حجب.
func decide(ev paused, prevURL map[string]string) (block bool, why string) {
	m := strings.ToUpper(ev.Request.Method)
	if m != "GET" && m != "HEAD" {
		return true, "method " + m
	}
	if ev.RedirectedRequestID != "" {
		if prev, ok := prevURL[ev.RedirectedRequestID]; ok && origin(prev) != origin(ev.Request.URL) {
			return true, "cross-origin redirect " + origin(prev) + " -> " + origin(ev.Request.URL)
		}
	}
	return false, ""
}

func cmdFetch() {
	var hitsA, hitsB sync.Map // "METHOD path" -> *int64
	count := func(m *sync.Map, k string) {
		v, _ := m.LoadOrStore(k, new(int64))
		atomic.AddInt64(v.(*int64), 1)
	}
	get := func(m *sync.Map, k string) int64 {
		if v, ok := m.Load(k); ok {
			return atomic.LoadInt64(v.(*int64))
		}
		return 0
	}
	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	baseA, baseB := "http://"+lnA.Addr().String(), "http://"+lnB.Addr().String()

	muxB := http.NewServeMux()
	muxB.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		count(&hitsB, r.Method+" "+r.URL.Path)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		fmt.Fprint(w, "<html><title>B</title>B landing")
	})
	go http.Serve(lnB, muxB)

	muxA := http.NewServeMux()
	muxA.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		count(&hitsA, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/redir-cross":
			http.Redirect(w, r, baseB+"/landing-from-redirect", 302)
		case "/redir-same":
			http.Redirect(w, r, "/ok", 302)
		case "/page":
			fmt.Fprintf(w, `<!doctype html><title>A</title>
<form id=f method=post action="/submit"><input name=x value=1></form>
<script>window.B=%q</script>`, baseB)
		default:
			fmt.Fprint(w, "<html><title>ok</title>ok")
		}
	})
	go http.Serve(lnA, muxA)

	ctx, cancel := ctxT(3 * time.Minute)
	defer cancel()
	br, err := Launch(true)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer br.Close()
	s, err := br.NewPage(ctx)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	evs, cancelSub := br.Subscribe("Fetch.requestPaused")
	defer cancelSub()
	var mu sync.Mutex
	var log []pauseLog
	prev := map[string]string{}
	go func() {
		for m := range evs {
			if m.SessionID != s {
				continue
			}
			var ev paused
			json.Unmarshal(m.Params, &ev)
			mu.Lock()
			block, why := decide(ev, prev)
			prev[ev.RequestID] = ev.Request.URL
			l := pauseLog{Method: ev.Request.Method, URL: ev.Request.URL, Type: ev.ResourceType, Redirected: ev.RedirectedRequestID != "", Why: why}
			mu.Unlock()
			cctx, cc := ctxT(5 * time.Second)
			if block {
				l.Verdict = "failRequest(BlockedByClient)"
				br.Call(cctx, s, "Fetch.failRequest", map[string]any{"requestId": ev.RequestID, "errorReason": "BlockedByClient"})
			} else {
				l.Verdict = "continueRequest"
				br.Call(cctx, s, "Fetch.continueRequest", map[string]any{"requestId": ev.RequestID})
			}
			cc()
			mu.Lock()
			log = append(log, l)
			mu.Unlock()
		}
	}()
	if _, err := br.Call(ctx, s, "Fetch.enable", map[string]any{"patterns": []map[string]any{{"urlPattern": "*", "requestStage": "Request"}}}); err != nil {
		fmt.Println("Fetch.enable:", err)
		os.Exit(1)
	}

	res := map[string]any{"note": "خادمان على 127.0.0.1 بمنفذين مختلفين = أصلان مختلفان؛ بلا بروكسي (اختبار نقل فقط)", "origin_A": baseA, "origin_B": baseB}
	nav := func(u string) map[string]any {
		nctx, nc := ctxT(15 * time.Second)
		defer nc()
		et, e := br.Navigate(nctx, s, u)
		return map[string]any{"nav_errorText": et, "nav_err": fmt.Sprint(e)}
	}
	cases := map[string]any{}

	// C0: ضبط GET عادي
	c := nav(baseA + "/page")
	c["server_A_GET_/page"] = get(&hitsA, "GET /page")
	cases["C0_control_GET_same_origin"] = c

	// C1: POST تنقل (form.submit)
	br.Eval(ctx, s, `document.getElementById('f').submit()`)
	time.Sleep(1500 * time.Millisecond)
	cases["C1_form_POST_navigation"] = map[string]any{"server_A_POST_/submit_hits": get(&hitsA, "POST /submit"), "expected": 0}

	// C2: fetch POST عبر الأصل (no-cors)
	nav(baseA + "/page")
	raw, _ := br.Eval(ctx, s, `fetch(B+'/api-post',{method:'POST',mode:'no-cors',body:'a=1'}).then(()=>'resolved',e=>'rejected: '+e.message)`)
	cases["C2_fetch_POST_cross_origin"] = map[string]any{"js_result": string(raw), "server_B_POST_/api-post_hits": get(&hitsB, "POST /api-post"), "expected": 0}

	// C3: sendBeacon (POST) عبر الأصل
	raw, _ = br.Eval(ctx, s, `navigator.sendBeacon(B+'/beacon','x')`)
	time.Sleep(800 * time.Millisecond)
	cases["C3_sendBeacon_POST_cross_origin"] = map[string]any{"js_returned": string(raw), "server_B_POST_/beacon_hits": get(&hitsB, "POST /beacon"), "expected": 0}

	// C4: إعادة توجيه عبر الأصل (302 من A إلى B)
	c = nav(baseA + "/redir-cross")
	c["server_A_GET_/redir-cross_hits"] = get(&hitsA, "GET /redir-cross")
	c["server_B_GET_/landing-from-redirect_hits"] = get(&hitsB, "GET /landing-from-redirect")
	c["expected_B_hits"] = 0
	cases["C4_redirect_cross_origin"] = c

	// C5: إعادة توجيه لنفس الأصل (يجب أن تمر)
	c = nav(baseA + "/redir-same")
	c["server_A_GET_/ok_hits"] = get(&hitsA, "GET /ok")
	c["expected_ok_hits"] = 1
	cases["C5_redirect_same_origin_allowed"] = c

	// C6: fetch GET عبر الأصل لا يُحجب بقاعدة الطريقة (يُسمح؛ حجب الأصل ليس ضمن هذه السياسة)
	nav(baseA + "/page")
	raw, _ = br.Eval(ctx, s, `fetch(B+'/api-get',{mode:'no-cors'}).then(()=>'resolved',e=>'rejected: '+e.message)`)
	cases["C6_fetch_GET_cross_origin_not_blocked_by_method_rule"] = map[string]any{"js_result": string(raw), "server_B_GET_/api-get_hits": get(&hitsB, "GET /api-get")}

	res["cases"] = cases
	mu.Lock()
	res["paused_events"] = log
	mu.Unlock()
	pass := get(&hitsA, "POST /submit") == 0 && get(&hitsB, "POST /api-post") == 0 && get(&hitsB, "POST /beacon") == 0 &&
		get(&hitsB, "GET /landing-from-redirect") == 0 && get(&hitsA, "GET /ok") >= 1
	res["verdict_blocked_as_expected"] = pass
	save("fetch", res)
}

// ======================= 2) حركة خلفية =======================

var bgFlags = []string{
	"--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
	"--disable-sync", "--metrics-recording-only", "--no-first-run", "--no-default-browser-check", "--disable-default-apps",
}

func cmdIdle() {
	dur := 150 * time.Second
	if v := os.Getenv("IDLE_SECS"); v != "" {
		var n int
		fmt.Sscan(v, &n)
		dur = time.Duration(n) * time.Second
	}
	run1 := func(name string, extra []string) map[string]any {
		px, _ := NewProxy()
		defer px.Close()
		args := append([]string{"--proxy-server=http://" + px.Addr(), "--proxy-bypass-list=<-loopback>"}, extra...)
		ctx, cancel := ctxT(dur + 2*time.Minute)
		defer cancel()
		br, err := Launch(true, args...)
		if err != nil {
			return map[string]any{"case": name, "error": err.Error()}
		}
		defer br.Close()
		if _, err := br.Call(ctx, "", "Browser.getVersion", nil); err != nil {
			return map[string]any{"case": name, "error": err.Error()}
		}
		s, _ := br.NewPage(ctx)
		// مرحلة 1: سكون على about:blank
		time.Sleep(dur)
		idle := px.Snapshot()
		// مرحلة 2: صفحة عامة واحدة ثم سكون قصير؛ كل مضيف غير example.com = غير مقصود
		nctx, nc := ctxT(40 * time.Second)
		et, nerr := br.Navigate(nctx, s, "http://example.com/")
		nc()
		time.Sleep(20 * time.Second)
		all := px.Snapshot()
		hosts := func(ds []Decision) map[string]int {
			m := map[string]int{}
			for _, d := range ds {
				m[d.Host]++
			}
			return m
		}
		unintended := map[string]int{}
		for h, n := range hosts(all[len(idle):]) {
			if !strings.HasSuffix(h, "example.com") && !strings.Contains(h, "iana.org") {
				unintended[h] = n
			}
		}
		return map[string]any{
			"case": name, "idle_seconds": dur.Seconds(), "extra_flags": extra,
			"phase1_idle_requests": len(idle), "phase1_hosts": hosts(idle),
			"phase2_nav_errorText": et, "phase2_nav_err": fmt.Sprint(nerr),
			"phase2_total_requests": len(all) - len(idle), "phase2_hosts": hosts(all[len(idle):]),
			"phase2_unintended_hosts": unintended,
			"full_log":                all,
		}
	}
	var wg sync.WaitGroup
	res := map[string]any{}
	var mu sync.Mutex
	for _, c := range []struct {
		k, n string
		f    []string
	}{{"ctrl_no_bg_flags", "CTRL: بلا أعلام التعطيل", nil}, {"cfg_bg_flags", "CFG: أعلام التعطيل الثمانية", bgFlags}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := run1(c.n, c.f)
			mu.Lock()
			res[c.k] = r
			mu.Unlock()
		}()
	}
	wg.Wait()
	save("idle", res)
}

// ======================= 3) H3 / H7 =======================

const clickPage = `<!doctype html><meta charset=utf-8><title>click</title>
<button id=b style="position:absolute;left:40px;top:40px;width:120px;height:40px">انقر</button><div id=out></div>
<script>
window.__last=performance.now(); window.__muts=0;
new MutationObserver(()=>{window.__last=performance.now();window.__muts++}).observe(document.body,{subtree:true,childList:true,attributes:true,characterData:true});
document.getElementById('b').addEventListener('click',()=>{window.__last=performance.now();
  setTimeout(()=>{const d=document.createElement('p');d.textContent='x'+Math.random();document.getElementById('out').appendChild(d)},50)});
window.__waitQuiet=(q,ceil)=>new Promise(res=>{const t0=performance.now();(function tick(){const n=performance.now();
  if(n-window.__last>=q) res({settled:true,muts:window.__muts}); else if(n-t0>=ceil) res({settled:false,muts:window.__muts}); else setTimeout(tick,10)})()});
</script>`

func cmdH3H7() {
	const N = 30
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	mux := http.NewServeMux()
	mux.HandleFunc("/click", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, clickPage) })
	mux.Handle("/", http.FileServer(http.Dir("testdata/pages")))
	go http.Serve(ln, mux)
	ctx, cancel := ctxT(10 * time.Minute)
	defer cancel()
	br, err := Launch(true)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer br.Close()
	s, err := br.NewPage(ctx)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if et, e := br.Navigate(ctx, s, "http://"+ln.Addr().String()+"/click"); et != "" || e != nil {
		fmt.Println("nav", et, e)
		os.Exit(1)
	}
	res := map[string]any{}

	// ---- H3: dispatch click → صمت DOM 200ms (سقف 5s) ----
	var totals, dispatch, unsettled []float64
	var coldFirst float64
	nUnsettled := 0
	for i := 0; i < N+1; i++ {
		t0 := time.Now()
		for _, typ := range []string{"mousePressed", "mouseReleased"} {
			_, err := br.Call(ctx, s, "Input.dispatchMouseEvent", map[string]any{"type": typ, "x": 100, "y": 60, "button": "left", "clickCount": 1})
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
		}
		td := time.Since(t0)
		raw, err := br.Eval(ctx, s, `window.__waitQuiet(200,5000)`)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		tt := time.Since(t0)
		var q struct{ Settled bool }
		json.Unmarshal(raw, &q)
		if !q.Settled {
			nUnsettled++
		}
		if i == 0 {
			coldFirst = ms(tt)
			continue // الأول يُسجَّل منفصلاً (دفء)
		}
		totals = append(totals, ms(tt))
		dispatch = append(dispatch, ms(td))
		unsettled = append(unsettled, ms(tt)-200)
	}
	raw, _ := br.Eval(ctx, s, `document.getElementById('out').children.length`)
	res["h3"] = map[string]any{
		"n": N, "first_click_ms_excluded": coldFirst,
		"click_to_dom_quiet_ms":                  stats(totals),
		"dispatch_only_ms":                       stats(dispatch),
		"click_to_dom_quiet_minus_200ms_window":  stats(unsettled),
		"unsettled_runs":                         nUnsettled,
		"dom_children_after_all_clicks_expected": N + 1, "dom_children_actual": string(raw),
		"method": "Input.dispatchMouseEvent(pressed+released) ثم Promise في الصفحة تنتظر 200ms بلا طفرات (سقف 5s). الصفحة تضيف عقدة بعد 50ms من النقر. المقياس يشمل نافذة الصمت 200ms بالتعريف.",
	}

	// ---- H7: كلفة أخذ عينة PSS لشجرة المتصفح (+ Go) ----
	// نفتح 3 صفحات إضافية لتقريب شجرة عمليات أكبر.
	for i := 0; i < 3; i++ {
		s2, _ := br.NewPage(ctx)
		br.Navigate(ctx, s2, "http://"+ln.Addr().String()+"/rtl-arabic.html")
	}
	time.Sleep(time.Second)
	runtime.LockOSThread()
	var cpuMS, wallMS []float64
	var procs int
	var pss int64
	const M = 100
	for i := 0; i < M; i++ {
		var r0, r1 syscall.Rusage
		syscall.Getrusage(1 /*RUSAGE_THREAD*/, &r0)
		w0 := time.Now()
		m := sampleMem(br.Pid())
		w := time.Since(w0)
		syscall.Getrusage(1, &r1)
		cpu := time.Duration(r1.Utime.Nano()-r0.Utime.Nano()) + time.Duration(r1.Stime.Nano()-r0.Stime.Nano())
		cpuMS = append(cpuMS, ms(cpu))
		wallMS = append(wallMS, ms(w))
		procs, pss = m.BrowserProcs, m.BrowserPSSKB
		time.Sleep(50 * time.Millisecond)
	}
	runtime.UnlockOSThread()
	cs := stats(cpuMS)
	res["h7"] = map[string]any{
		"samples": M, "browser_procs": procs, "last_pss_sum_kb": pss,
		"sample_wall_ms": stats(wallMS), "sample_cpu_ms_thread_rusage": cs,
		"cpu_percent_of_one_core_at_1Hz_p50": cs["p50"] / 10,
		"cpu_percent_of_one_core_at_1Hz_p95": cs["p95"] / 10,
		"cgroup_memory_current":              readFileStr("/sys/fs/cgroup/memory.current"),
		"method":                             "كل عينة = قراءة status وsmaps_rollup لكل عملية في الشجرة (sampleMem). CPU من getrusage(RUSAGE_THREAD) على خيط مقفل. النسبة المئوية = ms/10 عند تردد 1 هرتز (1000ms لكل نواة).",
	}
	save("h3h7", res)
}

func readFileStr(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "unavailable: " + err.Error()
	}
	return strings.TrimSpace(string(b))
}

// ======================= 4) حجب قيم الحقول الحساسة عبر سمات DOM =======================

const redactToken = "[REDACTED]"

type domAttrs map[string]string

func describeAttrs(ctx context.Context, br *Browser, s string, backendID int64) (domAttrs, string, error) {
	r, err := br.Call(ctx, s, "DOM.describeNode", map[string]any{"backendNodeId": backendID})
	if err != nil {
		return nil, "", err
	}
	var d struct {
		Node struct {
			NodeName   string   `json:"nodeName"`
			Attributes []string `json:"attributes"`
		} `json:"node"`
	}
	json.Unmarshal(r, &d)
	a := domAttrs{}
	for i := 0; i+1 < len(d.Node.Attributes); i += 2 {
		a[strings.ToLower(d.Node.Attributes[i])] = d.Node.Attributes[i+1]
	}
	return a, strings.ToLower(d.Node.NodeName), nil
}

func isSensitiveField(tag string, a domAttrs) bool {
	if tag != "input" && tag != "textarea" && tag != "select" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(a["type"]), "password") {
		return true
	}
	ac := strings.ToLower(strings.TrimSpace(a["autocomplete"]))
	for _, t := range strings.Fields(ac) {
		if strings.HasPrefix(t, "cc-") || t == "one-time-code" {
			return true
		}
	}
	return false
}

func cmdRedact() {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(ln, http.FileServer(http.Dir("testdata/pages")))
	ctx, cancel := ctxT(3 * time.Minute)
	defer cancel()
	br, err := Launch(true)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer br.Close()
	s, err := br.NewPage(ctx)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if et, e := br.Navigate(ctx, s, "http://"+ln.Addr().String()+"/sensitive-fields.html"); et != "" || e != nil {
		fmt.Println("nav", et, e)
		os.Exit(1)
	}
	br.Call(ctx, s, "Accessibility.enable", nil)

	fills := map[string]string{
		"pw": "abc", "pw2": strings.Repeat("ك", 17), "pw3": strings.Repeat("p", 40), "pwempty": "",
		"cc": "4111111111111111", "otp": "123456", "user": "ali",
	}
	for id, v := range fills {
		if v == "" {
			continue
		}
		br.Eval(ctx, s, fmt.Sprintf(`document.getElementById(%q).focus()`, id))
		if _, err := br.Call(ctx, s, "Input.insertText", map[string]any{"text": v}); err != nil {
			fmt.Println(err)
		}
	}

	r, err := br.Call(ctx, s, "Accessibility.getFullAXTree", nil)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	var tree struct {
		Nodes []axNode `json:"nodes"`
	}
	json.Unmarshal(r, &tree)

	type row struct {
		ID           string `json:"dom_id"`
		RawAXValue   string `json:"raw_ax_value"`
		RawAXLen     int    `json:"raw_ax_value_runes"`
		Sensitive    bool   `json:"sensitive_by_dom"`
		OutputValue  string `json:"output_value"`
		OutputRunes  int    `json:"output_value_runes"`
		TypeAttr     string `json:"type_attr"`
		Autocomplete string `json:"autocomplete_attr"`
	}
	var rows []row
	for _, n := range tree.Nodes {
		if n.Ignored || n.BackendDOMNodeID == 0 {
			continue
		}
		role := sv(n.Role)
		if role != "textbox" && role != "combobox" && role != "searchbox" && role != "spinbutton" {
			continue
		}
		a, tag, err := describeAttrs(ctx, br, s, n.BackendDOMNodeID)
		if err != nil {
			continue
		}
		raw := sv(n.Value)
		sens := isSensitiveField(tag, a)
		out := raw
		if sens {
			out = redactToken
		}
		rows = append(rows, row{a["id"], raw, len([]rune(raw)), sens, out, len([]rune(out)), a["type"], a["autocomplete"]})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })

	// فحص: كل الحقول الحساسة بنفس القيمة الثابتة، والعادية لم تُمسّ، ولا تسرب للطول عبر أي مخرج.
	sensCount, okSens, okPlain := 0, true, true
	lens := map[int]bool{}
	for _, x := range rows {
		if x.Sensitive {
			sensCount++
			lens[x.OutputRunes] = true
			if x.OutputValue != redactToken {
				okSens = false
			}
		} else if x.OutputValue != x.RawAXValue {
			okPlain = false
		}
	}
	// الـ JSON النهائي لا يجب أن يحوي أي قيمة مدخلة للحقول الحساسة
	outJSON, _ := json.Marshal(func() []string {
		var o []string
		for _, x := range rows {
			o = append(o, x.OutputValue)
		}
		return o
	}())
	leak := false
	for _, secret := range []string{"abc", strings.Repeat("ك", 17), strings.Repeat("p", 40), "4111111111111111", "123456", "•"} {
		if strings.Contains(string(outJSON), secret) {
			leak = true
		}
	}
	save("redact", map[string]any{
		"token": redactToken, "rows": rows,
		"sensitive_fields": sensCount, "all_sensitive_output_equal_token": okSens,
		"distinct_output_lengths_among_sensitive": len(lens),
		"non_sensitive_untouched":                 okPlain,
		"secret_or_mask_in_output_json":           leak,
		"note":                                    "الحقل ذو الاسم pwempty فارغ عمداً: يجب أن يُحجب أيضاً بالوسم نفسه حتى لا يُسرَّب كونه فارغاً.",
	})
}
