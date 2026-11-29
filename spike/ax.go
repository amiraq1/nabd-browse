package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"
)

type axVal struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}

type axProp struct {
	Name  string `json:"name"`
	Value axVal  `json:"value"`
}

type axNode struct {
	NodeID           string   `json:"nodeId"`
	Ignored          bool     `json:"ignored"`
	Role             *axVal   `json:"role"`
	Name             *axVal   `json:"name"`
	Value            *axVal   `json:"value"`
	Properties       []axProp `json:"properties"`
	ParentID         string   `json:"parentId"`
	ChildIDs         []string `json:"childIds"`
	BackendDOMNodeID int64    `json:"backendDOMNodeId"`
	FrameID          string   `json:"frameId"`
}

func sv(v *axVal) string {
	if v == nil || len(v.Value) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(v.Value, &s) == nil {
		return s
	}
	return string(v.Value)
}

// sanitize: تجريد محارف اتجاه النص الخبيثة (design §6.3 البند 3). يُبقي U+200C/U+200D.
func sanitize(s string) (string, bool) {
	changed := false
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C:
			changed = true
			continue
		case unicode.IsControl(r) && r != '\n' && r != '\t':
			b.WriteRune(' ')
			changed = true
		default:
			b.WriteRune(r)
		}
		n++
		if n >= 256 {
			changed = true
			break
		}
	}
	return b.String(), changed
}

type SNode struct {
	Ref           int      `json:"ref"`
	Role          string   `json:"role"`
	Name          string   `json:"name"`
	NameSanitized bool     `json:"name_sanitized,omitempty"`
	Value         string   `json:"value,omitempty"`
	States        []string `json:"states,omitempty"`
	Depth         int      `json:"depth"`
	FrameID       string   `json:"frame_id"`
}

type Snapshot struct {
	SchemaVersion int     `json:"schema_version"`
	SessionID     string  `json:"session_id"`
	TargetID      string  `json:"target_id"`
	SnapshotID    string  `json:"snapshot_id"`
	Generation    int     `json:"generation"`
	FrameID       string  `json:"frame_id"`
	URL           string  `json:"url"`
	Title         string  `json:"title"`
	UntrustedData bool    `json:"untrusted_data"`
	Truncated     bool    `json:"truncated"`
	OmittedCount  int     `json:"omitted_count"`
	StatusCode    *string `json:"status_code"`
	Nodes         []SNode `json:"nodes"`
}

type buildInfo struct {
	rawRLOSeen  bool
	refToDOM    map[int]int64
	rawNameByRf map[int]string
}

var skipRoles = map[string]bool{"InlineTextBox": true, "none": true, "presentation": true, "generic": true, "LineBreak": true, "RootWebArea": true}

func buildSnapshot(nodes []axNode, url, title string) (Snapshot, buildInfo) {
	byID := map[string]*axNode{}
	for i := range nodes {
		byID[nodes[i].NodeID] = &nodes[i]
	}
	bi := buildInfo{refToDOM: map[int]int64{}, rawNameByRf: map[int]string{}}
	snap := Snapshot{SchemaVersion: 1, SessionID: "s_spike", TargetID: "t_spike", SnapshotID: "snap_0001", Generation: 1,
		FrameID: "main", URL: url, Title: title, UntrustedData: true}
	ref := 0
	var walk func(id string, depth int, parentName string)
	walk = func(id string, depth int, parentName string) {
		n := byID[id]
		if n == nil {
			return
		}
		role := sv(n.Role)
		name := sv(n.Name)
		keep := !n.Ignored && !skipRoles[role]
		if role == "StaticText" && (name == "" || name == parentName) {
			keep = false
		}
		nextDepth, nextParent := depth, parentName
		if keep {
			ref++
			sn := SNode{Ref: ref, Role: role, Depth: depth, FrameID: "main"}
			if strings.ContainsRune(name, 0x202E) {
				bi.rawRLOSeen = true
			}
			sn.Name, sn.NameSanitized = sanitize(name)
			bi.rawNameByRf[ref] = name
			protected := false
			for _, p := range n.Properties {
				v := sv(&p.Value)
				switch p.Name {
				case "required", "disabled", "readonly", "multiline", "focusable":
					if v == "true" && p.Name != "focusable" {
						sn.States = append(sn.States, p.Name)
					}
				case "protected":
					if v == "true" {
						protected = true
						sn.States = append(sn.States, "protected")
					}
				case "checked", "expanded", "selected":
					if v != "false" {
						sn.States = append(sn.States, p.Name+"="+v)
					}
				}
			}
			if !protected {
				if val := sv(n.Value); val != "" {
					sn.Value, _ = sanitize(val)
				}
			}
			bi.refToDOM[ref] = n.BackendDOMNodeID
			snap.Nodes = append(snap.Nodes, sn)
			nextDepth, nextParent = depth+1, name
		}
		for _, c := range n.ChildIDs {
			walk(c, nextDepth, nextParent)
		}
	}
	for i := range nodes {
		if nodes[i].ParentID == "" {
			walk(nodes[i].NodeID, 0, "")
		}
	}
	return snap, bi
}

func marshalCapped(s *Snapshot, max int) []byte {
	for {
		b, _ := json.Marshal(s)
		if len(b) <= max || len(s.Nodes) == 0 {
			return b
		}
		s.Truncated = true
		c := "SNAPSHOT_TRUNCATED"
		s.StatusCode = &c
		s.Nodes = s.Nodes[:len(s.Nodes)-1]
		s.OmittedCount++
	}
}

type iter struct {
	ColdStartMS   float64   `json:"cold_start_to_first_cmd_ms"`
	NavMS         float64   `json:"navigate_load_ms"`
	AXCallMS      float64   `json:"ax_cdp_call_ms"`
	BuildMS       float64   `json:"build_and_marshal_ms"`
	AXTotalMS     float64   `json:"ax_total_ms"`
	AXTotalWarmMS float64   `json:"ax_total_warm_ms"`
	SnapBytes     int       `json:"snapshot_bytes"`
	AXNodesRaw    int       `json:"ax_nodes_raw"`
	SnapNodes     int       `json:"snapshot_nodes"`
	Mem           MemSample `json:"mem"`
	SnapHash      string    `json:"snapshot_nodes_sha256"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }

func stats(xs []float64) map[string]float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	var sum float64
	for _, x := range s {
		sum += x
	}
	return map[string]float64{"n": float64(len(s)), "min": s[0], "p50": percentile(s, 0.50), "p95": percentile(s, 0.95), "max": s[len(s)-1]}
}

func cmdAX() {
	const N = 20
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(ln, http.FileServer(http.Dir("testdata/pages")))
	pageURL := "http://" + ln.Addr().String() + "/rtl-arabic.html"
	ctx, cancel := ctxT(25 * time.Minute)
	defer cancel()

	var its []iter
	var firstSnap []byte
	validation := map[string]any{}
	var errs []string

	for i := 0; i < N; i++ {
		var it iter
		t0 := time.Now()
		br, err := Launch(true)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		cctx, cc := context.WithTimeout(ctx, 90*time.Second)
		if _, err := br.Call(cctx, "", "Browser.getVersion", nil); err != nil {
			errs = append(errs, fmt.Sprintf("iter %d getVersion: %v", i, err))
			cc()
			br.Close()
			continue
		}
		it.ColdStartMS = ms(time.Since(t0))
		s, err := br.NewPage(cctx)
		if err == nil {
			_, err = br.Call(cctx, s, "Accessibility.enable", nil)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("iter %d page: %v", i, err))
			cc()
			br.Close()
			continue
		}
		t1 := time.Now()
		et, err := br.Navigate(cctx, s, pageURL)
		if err != nil || et != "" {
			errs = append(errs, fmt.Sprintf("iter %d nav: %v %s", i, err, et))
		}
		it.NavMS = ms(time.Since(t1))

		capture := func() (Snapshot, buildInfo, []byte, float64, float64, int) {
			ta := time.Now()
			raw, err := br.Call(cctx, s, "Accessibility.getFullAXTree", nil)
			callMS := ms(time.Since(ta))
			var r struct {
				Nodes []axNode `json:"nodes"`
			}
			json.Unmarshal(raw, &r)
			tb := time.Now()
			snap, bi := buildSnapshot(r.Nodes, pageURL, "")
			if err != nil {
				errs = append(errs, err.Error())
			}
			tv, _ := br.Eval(cctx, s, "document.title")
			_ = tv
			var title string
			json.Unmarshal(tv, &title)
			snap.Title, _ = sanitize(title)
			b := marshalCapped(&snap, 51200)
			return snap, bi, b, callMS, ms(time.Since(tb)), len(r.Nodes)
		}
		ta := time.Now()
		snap, bi, b, callMS, buildMS, rawN := capture()
		it.AXTotalMS = ms(time.Since(ta))
		it.AXCallMS, it.BuildMS, it.SnapBytes, it.AXNodesRaw, it.SnapNodes = callMS, buildMS, len(b), rawN, len(snap.Nodes)
		nb, _ := json.Marshal(snap.Nodes)
		h := sha256.Sum256(nb)
		it.SnapHash = hex.EncodeToString(h[:8])
		it.Mem = sampleMem(br.Pid())
		tw := time.Now()
		capture()
		it.AXTotalWarmMS = ms(time.Since(tw))

		if i == 0 {
			firstSnap = b
			validation = validate(cctx, br, s, snap, bi, b)
		}
		its = append(its, it)
		cc()
		br.Close()
		fmt.Fprintf(os.Stderr, "iter %d/%d cold=%.0fms ax=%.1fms bytes=%d\n", i+1, N, it.ColdStartMS, it.AXTotalMS, it.SnapBytes)
	}

	col := func(f func(iter) float64) []float64 {
		var o []float64
		for _, it := range its {
			o = append(o, f(it))
		}
		return o
	}
	out := map[string]any{"iterations_ok": len(its), "errors": errs, "page": pageURL}
	if len(its) > 0 {
		out["cold_start_ms"] = stats(col(func(i iter) float64 { return i.ColdStartMS }))
		out["navigate_load_ms"] = stats(col(func(i iter) float64 { return i.NavMS }))
		out["ax_cdp_call_ms"] = stats(col(func(i iter) float64 { return i.AXCallMS }))
		out["build_marshal_ms"] = stats(col(func(i iter) float64 { return i.BuildMS }))
		out["ax_total_first_capture_ms"] = stats(col(func(i iter) float64 { return i.AXTotalMS }))
		out["ax_total_warm_capture_ms"] = stats(col(func(i iter) float64 { return i.AXTotalWarmMS }))
		out["snapshot_bytes"] = stats(col(func(i iter) float64 { return float64(i.SnapBytes) }))
		out["go_rss_kb"] = stats(col(func(i iter) float64 { return float64(i.Mem.GoRSSKB) }))
		out["go_pss_kb"] = stats(col(func(i iter) float64 { return float64(i.Mem.GoPSSKB) }))
		out["browser_rss_sum_kb"] = stats(col(func(i iter) float64 { return float64(i.Mem.BrowserRSSKB) }))
		out["browser_pss_sum_kb"] = stats(col(func(i iter) float64 { return float64(i.Mem.BrowserPSSKB) }))
		out["browser_procs"] = stats(col(func(i iter) float64 { return float64(i.Mem.BrowserProcs) }))
		hashes := map[string]int{}
		for _, it := range its {
			hashes[it.SnapHash]++
		}
		out["determinism_distinct_snapshot_hashes"] = len(hashes)
	}
	out["validation"] = validation
	out["raw_iterations"] = its
	os.MkdirAll(artifactDir, 0o755)
	os.WriteFile(artifactDir+"/snapshot-sample.json", firstSnap, 0o644)
	save("ax", out)
}

func validate(ctx context.Context, br *Browser, s string, snap Snapshot, bi buildInfo, b []byte) map[string]any {
	v := map[string]any{}
	find := func(name string) *SNode {
		for i := range snap.Nodes {
			if snap.Nodes[i].Name == name {
				return &snap.Nodes[i]
			}
		}
		return nil
	}
	// 1) وجود الأسماء العربية حرفياً
	exp := []string{"نموذج التسجيل", "الاسم الكامل", "البريد الإلكتروني", "كلمة المرور", "إرسال", "تأكيدtxt.exe",
		"قائمة الطلبات", "الطلب الأول", "الطلب الثاني — مختلط English 123", "الطلب الثالث",
		"جدول الأسعار", "أسعار المنتجات", "المنتج", "السعر", "قلم", "١٠ ريال", "دفتر", "25 ريال"}
	found := map[string]string{}
	var missing []string
	for _, e := range exp {
		if n := find(e); n != nil {
			found[e] = n.Role
		} else {
			missing = append(missing, e)
		}
	}
	v["expected_names_found_with_role"] = found
	v["expected_names_missing"] = missing
	// 2) الترتيب الدلالي = ترتيب DOM
	last, inOrder := -1, true
	var order []string
	for _, e := range exp {
		idx := -1
		for i, n := range snap.Nodes {
			if n.Name == e {
				idx = i
				break
			}
		}
		order = append(order, fmt.Sprintf("%s@%d", e, idx))
		if idx <= last {
			inOrder = false
		}
		last = idx
	}
	v["semantic_order_matches_dom_order"] = inOrder
	v["order_trace"] = order
	// 3) ZWNJ محفوظ
	zw := false
	for _, n := range snap.Nodes {
		if strings.Contains(n.Name, "می\u200cخواهم") {
			zw = true
		}
	}
	v["zwnj_preserved_in_name"] = zw
	// 4) U+202E
	rlo := map[string]any{"raw_ax_name_contained_U+202E": bi.rawRLOSeen}
	for ref, raw := range bi.rawNameByRf {
		if strings.Contains(raw, "تأكيد") {
			rlo["raw_name_codepoints_tail"] = fmt.Sprintf("%+q", raw)
			rlo["ref"] = ref
		}
	}
	rlo["output_json_contains_U+202E"] = strings.ContainsRune(string(b), 0x202E)
	if n := find("تأكيدtxt.exe"); n != nil {
		rlo["sanitized_name"] = n.Name
		rlo["name_sanitized_flag"] = n.NameSanitized
	}
	v["rlo"] = rlo
	// 5) كلمة المرور: لا قيمة
	for _, n := range snap.Nodes {
		if n.Name == "كلمة المرور" {
			v["password_node"] = n
		}
	}
	// 6) fill عربي حتمي ثم قراءة القيمة من DOM
	fill := map[string]any{}
	var target int64
	for _, n := range snap.Nodes {
		if n.Name == "الاسم الكامل" && n.Role == "textbox" {
			target = bi.refToDOM[n.Ref]
		}
	}
	text := "مرحباً بالعالم می\u200cخواهم 123"
	if target == 0 {
		fill["error"] = "textbox not found"
	} else if _, err := br.Call(ctx, s, "DOM.focus", map[string]any{"backendNodeId": target}); err != nil {
		fill["error"] = err.Error()
	} else if _, err := br.Call(ctx, s, "Input.insertText", map[string]any{"text": text}); err != nil {
		fill["error"] = err.Error()
	} else {
		r, _ := br.Call(ctx, s, "DOM.resolveNode", map[string]any{"backendNodeId": target})
		var rn struct {
			Object struct {
				ObjectID string `json:"objectId"`
			} `json:"object"`
		}
		json.Unmarshal(r, &rn)
		rr, err := br.Call(ctx, s, "Runtime.callFunctionOn", map[string]any{"objectId": rn.Object.ObjectID, "functionDeclaration": "function(){return this.value}", "returnByValue": true})
		var got struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		json.Unmarshal(rr, &got)
		fill["dom_value_equals_input"] = got.Result.Value == text
		fill["dom_value"] = fmt.Sprintf("%+q", got.Result.Value)
		fill["err"] = fmt.Sprint(err)
		// اللقطة بعد التعبئة تعكس القيمة
		raw, _ := br.Call(ctx, s, "Accessibility.getFullAXTree", nil)
		var ax struct {
			Nodes []axNode `json:"nodes"`
		}
		json.Unmarshal(raw, &ax)
		snap2, _ := buildSnapshot(ax.Nodes, "", "")
		for _, n := range snap2.Nodes {
			if n.Name == "الاسم الكامل" && n.Role == "textbox" {
				fill["ax_value_after_fill_equals_input"] = n.Value == text
			}
		}
	}
	v["fill_arabic"] = fill
	// 7) حقل كلمة المرور: هل تُسرّب شجرة AX القيمة؟ وهل توجد خاصية protected؟
	pw := map[string]any{}
	var pwID int64
	for _, n := range snap.Nodes {
		if n.Name == "كلمة المرور" && n.Role == "textbox" {
			pwID = bi.refToDOM[n.Ref]
		}
	}
	if pwID != 0 {
		br.Call(ctx, s, "DOM.focus", map[string]any{"backendNodeId": pwID})
		br.Call(ctx, s, "Input.insertText", map[string]any{"text": "S3cret-OTP-123456"})
		raw, _ := br.Call(ctx, s, "Accessibility.getFullAXTree", nil)
		var ax struct {
			Nodes []axNode `json:"nodes"`
		}
		json.Unmarshal(raw, &ax)
		for _, n := range ax.Nodes {
			if n.BackendDOMNodeID == pwID {
				var props []string
				for _, p := range n.Properties {
					props = append(props, p.Name+"="+sv(&p.Value))
				}
				pw["ax_properties"] = props
				pw["ax_raw_value_after_fill"] = sv(n.Value)
			}
		}
		snap3, _ := buildSnapshot(ax.Nodes, "", "")
		for _, n := range snap3.Nodes {
			if n.Name == "كلمة المرور" && n.Role == "textbox" {
				pw["snapshot_node_value_after_fill"] = n.Value
				pw["snapshot_node_states"] = n.States
			}
		}
	}
	v["password_field_ax_exposure"] = pw
	v["snapshot_bytes_first_iter"] = len(b)
	v["snapshot_truncated"] = snap.Truncated
	return v
}
