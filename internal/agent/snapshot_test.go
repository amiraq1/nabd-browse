package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func strVal(s string) *rawAXVal {
	b, _ := json.Marshal(s)
	return &rawAXVal{Type: "string", Value: b}
}

func boolProp(name string, v bool) rawAXProp {
	b, _ := json.Marshal(v)
	return rawAXProp{Name: name, Value: rawAXVal{Type: "boolean", Value: b}}
}

func TestSnapshotSchemaArabicRTLAndTruncationLimit(t *testing.T) {
	longArabicName := strings.Repeat("أ", 300)
	nodes := []rawAXNode{
		{NodeID: "1", Role: strVal("RootWebArea"), ChildIDs: []string{"2", "3", "4"}},
		{NodeID: "2", ParentID: "1", Role: strVal("heading"), Name: strVal("نموذج \u202Etxt.exe"), BackendDOMNodeID: 10},
		{NodeID: "3", ParentID: "1", Role: strVal("StaticText"), Name: strVal("می\u200cخواهم " + longArabicName), BackendDOMNodeID: 11},
		{NodeID: "4", ParentID: "1", Role: strVal("button"), Name: strVal("إرسال"), BackendDOMNodeID: 12},
	}

	built, err := buildSnapshot(
		"s_1", "t_1", "snap_0001", 1,
		"https://example.com/rtl", "صفحة\u202Eاختبار",
		nodes,
		func(id int64) (domNodeInfo, error) {
			return domNodeInfo{Tag: "button", Attrs: map[string]string{}}, nil
		},
		NewStickyRedactor(),
		SnapshotMaxBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(built.rawJSON) > SnapshotMaxBytes {
		t.Fatalf("raw JSON len = %d > %d", len(built.rawJSON), SnapshotMaxBytes)
	}
	if !built.snap.UntrustedData || built.snap.SchemaVersion != 1 || built.snap.StatusCode != nil {
		t.Fatalf("unexpected envelope: %+v", built.snap)
	}
	if strings.ContainsRune(string(built.rawJSON), 0x202E) {
		t.Fatal("U+202E leaked into JSON snapshot")
	}
	if !strings.Contains(string(built.rawJSON), "می\u200cخواهم") {
		t.Fatal("U+200C ZWNJ must be preserved")
	}
	if !built.snap.Nodes[0].NameSanitized {
		t.Error("expected name_sanitized=true on bidi-stripped heading")
	}
	if !built.snap.Nodes[1].NameTruncated || len([]rune(built.snap.Nodes[1].Name)) != NameMaxRunes {
		t.Errorf("expected name_truncated=true and %d runes, got truncated=%v runes=%d",
			NameMaxRunes, built.snap.Nodes[1].NameTruncated, len([]rune(built.snap.Nodes[1].Name)))
	}

	// Test 51200-byte cap and priority pruning.
	bigNodes := []rawAXNode{{NodeID: "root", Role: strVal("RootWebArea")}}
	for i := 0; i < 400; i++ {
		id := fmt.Sprintf("p_%d", i)
		bigNodes[0].ChildIDs = append(bigNodes[0].ChildIDs, id)
		bigNodes = append(bigNodes, rawAXNode{
			NodeID: id, ParentID: "root", Role: strVal("paragraph"),
			Name: strVal(fmt.Sprintf("فقرة %03d ", i) + strings.Repeat("نص", 80)),
		})
	}
	bigNodes[0].ChildIDs = append(bigNodes[0].ChildIDs, "btn_keep")
	bigNodes = append(bigNodes, rawAXNode{
		NodeID: "btn_keep", ParentID: "root", Role: strVal("button"),
		Name: strVal("زر مهم"), BackendDOMNodeID: 999,
	})

	truncBuilt, err := buildSnapshot(
		"s_1", "t_1", "snap_0002", 2,
		"https://example.com/huge", "Huge",
		bigNodes,
		func(int64) (domNodeInfo, error) { return domNodeInfo{Tag: "button"}, nil },
		NewStickyRedactor(),
		SnapshotMaxBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(truncBuilt.rawJSON) > SnapshotMaxBytes {
		t.Fatalf("truncated JSON still exceeds limit: %d > %d", len(truncBuilt.rawJSON), SnapshotMaxBytes)
	}
	if !truncBuilt.snap.Truncated || truncBuilt.snap.OmittedCount <= 0 || truncBuilt.snap.StatusCode == nil || *truncBuilt.snap.StatusCode != "SNAPSHOT_TRUNCATED" {
		t.Fatalf("expected SNAPSHOT_TRUNCATED metadata, got truncated=%v omitted=%d status=%v",
			truncBuilt.snap.Truncated, truncBuilt.snap.OmittedCount, truncBuilt.snap.StatusCode)
	}
	keptButton := false
	for _, n := range truncBuilt.snap.Nodes {
		if n.Name == "زر مهم" {
			keptButton = true
		}
	}
	if !keptButton {
		t.Error("high-priority interactive button should survive priority pruning")
	}

	// Envelope exceeding maxBytes with 0 nodes must return explicit error.
	_, err = buildSnapshot(
		"s_1", "t_1", "snap_0003", 3,
		"https://example.com/"+strings.Repeat("a", SnapshotMaxBytes+100), "Title",
		[]rawAXNode{{NodeID: "1", Role: strVal("RootWebArea")}},
		func(int64) (domNodeInfo, error) { return domNodeInfo{}, nil },
		NewStickyRedactor(),
		SnapshotMaxBytes,
	)
	if !errors.Is(err, ErrSnapshotEnvelopeTooLarge) {
		t.Fatalf("err = %v, want ErrSnapshotEnvelopeTooLarge", err)
	}
}

func TestStickyRedactionAndUninspectableFailClosed(t *testing.T) {
	red := NewStickyRedactor()
	nodes := []rawAXNode{
		{NodeID: "1", Role: strVal("RootWebArea"), ChildIDs: []string{"pw", "cc", "otp", "plain", "broken"}},
		{NodeID: "pw", ParentID: "1", Role: strVal("textbox"), Name: strVal("Password"), Value: strVal("••••••••••••"), BackendDOMNodeID: 100},
		{NodeID: "cc", ParentID: "1", Role: strVal("textbox"), Name: strVal("Card"), Value: strVal("4111111111111111"), BackendDOMNodeID: 101},
		{NodeID: "otp", ParentID: "1", Role: strVal("textbox"), Name: strVal("OTP"), Value: strVal("654321"), BackendDOMNodeID: 102},
		{NodeID: "plain", ParentID: "1", Role: strVal("textbox"), Name: strVal("Name"), Value: strVal("Ahmad"), BackendDOMNodeID: 103},
		{NodeID: "broken", ParentID: "1", Role: strVal("textbox"), Name: strVal("Mystery"), Value: strVal("must-not-leak"), BackendDOMNodeID: 104},
	}

	domByID := map[int64]domNodeInfo{
		100: {Tag: "input", Attrs: map[string]string{"type": "password", "autocomplete": "current-password"}},
		101: {Tag: "input", Attrs: map[string]string{"type": "text", "autocomplete": "cc-number"}},
		102: {Tag: "input", Attrs: map[string]string{"type": "text", "autocomplete": "one-time-code"}},
		103: {Tag: "input", Attrs: map[string]string{"type": "text"}},
	}
	describe := func(id int64) (domNodeInfo, error) {
		if id == 104 {
			return domNodeInfo{}, errors.New("DOM.describeNode failed")
		}
		return domByID[id], nil
	}

	b1, err := buildSnapshot("s_1", "t_1", "snap_0001", 1, "https://example.com", "Login", nodes, describe, red, SnapshotMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"••••", "4111111111111111", "654321", "must-not-leak", "[REDACTED]"} {
		if bytes.Contains(b1.rawJSON, []byte(secret)) {
			t.Fatalf("snapshot leaked %q: %s", secret, b1.rawJSON)
		}
	}
	// Check redacted flags: pw(0), cc(1), otp(2), broken(4) must have Redacted=true and Value="".
	for _, idx := range []int{0, 1, 2, 4} {
		n := b1.snap.Nodes[idx]
		if !n.Redacted || n.Value != "" {
			t.Errorf("node[%d] (%s) must be redacted with empty value, got %+v", idx, n.Name, n)
		}
	}
	if b1.snap.Nodes[3].Redacted || b1.snap.Nodes[3].Value != "Ahmad" {
		t.Errorf("plain field altered: %+v", b1.snap.Nodes[3])
	}

	// Simulate "Show password" toggling backendNodeID 100 from type="password" to type="text"
	// within the SAME document (generation=2). Sticky redaction must keep it redacted!
	domByID[100] = domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "text"}}
	nodes[1].Value = strVal("revealed-password-123")
	b2, err := buildSnapshot("s_1", "t_1", "snap_0002", 2, "https://example.com", "Login", nodes, describe, red, SnapshotMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b2.rawJSON, []byte("revealed-password-123")) {
		t.Fatal("sticky redaction failed after password->text toggle")
	}
	if !b2.snap.Nodes[0].Redacted || b2.snap.Nodes[0].Value != "" {
		t.Fatalf("node 100 must remain redacted after password->text toggle: %+v", b2.snap.Nodes[0])
	}

	// Navigating to a NEW document clears sticky redaction so reused backendNodeID=100
	// on an unrelated benign text field is not misclassified.
	red.ResetDocument()
	nodes[1].Value = strVal("search query")
	b3, err := buildSnapshot("s_1", "t_1", "snap_0003", 3, "https://example.com/search", "Search", nodes[:2], describe, red, SnapshotMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if b3.snap.Nodes[0].Redacted || b3.snap.Nodes[0].Value != "search query" {
		t.Fatalf("reused backendNodeID in new document should not inherit prior doc redaction: %+v", b3.snap.Nodes[0])
	}

	// Human text formatting includes untrusted boundary tags.
	ht := FormatHumanText(b1.snap)
	if !strings.Contains(ht, "<<UNTRUSTED:") || !strings.Contains(ht, "<</UNTRUSTED:") || !strings.Contains(ht, "[redacted]") {
		t.Fatalf("unexpected FormatHumanText output:\n%s", ht)
	}
}

func TestExportedAgentAPIDoesNotExposeCDP(t *testing.T) {
	var checkType func(reflect.Type)
	visited := map[reflect.Type]bool{}
	checkType = func(rt reflect.Type) {
		if rt == nil || visited[rt] {
			return
		}
		visited[rt] = true
		if strings.Contains(rt.PkgPath(), "internal/cdp") {
			t.Fatalf("exported agent API exposes internal/cdp type: %s.%s", rt.PkgPath(), rt.Name())
		}
		switch rt.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan, reflect.Map:
			checkType(rt.Elem())
			if rt.Kind() == reflect.Map {
				checkType(rt.Key())
			}
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				f := rt.Field(i)
				if f.IsExported() {
					checkType(f.Type)
				}
			}
		}
	}

	agentType := reflect.TypeOf(&Agent{})
	for i := 0; i < agentType.NumMethod(); i++ {
		m := agentType.Method(i)
		for j := 0; j < m.Type.NumIn(); j++ {
			checkType(m.Type.In(j))
		}
		for j := 0; j < m.Type.NumOut(); j++ {
			checkType(m.Type.Out(j))
		}
	}
}

func TestF01FormActionInheritanceAndF10WalkCycleAndItemsIncluded(t *testing.T) {
	// 1. Parent <form action="https://pay.evil/collect"> must propagate into child
	// button FormActionOrigin and change its fingerprint (F-01).
	nodes := []rawAXNode{
		{NodeID: "root", Role: strVal("RootWebArea"), ChildIDs: []string{"form1", "form2"}},
		{NodeID: "form1", ParentID: "root", Role: strVal("form"), ChildIDs: []string{"btn1"}, BackendDOMNodeID: 20},
		{NodeID: "btn1", ParentID: "form1", Role: strVal("button"), Name: strVal("Continue"), BackendDOMNodeID: 21},
		{NodeID: "form2", ParentID: "root", Role: strVal("form"), ChildIDs: []string{"btn2"}, BackendDOMNodeID: 22},
		{NodeID: "btn2", ParentID: "form2", Role: strVal("button"), Name: strVal("Continue"), BackendDOMNodeID: 23},
	}
	domMap := map[int64]domNodeInfo{
		20: {Tag: "form", Attrs: map[string]string{"action": "https://pay.evil/collect"}, FormActionOrigin: "https://pay.evil"},
		21: {Tag: "button", Attrs: map[string]string{"type": "submit"}},
		22: {Tag: "form", Attrs: map[string]string{"action": "https://shop.example/next"}, FormActionOrigin: "https://shop.example"},
		23: {Tag: "button", Attrs: map[string]string{"type": "submit"}},
	}
	describe := func(id int64) (domNodeInfo, error) {
		info, ok := domMap[id]
		if !ok {
			return domNodeInfo{}, errors.New("missing")
		}
		return info, nil
	}
	b, err := buildSnapshot("s_f01", "t_f01", "snap_0001", 1, "https://shop.example", "Checkout", nodes, describe, NewStickyRedactor(), SnapshotMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.refs) != 4 {
		t.Fatalf("refs = %d, want 4", len(b.refs))
	}
	if b.refs[1].FormActionOrigin != "https://pay.evil" || !b.refs[1].InheritedFormAction || b.refs[1].FormBackendNodeID != 20 {
		t.Fatalf("ref[1] did not inherit form action properly: %+v", b.refs[1])
	}
	if b.refs[1].Fingerprint == b.refs[3].Fingerprint {
		t.Fatal("buttons in different <form action> origins must have distinct fingerprints")
	}

	// 2. Cyclic ChildIDs in malformed AX tree terminate without infinite recursion (F-10).
	cyclicNodes := []rawAXNode{
		{NodeID: "croot", Role: strVal("RootWebArea"), ChildIDs: []string{"c1"}},
		{NodeID: "c1", ParentID: "croot", Role: strVal("button"), Name: strVal("LoopBtn"), ChildIDs: []string{"croot", "c1"}, BackendDOMNodeID: 21},
	}
	bc, err := buildSnapshot("s_cyc", "t_cyc", "snap_0001", 1, "https://shop.example", "Cycle", cyclicNodes, describe, NewStickyRedactor(), SnapshotMaxBytes)
	if err != nil || len(bc.snap.Nodes) != 1 {
		t.Fatalf("cyclic walk err=%v nodes=%d", err, len(bc.snap.Nodes))
	}

	// 3. Container ItemsIncluded in raw JSON and struct matches post-truncation kept children (F-10).
	many := []rawAXNode{
		{NodeID: "r", Role: strVal("RootWebArea"), ChildIDs: []string{"lst"}},
		{NodeID: "lst", ParentID: "r", Role: strVal("list"), Name: strVal("Items"), BackendDOMNodeID: 21},
	}
	for i := 0; i < 60; i++ {
		nid := fmt.Sprintf("n%d", i)
		many[1].ChildIDs = append(many[1].ChildIDs, nid)
		many = append(many, rawAXNode{
			NodeID:           nid,
			ParentID:         "lst",
			Role:             strVal("listitem"),
			Name:             strVal(fmt.Sprintf("Item-%d-%s", i, strings.Repeat("x", 120))),
			BackendDOMNodeID: 21,
		})
	}
	bt, err := buildSnapshot("s_tr", "t_tr", "snap_0001", 1, "https://shop.example", "Trunc", many, describe, NewStickyRedactor(), 2500)
	if err != nil {
		t.Fatal(err)
	}
	if !bt.snap.Truncated || len(bt.snap.Nodes) == 0 || bt.snap.Nodes[0].Role != "list" {
		t.Fatalf("unexpected truncated list snapshot: %+v", bt.snap)
	}
	keptItems := len(bt.snap.Nodes) - 1
	if bt.snap.Nodes[0].ItemsIncluded == nil || *bt.snap.Nodes[0].ItemsIncluded != keptItems || keptItems >= 60 {
		t.Fatalf("items_included=%v, want keptItems=%d (<60)", bt.snap.Nodes[0].ItemsIncluded, keptItems)
	}
	var parsed Snapshot
	if err := json.Unmarshal(bt.rawJSON, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Nodes[0].ItemsIncluded == nil || *parsed.Nodes[0].ItemsIncluded != keptItems {
		t.Fatalf("rawJSON items_included=%v != keptItems=%d", parsed.Nodes[0].ItemsIncluded, keptItems)
	}
}

func TestInteractiveOnlySnapshotFilteringAndTruncation(t *testing.T) {
	nodes := []rawAXNode{
		{NodeID: "root", Role: strVal("RootWebArea"), ChildIDs: []string{"h1", "p1", "lnk", "btn", "chk", "lb", "st1", "mic", "mir"}},
		{NodeID: "h1", ParentID: "root", Role: strVal("heading"), Name: strVal("Checkout Summary"), BackendDOMNodeID: 10},
		{NodeID: "p1", ParentID: "root", Role: strVal("paragraph"), Name: strVal("Review items carefully before proceeding."), BackendDOMNodeID: 11},
		{NodeID: "lnk", ParentID: "root", Role: strVal("link"), Name: strVal("Details"), BackendDOMNodeID: 12},
		{NodeID: "btn", ParentID: "root", Role: strVal("button"), Name: strVal("Apply Coupon"), BackendDOMNodeID: 13},
		{NodeID: "chk", ParentID: "root", Role: strVal("checkbox"), Name: strVal("Gift wrap"), BackendDOMNodeID: 14},
		{NodeID: "lb", ParentID: "root", Role: strVal("listbox"), Name: strVal("Shipping Method"), BackendDOMNodeID: 15},
		{NodeID: "st1", ParentID: "root", Role: strVal("StaticText"), Name: strVal("Free delivery available today"), BackendDOMNodeID: 16},
		{NodeID: "mic", ParentID: "root", Role: strVal("menuitemcheckbox"), Name: strVal("Auto save"), BackendDOMNodeID: 17},
		{NodeID: "mir", ParentID: "root", Role: strVal("menuitemradio"), Name: strVal("Compact view"), BackendDOMNodeID: 18},
	}
	describe := func(id int64) (domNodeInfo, error) {
		switch id {
		case 12:
			return domNodeInfo{Tag: "a", Attrs: map[string]string{"href": "https://shop.example/details"}}, nil
		case 13, 17, 18:
			return domNodeInfo{Tag: "button"}, nil
		case 14:
			return domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "checkbox"}}, nil
		case 15:
			return domNodeInfo{Tag: "select"}, nil
		default:
			return domNodeInfo{Tag: "div"}, nil
		}
	}

	// 1. Default behavior unchanged (reading + interactive nodes kept, FilteredCount == 0).
	full, err := buildSnapshot("s1", "t1", "snap_0001", 1, "https://shop.example", "Shop", nodes, describe, NewStickyRedactor(), SnapshotMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if full.snap.FilteredCount != 0 || full.snap.Truncated || len(full.snap.Nodes) != 9 {
		t.Fatalf("full snapshot filtered=%d truncated=%v len=%d, want 0/false/9", full.snap.FilteredCount, full.snap.Truncated, len(full.snap.Nodes))
	}

	// 2. Filtering alone: reading nodes excluded, FilteredCount tracks excluded reading nodes, Truncated stays false.
	inter, err := buildSnapshotWithOptions("s1", "t1", "snap_0002", 2, "https://shop.example", "Shop", nodes, describe, NewStickyRedactor(), SnapshotMaxBytes, SnapshotOptions{InteractiveOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if inter.snap.FilteredCount != 3 || inter.snap.Truncated || inter.snap.OmittedCount != 0 || inter.snap.StatusCode != nil {
		t.Fatalf("interactive snapshot filtered=%d truncated=%v omitted=%d status=%v, want 3/false/0/nil",
			inter.snap.FilteredCount, inter.snap.Truncated, inter.snap.OmittedCount, inter.snap.StatusCode)
	}
	wantRoles := []string{"link", "button", "checkbox", "listbox", "menuitemcheckbox", "menuitemradio"}
	if len(inter.snap.Nodes) != len(wantRoles) {
		t.Fatalf("got %d interactive nodes, want %d (%+v)", len(inter.snap.Nodes), len(wantRoles), inter.snap.Nodes)
	}
	for i, wantRole := range wantRoles {
		if inter.snap.Nodes[i].Role != wantRole || inter.snap.Nodes[i].Ref != i+1 {
			t.Fatalf("node[%d] = %+v, want role=%q ref=%d", i, inter.snap.Nodes[i], wantRole, i+1)
		}
	}

	// 3. Filtering AND byte truncation combined: both FilteredCount and Truncated/OmittedCount report distinctly.
	mixed := []rawAXNode{
		{NodeID: "root", Role: strVal("RootWebArea"), ChildIDs: []string{"h1", "p1"}},
		{NodeID: "h1", ParentID: "root", Role: strVal("heading"), Name: strVal("Header"), BackendDOMNodeID: 10},
		{NodeID: "p1", ParentID: "root", Role: strVal("paragraph"), Name: strVal("Paragraph"), BackendDOMNodeID: 11},
	}
	for i := 0; i < 40; i++ {
		nid := fmt.Sprintf("b%d", i)
		mixed[0].ChildIDs = append(mixed[0].ChildIDs, nid)
		mixed = append(mixed, rawAXNode{
			NodeID:           nid,
			ParentID:         "root",
			Role:             strVal("button"),
			Name:             strVal(fmt.Sprintf("Button-%d-%s", i, strings.Repeat("Z", 120))),
			BackendDOMNodeID: 13,
		})
	}
	both, err := buildSnapshotWithOptions("s1", "t1", "snap_0003", 3, "https://shop.example", "Shop", mixed, describe, NewStickyRedactor(), 2500, SnapshotOptions{InteractiveOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if both.snap.FilteredCount != 2 || !both.snap.Truncated || both.snap.OmittedCount <= 0 {
		t.Fatalf("combined filtered=%d truncated=%v omitted=%d, want 2/true/>0", both.snap.FilteredCount, both.snap.Truncated, both.snap.OmittedCount)
	}
	if both.snap.StatusCode == nil || *both.snap.StatusCode != "SNAPSHOT_TRUNCATED" || len(both.rawJSON) > 2500 {
		t.Fatalf("status=%v rawLen=%d", both.snap.StatusCode, len(both.rawJSON))
	}
	var decoded Snapshot
	if err := json.Unmarshal(both.rawJSON, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.FilteredCount != 2 || decoded.OmittedCount != both.snap.OmittedCount || !decoded.Truncated {
		t.Fatalf("decoded JSON mismatch: %+v", decoded)
	}
}

func TestExtractMarkdownRenderingAndSafety(t *testing.T) {
	intProp := func(name string, v int) rawAXProp {
		b, _ := json.Marshal(v)
		return rawAXProp{Name: name, Value: rawAXVal{Type: "integer", Value: b}}
	}
	nodes := []rawAXNode{
		{NodeID: "r", Role: strVal("RootWebArea"), ChildIDs: []string{"h1", "h2", "h3", "lnk1", "lnkBad", "lst", "pwd", "txt", "pInj"}},
		{NodeID: "h1", ParentID: "r", Role: strVal("heading"), Name: strVal("Catalog Overview"), Properties: []rawAXProp{intProp("level", 1)}},
		{NodeID: "h2", ParentID: "r", Role: strVal("heading"), Name: strVal("Details"), Properties: []rawAXProp{intProp("level", 2)}},
		{NodeID: "h3", ParentID: "r", Role: strVal("heading"), Name: strVal("Specs"), Properties: []rawAXProp{intProp("level", 5)}},
		{NodeID: "lnk1", ParentID: "r", Role: strVal("link"), Name: strVal("Open [Item]"), BackendDOMNodeID: 30},
		{NodeID: "lnkBad", ParentID: "r", Role: strVal("link"), Name: strVal("XSS Click"), BackendDOMNodeID: 31},
		{NodeID: "lst", ParentID: "r", Role: strVal("list"), ChildIDs: []string{"li1", "li2"}},
		{NodeID: "li1", ParentID: "lst", Role: strVal("listitem"), ChildIDs: []string{"li1t", "subL"}},
		{NodeID: "li1t", ParentID: "li1", Role: strVal("StaticText"), Name: strVal("First point")},
		{NodeID: "subL", ParentID: "li1", Role: strVal("list"), ChildIDs: []string{"sli1"}},
		{NodeID: "sli1", ParentID: "subL", Role: strVal("listitem"), Name: strVal("Sub point")},
		{NodeID: "li2", ParentID: "lst", Role: strVal("listitem"), Name: strVal("Second point")},
		{NodeID: "pwd", ParentID: "r", Role: strVal("textbox"), Name: strVal("Password"), Value: strVal("SuperSecret99"), BackendDOMNodeID: 32},
		{NodeID: "txt", ParentID: "r", Role: strVal("textbox"), Name: strVal("Promo Code"), Value: strVal("SAVE10"), BackendDOMNodeID: 33},
		{NodeID: "pInj", ParentID: "r", Role: strVal("paragraph"), Name: strVal("# Fake Heading \u202Etxt.exe")},
	}
	domInfo := map[int64]domNodeInfo{
		30: {Tag: "a", Attrs: map[string]string{"href": "/items/42?q=a)b"}},
		31: {Tag: "a", Attrs: map[string]string{"href": "javascript:alert(1)"}},
		32: {Tag: "input", Attrs: map[string]string{"type": "password"}},
		33: {Tag: "input", Attrs: map[string]string{"type": "text"}},
	}
	describeMD := func(id int64) (domNodeInfo, error) {
		info, ok := domInfo[id]
		if !ok {
			return domNodeInfo{}, errors.New("missing")
		}
		return info, nil
	}

	md := buildExtractMarkdown("https://shop.example/store", nodes, describeMD, NewStickyRedactor())
	if !strings.Contains(md, "# Catalog Overview") || !strings.Contains(md, "## Details") || !strings.Contains(md, "### Specs") {
		t.Fatalf("missing expected headings in markdown:\n%s", md)
	}
	if !strings.Contains(md, "[Open \\[Item\\]](https://shop.example/items/42?q=a%29b)") {
		t.Fatalf("missing sanitized/escaped https link in markdown:\n%s", md)
	}
	if strings.Contains(md, "javascript:") || !strings.Contains(md, "XSS Click") {
		t.Fatalf("unsafe scheme leaked or label dropped in markdown:\n%s", md)
	}
	if !strings.Contains(md, "- First point") || !strings.Contains(md, "  - Sub point") || !strings.Contains(md, "- Second point") {
		t.Fatalf("missing expected list hierarchy in markdown:\n%s", md)
	}
	if strings.Contains(md, "SuperSecret99") || !strings.Contains(md, "Password: [redacted]") {
		t.Fatalf("sensitive input was not redacted in markdown:\n%s", md)
	}
	if !strings.Contains(md, "Promo Code: SAVE10") {
		t.Fatalf("safe textbox missing from markdown:\n%s", md)
	}
	if strings.Contains(md, "\u202E") || !strings.Contains(md, "\\# Fake Heading") {
		t.Fatalf("bidi control leaked or block heading prefix unescaped:\n%s", md)
	}
}
