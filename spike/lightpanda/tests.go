package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type stepResult struct {
	Name      string `json:"name"`
	Status    string `json:"status"` // PASS, FAIL, SKIP, WARN
	ElapsedMS int64  `json:"elapsed_ms"`
	Detail    string `json:"detail,omitempty"`
}

type spikeReport struct {
	Timestamp     string       `json:"timestamp"`
	Mode          string       `json:"mode"`
	Target        string       `json:"target,omitempty"`
	Transport     string       `json:"transport,omitempty"`
	DiscoveryNote string       `json:"discovery_note,omitempty"`
	Binary        string       `json:"binary,omitempty"`
	RSSKB         int64        `json:"rss_kb,omitempty"`
	HWMKB         int64        `json:"hwm_kb,omitempty"`
	Steps         []stepResult `json:"steps"`
}

func (r *spikeReport) add(res stepResult) {
	r.Steps = append(r.Steps, res)
	fmt.Printf("[%s] %-32s (%4d ms) %s\n", res.Status, res.Name, res.ElapsedMS, res.Detail)
}

func runStep(name string, fn func() (status string, detail string)) stepResult {
	t0 := time.Now()
	status, detail := fn()
	return stepResult{
		Name:      name,
		Status:    status,
		ElapsedMS: time.Since(t0).Milliseconds(),
		Detail:    detail,
	}
}

type axVal struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}

func (v *axVal) asString() string {
	if v == nil || len(v.Value) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(v.Value, &s) == nil {
		return s
	}
	return string(v.Value)
}

type axNode struct {
	NodeID           string   `json:"nodeId"`
	Ignored          bool     `json:"ignored"`
	Role             *axVal   `json:"role"`
	Name             *axVal   `json:"name"`
	Value            *axVal   `json:"value"`
	ParentID         string   `json:"parentId"`
	ChildIDs         []string `json:"childIds"`
	BackendDOMNodeID int64    `json:"backendDOMNodeId"`
}

func runCoreCDPTests(ctx context.Context, rep *spikeReport, target string, ts *testServer, pid int) {
	var conn *cdpConn
	var discNote string

	rep.add(runStep("ws_connect", func() (string, string) {
		ws, resolved, note, err := dialWS(ctx, target, 64<<20, 10*time.Second)
		discNote = note
		rep.DiscoveryNote = note
		if err != nil {
			return "FAIL", err.Error()
		}
		conn = newCDPConn(ws)
		return "PASS", fmt.Sprintf("resolved=%s (%s)", resolved, note)
	}))
	if conn == nil {
		return
	}
	defer conn.Close()

	var sessionID, targetID string

	rep.add(runStep("browser_get_version", func() (string, string) {
		var ver struct {
			ProtocolVersion string `json:"protocolVersion"`
			Product         string `json:"product"`
			Revision        string `json:"revision"`
			UserAgent       string `json:"userAgent"`
			JSVersion       string `json:"jsVersion"`
		}
		if err := conn.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil {
			return "FAIL", err.Error()
		}
		return "PASS", fmt.Sprintf("product=%q protocol=%q js=%q", ver.Product, ver.ProtocolVersion, ver.JSVersion)
	}))

	rep.add(runStep("target_lifecycle", func() (string, string) {
		var targets struct {
			TargetInfos []struct {
				TargetID string `json:"targetId"`
				Type     string `json:"type"`
				URL      string `json:"url"`
			} `json:"targetInfos"`
		}
		gtErr := conn.Call(ctx, "", "Target.getTargets", nil, &targets)

		var created struct {
			TargetID string `json:"targetId"`
		}
		if err := conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &created); err != nil {
			return "FAIL", fmt.Sprintf("Target.createTarget: %v (getTargets=%v)", err, gtErr)
		}
		targetID = created.TargetID

		var attached struct {
			SessionID string `json:"sessionId"`
		}
		if err := conn.Call(ctx, "", "Target.attachToTarget", map[string]any{
			"targetId": targetID,
			"flatten":  true,
		}, &attached); err != nil {
			return "FAIL", fmt.Sprintf("Target.attachToTarget(flatten=true): %v", err)
		}
		sessionID = attached.SessionID

		if err := conn.Call(ctx, sessionID, "Page.enable", nil, nil); err != nil {
			return "FAIL", fmt.Sprintf("Page.enable: %v", err)
		}
		return "PASS", fmt.Sprintf("initialTargets=%d getTargetsErr=%v targetId=%s sessionId=%s", len(targets.TargetInfos), gtErr, targetID, sessionID)
	}))
	if sessionID == "" {
		return
	}

	testURL := ts.BaseURL() + "/test.html"
	rep.add(runStep("page_navigate_and_load_event", func() (string, string) {
		loadCh, unsub := conn.Subscribe("Page.loadEventFired")
		defer unsub()

		var nav struct {
			FrameID   string `json:"frameId"`
			LoaderID  string `json:"loaderId"`
			ErrorText string `json:"errorText"`
		}
		if err := conn.Call(ctx, sessionID, "Page.navigate", map[string]any{"url": testURL}, &nav); err != nil {
			return "FAIL", err.Error()
		}
		if nav.ErrorText != "" {
			return "FAIL", fmt.Sprintf("errorText=%s", nav.ErrorText)
		}
		deadline := time.NewTimer(8 * time.Second)
		defer deadline.Stop()
		for {
			select {
			case ev, ok := <-loadCh:
				if !ok {
					return "FAIL", "connection closed waiting for Page.loadEventFired"
				}
				if ev.SessionID == sessionID || ev.SessionID == "" {
					return "PASS", fmt.Sprintf("frameId=%s loaderId=%s eventSession=%q", nav.FrameID, nav.LoaderID, ev.SessionID)
				}
			case <-deadline.C:
				return "WARN", fmt.Sprintf("Page.navigate ok (frameId=%s loaderId=%s) but Page.loadEventFired timed out", nav.FrameID, nav.LoaderID)
			}
		}
	}))

	rep.add(runStep("page_get_navigation_history", func() (string, string) {
		var hist struct {
			CurrentIndex int `json:"currentIndex"`
			Entries      []struct {
				URL   string `json:"url"`
				Title string `json:"title"`
			} `json:"entries"`
		}
		if err := conn.Call(ctx, sessionID, "Page.getNavigationHistory", nil, &hist); err != nil {
			return "FAIL", err.Error()
		}
		if hist.CurrentIndex < 0 || hist.CurrentIndex >= len(hist.Entries) {
			return "FAIL", fmt.Sprintf("invalid currentIndex=%d len=%d", hist.CurrentIndex, len(hist.Entries))
		}
		cur := hist.Entries[hist.CurrentIndex]
		okArabic := strings.Contains(cur.Title, "نموذج") && utf8.ValidString(cur.Title)
		status := "PASS"
		if !okArabic {
			status = "WARN"
		}
		return status, fmt.Sprintf("url=%q title=%q arabicTitleOK=%v", cur.URL, cur.Title, okArabic)
	}))

	var axNodes []axNode
	var fullnameBackendID, pwdBackendID, formBackendID, payBtnBackendID, actionBtnBackendID, selectBackendID int64

	rep.add(runStep("ax_tree_and_arabic_rtl", func() (string, string) {
		accEnableErr := conn.Call(ctx, sessionID, "Accessibility.enable", nil, nil)
		var res struct {
			Nodes []axNode `json:"nodes"`
		}
		if err := conn.Call(ctx, sessionID, "Accessibility.getFullAXTree", nil, &res); err != nil {
			return "FAIL", fmt.Sprintf("Accessibility.getFullAXTree: %v (Accessibility.enable err=%v)", err, accEnableErr)
		}
		axNodes = res.Nodes
		var withBackend int
		var invalidUTF8 int
		foundArabic := map[string]bool{
			"نموذج التسجيل والاختبار": false,
			"الاسم الكامل":            false,
			"كلمة المرور":             false,
			"الدولة":                  false,
			"دفع وإرسال":              false,
			"تنفيذ إجراء":             false,
		}
		for _, n := range axNodes {
			if n.BackendDOMNodeID > 0 {
				withBackend++
			}
			role := n.Role.asString()
			name := n.Name.asString()
			if !utf8.ValidString(name) {
				invalidUTF8++
			}
			for want := range foundArabic {
				if strings.Contains(name, want) {
					foundArabic[want] = true
				}
			}
			switch {
			case role == "textbox" && strings.Contains(name, "الاسم الكامل") && fullnameBackendID == 0:
				fullnameBackendID = n.BackendDOMNodeID
			case role == "textbox" && strings.Contains(name, "كلمة المرور") && pwdBackendID == 0:
				pwdBackendID = n.BackendDOMNodeID
			case (role == "combobox" || role == "select") && strings.Contains(name, "الدولة") && selectBackendID == 0:
				selectBackendID = n.BackendDOMNodeID
			case role == "button" && strings.Contains(name, "دفع وإرسال") && payBtnBackendID == 0:
				payBtnBackendID = n.BackendDOMNodeID
			case role == "button" && strings.Contains(name, "تنفيذ إجراء") && actionBtnBackendID == 0:
				actionBtnBackendID = n.BackendDOMNodeID
			}
		}
		missingLabels := []string{}
		for k, ok := range foundArabic {
			if !ok {
				missingLabels = append(missingLabels, k)
			}
		}
		status := "PASS"
		if len(axNodes) == 0 || withBackend == 0 || invalidUTF8 > 0 || len(missingLabels) > 0 {
			status = "WARN"
		}
		return status, fmt.Sprintf("nodes=%d withBackendID=%d invalidUTF8=%d accEnableErr=%v missingArabic=%v matchedIDs(fullname=%d,pwd=%d,select=%d,pay=%d,action=%d)",
			len(axNodes), withBackend, invalidUTF8, accEnableErr, missingLabels,
			fullnameBackendID, pwdBackendID, selectBackendID, payBtnBackendID, actionBtnBackendID)
	}))

	// Fallback querySelector resolution helper in case AX tree omitted backendDOMNodeId.
	resolveSelector := func(sel string) (nodeID, backendID int64, err error) {
		var doc struct {
			Root struct {
				NodeID int64 `json:"nodeId"`
			} `json:"root"`
		}
		if err := conn.Call(ctx, sessionID, "DOM.getDocument", map[string]any{"depth": 1}, &doc); err != nil {
			return 0, 0, fmt.Errorf("DOM.getDocument: %w", err)
		}
		var q struct {
			NodeID int64 `json:"nodeId"`
		}
		if err := conn.Call(ctx, sessionID, "DOM.querySelector", map[string]any{
			"nodeId":   doc.Root.NodeID,
			"selector": sel,
		}, &q); err != nil {
			return 0, 0, fmt.Errorf("DOM.querySelector(%s): %w", sel, err)
		}
		var desc struct {
			Node struct {
				NodeID        int64 `json:"nodeId"`
				BackendNodeID int64 `json:"backendNodeId"`
			} `json:"node"`
		}
		if err := conn.Call(ctx, sessionID, "DOM.describeNode", map[string]any{"nodeId": q.NodeID}, &desc); err != nil {
			return q.NodeID, 0, fmt.Errorf("DOM.describeNode(%s): %w", sel, err)
		}
		return q.NodeID, desc.Node.BackendNodeID, nil
	}

	if fullnameBackendID == 0 {
		_, fullnameBackendID, _ = resolveSelector("#fullname")
	}
	if pwdBackendID == 0 {
		_, pwdBackendID, _ = resolveSelector("#pwd")
	}
	if selectBackendID == 0 {
		_, selectBackendID, _ = resolveSelector("#country")
	}
	if payBtnBackendID == 0 {
		_, payBtnBackendID, _ = resolveSelector("#pay-btn")
	}
	if actionBtnBackendID == 0 {
		_, actionBtnBackendID, _ = resolveSelector("#action-btn")
	}
	_, formBackendID, _ = resolveSelector("#ext-form")

	rep.add(runStep("dom_f01_f07_describe_and_getAttributes", func() (string, string) {
		inspectNode := func(label, selector string, backendID int64) (descAttrs, gaAttrs map[string]string, gaInfo string, err error) {
			var nodeID int64
			if backendID > 0 {
				var desc struct {
					Node struct {
						NodeID     int64    `json:"nodeId"`
						NodeName   string   `json:"nodeName"`
						Attributes []string `json:"attributes"`
					} `json:"node"`
				}
				if derr := conn.Call(ctx, sessionID, "DOM.describeNode", map[string]any{"backendNodeId": backendID}, &desc); derr != nil {
					return nil, nil, "", fmt.Errorf("%s DOM.describeNode: %w", label, derr)
				}
				nodeID = desc.Node.NodeID
				descAttrs = kvSliceToMap(desc.Node.Attributes)
			}
			if nodeID == 0 {
				nid, _, qerr := resolveSelector(selector)
				if qerr == nil {
					nodeID = nid
				}
			}
			if nodeID > 0 {
				var ga struct {
					Attributes []string `json:"attributes"`
				}
				if gerr := conn.Call(ctx, sessionID, "DOM.getAttributes", map[string]any{"nodeId": nodeID}, &ga); gerr != nil {
					gaInfo = fmt.Sprintf("DOM.getAttributes err=%v", gerr)
				} else {
					gaAttrs = kvSliceToMap(ga.Attributes)
					gaInfo = fmt.Sprintf("getAttributes(%d keys)", len(gaAttrs))
				}
			} else {
				gaInfo = "no nodeId for DOM.getAttributes"
			}
			return descAttrs, gaAttrs, gaInfo, nil
		}

		pwdDesc, pwdGA, pwdGAInfo, err1 := inspectNode("#pwd", "#pwd", pwdBackendID)
		formDesc, formGA, formGAInfo, err2 := inspectNode("#ext-form", "#ext-form", formBackendID)
		payDesc, payGA, payGAInfo, err3 := inspectNode("#pay-btn", "#pay-btn", payBtnBackendID)

		pick := func(a, b map[string]string, k string) string {
			if a[k] != "" {
				return a[k]
			}
			return b[k]
		}
		var errs []string
		for _, e := range []error{err1, err2, err3} {
			if e != nil {
				errs = append(errs, e.Error())
			}
		}
		f07OK := pick(pwdDesc, pwdGA, "type") == "password" && pick(pwdDesc, pwdGA, "autocomplete") == "current-password"
		f01FormOK := pick(formDesc, formGA, "action") == "https://other.example/pay"
		f01BtnOK := pick(payDesc, payGA, "formaction") == "https://other.example/override"

		status := "PASS"
		if len(errs) > 0 || !f07OK || !f01FormOK || !f01BtnOK {
			status = "FAIL"
		}
		return status, fmt.Sprintf("F07(describe=%d,type=%q,ac=%q,%s) F01_form(describe=%d,action=%q,%s) F01_btn(describe=%d,formaction=%q,%s) errs=%v",
			len(pwdDesc), pick(pwdDesc, pwdGA, "type"), pick(pwdDesc, pwdGA, "autocomplete"), pwdGAInfo,
			len(formDesc), pick(formDesc, formGA, "action"), formGAInfo,
			len(payDesc), pick(payDesc, payGA, "formaction"), payGAInfo,
			errs)
	}))

	rep.add(runStep("dom_and_runtime_interactability_chain", func() (string, string) {
		if actionBtnBackendID <= 0 {
			return "FAIL", "no backendNodeId for #action-btn"
		}
		if err := conn.Call(ctx, sessionID, "DOM.scrollIntoViewIfNeeded", map[string]any{"backendNodeId": actionBtnBackendID}, nil); err != nil {
			return "FAIL", fmt.Sprintf("DOM.scrollIntoViewIfNeeded: %v", err)
		}
		var quads struct {
			Quads [][]float64 `json:"quads"`
		}
		if err := conn.Call(ctx, sessionID, "DOM.getContentQuads", map[string]any{"backendNodeId": actionBtnBackendID}, &quads); err != nil {
			return "FAIL", fmt.Sprintf("DOM.getContentQuads: %v", err)
		}
		if len(quads.Quads) == 0 || len(quads.Quads[0]) < 8 {
			return "FAIL", fmt.Sprintf("DOM.getContentQuads returned empty quads: %+v", quads.Quads)
		}
		var rn struct {
			Object struct {
				ObjectID string `json:"objectId"`
			} `json:"object"`
		}
		if err := conn.Call(ctx, sessionID, "DOM.resolveNode", map[string]any{"backendNodeId": actionBtnBackendID}, &rn); err != nil || rn.Object.ObjectID == "" {
			return "FAIL", fmt.Sprintf("DOM.resolveNode: %v objectId=%q", err, rn.Object.ObjectID)
		}
		defer func() {
			_ = conn.Call(ctx, sessionID, "Runtime.releaseObject", map[string]any{"objectId": rn.Object.ObjectID}, nil)
		}()

		var cfOut struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		const checkJS = `function(){
			const r = this.getBoundingClientRect();
			const hit = document.elementFromPoint(r.left + r.width/2, r.top + r.height/2);
			return JSON.stringify({w: r.width, h: r.height, hitSelf: hit === this || (hit && this.contains(hit))});
		}`
		if err := conn.Call(ctx, sessionID, "Runtime.callFunctionOn", map[string]any{
			"objectId":            rn.Object.ObjectID,
			"functionDeclaration": checkJS,
			"returnByValue":       true,
		}, &cfOut); err != nil {
			return "FAIL", fmt.Sprintf("Runtime.callFunctionOn: %v", err)
		}
		if err := conn.Call(ctx, sessionID, "DOM.focus", map[string]any{"backendNodeId": actionBtnBackendID}, nil); err != nil {
			return "FAIL", fmt.Sprintf("DOM.focus: %v", err)
		}
		return "PASS", fmt.Sprintf("quad0=%v callFunctionOn=%s", quads.Quads[0], cfOut.Result.Value)
	}))

	rep.add(runStep("input_insertText_mouse_key_select", func() (string, string) {
		if fullnameBackendID <= 0 || actionBtnBackendID <= 0 {
			return "FAIL", fmt.Sprintf("missing backendIDs fullname=%d actionBtn=%d", fullnameBackendID, actionBtnBackendID)
		}
		// 1) Input.insertText on #fullname
		if err := conn.Call(ctx, sessionID, "DOM.focus", map[string]any{"backendNodeId": fullnameBackendID}, nil); err != nil {
			return "FAIL", fmt.Sprintf("focus #fullname: %v", err)
		}
		const sampleText = "أحمد Test 123"
		if err := conn.Call(ctx, sessionID, "Input.insertText", map[string]any{"text": sampleText}, nil); err != nil {
			return "FAIL", fmt.Sprintf("Input.insertText: %v", err)
		}
		gotVal, evalErr := evalString(ctx, conn, sessionID, `document.getElementById("fullname").value`)
		if evalErr != nil {
			return "FAIL", fmt.Sprintf("read #fullname.value: %v", evalErr)
		}

		// 2) Input.dispatchMouseEvent click on #action-btn
		var quads struct {
			Quads [][]float64 `json:"quads"`
		}
		if err := conn.Call(ctx, sessionID, "DOM.getContentQuads", map[string]any{"backendNodeId": actionBtnBackendID}, &quads); err != nil || len(quads.Quads) == 0 {
			return "FAIL", fmt.Sprintf("quads for #action-btn: %v", err)
		}
		q := quads.Quads[0]
		cx := (q[0] + q[2] + q[4] + q[6]) / 4
		cy := (q[1] + q[3] + q[5] + q[7]) / 4
		for _, typ := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
			p := map[string]any{"type": typ, "x": cx, "y": cy}
			if typ != "mouseMoved" {
				p["button"] = "left"
				p["clickCount"] = 1
			}
			if err := conn.Call(ctx, sessionID, "Input.dispatchMouseEvent", p, nil); err != nil {
				return "FAIL", fmt.Sprintf("Input.dispatchMouseEvent(%s): %v", typ, err)
			}
		}
		clickCount, _ := evalString(ctx, conn, sessionID, `document.getElementById("action-status").dataset.clicks`)

		// 3) Input.dispatchMouseEvent(mouseWheel)
		wheelErr := conn.Call(ctx, sessionID, "Input.dispatchMouseEvent", map[string]any{
			"type": "mouseWheel", "x": cx, "y": cy, "deltaX": 0, "deltaY": 200,
		}, nil)

		// 4) Input.dispatchKeyEvent on #action-btn
		_ = conn.Call(ctx, sessionID, "DOM.focus", map[string]any{"backendNodeId": actionBtnBackendID}, nil)
		for _, typ := range []string{"keyDown", "keyUp"} {
			if err := conn.Call(ctx, sessionID, "Input.dispatchKeyEvent", map[string]any{"type": typ, "key": "Enter"}, nil); err != nil {
				return "FAIL", fmt.Sprintf("Input.dispatchKeyEvent(%s): %v", typ, err)
			}
		}
		keyStatus, _ := evalString(ctx, conn, sessionID, `document.getElementById("key-status").textContent`)

		// 5) SelectOption via Runtime.callFunctionOn
		var selStatus string
		if selectBackendID > 0 {
			var rn struct {
				Object struct {
					ObjectID string `json:"objectId"`
				} `json:"object"`
			}
			if err := conn.Call(ctx, sessionID, "DOM.resolveNode", map[string]any{"backendNodeId": selectBackendID}, &rn); err == nil && rn.Object.ObjectID != "" {
				var out struct {
					Result struct {
						Value bool `json:"value"`
					} `json:"result"`
				}
				_ = conn.Call(ctx, sessionID, "Runtime.callFunctionOn", map[string]any{
					"objectId": rn.Object.ObjectID,
					"functionDeclaration": `function(target){
						const opts = Array.from(this.options || []);
						const idx = opts.findIndex(o => o.value === target);
						if(idx < 0) return false;
						this.selectedIndex = idx;
						this.dispatchEvent(new Event("change", {bubbles:true}));
						return this.dataset.changed === target;
					}`,
					"arguments":     []map[string]any{{"value": "eg"}},
					"returnByValue": true,
				}, &out)
				_ = conn.Call(ctx, sessionID, "Runtime.releaseObject", map[string]any{"objectId": rn.Object.ObjectID}, nil)
				selStatus = fmt.Sprintf("%v", out.Result.Value)
			}
		}

		status := "PASS"
		if gotVal != sampleText || clickCount != "1" {
			status = "WARN"
		}
		return status, fmt.Sprintf("insertText=%q(want=%q) clicks=%q wheelErr=%v keyStatus=%q selectEG=%s",
			gotVal, sampleText, clickCount, wheelErr, keyStatus, selStatus)
	}))

	rep.add(runStep("runtime_wait_dom_quiet_observer", func() (string, string) {
		const expr = `(() => new Promise(res => {
			const q = 80, ceil = 800;
			let last = performance.now();
			const t0 = last;
			const root = document.body || document.documentElement;
			if (!root) { res(true); return; }
			const obs = new MutationObserver(() => { last = performance.now(); });
			obs.observe(root, {subtree:true, childList:true, attributes:true, characterData:true});
			(function tick(){
				const now = performance.now();
				if (now - last >= q) { obs.disconnect(); res(true); }
				else if (now - t0 >= ceil) { obs.disconnect(); res(false); }
				else { setTimeout(tick, 10); }
			})();
		}))()`
		var out struct {
			Result struct {
				Value bool `json:"value"`
			} `json:"result"`
			Exception json.RawMessage `json:"exceptionDetails"`
		}
		if err := conn.Call(ctx, sessionID, "Runtime.evaluate", map[string]any{
			"expression":    expr,
			"returnByValue": true,
			"awaitPromise":  true,
		}, &out); err != nil {
			return "FAIL", err.Error()
		}
		if len(out.Exception) > 0 || !out.Result.Value {
			return "FAIL", fmt.Sprintf("value=%v exception=%s", out.Result.Value, string(out.Exception))
		}
		return "PASS", "MutationObserver + awaitPromise=true settled=true"
	}))

	rep.add(runStep("fetch_enable_pause_fail_and_network_ws", func() (string, string) {
		pausedCh, unsubPaused := conn.Subscribe("Fetch.requestPaused")
		defer unsubPaused()
		wsCh, unsubWS := conn.Subscribe("Network.webSocketCreated")
		defer unsubWS()

		netErr := conn.Call(ctx, sessionID, "Network.enable", nil, nil)
		if err := conn.Call(ctx, sessionID, "Fetch.enable", map[string]any{
			"patterns":           []map[string]any{{"urlPattern": "*", "requestStage": "Request"}},
			"handleAuthRequests": true,
		}, nil); err != nil {
			return "FAIL", fmt.Sprintf("Fetch.enable(handleAuthRequests=true): %v (Network.enable=%v)", err, netErr)
		}

		var pausedCount, continuedCount, failedCount, wsEvents atomic.Int64
		doneCh := make(chan struct{})
		defer close(doneCh)

		go func() {
			for {
				select {
				case <-doneCh:
					return
				case ev, ok := <-wsCh:
					if !ok {
						return
					}
					if ev.SessionID == "" || ev.SessionID == sessionID {
						wsEvents.Add(1)
					}
				case ev, ok := <-pausedCh:
					if !ok {
						return
					}
					if ev.SessionID != "" && ev.SessionID != sessionID {
						continue
					}
					var pw struct {
						RequestID string `json:"requestId"`
						Request   struct {
							URL    string `json:"url"`
							Method string `json:"method"`
						} `json:"request"`
					}
					if json.Unmarshal(ev.Params, &pw) != nil || pw.RequestID == "" {
						continue
					}
					pausedCount.Add(1)
					if strings.Contains(pw.Request.URL, "/api/blocked") {
						failedCount.Add(1)
						_ = conn.Call(ctx, sessionID, "Fetch.failRequest", map[string]any{
							"requestId":   pw.RequestID,
							"errorReason": "BlockedByClient",
						}, nil)
					} else {
						continuedCount.Add(1)
						_ = conn.Call(ctx, sessionID, "Fetch.continueRequest", map[string]any{
							"requestId": pw.RequestID,
						}, nil)
					}
				}
			}
		}()

		allowedRes, errA := evalString(ctx, conn, sessionID, `(async () => { const r = await fetch("/api/allowed"); return String(r.status); })()`)
		blockedRes, errB := evalString(ctx, conn, sessionID, `(async () => { try { const r = await fetch("/api/blocked", {method:"POST"}); return "status:"+r.status; } catch(e) { return "blocked_err"; } })()`)
		_, _ = evalString(ctx, conn, sessionID, `(() => { try { const w = new WebSocket("ws://`+ts.addr+`/ws-probe"); setTimeout(()=>w.close(), 200); return "ok"; } catch(e) { return String(e); } })()`)
		time.Sleep(250 * time.Millisecond)
		_ = conn.Call(ctx, sessionID, "Fetch.disable", nil, nil)

		status := "PASS"
		if pausedCount.Load() < 2 || ts.blockedHits.Load() > 0 || errA != nil || allowedRes != "200" {
			status = "WARN"
		}
		return status, fmt.Sprintf("paused=%d continued=%d failed=%d allowed=%q(err=%v,srvHits=%d) blocked=%q(err=%v,srvHits=%d) wsCreatedEvents=%d netEnableErr=%v",
			pausedCount.Load(), continuedCount.Load(), failedCount.Load(),
			allowedRes, errA, ts.allowedHits.Load(),
			blockedRes, errB, ts.blockedHits.Load(),
			wsEvents.Load(), netErr)
	}))

	rep.add(runStep("page_capture_screenshot", func() (string, string) {
		var res struct {
			Data string `json:"data"`
		}
		if err := conn.Call(ctx, sessionID, "Page.captureScreenshot", map[string]any{"format": "png"}, &res); err != nil {
			return "FAIL", err.Error()
		}
		raw, err := base64.StdEncoding.DecodeString(res.Data)
		if err != nil {
			return "FAIL", fmt.Sprintf("base64 decode: %v", err)
		}
		pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
		if !bytes.HasPrefix(raw, pngMagic) {
			return "FAIL", fmt.Sprintf("decoded %d bytes but invalid PNG magic header", len(raw))
		}
		return "PASS", fmt.Sprintf("png_bytes=%d", len(raw))
	}))

	rep.add(runStep("target_and_browser_close", func() (string, string) {
		if pid > 0 {
			rep.RSSKB, rep.HWMKB = readProcessRSSKB(pid)
		}
		ctErr := conn.Call(ctx, "", "Target.closeTarget", map[string]any{"targetId": targetID}, nil)
		bcErr := conn.Call(ctx, "", "Browser.close", nil, nil)
		if ctErr != nil || bcErr != nil {
			return "WARN", fmt.Sprintf("Target.closeTarget=%v Browser.close=%v rssKB=%d hwmKB=%d", ctErr, bcErr, rep.RSSKB, rep.HWMKB)
		}
		return "PASS", fmt.Sprintf("closed cleanly rssKB=%d hwmKB=%d", rep.RSSKB, rep.HWMKB)
	}))
	_ = discNote
}

func runProxyAndLeakSuite(ctx context.Context, rep *spikeReport, binPath, transport, proxyFlagPref string, ts *testServer) {
	canary, err := startCanaryListener()
	if err != nil {
		rep.add(stepResult{Name: "proxy_canary_setup", Status: "FAIL", Detail: err.Error()})
		return
	}
	defer canary.Close()

	const proxyUser = "nabd"
	const proxyToken = "spike-secret-token"
	px, err := startSpikeProxy(proxyUser, proxyToken, ts.addr, canary.addr, true)
	if err != nil {
		rep.add(stepResult{Name: "proxy_server_setup", Status: "FAIL", Detail: err.Error()})
		return
	}
	defer px.Close()

	tryFlags := []string{"--proxy-server", "--http-proxy"}
	switch proxyFlagPref {
	case "proxy-server", "--proxy-server":
		tryFlags = []string{"--proxy-server"}
	case "http-proxy", "--http-proxy":
		tryFlags = []string{"--http-proxy"}
	}

	var workingFlag string
	for _, flagName := range tryFlags {
		var flagErr error
		var spawned *spawnedEngine
		var conn *cdpConn

		rep.add(runStep("proxy_flag_"+strings.TrimPrefix(flagName, "--"), func() (string, string) {
			var sErr error
			spawned, sErr = spawnLightpanda(ctx, binPath, transport, flagName+"=http://"+px.addr)
			if sErr != nil {
				flagErr = sErr
				return "FAIL", sErr.Error()
			}
			ws, _, _, werr := dialWS(ctx, spawned.Target, 64<<20, 10*time.Second)
			if werr != nil {
				flagErr = werr
				return "FAIL", fmt.Sprintf("ws dial after spawn: %v; stderr=%s", werr, spawned.StderrTail())
			}
			conn = newCDPConn(ws)
			return "PASS", fmt.Sprintf("started with %s=http://%s", flagName, px.addr)
		}))

		if flagErr != nil || conn == nil {
			if spawned != nil {
				spawned.Stop()
			}
			continue
		}

		// Test 407 -> Fetch.authRequired AND synthetic/loopback routing + canary block.
		func() {
			defer spawned.Stop()
			defer conn.Close()

			var tRes struct {
				TargetID string `json:"targetId"`
			}
			if err := conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &tRes); err != nil {
				rep.add(stepResult{Name: "proxy_407_fetch_authRequired", Status: "FAIL", Detail: err.Error()})
				return
			}
			var aRes struct {
				SessionID string `json:"sessionId"`
			}
			if err := conn.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tRes.TargetID, "flatten": true}, &aRes); err != nil {
				rep.add(stepResult{Name: "proxy_407_fetch_authRequired", Status: "FAIL", Detail: err.Error()})
				return
			}
			sid := aRes.SessionID
			_ = conn.Call(ctx, sid, "Page.enable", nil, nil)

			pausedCh, unsubPaused := conn.Subscribe("Fetch.requestPaused")
			defer unsubPaused()
			authCh, unsubAuth := conn.Subscribe("Fetch.authRequired")
			defer unsubAuth()

			fetchEnableErr := conn.Call(ctx, sid, "Fetch.enable", map[string]any{
				"patterns":           []map[string]any{{"urlPattern": "*", "requestStage": "Request"}},
				"handleAuthRequests": true,
			}, nil)

			var authEvents, authContinued atomic.Int64
			stopLoop := make(chan struct{})
			defer close(stopLoop)
			go func() {
				for {
					select {
					case <-stopLoop:
						return
					case ev, ok := <-pausedCh:
						if !ok {
							return
						}
						var pw struct {
							RequestID string `json:"requestId"`
						}
						if json.Unmarshal(ev.Params, &pw) == nil && pw.RequestID != "" {
							_ = conn.Call(ctx, sid, "Fetch.continueRequest", map[string]any{"requestId": pw.RequestID}, nil)
						}
					case ev, ok := <-authCh:
						if !ok {
							return
						}
						authEvents.Add(1)
						var aw struct {
							RequestID string `json:"requestId"`
						}
						if json.Unmarshal(ev.Params, &aw) == nil && aw.RequestID != "" {
							if conn.Call(ctx, sid, "Fetch.continueWithAuth", map[string]any{
								"requestId": aw.RequestID,
								"authChallengeResponse": map[string]any{
									"response": "ProvideCredentials",
									"username": proxyUser,
									"password": proxyToken,
								},
							}, nil) == nil {
								authContinued.Add(1)
							}
						}
					}
				}
			}()

			rep.add(runStep("proxy_407_auth_and_routing_"+strings.TrimPrefix(flagName, "--"), func() (string, string) {
				beforeHits := px.totalHits.Load()
				nctx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				var nav struct {
					ErrorText string `json:"errorText"`
				}
				navErr := conn.Call(nctx, sid, "Page.navigate", map[string]any{"url": ts.SyntheticURL("/test.html")}, &nav)
				time.Sleep(500 * time.Millisecond)

				// Also test 127.0.0.1 loopback routing through the proxy.
				var navLoop struct {
					ErrorText string `json:"errorText"`
				}
				_ = conn.Call(nctx, sid, "Page.navigate", map[string]any{"url": ts.BaseURL() + "/ping"}, &navLoop)
				time.Sleep(300 * time.Millisecond)

				hits := px.totalHits.Load() - beforeHits
				c407 := px.challenges407.Load()
				authed := px.authedHits.Load()
				aEv := authEvents.Load()

				if hits > 0 {
					workingFlag = flagName
				}
				status := "PASS"
				if hits == 0 {
					status = "FAIL"
				} else if c407 > 0 && (aEv == 0 || authed == 0) {
					status = "WARN"
				}
				return status, fmt.Sprintf("fetchEnableErr=%v navErr=%v navText=%q proxyHits=%d challenges407=%d cdpAuthEvents=%d authContinued=%d authedHits=%d targets=%v",
					fetchEnableErr, navErr, nav.ErrorText, hits, c407, aEv, authContinued.Load(), authed, px.TargetsSeen())
			}))

			rep.add(runStep("proxy_blocked_canary_leak_"+strings.TrimPrefix(flagName, "--"), func() (string, string) {
				beforeDirect := canary.directHits.Load()
				_, port, _ := net.SplitHostPort(canary.addr)
				nctx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				_ = conn.Call(nctx, sid, "Page.navigate", map[string]any{"url": "http://canary.test:" + port + "/canary"}, nil)
				_ = conn.Call(nctx, sid, "Page.navigate", map[string]any{"url": "http://" + canary.addr + "/canary"}, nil)
				time.Sleep(400 * time.Millisecond)

				leaked := canary.directHits.Load() - beforeDirect
				if leaked > 0 {
					return "FAIL", fmt.Sprintf("DIRECT LEAK: canary received %d direct connection(s) bypassing proxy", leaked)
				}
				return "PASS", fmt.Sprintf("canaryDirectHits=0 proxyBlockedCanary=%d", px.blockedCanary.Load())
			}))
		}()

		if workingFlag != "" {
			break
		}
	}

	// Test inline credentials (flag=http://user:token@addr) + dead proxy leak test.
	if workingFlag != "" {
		rep.add(runStep("proxy_inline_creds_check", func() (string, string) {
			beforeAuthed := px.authedHits.Load()
			spawned, serr := spawnLightpanda(ctx, binPath, transport, fmt.Sprintf("%s=http://%s:%s@%s", workingFlag, proxyUser, proxyToken, px.addr))
			if serr != nil {
				return "WARN", fmt.Sprintf("spawn with inline creds failed: %v", serr)
			}
			defer spawned.Stop()
			ws, _, _, werr := dialWS(ctx, spawned.Target, 64<<20, 8*time.Second)
			if werr != nil {
				return "WARN", fmt.Sprintf("ws dial failed: %v", werr)
			}
			c := newCDPConn(ws)
			defer c.Close()

			var tRes struct {
				TargetID string `json:"targetId"`
			}
			if err := c.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &tRes); err != nil {
				return "WARN", err.Error()
			}
			var aRes struct {
				SessionID string `json:"sessionId"`
			}
			if err := c.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tRes.TargetID, "flatten": true}, &aRes); err != nil {
				return "WARN", err.Error()
			}
			nctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			var nav struct {
				ErrorText string `json:"errorText"`
			}
			nerr := c.Call(nctx, aRes.SessionID, "Page.navigate", map[string]any{"url": ts.SyntheticURL("/ping")}, &nav)
			time.Sleep(300 * time.Millisecond)

			authedDelta := px.authedHits.Load() - beforeAuthed
			status := "PASS"
			if authedDelta == 0 {
				status = "WARN"
			}
			return status, fmt.Sprintf("flag=%s navErr=%v navText=%q authedHits=%d", workingFlag, nerr, nav.ErrorText, authedDelta)
		}))

		rep.add(runStep("proxy_dead_proxy_leak_check", func() (string, string) {
			deadAddr, derr := closedTCPAddr()
			if derr != nil {
				return "FAIL", derr.Error()
			}
			spawned, serr := spawnLightpanda(ctx, binPath, transport, workingFlag+"=http://"+deadAddr)
			if serr != nil {
				return "WARN", fmt.Sprintf("spawn with dead proxy failed: %v", serr)
			}
			defer spawned.Stop()
			ws, _, _, werr := dialWS(ctx, spawned.Target, 64<<20, 8*time.Second)
			if werr != nil {
				return "WARN", fmt.Sprintf("ws dial failed: %v", werr)
			}
			c := newCDPConn(ws)
			defer c.Close()

			var tRes struct {
				TargetID string `json:"targetId"`
			}
			if err := c.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &tRes); err != nil {
				return "WARN", err.Error()
			}
			var aRes struct {
				SessionID string `json:"sessionId"`
			}
			if err := c.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tRes.TargetID, "flatten": true}, &aRes); err != nil {
				return "WARN", err.Error()
			}
			before := canary.directHits.Load()
			_, port, _ := net.SplitHostPort(canary.addr)
			nctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			_ = c.Call(nctx, aRes.SessionID, "Page.navigate", map[string]any{"url": "http://canary.test:" + port + "/canary"}, nil)
			_ = c.Call(nctx, aRes.SessionID, "Page.navigate", map[string]any{"url": "http://" + canary.addr + "/canary"}, nil)
			time.Sleep(400 * time.Millisecond)

			leaked := canary.directHits.Load() - before
			if leaked > 0 {
				return "FAIL", fmt.Sprintf("DIRECT LEAK WITH DEAD PROXY: %d direct canary hit(s)!", leaked)
			}
			return "PASS", "canaryDirectHits=0 (did not fall back to direct connection when proxy refused)"
		}))
	}
}

func evalString(ctx context.Context, conn *cdpConn, sessionID, expr string) (string, error) {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	err := conn.Call(ctx, sessionID, "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"returnByValue": true,
		"awaitPromise":  true,
	}, &r)
	if err != nil {
		return "", err
	}
	if len(r.Exception) > 0 {
		return "", fmt.Errorf("js exception: %s", string(r.Exception))
	}
	var s string
	if json.Unmarshal(r.Result.Value, &s) == nil {
		return s, nil
	}
	return string(r.Result.Value), nil
}

func kvSliceToMap(kv []string) map[string]string {
	m := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m[strings.ToLower(kv[i])] = kv[i+1]
	}
	return m
}

type spawnedEngine struct {
	cmd    *exec.Cmd
	Target string
	tmpDir string
	stderr bytes.Buffer
	done   chan struct{}
}

func spawnLightpanda(ctx context.Context, binPath, transport string, extraFlags ...string) (*spawnedEngine, error) {
	if binPath == "" {
		p, err := exec.LookPath("lightpanda")
		if err != nil {
			return nil, errors.New("lightpanda binary not found on PATH (pass --bin)")
		}
		binPath = p
	}
	tmpDir, err := os.MkdirTemp("", "nbrowse-lp-spike-*")
	if err != nil {
		return nil, err
	}

	var args []string
	var target string
	var probeWait func() error

	switch strings.ToLower(transport) {
	case "unix":
		sock := filepath.Join(tmpDir, "lp.sock")
		args = []string{"serve", "--unix-socket", sock}
		target = "unix://" + sock
		probeWait = func() error {
			c, err := net.DialTimeout("unix", sock, 250*time.Millisecond)
			if err == nil {
				_ = c.Close()
			}
			return err
		}
	default:
		port, err := unusedTCPPort()
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		args = []string{"serve", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port)}
		target = "ws://" + addr
		probeWait = func() error {
			c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
			if err == nil {
				_ = c.Close()
			}
			return err
		}
	}
	args = append(args, extraFlags...)

	cmd := exec.Command(binPath, args...)
	se := &spawnedEngine{
		cmd:    cmd,
		Target: target,
		tmpDir: tmpDir,
		done:   make(chan struct{}),
	}
	cmd.Stderr = &se.stderr
	cmd.Stdout = &se.stderr

	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	go func() {
		_ = cmd.Wait()
		close(se.done)
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-se.done:
			out := se.StderrTail()
			_ = os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("lightpanda exited early: %s", out)
		case <-ctx.Done():
			se.Stop()
			return nil, ctx.Err()
		default:
		}
		if probeWait() == nil {
			// Verify URL parsing sanity for HTTP/WS mode
			if strings.HasPrefix(target, "ws://") {
				if _, err := url.Parse(target); err == nil {
					return se, nil
				}
			}
			return se, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	out := se.StderrTail()
	se.Stop()
	return nil, fmt.Errorf("lightpanda did not listen within 8s (%s): %s", target, out)
}

func (s *spawnedEngine) PID() int {
	if s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

func (s *spawnedEngine) StderrTail() string {
	txt := strings.TrimSpace(s.stderr.String())
	if len(txt) > 1200 {
		return txt[len(txt)-1200:]
	}
	return txt
}

func (s *spawnedEngine) Stop() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
	if s.tmpDir != "" {
		_ = os.RemoveAll(s.tmpDir)
	}
}
