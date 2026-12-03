// Package agent implements Layer 3 of docs/design.md: strict JSON AX
// snapshots with sticky redaction, shot-bound numeric RefRegistry, single-shot
// action execution with UNKNOWN_OUTCOME lock, and DOM-quiet stability waiting.
//
// No internal/cdp types are exposed in the exported API of this package.
package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/internal/session"
)

type rawAXVal struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}

func (v *rawAXVal) asString() string {
	if v == nil || len(v.Value) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(v.Value, &s) == nil {
		return s
	}
	return string(v.Value)
}

func (v *rawAXVal) asInt() (int, bool) {
	if v == nil || len(v.Value) == 0 {
		return 0, false
	}
	var n int
	if json.Unmarshal(v.Value, &n) == nil {
		return n, true
	}
	var f float64
	if json.Unmarshal(v.Value, &f) == nil {
		return int(f), true
	}
	return 0, false
}

type rawAXProp struct {
	Name  string   `json:"name"`
	Value rawAXVal `json:"value"`
}

type rawAXNode struct {
	NodeID           string      `json:"nodeId"`
	Ignored          bool        `json:"ignored"`
	Role             *rawAXVal   `json:"role"`
	Name             *rawAXVal   `json:"name"`
	Value            *rawAXVal   `json:"value"`
	Properties       []rawAXProp `json:"properties"`
	ParentID         string      `json:"parentId"`
	ChildIDs         []string    `json:"childIds"`
	BackendDOMNodeID int64       `json:"backendDOMNodeId"`
	FrameID          string      `json:"frameId"`
}

type domNodeInfo struct {
	Tag              string
	Attrs            map[string]string
	FormActionOrigin string
}

type browserClient interface {
	Navigate(ctx context.Context, rawURL string) error
	PageInfo(ctx context.Context, sessionID string) (pageURL, title string, err error)
	FullAXTree(ctx context.Context, sessionID string) ([]rawAXNode, error)
	DescribeNode(ctx context.Context, sessionID string, backendNodeID int64) (domNodeInfo, error)
	ClickNode(ctx context.Context, sessionID string, backendNodeID int64) error
	InsertText(ctx context.Context, sessionID string, backendNodeID int64, text string) error
	SelectOption(ctx context.Context, sessionID string, backendNodeID int64, option string) error
	PressKey(ctx context.Context, sessionID string, backendNodeID int64, key string) error
	Scroll(ctx context.Context, sessionID string, backendNodeID int64, direction string) error
	Screenshot(ctx context.Context, sessionID string) ([]byte, error)
	WaitDOMQuiet(ctx context.Context, sessionID string, quietMS, ceilingMS int64) (bool, error)
}

type cdpClient struct {
	conn safety.CDPConn
	page session.Page
	caps engine.Capabilities
}

func newCDPClient(sess *session.Session) browserClient {
	return &cdpClient{
		conn: sess.CDP(),
		page: sess.InitialPage(),
		caps: sess.Capabilities(),
	}
}

func (c *cdpClient) wrapCapabilityErr(method string, err error) error {
	if err == nil {
		return nil
	}
	eng := c.caps.Engine
	if eng == "" {
		eng = engine.DefaultKind
	}
	norm := engine.NormalizeCDPError(eng, method, err)
	if errors.Is(norm, engine.ErrUnsupported) {
		return engine.ToSafetyError(norm)
	}
	return err
}

func (c *cdpClient) Navigate(ctx context.Context, rawURL string) error {
	return c.page.Navigate(ctx, rawURL)
}

func (c *cdpClient) PageInfo(ctx context.Context, sessionID string) (string, string, error) {
	var hist struct {
		CurrentIndex int `json:"currentIndex"`
		Entries      []struct {
			URL   string `json:"url"`
			Title string `json:"title"`
		} `json:"entries"`
	}
	if err := c.conn.Call(ctx, sessionID, "Page.getNavigationHistory", nil, &hist); err != nil {
		return "", "", c.wrapCapabilityErr("Page.getNavigationHistory", err)
	}
	pageURL, title := "", ""
	if hist.CurrentIndex >= 0 && hist.CurrentIndex < len(hist.Entries) {
		e := hist.Entries[hist.CurrentIndex]
		pageURL, title = e.URL, e.Title
	}
	// Lightpanda 1.0.6 omits document titles from Page.getNavigationHistory; read
	// document.title via Runtime.evaluate only when capability probe indicates this gap.
	if title == "" && c.caps.Engine != "" && !c.caps.HasNavigationTitle && pageURL != "" && pageURL != "about:blank" {
		var evalOut struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		if err := c.conn.Call(ctx, sessionID, "Runtime.evaluate", map[string]any{
			"expression":    `typeof document !== "undefined" ? String(document.title || "") : ""`,
			"returnByValue": true,
		}, &evalOut); err == nil {
			title = evalOut.Result.Value
		}
	}
	return pageURL, title, nil
}

func (c *cdpClient) FullAXTree(ctx context.Context, sessionID string) ([]rawAXNode, error) {
	_ = c.conn.Call(ctx, sessionID, "Accessibility.enable", nil, nil)
	var res struct {
		Nodes []rawAXNode `json:"nodes"`
	}
	if err := c.conn.Call(ctx, sessionID, "Accessibility.getFullAXTree", nil, &res); err != nil {
		return nil, c.wrapCapabilityErr("Accessibility.getFullAXTree", err)
	}
	return res.Nodes, nil
}

func (c *cdpClient) DescribeNode(ctx context.Context, sessionID string, backendNodeID int64) (domNodeInfo, error) {
	if backendNodeID <= 0 {
		return domNodeInfo{}, errors.New("agent: invalid backendNodeId")
	}
	var res struct {
		Node struct {
			NodeName   string   `json:"nodeName"`
			Attributes []string `json:"attributes"`
		} `json:"node"`
	}
	if err := c.conn.Call(ctx, sessionID, "DOM.describeNode", map[string]any{"backendNodeId": backendNodeID}, &res); err != nil {
		return domNodeInfo{}, err
	}
	attrs := make(map[string]string, len(res.Node.Attributes)/2)
	for i := 0; i+1 < len(res.Node.Attributes); i += 2 {
		attrs[strings.ToLower(res.Node.Attributes[i])] = res.Node.Attributes[i+1]
	}
	info := domNodeInfo{
		Tag:   strings.ToLower(res.Node.NodeName),
		Attrs: attrs,
	}
	if fa := attrs["formaction"]; fa != "" {
		info.FormActionOrigin = originOfURL(fa)
	} else if act := attrs["action"]; act != "" {
		info.FormActionOrigin = originOfURL(act)
	}
	return info, nil
}

func (c *cdpClient) withResolvedObject(ctx context.Context, sessionID string, backendNodeID int64, fn func(objectID string) error) error {
	var rn struct {
		Object struct {
			ObjectID string `json:"objectId"`
		} `json:"object"`
	}
	if err := c.conn.Call(ctx, sessionID, "DOM.resolveNode", map[string]any{"backendNodeId": backendNodeID}, &rn); err != nil || rn.Object.ObjectID == "" {
		return notInteractableErr("element could not be resolved")
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_ = c.conn.Call(rctx, sessionID, "Runtime.releaseObject", map[string]any{"objectId": rn.Object.ObjectID}, nil)
	}()
	return fn(rn.Object.ObjectID)
}

// ensureInteractable scrolls the node into view, verifies non-zero layout quads,
// resolves its DOM object, and checks visibility, disabled/aria-disabled, and
// hit-test occlusion (including shadow DOM boundaries) right before dispatch.
// Note: DOM checks before dispatch reduce accidental clicks/fills on obscured or
// disabled elements but cannot eliminate all races if page scripts mutate state
// between verification and event delivery.
func (c *cdpClient) ensureInteractable(ctx context.Context, sessionID string, backendNodeID int64, fn func(objectID string, x, y float64) error) error {
	if err := c.conn.Call(ctx, sessionID, "DOM.scrollIntoViewIfNeeded", map[string]any{"backendNodeId": backendNodeID}, nil); err != nil {
		wrapped := c.wrapCapabilityErr("DOM.scrollIntoViewIfNeeded", err)
		if errors.Is(wrapped, err) {
			return notInteractableErr("element could not be scrolled into view")
		}
		return wrapped
	}
	var quads struct {
		Quads [][]float64 `json:"quads"`
	}
	if err := c.conn.Call(ctx, sessionID, "DOM.getContentQuads", map[string]any{"backendNodeId": backendNodeID}, &quads); err != nil || len(quads.Quads) == 0 || len(quads.Quads[0]) < 8 {
		return notInteractableErr("element has no visible layout box")
	}
	q := quads.Quads[0]
	minX, maxX := q[0], q[0]
	minY, maxY := q[1], q[1]
	for i := 2; i < 8; i += 2 {
		if q[i] < minX {
			minX = q[i]
		}
		if q[i] > maxX {
			maxX = q[i]
		}
		if q[i+1] < minY {
			minY = q[i+1]
		}
		if q[i+1] > maxY {
			maxY = q[i+1]
		}
	}
	if maxX-minX <= 0 || maxY-minY <= 0 {
		return notInteractableErr("element has zero visible dimensions")
	}
	x := (q[0] + q[2] + q[4] + q[6]) / 4
	y := (q[1] + q[3] + q[5] + q[7]) / 4

	return c.withResolvedObject(ctx, sessionID, backendNodeID, func(objID string) error {
		const checkFn = `function(){
			if (this.disabled || (typeof this.matches === "function" && this.matches(":disabled"))) {
				return "disabled";
			}
			const ad = typeof this.getAttribute === "function" ? this.getAttribute("aria-disabled") : "";
			if (ad && String(ad).trim().toLowerCase() === "true") {
				return "aria_disabled";
			}
			const doc = this.ownerDocument || document;
			const win = doc.defaultView || window;
			const cs = win && typeof win.getComputedStyle === "function" ? win.getComputedStyle(this) : null;
			if (cs && (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse")) {
				return "hidden";
			}
			if (cs && cs.pointerEvents === "none") {
				return "pointer_events_none";
			}
			const rect = typeof this.getBoundingClientRect === "function" ? this.getBoundingClientRect() : null;
			if (!rect || rect.width <= 0 || rect.height <= 0) {
				return "zero_dimensions";
			}
			const px = rect.left + rect.width / 2;
			const py = rect.top + rect.height / 2;
			if (win && (px < 0 || py < 0 || px >= win.innerWidth || py >= win.innerHeight)) {
				return "outside_viewport";
			}
			const isWithin = (container, node) => {
				let cur = node;
				while (cur) {
					if (cur === container) return true;
					if (cur.assignedSlot) {
						cur = cur.assignedSlot;
					} else if (cur.parentNode) {
						cur = cur.parentNode;
					} else if (cur.host) {
						cur = cur.host;
					} else {
						break;
					}
				}
				return false;
			};
			const topHit = typeof doc.elementFromPoint === "function" ? doc.elementFromPoint(px, py) : null;
			if (!topHit) {
				return "obscured";
			}
			if (!isWithin(this, topHit) && !isWithin(topHit, this)) {
				return "obscured";
			}
			const root = typeof this.getRootNode === "function" ? this.getRootNode() : doc;
			if (root && root !== doc && typeof root.elementFromPoint === "function") {
				const shadowHit = root.elementFromPoint(px, py);
				if (!shadowHit || !isWithin(this, shadowHit)) {
					return "obscured";
				}
			}
			return "ok";
		}`
		var out struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		if err := c.conn.Call(ctx, sessionID, "Runtime.callFunctionOn", map[string]any{
			"objectId":            objID,
			"functionDeclaration": checkFn,
			"returnByValue":       true,
		}, &out); err != nil {
			return err
		}
		if err := interactabilityStatusErr(out.Result.Value); err != nil {
			return err
		}
		return fn(objID, x, y)
	})
}

func interactabilityStatusErr(status string) error {
	switch status {
	case "ok":
		return nil
	case "disabled":
		return notInteractableErr("element is disabled")
	case "aria_disabled":
		return notInteractableErr("element is disabled via aria-disabled")
	case "hidden":
		return notInteractableErr("element is hidden by CSS display or visibility")
	case "pointer_events_none":
		return notInteractableErr("element has pointer-events: none")
	case "zero_dimensions":
		return notInteractableErr("element has zero visible dimensions")
	case "outside_viewport":
		return notInteractableErr("element is outside visible viewport")
	case "obscured":
		return notInteractableErr("element is obscured by another element at interaction point")
	default:
		return notInteractableErr("element is not interactable")
	}
}

func (c *cdpClient) ClickNode(ctx context.Context, sessionID string, backendNodeID int64) error {
	var clickX, clickY float64
	if err := c.ensureInteractable(ctx, sessionID, backendNodeID, func(_ string, x, y float64) error {
		clickX, clickY = x, y
		return nil
	}); err != nil {
		return err
	}
	for _, typ := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		params := map[string]any{"type": typ, "x": clickX, "y": clickY}
		if typ != "mouseMoved" {
			params["button"] = "left"
			params["clickCount"] = 1
		}
		if err := c.conn.Call(ctx, sessionID, "Input.dispatchMouseEvent", params, nil); err != nil {
			return err
		}
	}
	return nil
}

func (c *cdpClient) InsertText(ctx context.Context, sessionID string, backendNodeID int64, text string) error {
	if err := c.ensureInteractable(ctx, sessionID, backendNodeID, func(objID string, _, _ float64) error {
		if err := c.conn.Call(ctx, sessionID, "DOM.focus", map[string]any{"backendNodeId": backendNodeID}, nil); err != nil {
			return notInteractableErr("element could not be focused")
		}
		var out struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		// Clear any existing value and verify focus remains on the target element
		// before dispatching Input.insertText (without passing text into JS).
		const prepFn = `function(){
			if (this.disabled || this.readOnly) return "not_interactable";
			const doc = this.ownerDocument || document;
			const activeEl = () => {
				const root = typeof this.getRootNode === "function" ? this.getRootNode() : doc;
				return (root && root.activeElement) ? root.activeElement : doc.activeElement;
			};
			if (typeof this.focus === "function") { this.focus(); }
			let cur = activeEl();
			if (cur !== this && !this.contains(cur)) {
				return "not_focused";
			}
			if ("value" in this) {
				this.value = "";
				this.dispatchEvent(new Event("input", {bubbles: true}));
			} else if (this.isContentEditable) {
				const win = doc.defaultView || window;
				const sel = win.getSelection ? win.getSelection() : null;
				if (sel) {
					const range = doc.createRange();
					range.selectNodeContents(this);
					sel.removeAllRanges();
					sel.addRange(range);
				}
				if (typeof doc.execCommand === "function") {
					doc.execCommand("delete", false);
				}
			}
			cur = activeEl();
			if (cur !== this && !this.contains(cur)) {
				return "focus_lost";
			}
			return "ok";
		}`
		if err := c.conn.Call(ctx, sessionID, "Runtime.callFunctionOn", map[string]any{
			"objectId":            objID,
			"functionDeclaration": prepFn,
			"returnByValue":       true,
		}, &out); err != nil {
			return err
		}
		switch out.Result.Value {
		case "ok":
			return nil
		case "not_focused", "focus_lost":
			return notInteractableErr("focus did not remain on target element")
		default:
			return notInteractableErr("element is disabled, read-only, or not interactable")
		}
	}); err != nil {
		return err
	}
	return c.conn.Call(ctx, sessionID, "Input.insertText", map[string]any{"text": text}, nil)
}

func (c *cdpClient) SelectOption(ctx context.Context, sessionID string, backendNodeID int64, option string) error {
	return c.ensureInteractable(ctx, sessionID, backendNodeID, func(objID string, _, _ float64) error {
		var out struct {
			Result struct {
				Value bool `json:"value"`
			} `json:"result"`
		}
		const fn = `function(target){
			if(this.disabled) return false;
			const opts = Array.from(this.options || []);
			const idx = opts.findIndex(o => o.value === target || o.text.trim() === target);
			if(idx < 0 || opts[idx].disabled) return false;
			this.selectedIndex = idx;
			this.dispatchEvent(new Event('input', {bubbles:true}));
			this.dispatchEvent(new Event('change', {bubbles:true}));
			return true;
		}`
		if err := c.conn.Call(ctx, sessionID, "Runtime.callFunctionOn", map[string]any{
			"objectId":            objID,
			"functionDeclaration": fn,
			"arguments":           []map[string]any{{"value": option}},
			"returnByValue":       true,
		}, &out); err != nil {
			return err
		}
		if !out.Result.Value {
			return notInteractableErr("option not found or element disabled")
		}
		return nil
	})
}

func (c *cdpClient) PressKey(ctx context.Context, sessionID string, backendNodeID int64, key string) error {
	if backendNodeID > 0 {
		if err := c.conn.Call(ctx, sessionID, "DOM.focus", map[string]any{"backendNodeId": backendNodeID}, nil); err != nil {
			wrapped := c.wrapCapabilityErr("DOM.focus", err)
			if !errors.Is(wrapped, err) {
				return wrapped
			}
			return notInteractableErr("element could not be focused")
		}
	}
	for _, typ := range []string{"keyDown", "keyUp"} {
		if err := c.conn.Call(ctx, sessionID, "Input.dispatchKeyEvent", map[string]any{
			"type": typ,
			"key":  key,
		}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (c *cdpClient) Scroll(ctx context.Context, sessionID string, backendNodeID int64, direction string) error {
	var dx, dy float64
	switch strings.ToLower(strings.TrimSpace(direction)) {
	case "", "down":
		dy = 400
	case "up":
		dy = -400
	case "right":
		dx = 400
	case "left":
		dx = -400
	default:
		return safety.NewPolicyDenied("INVALID_SCROLL_DIRECTION", "unsupported scroll direction")
	}
	x, y := 100.0, 100.0
	if backendNodeID > 0 {
		if err := c.conn.Call(ctx, sessionID, "DOM.scrollIntoViewIfNeeded", map[string]any{"backendNodeId": backendNodeID}, nil); err != nil {
			return notInteractableErr("scroll target could not be scrolled into view")
		}
		var quads struct {
			Quads [][]float64 `json:"quads"`
		}
		if err := c.conn.Call(ctx, sessionID, "DOM.getContentQuads", map[string]any{"backendNodeId": backendNodeID}, &quads); err == nil && len(quads.Quads) > 0 && len(quads.Quads[0]) >= 8 {
			q := quads.Quads[0]
			x = (q[0] + q[2] + q[4] + q[6]) / 4
			y = (q[1] + q[3] + q[5] + q[7]) / 4
		}
	}
	return c.conn.Call(ctx, sessionID, "Input.dispatchMouseEvent", map[string]any{
		"type":   "mouseWheel",
		"x":      x,
		"y":      y,
		"deltaX": dx,
		"deltaY": dy,
	}, nil)
}

func (c *cdpClient) Screenshot(ctx context.Context, sessionID string) ([]byte, error) {
	if c.caps.Engine != "" && !c.caps.HasScreenshot {
		return nil, engine.ToSafetyError(&engine.UnsupportedError{
			Engine:      c.caps.Engine,
			Method:      "Page.captureScreenshot",
			Detail:      "screenshots are unsupported by active engine",
			Remediation: "select chromium or omit browser_screenshot",
		})
	}
	var res struct {
		Data string `json:"data"`
	}
	if err := c.conn.Call(ctx, sessionID, "Page.captureScreenshot", map[string]any{"format": "png"}, &res); err != nil {
		return nil, c.wrapCapabilityErr("Page.captureScreenshot", err)
	}
	return base64.StdEncoding.DecodeString(res.Data)
}

func (c *cdpClient) WaitDOMQuiet(ctx context.Context, sessionID string, quietMS, ceilingMS int64) (bool, error) {
	// Fixed system-only observer script; never accepts caller-supplied JS.
	expr := fmt.Sprintf(`(() => new Promise(res => {
		const q = %d, ceil = %d;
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
	}))()`, quietMS, ceilingMS)

	var res struct {
		Result struct {
			Value bool `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	if err := c.conn.Call(ctx, sessionID, "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"returnByValue": true,
		"awaitPromise":  true,
	}, &res); err != nil {
		return false, err
	}
	if len(res.Exception) > 0 {
		return false, nil
	}
	return res.Result.Value, nil
}

func notInteractableErr(msg string) *safety.SafetyError {
	return safety.NewError(
		safety.ErrCodeNotInteractable,
		"NOT_INTERACTABLE",
		msg,
		"scroll or take a new snapshot; do not retry automatically",
		true,
		nil,
	)
}

func originOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func urlHostname(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}
