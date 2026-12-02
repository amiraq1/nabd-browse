package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ErrEvalException is returned by Eval when JavaScript throws an exception
// without exposing raw page exception text in the error string.
var ErrEvalException = errors.New("cdp: eval exception")

// Page is an attached page target (flattened session).
type Page struct {
	b         *Browser
	TargetID  string
	SessionID string
}

// sanitizeURLForError strips path, query, fragment and credentials from URLs
// before placing them in errors or logs.
func sanitizeURLForError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "<invalid-url>"
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" {
		return scheme + ":..."
	}
	return scheme + "://" + strings.ToLower(u.Host)
}

// NewPage creates a blank page and attaches to it.
func (b *Browser) NewPage(ctx context.Context) (*Page, error) {
	var t struct {
		TargetID string `json:"targetId"`
	}
	if err := b.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &t); err != nil {
		return nil, err
	}
	var a struct {
		SessionID string `json:"sessionId"`
	}
	if err := b.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true}, &a); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = b.Call(closeCtx, "", "Target.closeTarget", map[string]any{"targetId": t.TargetID}, nil)
		cancel()
		return nil, err
	}
	p := &Page{b: b, TargetID: t.TargetID, SessionID: a.SessionID}
	if err := b.Call(ctx, a.SessionID, "Page.enable", nil, nil); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = b.Call(closeCtx, "", "Target.closeTarget", map[string]any{"targetId": t.TargetID}, nil)
		cancel()
		return nil, err
	}
	return p, nil
}

// NavSubscriber abstracts event subscription so navigation correlation can be
// shared across pipe and WebSocket CDP engines.
type NavSubscriber interface {
	Subscribe(method string) (<-chan Event, func())
}

// NavWaiter correlates Page.frameNavigated(frameId, loaderId) with Page.loadEventFired
// so stale load events from an earlier pending navigation (e.g. a form submit)
// cannot complete a subsequent Navigate prematurely.
type NavWaiter struct {
	sessionID   string
	expectedURL string
	loadCh      <-chan Event
	loadDrop    <-chan struct{}
	unsubLoad   func()
	navCh       <-chan Event
	unsubNav    func()
}

// SetExpectedURL records the navigation target URL so chrome-error:// commits
// from unrelated earlier requests cannot prematurely satisfy this Wait.
func (w *NavWaiter) SetExpectedURL(rawURL string) {
	w.expectedURL = stripFragmentForCompare(rawURL)
}

func stripFragmentForCompare(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	return u.String()
}

// BeginNavigationWait subscribes to navigation lifecycle events BEFORE Page.navigate is sent.
func BeginNavigationWait(sub NavSubscriber, sessionID string) *NavWaiter {
	if c, ok := sub.(*Conn); ok {
		lch, ldrop, lunsub := c.subscribe("Page.loadEventFired")
		nch, _, nunsub := c.subscribe("Page.frameNavigated")
		return &NavWaiter{
			sessionID: sessionID,
			loadCh:    lch,
			loadDrop:  ldrop,
			unsubLoad: lunsub,
			navCh:     nch,
			unsubNav:  nunsub,
		}
	}
	lch, lunsub := sub.Subscribe("Page.loadEventFired")
	nch, nunsub := sub.Subscribe("Page.frameNavigated")
	return &NavWaiter{
		sessionID: sessionID,
		loadCh:    lch,
		unsubLoad: lunsub,
		navCh:     nch,
		unsubNav:  nunsub,
	}
}

// Close unsubscribes all navigation event listeners.
func (w *NavWaiter) Close() {
	if w.unsubLoad != nil {
		w.unsubLoad()
	}
	if w.unsubNav != nil {
		w.unsubNav()
	}
}

// Wait blocks until the navigation identified by (frameID, loaderID) commits and
// finishes loading, or until ctx/done/dropped fires.
func (w *NavWaiter) Wait(ctx context.Context, frameID, loaderID, safeTarget string, doneCh <-chan struct{}, doneErr func() error) error {
	requireCommit := frameID != "" && loaderID != ""
	navCommitted := !requireCommit

	checkFrameNav := func(ev Event) {
		if ev.SessionID != w.sessionID || !requireCommit {
			return
		}
		var fn struct {
			Frame struct {
				ID             string `json:"id"`
				LoaderID       string `json:"loaderId"`
				URL            string `json:"url"`
				UnreachableURL string `json:"unreachableUrl"`
			} `json:"frame"`
		}
		if json.Unmarshal(ev.Params, &fn) != nil {
			return
		}
		if fn.Frame.ID != frameID {
			return
		}
		if fn.Frame.LoaderID == loaderID {
			navCommitted = true
			return
		}
		if strings.HasPrefix(fn.Frame.URL, "chrome-error://") {
			if w.expectedURL == "" || stripFragmentForCompare(fn.Frame.UnreachableURL) == w.expectedURL {
				navCommitted = true
			}
		}
	}

	drainNav := func() {
		for {
			select {
			case ev, ok := <-w.navCh:
				if !ok {
					return
				}
				checkFrameNav(ev)
			default:
				return
			}
		}
	}

	for {
		select {
		case ev, ok := <-w.navCh:
			if !ok {
				if doneErr != nil {
					if derr := doneErr(); derr != nil {
						return derr
					}
				}
				return ErrClosed
			}
			checkFrameNav(ev)
		case e, ok := <-w.loadCh:
			if !ok {
				if doneErr != nil {
					return doneErr()
				}
				return ErrClosed
			}
			if e.SessionID == w.sessionID {
				// Drain buffered frameNavigated events first so select randomness cannot ignore our own commit.
				drainNav()
				if navCommitted {
					return nil
				}
			}
		case <-w.loadDrop:
			return fmt.Errorf("cdp: navigate %s: load event dropped", safeTarget)
		case <-doneCh:
			if doneErr != nil {
				if derr := doneErr(); derr != nil {
					return derr
				}
			}
			return ErrClosed
		case <-ctx.Done():
			return fmt.Errorf("cdp: navigate %s: %w", safeTarget, ctx.Err())
		}
	}
}

// Navigate loads rawURL and waits for the load event. A navigation that the
// engine rejects (for example a proxy tunnel failure) returns NavError.
func (p *Page) Navigate(ctx context.Context, rawURL string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.b.opts.DefaultTimeout)
		defer cancel()
	}
	safeTarget := sanitizeURLForError(rawURL)
	waiter := BeginNavigationWait(p.b.Conn, p.SessionID)
	waiter.SetExpectedURL(rawURL)
	defer waiter.Close()
	var r struct {
		FrameID   string `json:"frameId"`
		LoaderID  string `json:"loaderId"`
		ErrorText string `json:"errorText"`
	}
	if err := p.b.Call(ctx, p.SessionID, "Page.navigate", map[string]any{"url": rawURL}, &r); err != nil {
		return err
	}
	if r.ErrorText != "" {
		return &NavError{URL: safeTarget, Text: r.ErrorText}
	}
	// Same-document fragment navigation returns frameId without a new loaderId and
	// does not fire Page.loadEventFired in Chromium.
	if r.FrameID != "" && r.LoaderID == "" {
		return nil
	}
	return waiter.Wait(ctx, r.FrameID, r.LoaderID, safeTarget, p.b.Conn.Done(), p.b.Conn.Err)
}

// NavError is a navigation failure reported by the engine (net::ERR_*).
type NavError struct{ URL, Text string }

func (e *NavError) Error() string { return fmt.Sprintf("cdp: navigate %s: %s", e.URL, e.Text) }

// Eval evaluates a JavaScript expression (awaiting promises) and returns the JSON value.
func (p *Page) Eval(ctx context.Context, expr string) (json.RawMessage, error) {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	err := p.b.Call(ctx, p.SessionID, "Runtime.evaluate",
		map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true}, &r)
	if err != nil {
		return nil, err
	}
	if len(r.Exception) > 0 {
		return nil, ErrEvalException
	}
	return r.Result.Value, nil
}
