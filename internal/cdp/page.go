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

// Navigate loads rawURL and waits for the load event. A navigation that the
// engine rejects (for example a proxy tunnel failure) returns NavError.
func (p *Page) Navigate(ctx context.Context, rawURL string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.b.opts.DefaultTimeout)
		defer cancel()
	}
	safeTarget := sanitizeURLForError(rawURL)
	ev, dropped, unsub := p.b.subscribe("Page.loadEventFired")
	defer unsub()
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
	for {
		select {
		case e, ok := <-ev:
			if !ok {
				return p.b.Err()
			}
			if e.SessionID == p.SessionID {
				return nil
			}
		case <-dropped:
			return fmt.Errorf("cdp: navigate %s: load event dropped", safeTarget)
		case <-ctx.Done():
			return fmt.Errorf("cdp: navigate %s: %w", safeTarget, ctx.Err())
		}
	}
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
