package cdp

import (
	"context"
	"encoding/json"
	"fmt"
)

// Page is an attached page target (flattened session).
type Page struct {
	b         *Browser
	TargetID  string
	SessionID string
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
		return nil, err
	}
	p := &Page{b: b, TargetID: t.TargetID, SessionID: a.SessionID}
	if err := b.Call(ctx, a.SessionID, "Page.enable", nil, nil); err != nil {
		return nil, err
	}
	return p, nil
}

// Navigate loads url and waits for the load event. A navigation that the
// engine rejects (for example a proxy tunnel failure) returns NavError.
func (p *Page) Navigate(ctx context.Context, url string) error {
	ev, unsub := p.b.Subscribe("Page.loadEventFired")
	defer unsub()
	var r struct {
		ErrorText string `json:"errorText"`
	}
	if err := p.b.Call(ctx, p.SessionID, "Page.navigate", map[string]any{"url": url}, &r); err != nil {
		return err
	}
	if r.ErrorText != "" {
		return &NavError{URL: url, Text: r.ErrorText}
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
		case <-ctx.Done():
			return fmt.Errorf("cdp: navigate %s: %w", url, ctx.Err())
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
		return nil, fmt.Errorf("cdp: eval exception: %s", r.Exception)
	}
	return r.Result.Value, nil
}
