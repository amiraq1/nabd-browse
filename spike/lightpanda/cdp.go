package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errCDPClosed   = errors.New("cdp: connection closed")
	errCDPProtocol = errors.New("cdp: protocol violation")
)

type cdpError struct {
	Method  string
	Code    int
	Message string
}

func (e *cdpError) Error() string {
	return fmt.Sprintf("cdp: %s: %d %s", e.Method, e.Code, e.Message)
}

type cdpEvent struct {
	Method    string
	Params    json.RawMessage
	SessionID string
}

type cdpWire struct {
	ID     int64           `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
}

type cdpReply struct {
	result json.RawMessage
	err    *cdpError
}

type cdpSub struct {
	ch      chan cdpEvent
	dropped atomic.Int64
}

// cdpConn is a minimal CDP JSON-RPC multiplexer over wsConn, matching
// internal/cdp/conn.go semantics (flattened sessionId + event subscriptions).
type cdpConn struct {
	ws             *wsConn
	defaultTimeout time.Duration
	eventBuf       int

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan cdpReply
	subs    map[string][]*cdpSub
	err     error
	done    chan struct{}
}

func newCDPConn(ws *wsConn) *cdpConn {
	c := &cdpConn{
		ws:             ws,
		defaultTimeout: 20 * time.Second,
		eventBuf:       256,
		pending:        make(map[int64]chan cdpReply),
		subs:           make(map[string][]*cdpSub),
		done:           make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *cdpConn) Done() <-chan struct{} { return c.done }

func (c *cdpConn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *cdpConn) readLoop() {
	for {
		msg, err := c.ws.ReadMessage()
		if err != nil {
			c.fail(err)
			return
		}
		if len(msg) == 0 {
			continue
		}
		var m cdpWire
		if err := json.Unmarshal(msg, &m); err != nil {
			c.fail(fmt.Errorf("%w: %v", errCDPProtocol, err))
			return
		}
		switch {
		case m.ID != 0:
			c.mu.Lock()
			ch, ok := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if !ok {
				continue
			}
			rep := cdpReply{result: m.Result}
			if m.Error != nil {
				rep.err = &cdpError{Code: m.Error.Code, Message: m.Error.Message}
			}
			ch <- rep
		case m.Method != "":
			c.dispatch(cdpEvent{Method: m.Method, Params: m.Params, SessionID: m.SessionID})
		}
	}
}

func (c *cdpConn) dispatch(ev cdpEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.subs[ev.Method] {
		select {
		case s.ch <- ev:
		default:
			s.dropped.Add(1)
		}
	}
}

func (c *cdpConn) fail(cause error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	if cause == nil || errors.Is(cause, io.EOF) {
		c.err = errCDPClosed
	} else {
		c.err = fmt.Errorf("%w: %v", errCDPClosed, cause)
	}
	pend := c.pending
	c.pending = make(map[int64]chan cdpReply)
	subs := c.subs
	c.subs = make(map[string][]*cdpSub)
	close(c.done)
	for _, list := range subs {
		for _, s := range list {
			close(s.ch)
		}
	}
	c.mu.Unlock()

	for _, ch := range pend {
		close(ch)
	}
	_ = c.ws.Close()
}

func (c *cdpConn) Close() error {
	c.fail(nil)
	return nil
}

func (c *cdpConn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
		defer cancel()
	}
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("cdp: %s: encode params: %w", method, err)
		}
		raw = b
	}

	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	c.nextID++
	id := c.nextID
	ch := make(chan cdpReply, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	forget := func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}

	frame, err := json.Marshal(cdpWire{
		ID:        id,
		Method:    method,
		Params:    raw,
		SessionID: sessionID,
	})
	if err != nil {
		forget()
		return fmt.Errorf("cdp: %s: encode: %w", method, err)
	}

	if err := c.ws.WriteText(frame); err != nil {
		forget()
		c.fail(err)
		return c.Err()
	}

	select {
	case rep, ok := <-ch:
		if !ok {
			return c.Err()
		}
		if rep.err != nil {
			rep.err.Method = method
			return rep.err
		}
		if result != nil && len(rep.result) > 0 {
			if err := json.Unmarshal(rep.result, result); err != nil {
				return fmt.Errorf("cdp: %s: decode result: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		forget()
		return fmt.Errorf("cdp: %s: %w", method, ctx.Err())
	case <-c.done:
		forget()
		return c.Err()
	}
}

func (c *cdpConn) Subscribe(method string) (<-chan cdpEvent, func()) {
	s := &cdpSub{ch: make(chan cdpEvent, c.eventBuf)}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		close(s.ch)
		return s.ch, func() {}
	}
	c.subs[method] = append(c.subs[method], s)
	c.mu.Unlock()

	return s.ch, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		list := c.subs[method]
		for i, x := range list {
			if x == s {
				c.subs[method] = append(list[:i:i], list[i+1:]...)
				close(s.ch)
				return
			}
		}
	}
}
