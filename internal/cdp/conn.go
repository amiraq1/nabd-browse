// Package cdp is a minimal Chrome DevTools Protocol client over
// --remote-debugging-pipe, written with the Go standard library only
// (docs/design.md §5, §8.5 البند 5). Chrome reads commands from file
// descriptor 3 and writes responses and events to file descriptor 4; every
// message is one JSON document terminated by a NUL byte.
package cdp

import (
	"bufio"
	"bytes"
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
	// ErrClosed is returned for calls on (or interrupted by the closing of) a Conn.
	ErrClosed = errors.New("cdp: connection closed")
	// ErrMessageTooLarge is the fatal error for a frame above MaxMessageBytes.
	ErrMessageTooLarge = errors.New("cdp: message exceeds size limit")
	// ErrProtocol is the fatal error for an undecodable frame.
	ErrProtocol = errors.New("cdp: protocol violation")
)

// Error is a CDP error response.
type Error struct {
	Method  string
	Code    int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("cdp: %s: %d %s", e.Method, e.Code, e.Message) }

// ConnOptions tunes a Conn. Zero values select defaults.
type ConnOptions struct {
	MaxMessageBytes int           // default 64 MiB
	DefaultTimeout  time.Duration // applied to Call when ctx has no deadline; default 30s
	WriteTimeout    time.Duration // per write when the writer supports deadlines; default 10s
	EventBuffer     int           // per-subscriber buffer; default 256
}

// Event is a CDP event delivered to subscribers.
type Event struct {
	Method    string
	Params    json.RawMessage
	SessionID string
}

type wire struct {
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

type reply struct {
	result json.RawMessage
	err    *Error
}

type subscriber struct {
	ch         chan Event
	dropNotify chan struct{}
	dropped    atomic.Int64
}

type frameTransport interface {
	readMessage() ([]byte, error)
	writeMessage(ctx context.Context, payload []byte) error
	close() error
}

type pipeTransport struct {
	w          io.WriteCloser
	r          io.ReadCloser
	br         *bufio.Reader
	maxBytes   int
	writeTO    time.Duration
	wmu        sync.Mutex
}

func newPipeTransport(w io.WriteCloser, r io.ReadCloser, opts ConnOptions) *pipeTransport {
	return &pipeTransport{
		w:        w,
		r:        r,
		br:       bufio.NewReaderSize(r, 64<<10),
		maxBytes: opts.MaxMessageBytes,
		writeTO:  opts.WriteTimeout,
	}
}

func (p *pipeTransport) readMessage() ([]byte, error) {
	return readFrame(p.br, p.maxBytes)
}

func (p *pipeTransport) writeMessage(ctx context.Context, payload []byte) error {
	frame := make([]byte, len(payload)+1)
	copy(frame, payload)
	frame[len(payload)] = 0
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if d, ok := p.w.(deadliner); ok {
		dl := time.Now().Add(p.writeTO)
		if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
			dl = cd
		}
		_ = d.SetWriteDeadline(dl)
	}
	_, err := p.w.Write(frame)
	return err
}

func (p *pipeTransport) close() error {
	err1 := p.w.Close()
	err2 := p.r.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// Conn is a CDP connection. It is safe for concurrent use.
type Conn struct {
	tr   frameTransport
	opts ConnOptions

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan reply
	subs    map[string][]*subscriber
	err     error
	done    chan struct{}
}

// NewConn starts reading from r. w carries commands to Chrome (fd 3) and r
// carries responses from it (fd 4).
func NewConn(w io.WriteCloser, r io.ReadCloser, opts ConnOptions) *Conn {
	opts = normalizeConnOptions(opts)
	return newConnWithTransport(newPipeTransport(w, r, opts), opts)
}

func normalizeConnOptions(opts ConnOptions) ConnOptions {
	if opts.MaxMessageBytes <= 0 {
		opts.MaxMessageBytes = 64 << 20
	}
	if opts.DefaultTimeout <= 0 {
		opts.DefaultTimeout = 30 * time.Second
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = 10 * time.Second
	}
	if opts.EventBuffer <= 0 {
		opts.EventBuffer = 256
	}
	return opts
}

func newConnWithTransport(tr frameTransport, opts ConnOptions) *Conn {
	opts = normalizeConnOptions(opts)
	c := &Conn{
		tr:      tr,
		opts:    opts,
		pending: map[int64]chan reply{},
		subs:    map[string][]*subscriber{},
		done:    make(chan struct{}),
	}
	go c.readLoop()
	return c
}

// Done is closed when the connection has ended.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err returns the reason the connection ended (nil while open, ErrClosed-wrapping afterwards).
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func readFrame(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice(0)
		buf = append(buf, chunk...)
		if len(buf) > max+1 {
			return nil, ErrMessageTooLarge
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}

func (c *Conn) readLoop() {
	for {
		frame, err := c.tr.readMessage()
		if err != nil {
			c.fail(err)
			return
		}
		if len(bytes.TrimSpace(frame)) == 0 {
			continue
		}
		var m wire
		if err := json.Unmarshal(frame, &m); err != nil {
			c.fail(fmt.Errorf("%w: %v", ErrProtocol, err))
			return
		}
		switch {
		case m.ID != 0:
			c.mu.Lock()
			ch, ok := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if !ok {
				continue // استجابة بلا طلب معلّق (انتهت مهلته)؛ تُهمَل
			}
			rep := reply{result: m.Result}
			if m.Error != nil {
				rep.err = &Error{Code: m.Error.Code, Message: m.Error.Message}
			}
			ch <- rep
		case m.Method != "":
			c.dispatch(Event{Method: m.Method, Params: m.Params, SessionID: m.SessionID})
		}
	}
}

func (c *Conn) dispatch(ev Event) {
	// الإرسال غير حاجب ويتم تحت القفل كي لا يُغلق مشترك قناته أثناء الإرسال.
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.subs[ev.Method] {
		select {
		case s.ch <- ev:
		default:
			s.dropped.Add(1)
			select {
			case s.dropNotify <- struct{}{}:
			default:
			}
		}
	}
}

// fail ends the connection: pending calls get ErrClosed, subscribers' channels close.
func (c *Conn) fail(cause error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	if cause == nil || errors.Is(cause, io.EOF) {
		c.err = ErrClosed
	} else {
		c.err = fmt.Errorf("%w: %v", ErrClosed, cause)
	}
	pend := c.pending
	c.pending = map[int64]chan reply{}
	subs := c.subs
	c.subs = map[string][]*subscriber{}
	close(c.done)
	for _, l := range subs {
		for _, s := range l {
			close(s.ch)
		}
	}
	c.mu.Unlock()
	for _, ch := range pend {
		close(ch)
	}
	_ = c.tr.close()
}

// Close ends the connection. Pending calls fail with ErrClosed.
func (c *Conn) Close() error {
	c.fail(nil)
	return nil
}

type deadliner interface{ SetWriteDeadline(time.Time) error }

// Call sends a command and decodes its result into result (when non-nil).
// sessionID may be empty for browser-level commands.
func (c *Conn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.opts.DefaultTimeout)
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
	ch := make(chan reply, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	forget := func() { c.mu.Lock(); delete(c.pending, id); c.mu.Unlock() }

	frame, err := json.Marshal(wire{ID: id, Method: method, Params: raw, SessionID: sessionID})
	if err != nil {
		forget()
		return fmt.Errorf("cdp: %s: encode: %w", method, err)
	}
	if len(frame) > c.opts.MaxMessageBytes {
		forget()
		return fmt.Errorf("cdp: %s: %w", method, ErrMessageTooLarge)
	}
	if werr := c.tr.writeMessage(ctx, frame); werr != nil {
		forget()
		c.fail(werr)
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

// Subscribe registers for an event method. The returned function unsubscribes.
// The channel is closed when the connection ends. When a subscriber falls
// behind by more than ConnOptions.EventBuffer events, further events are dropped.
func (c *Conn) Subscribe(method string) (<-chan Event, func()) {
	ch, _, unsub := c.subscribe(method)
	return ch, unsub
}

func (c *Conn) subscribe(method string) (<-chan Event, <-chan struct{}, func()) {
	s := &subscriber{
		ch:         make(chan Event, c.opts.EventBuffer),
		dropNotify: make(chan struct{}, 1),
	}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		close(s.ch)
		return s.ch, s.dropNotify, func() {}
	}
	c.subs[method] = append(c.subs[method], s)
	c.mu.Unlock()
	return s.ch, s.dropNotify, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		l := c.subs[method]
		for i, x := range l {
			if x == s {
				c.subs[method] = append(l[:i:i], l[i+1:]...)
				close(s.ch)
				return
			}
		}
	}
}
