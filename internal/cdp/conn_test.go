package cdp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeChrome يحاكي الطرف الآخر: يقرأ أوامر الـ Conn (fd 3) ويكتب ردوداً (fd 4).
type fakeChrome struct {
	t     *testing.T
	cmdR  *os.File // نقرأ منه ما يكتبه Conn
	respW *os.File // نكتب إليه ما يقرأه Conn
	br    *bufio.Reader
	cmdW  *os.File
	respR *os.File
}

func newFake(t *testing.T, opts ConnOptions) (*Conn, *fakeChrome) {
	t.Helper()
	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	respR, respW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	c := NewConn(cmdW, respR, opts)
	f := &fakeChrome{t: t, cmdR: cmdR, respW: respW, br: bufio.NewReader(cmdR), cmdW: cmdW, respR: respR}
	t.Cleanup(func() { c.Close(); cmdR.Close(); respW.Close() })
	return c, f
}

// tryReq reads one request frame and returns an error instead of failing the test,
// so it is safe to call from goroutines other than the test goroutine.
func (f *fakeChrome) tryReq() (wire, error) {
	f.cmdR.SetReadDeadline(time.Now().Add(5 * time.Second))
	frame, err := readFrame(f.br, 1<<28)
	if err != nil {
		return wire{}, fmt.Errorf("fake read: %w", err)
	}
	var m wire
	if err := json.Unmarshal(frame, &m); err != nil {
		return wire{}, fmt.Errorf("fake decode: %w (%q)", err, frame)
	}
	return m, nil
}

func (f *fakeChrome) req() wire {
	f.t.Helper()
	m, err := f.tryReq()
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

func (f *fakeChrome) sendRaw(b []byte) {
	f.t.Helper()
	if _, err := f.respW.Write(append(b, 0)); err != nil {
		f.t.Fatalf("fake write: %v", err)
	}
}

func (f *fakeChrome) send(v any) {
	f.t.Helper()
	b, _ := json.Marshal(v)
	f.sendRaw(b)
}

func (f *fakeChrome) reply(id int64, result any) {
	f.send(map[string]any{"id": id, "result": result})
}

func TestCallRoundTripAndSession(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	go func() {
		m := f.req()
		if m.Method != "Page.navigate" || m.SessionID != "S1" {
			t.Errorf("request = %+v", m)
		}
		f.reply(m.ID, map[string]any{"frameId": "F"})
	}()
	var out struct {
		FrameID string `json:"frameId"`
	}
	if err := c.Call(context.Background(), "S1", "Page.navigate", map[string]string{"url": "about:blank"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.FrameID != "F" {
		t.Fatalf("out = %+v", out)
	}
}

func TestConcurrentCallsOutOfOrder(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	const n = 8
	go func() {
		var ids []int64
		for i := 0; i < n; i++ {
			ids = append(ids, f.req().ID)
		}
		for i := n - 1; i >= 0; i-- { // ردود معكوسة
			f.reply(ids[i], map[string]any{"id": ids[i]})
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out struct {
				ID int64 `json:"id"`
			}
			if err := c.Call(context.Background(), "", "X.y", nil, &out); err != nil {
				t.Error(err)
			}
			if out.ID == 0 {
				t.Error("empty result")
			}
		}()
	}
	wg.Wait()
}

func TestProtocolErrorIsTyped(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	go func() {
		m := f.req()
		f.send(map[string]any{"id": m.ID, "error": map[string]any{"code": -32601, "message": "not found"}})
	}()
	err := c.Call(context.Background(), "", "Nope.nope", nil, nil)
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != -32601 || ce.Method != "Nope.nope" || !strings.Contains(ce.Message, "not found") {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-c.Done():
		t.Fatal("a CDP error must not close the connection")
	default:
	}
}

func TestEventsSubscribeUnsubscribeAndClose(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	ev, unsub := c.Subscribe("Page.loadEventFired")
	f.send(map[string]any{"method": "Other.event", "params": map[string]any{}})
	f.send(map[string]any{"method": "Page.loadEventFired", "params": map[string]any{"timestamp": 1}, "sessionId": "S9"})
	select {
	case e := <-ev:
		if e.SessionID != "S9" || e.Method != "Page.loadEventFired" || !strings.Contains(string(e.Params), "timestamp") {
			t.Fatalf("event = %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no event")
	}
	unsub()
	if _, ok := <-ev; ok {
		t.Fatal("channel should be closed after unsubscribe")
	}
	ev2, _ := c.Subscribe("A.b")
	c.Close()
	if _, ok := <-ev2; ok {
		t.Fatal("channel should be closed after Close")
	}
	ev3, _ := c.Subscribe("A.b") // بعد الإغلاق
	if _, ok := <-ev3; ok {
		t.Fatal("subscribe after close must return a closed channel")
	}
}

func TestSlowSubscriberDoesNotBlock(t *testing.T) {
	c, f := newFake(t, ConnOptions{EventBuffer: 2})
	ev, _ := c.Subscribe("E.e")
	for i := 0; i < 50; i++ {
		f.send(map[string]any{"method": "E.e", "params": map[string]any{"i": i}})
	}
	// الاتصال ما زال يعمل رغم امتلاء المشترك
	go func() { m := f.req(); f.reply(m.ID, map[string]any{}) }()
	if err := c.Call(context.Background(), "", "Ping.ping", nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(ev) != 2 {
		t.Fatalf("buffered = %d, want 2", len(ev))
	}
}

func TestContextTimeoutThenLateReplyIgnored(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- c.Call(ctx, "", "Slow.call", nil, nil) }()
	slow := f.req()
	err := <-errc
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	f.reply(slow.ID, map[string]any{"late": true}) // رد متأخر يُهمل
	go func() { m := f.req(); f.reply(m.ID, map[string]any{"ok": true}) }()
	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.Call(context.Background(), "", "Fast.call", nil, &out); err != nil || !out.OK {
		t.Fatalf("follow-up call: %v %+v", err, out)
	}
}

func TestDefaultTimeoutApplies(t *testing.T) {
	c, f := newFake(t, ConnOptions{DefaultTimeout: 150 * time.Millisecond})
	go func() { _, _ = f.tryReq() }() // يقرأ ولا يرد
	start := time.Now()
	err := c.Call(context.Background(), "", "Hang.hang", nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("default timeout not applied")
	}
}

func TestRemoteEOFFailsPendingAndFutureCalls(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "", "Wait.wait", nil, nil) }()
	f.req()
	f.respW.Close() // انقطاع من جهة Chrome
	if err := <-errc; !errors.Is(err, ErrClosed) {
		t.Fatalf("pending err = %v", err)
	}
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("Done not closed")
	}
	if err := c.Call(context.Background(), "", "After.close", nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close err = %v", err)
	}
}

func TestCloseFailsPending(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "", "Wait.wait", nil, nil) }()
	f.req()
	c.Close()
	if err := <-errc; !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v", err)
	}
	c.Close() // idempotent
}

func TestOversizeInboundClosesConnection(t *testing.T) {
	c, f := newFake(t, ConnOptions{MaxMessageBytes: 1024})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "", "Big.big", nil, nil) }()
	f.req()
	go func() { f.respW.Write([]byte(`{"id":1,"result":{"x":"` + strings.Repeat("a", 4096) + `"}}` + "\x00")) }()
	if err := <-errc; !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(c.Err().Error(), ErrMessageTooLarge.Error()) {
		t.Fatalf("cause = %v", c.Err())
	}
}

func TestLargeValidMessageAcrossBufferBoundary(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	big := strings.Repeat("ع", 100_000) // أكبر من المخزن المؤقت 64KiB
	go func() {
		m := f.req()
		f.reply(m.ID, map[string]any{"data": big})
	}()
	var out struct {
		Data string `json:"data"`
	}
	if err := c.Call(context.Background(), "", "Big.ok", nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Data != big {
		t.Fatalf("len=%d want %d", len(out.Data), len(big))
	}
}

func TestMalformedJSONClosesWithProtocolError(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "", "Bad.bad", nil, nil) }()
	f.req()
	f.sendRaw([]byte(`{"id": 1, `))
	if err := <-errc; !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(c.Err().Error(), ErrProtocol.Error()) {
		t.Fatalf("cause = %v", c.Err())
	}
}

func TestPartialFrameAtEOF(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "", "Part.part", nil, nil) }()
	f.req()
	f.respW.Write([]byte(`{"id":1,"res`)) // بلا NUL
	f.respW.Close()
	if err := <-errc; !errors.Is(err, ErrClosed) || !strings.Contains(c.Err().Error(), io.ErrUnexpectedEOF.Error()) {
		t.Fatalf("err = %v / cause = %v", err, c.Err())
	}
}

func TestEmptyFramesAndUnknownIDsIgnored(t *testing.T) {
	c, f := newFake(t, ConnOptions{})
	go func() {
		m := f.req()
		f.sendRaw(nil)                                                 // إطار فارغ
		f.send(map[string]any{"id": 9999, "result": map[string]any{}}) // معرّف غير معروف
		f.reply(m.ID, map[string]any{"ok": true})
	}()
	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.Call(context.Background(), "", "Mixed.mixed", nil, &out); err != nil || !out.OK {
		t.Fatalf("err=%v out=%+v", err, out)
	}
}

func TestOutboundOversizeIsRejectedWithoutClosing(t *testing.T) {
	c, f := newFake(t, ConnOptions{MaxMessageBytes: 256})
	err := c.Call(context.Background(), "", "Big.out", map[string]string{"x": strings.Repeat("a", 1000)}, nil)
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("err = %v", err)
	}
	go func() { m := f.req(); f.reply(m.ID, map[string]any{}) }()
	if err := c.Call(context.Background(), "", "Small.ok", nil, nil); err != nil {
		t.Fatalf("connection should still work: %v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }
func (failWriter) Close() error              { return nil }

func TestWriteFailureClosesConnection(t *testing.T) {
	// لا نعتمد على EPIPE من نظام التشغيل (سلوكه يختلف داخل PRoot)؛ نحقن كاتباً فاشلاً.
	rSide, peerSide := net.Pipe()
	defer peerSide.Close()
	c := NewConn(failWriter{}, rSide, ConnOptions{})
	defer c.Close()
	err := c.Call(context.Background(), "", "Dead.dead", nil, nil)
	if !errors.Is(err, ErrClosed) || !strings.Contains(err.Error(), "broken pipe") {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-c.Done():
	default:
		t.Fatal("a write failure must end the connection")
	}
}

func TestWriteTimeoutWithDeadlineConn(t *testing.T) {
	// net.Pipe supports SetWriteDeadline on all platforms (unlike anonymous os.Pipe on Windows).
	cSide, peerSide := net.Pipe()
	defer peerSide.Close()
	c := NewConn(cSide, cSide, ConnOptions{WriteTimeout: 100 * time.Millisecond})
	defer c.Close()

	err := c.Call(context.Background(), "", "Flood.flood", map[string]string{"x": "hello"}, nil)
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("expected write timeout to close the connection, err = %v", err)
	}
}
