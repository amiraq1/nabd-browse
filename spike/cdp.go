package main

// كود تجريبي قابل للحذف (Spike v0.2). نقل CDP خام عبر --remote-debugging-pipe.
// البروتوكول: رسائل JSON منتهية بالبايت NUL؛ Chrome يقرأ من fd 3 ويكتب إلى fd 4.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

const defaultChrome = "/data/data/com.termux/files/usr/bin/chromium-browser"

func chromePath() string {
	if p := os.Getenv("CHROME"); p != "" {
		return p
	}
	return defaultChrome
}

type msg struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpErr         `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
}

type cdpErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type limitedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.b.Len() < 64<<10 {
		l.b.Write(p)
	}
	return len(p), nil
}
func (l *limitedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type Browser struct {
	Cmd     *exec.Cmd
	Stderr  *limitedBuf
	UserDir string
	StartAt time.Time

	w    *os.File // نكتب إلى Chrome
	r    *os.File // نقرأ من Chrome
	mu   sync.Mutex
	id   int64
	pend map[int64]chan msg
	subs map[string][]chan msg
	done chan struct{}
}

// Launch يطلق Chrome بالأعلام الأساسية + extra. pipe=false يعني بلا --remote-debugging-pipe.
func Launch(pipe bool, extra ...string) (*Browser, error) {
	dir, err := os.MkdirTemp("", "nbspike-*")
	if err != nil {
		return nil, err
	}
	args := []string{
		"--headless=new", "--no-sandbox", "--disable-gpu",
		"--user-data-dir=" + dir, "--no-first-run", "--no-default-browser-check",
		"--disable-extensions",
	}
	args = append(args, extra...)
	b := &Browser{UserDir: dir, Stderr: &limitedBuf{}, pend: map[int64]chan msg{}, subs: map[string][]chan msg{}, done: make(chan struct{})}
	cmd := exec.Command(chromePath(), args...)
	cmd.Stderr = b.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var childR, childW *os.File
	if pipe {
		cmd.Args = append(cmd.Args, "--remote-debugging-pipe")
		toChromeR, toChromeW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		fromChromeR, fromChromeW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		childR, childW = toChromeR, fromChromeW // fd3 = toChromeR ، fd4 = fromChromeW
		cmd.ExtraFiles = []*os.File{childR, childW}
		b.w, b.r = toChromeW, fromChromeR
	}
	cmd.Args = append(cmd.Args, "about:blank")
	b.Cmd = cmd
	b.StartAt = time.Now()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if pipe {
		childR.Close()
		childW.Close()
		go b.readLoop()
	} else {
		close(b.done)
	}
	return b, nil
}

func (b *Browser) readLoop() {
	defer close(b.done)
	rd := bufio.NewReaderSize(b.r, 1<<20)
	for {
		line, err := rd.ReadBytes(0)
		if err != nil {
			b.mu.Lock()
			for id, ch := range b.pend {
				ch <- msg{ID: id, Error: &cdpErr{Code: -1, Message: "pipe closed: " + err.Error()}}
				delete(b.pend, id)
			}
			b.mu.Unlock()
			return
		}
		line = bytes.TrimRight(line, "\x00")
		var m msg
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		b.mu.Lock()
		if m.ID != 0 {
			if ch, ok := b.pend[m.ID]; ok {
				ch <- m
				delete(b.pend, m.ID)
			}
		} else if m.Method != "" {
			for _, ch := range b.subs[m.Method] {
				select {
				case ch <- m:
				default:
				}
			}
		}
		b.mu.Unlock()
	}
}

// Call يرسل أمراً ويرجع النتيجة (JSON خام).
func (b *Browser) Call(ctx context.Context, session, method string, params any) (json.RawMessage, error) {
	if b.w == nil {
		return nil, errors.New("no pipe")
	}
	b.mu.Lock()
	b.id++
	id := b.id
	ch := make(chan msg, 1)
	b.pend[id] = ch
	b.mu.Unlock()
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	if session != "" {
		req["sessionId"] = session
	}
	raw, _ := json.Marshal(req)
	raw = append(raw, 0)
	if _, err := b.w.Write(raw); err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %d %s", method, m.Error.Code, m.Error.Message)
		}
		return m.Result, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

// Subscribe يشترك في حدث؛ يرجع قناة ودالة إلغاء.
func (b *Browser) Subscribe(method string) (chan msg, func()) {
	ch := make(chan msg, 64)
	b.mu.Lock()
	b.subs[method] = append(b.subs[method], ch)
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		l := b.subs[method]
		for i, c := range l {
			if c == ch {
				b.subs[method] = append(l[:i], l[i+1:]...)
				break
			}
		}
	}
}

// NewPage ينشئ هدفاً ويرجع sessionId (وضع flatten).
func (b *Browser) NewPage(ctx context.Context) (string, error) {
	r, err := b.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"})
	if err != nil {
		return "", err
	}
	var t struct {
		TargetID string `json:"targetId"`
	}
	json.Unmarshal(r, &t)
	r, err = b.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true})
	if err != nil {
		return "", err
	}
	var a struct {
		SessionID string `json:"sessionId"`
	}
	json.Unmarshal(r, &a)
	if _, err = b.Call(ctx, a.SessionID, "Page.enable", nil); err != nil {
		return "", err
	}
	return a.SessionID, nil
}

// Navigate يتنقل وينتظر load (أو يرجع errorText).
func (b *Browser) Navigate(ctx context.Context, session, url string) (errText string, err error) {
	ev, cancel := b.Subscribe("Page.loadEventFired")
	defer cancel()
	r, err := b.Call(ctx, session, "Page.navigate", map[string]any{"url": url})
	if err != nil {
		return "", err
	}
	var n struct {
		ErrorText string `json:"errorText"`
	}
	json.Unmarshal(r, &n)
	if n.ErrorText != "" {
		return n.ErrorText, nil
	}
	for {
		select {
		case m := <-ev:
			if m.SessionID == session {
				return "", nil
			}
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

// Eval ينفذ تعبيراً ويرجع القيمة (للتجارب فقط).
func (b *Browser) Eval(ctx context.Context, session, expr string) (json.RawMessage, error) {
	r, err := b.Call(ctx, session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true})
	if err != nil {
		return nil, err
	}
	var e struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	json.Unmarshal(r, &e)
	if len(e.Exception) > 0 {
		return nil, fmt.Errorf("js exception: %s", e.Exception)
	}
	return e.Result.Value, nil
}

func (b *Browser) Pid() int { return b.Cmd.Process.Pid }

// Close يقتل مجموعة العمليات كلها وينظف الملف الشخصي المؤقت.
func (b *Browser) Close() {
	if b.Cmd != nil && b.Cmd.Process != nil {
		syscall.Kill(-b.Cmd.Process.Pid, syscall.SIGKILL)
		b.Cmd.Wait()
	}
	if b.w != nil {
		b.w.Close()
	}
	if b.r != nil {
		b.r.Close()
	}
	os.RemoveAll(b.UserDir)
}
