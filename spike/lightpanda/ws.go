package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsConn is a minimal RFC 6455 WebSocket client built solely on Go's standard library.
// It supports ws:// TCP endpoints and Unix domain sockets, masked client frames,
// fragmented server messages, and ping/pong/close control frames.
type wsConn struct {
	raw        net.Conn
	br         *bufio.Reader
	maxMsgSize int
	writeTO    time.Duration

	wmu       sync.Mutex
	closeOnce sync.Once
	closed    bool
	cmu       sync.Mutex
}

// dialWS connects and performs the RFC 6455 handshake while preserving buffered reader state.
func dialWS(ctx context.Context, target string, maxMsgSize int, writeTO time.Duration) (conn *wsConn, resolvedURL string, discoveryNote string, err error) {
	if maxMsgSize <= 0 {
		maxMsgSize = 64 << 20
	}
	if writeTO <= 0 {
		writeTO = 10 * time.Second
	}

	network, addr, reqURI, hostHeader, err := parseTarget(target)
	if err != nil {
		return nil, "", "", err
	}

	if reqURI == "/" {
		discURL, note := discoverWSPath(ctx, network, addr, hostHeader)
		discoveryNote = note
		if discURL != "" {
			if u, perr := url.Parse(discURL); perr == nil && u.RequestURI() != "" {
				reqURI = u.RequestURI()
			}
		}
	}

	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, "", discoveryNote, fmt.Errorf("ws dial %s (%s): %w", target, network, err)
	}

	br, err := handshakeWithReader(ctx, raw, hostHeader, reqURI)
	if err != nil {
		_ = raw.Close()
		return nil, "", discoveryNote, err
	}

	if network == "unix" {
		resolvedURL = "unix://" + addr + reqURI
	} else {
		resolvedURL = "ws://" + hostHeader + reqURI
	}

	return &wsConn{
		raw:        raw,
		br:         br,
		maxMsgSize: maxMsgSize,
		writeTO:    writeTO,
	}, resolvedURL, discoveryNote, nil
}

func parseTarget(target string) (network, addr, reqURI, hostHeader string, err error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", "", "", "", errors.New("empty websocket target")
	}
	if strings.HasPrefix(t, "unix://") {
		p := strings.TrimPrefix(t, "unix://")
		if p == "" {
			return "", "", "", "", errors.New("empty unix socket path")
		}
		return "unix", p, "/", "localhost", nil
	}
	if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") {
		return "unix", t, "/", "localhost", nil
	}

	if !strings.Contains(t, "://") {
		t = "ws://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", "", "", "", fmt.Errorf("parse target %q: %w", target, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
	default:
		return "", "", "", "", fmt.Errorf("unsupported scheme %q (expected ws, http, or unix)", u.Scheme)
	}
	if u.Host == "" {
		return "", "", "", "", fmt.Errorf("target %q missing host", target)
	}
	reqURI = u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	return "tcp", u.Host, reqURI, u.Host, nil
}

func discoverWSPath(ctx context.Context, network, addr, hostHeader string) (wsURL string, note string) {
	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(c, network, addr)
			},
			DisableKeepAlives: true,
		},
		Timeout: 3 * time.Second,
	}
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, "http://"+hostHeader+"/json/version", nil)
	if err != nil {
		return "", fmt.Sprintf("/json/version req err: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Sprintf("/json/version unreachable (%v); falling back to /", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Sprintf("/json/version HTTP %d; falling back to /", resp.StatusCode)
	}
	var ver struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
		Browser              string `json:"Browser"`
	}
	if err := json.Unmarshal(body, &ver); err != nil {
		return "", fmt.Sprintf("/json/version invalid JSON (%v); falling back to /", err)
	}
	if ver.WebSocketDebuggerURL == "" {
		return "", fmt.Sprintf("/json/version HTTP 200 (Browser=%q) without webSocketDebuggerUrl; using /", ver.Browser)
	}
	return ver.WebSocketDebuggerURL, fmt.Sprintf("/json/version HTTP 200 -> %s (Browser=%q)", ver.WebSocketDebuggerURL, ver.Browser)
}

func handshakeWithReader(ctx context.Context, raw net.Conn, hostHeader, reqURI string) (*bufio.Reader, error) {
	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
		defer func() { _ = raw.SetDeadline(time.Time{}) }()
	}

	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n\r\n",
		reqURI, hostHeader, wsKey,
	)
	if _, err := io.WriteString(raw, reqStr); err != nil {
		return nil, fmt.Errorf("ws handshake write: %w", err)
	}

	br := bufio.NewReaderSize(raw, 64<<10)
	dummyReq, _ := http.NewRequest(http.MethodGet, "http://"+hostHeader+reqURI, nil)
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		return nil, fmt.Errorf("ws handshake read: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("ws handshake rejected: HTTP %d (%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("ws handshake invalid Upgrade header %q", resp.Header.Get("Upgrade"))
	}
	if !headerContainsToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, fmt.Errorf("ws handshake invalid Connection header %q", resp.Header.Get("Connection"))
	}
	wantAccept := computeAcceptKey(wsKey)
	gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept"))
	if gotAccept != wantAccept {
		return nil, fmt.Errorf("ws handshake Sec-WebSocket-Accept mismatch: got %q want %q", gotAccept, wantAccept)
	}
	return br, nil
}

func computeAcceptKey(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// ReadMessage reads the next complete WebSocket text or binary message, handling
// fragmented frames and control frames (ping, pong, close) automatically.
func (c *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	inFrag := false

	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}

		switch opcode {
		case 0x8: // Close
			_ = c.writeControlFrame(0x8, nil)
			return nil, io.EOF
		case 0x9: // Ping
			_ = c.writeControlFrame(0xA, payload)
			continue
		case 0xA: // Pong
			continue
		case 0x1, 0x2: // Text or Binary
			if inFrag {
				return nil, errors.New("ws: new data frame while fragmented message incomplete")
			}
			if fin {
				return payload, nil
			}
			msg = append(msg[:0], payload...)
			inFrag = true
		case 0x0: // Continuation
			if !inFrag {
				return nil, errors.New("ws: unexpected continuation frame")
			}
			if len(msg)+len(payload) > c.maxMsgSize {
				return nil, fmt.Errorf("ws: fragmented message exceeds %d bytes", c.maxMsgSize)
			}
			msg = append(msg, payload...)
			if fin {
				out := make([]byte, len(msg))
				copy(out, msg)
				return out, nil
			}
		default:
			return nil, fmt.Errorf("ws: unsupported opcode 0x%x", opcode)
		}
	}
}

func (c *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > uint64(c.maxMsgSize) {
		return false, 0, nil, fmt.Errorf("ws: frame size %d exceeds max %d", length, c.maxMsgSize)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	if length > 0 {
		payload = make([]byte, int(length))
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

// WriteText sends a masked WebSocket text frame.
func (c *wsConn) WriteText(data []byte) error {
	return c.writeFrame(0x1, data)
}

func (c *wsConn) writeControlFrame(opcode byte, data []byte) error {
	if len(data) > 125 {
		data = data[:125]
	}
	return c.writeFrame(opcode, data)
}

func (c *wsConn) writeFrame(opcode byte, data []byte) error {
	c.cmu.Lock()
	closed := c.closed
	c.cmu.Unlock()
	if closed {
		return errors.New("ws: connection closed")
	}

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}

	n := len(data)
	headerLen := 2 + 4
	switch {
	case n >= 126 && n <= 65535:
		headerLen += 2
	case n > 65535:
		headerLen += 8
	}

	frame := make([]byte, headerLen+n)
	frame[0] = 0x80 | (opcode & 0x0F)
	idx := 2
	switch {
	case n < 126:
		frame[1] = 0x80 | byte(n)
	case n <= 65535:
		frame[1] = 0x80 | 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(n))
		idx = 4
	default:
		frame[1] = 0x80 | 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(n))
		idx = 10
	}
	copy(frame[idx:idx+4], maskKey[:])
	idx += 4
	for i := 0; i < n; i++ {
		frame[idx+i] = data[i] ^ maskKey[i%4]
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.writeTO > 0 {
		_ = c.raw.SetWriteDeadline(time.Now().Add(c.writeTO))
		defer func() { _ = c.raw.SetWriteDeadline(time.Time{}) }()
	}
	_, err := c.raw.Write(frame)
	return err
}

func (c *wsConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.writeControlFrame(0x8, nil)
		c.cmu.Lock()
		c.closed = true
		c.cmu.Unlock()
		_ = c.raw.Close()
	})
	return nil
}
