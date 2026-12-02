package cdp

// A minimal RFC 6455 WebSocket client built on the Go standard library, used
// only for engines that expose CDP over a WebSocket instead of
// --remote-debugging-pipe (Lightpanda: `serve`).
//
// # Why a stream adapter
//
// Conn speaks a NUL-terminated JSON frame stream. Lightpanda speaks one JSON
// document per WebSocket text message. JSON never contains a NUL byte, so a
// WebSocket can be projected onto the same byte stream: every completed
// message is followed by a NUL on read, and every NUL-terminated frame on
// write becomes one text message. That keeps Conn (and therefore every
// existing caller) unchanged.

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

// ErrWSProtocol is returned for a WebSocket framing violation.
var ErrWSProtocol = errors.New("cdp: websocket protocol violation")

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

// dialWS performs the handshake against a ws:// or unix:// target. reqURI is
// the HTTP request path of the upgrade (Lightpanda serves CDP on "/").
func dialWS(ctx context.Context, network, addr, reqURI, hostHeader string, maxMsgSize int, writeTO time.Duration) (*wsConn, error) {
	if maxMsgSize <= 0 {
		maxMsgSize = 64 << 20
	}
	if writeTO <= 0 {
		writeTO = 10 * time.Second
	}
	if reqURI == "" {
		reqURI = "/"
	}
	if hostHeader == "" {
		hostHeader = "localhost"
	}

	var d net.Dialer
	raw, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("cdp: ws dial %s: %w", addr, err)
	}
	br, err := wsHandshake(ctx, raw, hostHeader, reqURI)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &wsConn{raw: raw, br: br, maxMsgSize: maxMsgSize, writeTO: writeTO}, nil
}

func wsHandshake(ctx context.Context, raw net.Conn, hostHeader, reqURI string) (*bufio.Reader, error) {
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
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		reqURI, hostHeader, wsKey)
	if _, err := io.WriteString(raw, reqStr); err != nil {
		return nil, fmt.Errorf("cdp: ws handshake write: %w", err)
	}

	br := bufio.NewReaderSize(raw, 64<<10)
	dummyReq, _ := http.NewRequest(http.MethodGet, "http://"+hostHeader+reqURI, nil)
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		return nil, fmt.Errorf("cdp: ws handshake read: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("cdp: ws handshake rejected: HTTP %d (%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("%w: invalid Upgrade header %q", ErrWSProtocol, resp.Header.Get("Upgrade"))
	}
	if !headerHasToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, fmt.Errorf("%w: invalid Connection header %q", ErrWSProtocol, resp.Header.Get("Connection"))
	}
	if got, want := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")), wsAcceptKey(wsKey); got != want {
		// Do not echo the received value: it is attacker-controlled.
		return nil, fmt.Errorf("%w: Sec-WebSocket-Accept mismatch", ErrWSProtocol)
	}
	return br, nil
}

func wsAcceptKey(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerHasToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// ReadMessage returns the next complete text/binary message, transparently
// answering ping frames and reassembling fragmented messages.
func (c *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	inFrag := false
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x8: // close
			_ = c.writeControlFrame(0x8, nil)
			return nil, io.EOF
		case 0x9: // ping
			_ = c.writeControlFrame(0xA, payload)
			continue
		case 0xA: // pong
			continue
		case 0x1, 0x2: // text, binary
			if inFrag {
				return nil, fmt.Errorf("%w: new data frame during fragmented message", ErrWSProtocol)
			}
			if fin {
				return payload, nil
			}
			msg = append(msg[:0], payload...)
			inFrag = true
		case 0x0: // continuation
			if !inFrag {
				return nil, fmt.Errorf("%w: unexpected continuation frame", ErrWSProtocol)
			}
			if len(msg)+len(payload) > c.maxMsgSize {
				return nil, ErrMessageTooLarge
			}
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("%w: unsupported opcode 0x%x", ErrWSProtocol, opcode)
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
		return false, 0, nil, ErrMessageTooLarge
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

func (c *wsConn) WriteText(data []byte) error { return c.writeFrame(0x1, data) }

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
		return ErrClosed
	}

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}
	n := len(data)
	headerLen := 6
	switch {
	case n >= 126 && n <= 65535:
		headerLen = 8
	case n > 65535:
		headerLen = 14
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

// wsStream presents a wsConn as an io.ReadWriteCloser carrying NUL-terminated
// JSON frames, which is exactly what Conn expects.
type wsStream struct {
	c *wsConn

	mu   sync.Mutex
	pend []byte // remaining bytes of the message currently being read
}

func newWSStream(c *wsConn) *wsStream { return &wsStream{c: c} }

func (s *wsStream) Read(p []byte) (int, error) {
	for len(s.pend) == 0 {
		msg, err := s.c.ReadMessage()
		if err != nil {
			return 0, err
		}
		s.pend = append(msg, 0)
	}
	n := copy(p, s.pend)
	s.pend = s.pend[n:]
	return n, nil
}

func (s *wsStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := len(p)
	// Conn writes exactly one complete frame per call, terminated by NUL.
	// Split defensively so one Write can never smuggle a second message.
	for len(p) > 0 {
		i := 0
		for i < len(p) && p[i] != 0 {
			i++
		}
		if i > 0 {
			if err := s.c.WriteText(p[:i]); err != nil {
				return 0, err
			}
		}
		if i == len(p) {
			break
		}
		p = p[i+1:]
	}
	return total, nil
}

func (s *wsStream) Close() error { return s.c.Close() }

// SetWriteDeadline satisfies the deadliner interface Conn looks for.
func (s *wsStream) SetWriteDeadline(t time.Time) error { return s.c.raw.SetWriteDeadline(t) }

// wsJSONVersion is the /json/version payload used to discover the CDP path.
type wsJSONVersion struct {
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	Browser              string `json:"Browser"`
}

// discoverWSURL asks the engine's HTTP endpoint for its debugger URL. It
// returns the request path to upgrade (Lightpanda uses "/") and the advertised
// browser string, which is informational only.
func discoverWSURL(ctx context.Context, network, addr, hostHeader string) (reqURI, browser string, err error) {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(c, network, addr)
			},
			DisableKeepAlives: true,
			Proxy:             nil, // never route discovery through an env proxy
		},
		Timeout: 3 * time.Second,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostHeader+"/json/version", nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("cdp: /json/version: HTTP %d", resp.StatusCode)
	}
	var ver wsJSONVersion
	if err := json.Unmarshal(body, &ver); err != nil {
		return "", "", fmt.Errorf("cdp: /json/version: invalid JSON: %w", err)
	}
	reqURI = "/"
	if ver.WebSocketDebuggerURL != "" {
		if u, perr := url.Parse(ver.WebSocketDebuggerURL); perr == nil && u.RequestURI() != "" {
			reqURI = u.RequestURI()
		}
	}
	return reqURI, ver.Browser, nil
}
