package cdp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// DialWS connects to a loopback WebSocket (ws://) or Unix domain socket (unix://)
// CDP endpoint using only the Go standard library (RFC 6455) and wraps it in *Conn.
func DialWS(ctx context.Context, target string, opts ConnOptions) (*Conn, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts = normalizeConnOptions(opts)

	network, addr, reqURI, hostHeader, normalized, err := parseWSTarget(target)
	if err != nil {
		return nil, "", err
	}

	var d net.Dialer
	raw, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, "", fmt.Errorf("cdp: ws dial %s: %w", normalized, err)
	}

	br, err := performWSHandshake(ctx, raw, hostHeader, reqURI)
	if err != nil {
		_ = raw.Close()
		return nil, "", err
	}

	tr := &wsTransport{
		raw:      raw,
		br:       br,
		maxBytes: opts.MaxMessageBytes,
		writeTO:  opts.WriteTimeout,
	}
	return newConnWithTransport(tr, opts), normalized, nil
}

func parseWSTarget(raw string) (network, addr, reqURI, hostHeader, normalized string, err error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", "", "", "", errors.New("cdp: empty websocket target")
	}

	if strings.HasPrefix(t, "unix://") {
		sock := strings.TrimPrefix(t, "unix://")
		if idx := strings.Index(sock, ":"); idx > 0 && strings.HasPrefix(sock[idx:], ":/") {
			sock = sock[:idx]
		}
		if sock == "" {
			return "", "", "", "", "", errors.New("cdp: empty unix socket path")
		}
		return "unix", sock, "/", "localhost", "unix://" + sock, nil
	}

	if strings.HasPrefix(t, "ws+unix://") {
		sock := strings.TrimPrefix(t, "ws+unix://")
		uri := "/"
		if idx := strings.Index(sock, ":/"); idx >= 0 {
			uri = sock[idx+1:]
			sock = sock[:idx]
		}
		if sock == "" {
			return "", "", "", "", "", errors.New("cdp: empty ws+unix socket path")
		}
		if uri == "" {
			uri = "/"
		}
		return "unix", sock, uri, "localhost", "unix://" + sock, nil
	}

	u, perr := url.Parse(t)
	if perr != nil || !strings.EqualFold(u.Scheme, "ws") || u.Host == "" {
		return "", "", "", "", "", fmt.Errorf("cdp: invalid ws target %q", raw)
	}
	host := u.Hostname()
	if !isLoopbackHost(host) {
		return "", "", "", "", "", fmt.Errorf("cdp: refusing non-loopback ws host %q", host)
	}
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	return "tcp", u.Host, uri, u.Host, "ws://" + u.Host + uri, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func performWSHandshake(ctx context.Context, raw net.Conn, hostHeader, reqURI string) (*bufio.Reader, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
		defer func() { _ = raw.SetDeadline(time.Time{}) }()
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("cdp: ws nonce: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])

	var reqBuf strings.Builder
	reqBuf.WriteString("GET ")
	reqBuf.WriteString(reqURI)
	reqBuf.WriteString(" HTTP/1.1\r\n")
	reqBuf.WriteString("Host: ")
	reqBuf.WriteString(hostHeader)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Key: ")
	reqBuf.WriteString(key)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n\r\n")

	if _, err := io.WriteString(raw, reqBuf.String()); err != nil {
		return nil, fmt.Errorf("cdp: ws handshake write: %w", err)
	}

	br := bufio.NewReaderSize(raw, 64<<10)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, fmt.Errorf("cdp: ws handshake read: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("cdp: ws handshake rejected: HTTP %d (%s)", resp.StatusCode, resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("cdp: ws missing Upgrade: websocket header")
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	if resp.Header.Get("Sec-WebSocket-Accept") != wantAccept {
		return nil, errors.New("cdp: ws invalid Sec-WebSocket-Accept")
	}
	return br, nil
}

type wsTransport struct {
	raw      net.Conn
	br       *bufio.Reader
	maxBytes int
	writeTO  time.Duration

	wmu       sync.Mutex
	closeOnce sync.Once
	closed    bool
}

func (w *wsTransport) writeFrame(ctx context.Context, opcode byte, payload []byte) error {
	if len(payload) > w.maxBytes {
		return ErrMessageTooLarge
	}
	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0f) // FIN=1

	hlen := 2
	n := len(payload)
	switch {
	case n < 126:
		header[1] = 0x80 | byte(n)
	case n <= 65535:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		hlen = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		hlen = 10
	}

	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(header[hlen:hlen+4], mask[:])
	hlen += 4

	frame := make([]byte, hlen+n)
	copy(frame[:hlen], header[:hlen])
	for i := 0; i < n; i++ {
		frame[hlen+i] = payload[i] ^ mask[i%4]
	}

	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed {
		return ErrClosed
	}
	dl := time.Now().Add(w.writeTO)
	if ctx != nil {
		if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
			dl = cd
		}
	}
	_ = w.raw.SetWriteDeadline(dl)
	_, err := w.raw.Write(frame)
	_ = w.raw.SetWriteDeadline(time.Time{})
	return err
}

func (w *wsTransport) writeMessage(ctx context.Context, payload []byte) error {
	return w.writeFrame(ctx, 0x01, payload)
}

func (w *wsTransport) readSingleFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	plen := uint64(hdr[1] & 0x7f)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	if plen > uint64(w.maxBytes) {
		return false, 0, nil, ErrMessageTooLarge
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(w.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, int(plen))
	if plen > 0 {
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

func (w *wsTransport) readMessage() ([]byte, error) {
	var msg []byte
	inFragment := false
	for {
		fin, opcode, payload, err := w.readSingleFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x08: // Close
			return nil, io.EOF
		case 0x09: // Ping -> reply masked Pong (control frame <= 125 bytes)
			if len(payload) > 125 {
				return nil, fmt.Errorf("%w: oversized ping frame", ErrProtocol)
			}
			_ = w.writeFrame(context.Background(), 0x0A, payload)
			continue
		case 0x0A: // Pong
			continue
		case 0x01, 0x02: // Text / Binary
			if inFragment {
				return nil, fmt.Errorf("%w: interleaved non-continuation data frame", ErrProtocol)
			}
			if len(payload) > w.maxBytes {
				return nil, ErrMessageTooLarge
			}
			if fin {
				return payload, nil
			}
			inFragment = true
			msg = append(msg[:0], payload...)
		case 0x00: // Continuation
			if !inFragment {
				return nil, fmt.Errorf("%w: unexpected continuation frame", ErrProtocol)
			}
			if len(msg)+len(payload) > w.maxBytes {
				return nil, ErrMessageTooLarge
			}
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("%w: unsupported ws opcode 0x%x", ErrProtocol, opcode)
		}
	}
}

func (w *wsTransport) close() error {
	var err error
	w.closeOnce.Do(func() {
		w.wmu.Lock()
		w.closed = true
		w.wmu.Unlock()
		err = w.raw.Close()
	})
	return err
}
