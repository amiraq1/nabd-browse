package cdp

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func acceptTestWS(t *testing.T, conn net.Conn) (*bufio.Reader, error) {
	t.Helper()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, err
	}
	if req.URL.Path != "/" {
		_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
		return nil, errors.New("unexpected path " + req.URL.Path)
	}
	if req.Header.Get("Origin") != "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return nil, errors.New("unexpected Origin header")
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	sum := sha1.Sum([]byte(key + wsGUID))
	acc := base64.StdEncoding.EncodeToString(sum[:])
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+acc+"\r\n\r\n")
	return br, nil
}

func readServerWSFrame(br *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	if !masked {
		return 0, nil, errors.New("client frame must be masked")
	}
	plen := uint64(hdr[1] & 0x7f)
	if plen == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if plen == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, int(plen))
	if plen > 0 {
		if _, err := io.ReadFull(br, buf); err != nil {
			return 0, nil, err
		}
		for i := range buf {
			buf[i] ^= mask[i%4]
		}
	}
	return op, buf, nil
}

func writeServerWSFrame(w io.Writer, fin bool, op byte, payload []byte) error {
	b0 := op & 0x0f
	if fin {
		b0 |= 0x80
	}
	var hdr []byte
	hdr = append(hdr, b0)
	n := len(payload)
	if n < 126 {
		hdr = append(hdr, byte(n))
	} else if n <= 65535 {
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	} else {
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func TestDialWSLoopbackTCPFragmentationPingAndMaxSize(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	pongGot := make(chan string, 1)
	var srvMu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br, err := acceptTestWS(t, conn)
				if err != nil {
					return
				}
				for {
					op, pay, err := readServerWSFrame(br)
					if err != nil {
						return
					}
					if op == 0x0A { // Pong
						select {
						case pongGot <- string(pay):
						default:
						}
						continue
					}
					var req struct {
						ID     int64  `json:"id"`
						Method string `json:"method"`
					}
					_ = json.Unmarshal(pay, &req)
					switch req.Method {
					case "Browser.getVersion":
						srvMu.Lock()
						_ = writeServerWSFrame(conn, true, 0x09, []byte("ping1"))
						_ = writeServerWSFrame(conn, true, 0x01, []byte(`{"method":"Test.event","params":{"n":1}}`))
						resp := []byte(`{"id":1,"result":{"product":"Lightpanda/1.0"}}`)
						_ = writeServerWSFrame(conn, false, 0x01, resp[:15])
						_ = writeServerWSFrame(conn, true, 0x00, resp[15:])
						srvMu.Unlock()
					case "Test.huge":
						srvMu.Lock()
						_ = writeServerWSFrame(conn, true, 0x01, make([]byte, 4096))
						srvMu.Unlock()
					}
				}
			}(c)
		}
	}()

	// Non-loopback host must be refused cleanly.
	if _, _, err := DialWS(context.Background(), "ws://192.168.10.2:9222/", ConnOptions{}); err == nil {
		t.Fatal("expected refusal for non-loopback ws host")
	}

	conn, endpoint, err := DialWS(context.Background(), "ws://"+ln.Addr().String()+"/", ConnOptions{MaxMessageBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !strings.HasPrefix(endpoint, "ws://127.0.0.1:") {
		t.Fatalf("unexpected endpoint %q", endpoint)
	}

	evCh, unsub := conn.Subscribe("Test.event")
	defer unsub()

	var ver struct {
		Product string `json:"product"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil {
		t.Fatal(err)
	}
	if ver.Product != "Lightpanda/1.0" {
		t.Fatalf("product = %q, want Lightpanda/1.0", ver.Product)
	}
	select {
	case ev := <-evCh:
		if ev.Method != "Test.event" {
			t.Fatalf("unexpected event %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
	select {
	case pong := <-pongGot:
		if pong != "ping1" {
			t.Fatalf("pong = %q, want ping1", pong)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for automatic Pong reply")
	}

	// Oversized frame must close connection with ErrMessageTooLarge.
	err = conn.Call(ctx, "", "Test.huge", nil, nil)
	if !errors.Is(err, ErrClosed) && !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrClosed/ErrMessageTooLarge on oversized WS frame, got %v", err)
	}
}

func TestDialWSUnixSocketAndWsUnixDiscoveryURL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test runs on POSIX")
	}
	sock := filepath.Join(t.TempDir(), "cdp.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br, err := acceptTestWS(t, conn)
				if err != nil {
					return
				}
				_, _, err = readServerWSFrame(br)
				if err != nil {
					return
				}
				_ = writeServerWSFrame(conn, true, 0x01, []byte(`{"id":1,"result":{"ok":true}}`))
				_ = writeServerWSFrame(conn, true, 0x08, nil)
			}(c)
		}
	}()

	conn, ep, err := DialWS(context.Background(), "ws+unix://"+sock+":/", ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if ep != "unix://"+sock {
		t.Fatalf("endpoint = %q, want unix://%s", ep, sock)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := conn.Call(ctx, "", "Browser.getVersion", nil, &out); err != nil || !out.OK {
		t.Fatalf("unix ws Call failed: out=%+v err=%v", out, err)
	}
	select {
	case <-conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("expected Done closed after server Close frame")
	}
}
