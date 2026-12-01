package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestWSAndCDPRoundtrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	errCh := make(chan error, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.URL.Path == "/json/version" {
					body := `{"Browser":"Lightpanda/test","webSocketDebuggerUrl":"ws://` + addr + `/devtools/browser/1"}`
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					return
				}
				if req.URL.Path != "/devtools/browser/1" && req.URL.Path != "/" {
					_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				key := req.Header.Get("Sec-WebSocket-Key")
				h := sha1.New()
				_, _ = io.WriteString(h, key+wsGUID)
				acc := base64.StdEncoding.EncodeToString(h.Sum(nil))
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+acc+"\r\n\r\n")

				for {
					msg, op, err := readServerMaskedFrame(br)
					if err != nil {
						return
					}
					if op == 0x8 {
						_ = writeServerTextFrame(conn, 0x8, nil)
						return
					}
					var reqMsg cdpWire
					if err := json.Unmarshal(msg, &reqMsg); err != nil {
						errCh <- err
						return
					}
					// Send an event first, then a fragmented response to test both paths.
					evBytes, _ := json.Marshal(cdpWire{Method: "Page.loadEventFired", SessionID: "s1", Params: json.RawMessage(`{"timestamp":1}`)})
					if err := writeServerTextFrame(conn, 0x1, evBytes); err != nil {
						return
					}
					respBytes, _ := json.Marshal(cdpWire{ID: reqMsg.ID, Result: json.RawMessage(`{"product":"Lightpanda/1.0"}`)})
					mid := len(respBytes) / 2
					if err := writeServerRawFrame(conn, false, 0x1, respBytes[:mid]); err != nil {
						return
					}
					if err := writeServerRawFrame(conn, true, 0x0, respBytes[mid:]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ws, resolved, note, err := dialWS(ctx, "ws://"+addr, 1<<20, 2*time.Second)
	if err != nil {
		t.Fatalf("dialWS: %v", err)
	}
	if !strings.HasSuffix(resolved, "/devtools/browser/1") || !strings.Contains(note, "Lightpanda/test") {
		t.Fatalf("unexpected discovery: resolved=%q note=%q", resolved, note)
	}
	cc := newCDPConn(ws)
	defer cc.Close()

	evCh, unsub := cc.Subscribe("Page.loadEventFired")
	defer unsub()

	var ver struct {
		Product string `json:"product"`
	}
	if err := cc.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if ver.Product != "Lightpanda/1.0" {
		t.Fatalf("product = %q, want Lightpanda/1.0", ver.Product)
	}
	select {
	case ev := <-evCh:
		if ev.SessionID != "s1" || !strings.Contains(string(ev.Params), "timestamp") {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Page.loadEventFired")
	}
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func readServerMaskedFrame(br *bufio.Reader) ([]byte, byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, 0, err
	}
	op := hdr[0] & 0x0F
	n := uint64(hdr[1] & 0x7F)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, 0, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, 0, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if hdr[1]&0x80 != 0 {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return nil, 0, err
		}
	}
	buf := make([]byte, int(n))
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, 0, err
	}
	if hdr[1]&0x80 != 0 {
		for i := range buf {
			buf[i] ^= mask[i%4]
		}
	}
	return buf, op, nil
}

func writeServerTextFrame(w io.Writer, op byte, data []byte) error {
	return writeServerRawFrame(w, true, op, data)
}

func writeServerRawFrame(w io.Writer, fin bool, op byte, data []byte) error {
	var b0 byte = op & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr := []byte{b0, byte(len(data))}
	_, err := w.Write(append(hdr, data...))
	return err
}
