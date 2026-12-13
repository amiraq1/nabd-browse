package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fixedResolver struct{ addr netip.Addr }

func (f fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{f.addr}, nil
}

// echoDialer returns a Dialer whose upstream echoes every byte back. It also
// reports when the upstream side is closed by the proxy.
func echoDialer(closed chan<- struct{}) Dialer {
	return func(context.Context, netip.Addr, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			_, _ = io.Copy(server, server)
			_ = server.Close()
			select {
			case closed <- struct{}{}:
			default:
			}
		}()
		return client, nil
	}
}

func startTestProxy(t *testing.T, cfg Config) *Proxy {
	t.Helper()
	if cfg.Resolver == nil {
		cfg.Resolver = fixedResolver{netip.MustParseAddr("8.8.8.8")}
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// openTunnel dials the proxy and completes a CONNECT handshake.
func openTunnel(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Read the response head byte by byte so no tunnel data is buffered away.
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var head []byte
	one := make([]byte, 1)
	for !strings.HasSuffix(string(head), "\r\n\r\n") {
		if _, err := c.Read(one); err != nil {
			t.Fatalf("CONNECT response head = %q, %v", head, err)
		}
		head = append(head, one[0])
	}
	if !strings.Contains(string(head), " 200 ") {
		t.Fatalf("CONNECT response = %q", head)
	}
	_ = c.SetReadDeadline(time.Time{})
	return c
}

func TestServeErrorIsPropagated(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	if p.Err() != nil {
		t.Fatalf("Err() = %v before failure", p.Err())
	}
	_ = p.ln.Close() // makes Accept fail without going through Proxy.Close
	select {
	case <-p.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("accept loop did not stop after the listener failed")
	}
	if p.Err() == nil {
		t.Fatal("Err() = nil after the accept loop failed")
	}
	var found bool
	for _, d := range p.Decisions() {
		if d.Method == "SERVE" && !d.Allowed {
			found = true
		}
	}
	if !found {
		t.Fatalf("no SERVE decision recorded: %+v", p.Decisions())
	}
}

func TestNormalCloseIsNotAnError(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
	select {
	case <-p.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("accept loop did not stop after Close")
	}
	if p.Err() != nil {
		t.Fatalf("Err() = %v after a normal Close", p.Err())
	}
	if n := len(p.Decisions()); n != 0 {
		t.Fatalf("normal Close recorded decisions: %+v", p.Decisions())
	}
}

func TestTunnelClosedAfterIdleTimeout(t *testing.T) {
	closed := make(chan struct{}, 1)
	p := startTestProxy(t, Config{Dialer: echoDialer(closed), TunnelIdleTimeout: 150 * time.Millisecond})
	c := openTunnel(t, p)

	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("read succeeded on an idle tunnel, want it closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("idle tunnel was not closed by the proxy within 3s")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream side of the idle tunnel was not closed")
	}
}

func TestActiveTunnelSurvivesIdleTimeout(t *testing.T) {
	p := startTestProxy(t, Config{Dialer: echoDialer(nil), TunnelIdleTimeout: 300 * time.Millisecond})
	c := openTunnel(t, p)
	// Total time (10 x 60ms) is twice the idle timeout; traffic keeps it open.
	for i := 0; i < 10; i++ {
		if _, err := io.WriteString(c, "x"); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil || b[0] != 'x' {
			t.Fatalf("echo %d = %q, %v", i, b, err)
		}
		time.Sleep(60 * time.Millisecond)
	}
}

func TestTunnelIdleTimeoutCanBeDisabled(t *testing.T) {
	p := startTestProxy(t, Config{Dialer: echoDialer(nil), TunnelIdleTimeout: -1})
	c := openTunnel(t, p)
	time.Sleep(300 * time.Millisecond)
	if _, err := io.WriteString(c, "y"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil || b[0] != 'y' {
		t.Fatalf("echo = %q, %v", b, err)
	}
}

func TestMaxConnsQueuesExtraConnections(t *testing.T) {
	p := startTestProxy(t, Config{MaxConns: 2})
	hold := func() net.Conn {
		c, err := net.Dial("tcp", p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	c1, c2 := hold(), hold()
	// Make sure both slots are really taken by completed requests' connections.
	for _, c := range []net.Conn{c1, c2} {
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if st, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || st.StatusCode != http.StatusBadRequest {
			t.Fatalf("first requests must be served (400 from the proxy): %v %v", st, err)
		}
	}

	c3 := hold()
	if _, err := io.WriteString(c3, "GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("third connection was served while MaxConns=2 slots were busy")
	}

	_ = c1.Close() // free a slot
	_ = c3.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c3), nil)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("third connection after a slot was freed: %v %v", resp, err)
	}
}
