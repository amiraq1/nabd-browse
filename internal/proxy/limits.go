package proxy

import (
	"io"
	"net"
	"sync"
	"time"
)

// Defaults for Config limits. A negative Config value disables the limit.
const (
	// DefaultIdleTimeout bounds how long an idle HTTP keep-alive connection from
	// the browser is kept open.
	DefaultIdleTimeout = 60 * time.Second
	// DefaultTunnelIdleTimeout closes a CONNECT tunnel after this long without
	// bytes in either direction. Long-lived WebSockets and SSE streams normally
	// send heartbeats well within it, and browsers reconnect idle connections.
	DefaultTunnelIdleTimeout = 5 * time.Minute
	// DefaultMaxConns caps concurrent client connections accepted by the proxy.
	DefaultMaxConns = 512
)

// limitListener allows at most n concurrently open accepted connections.
// Accept blocks while the limit is reached (the OS backlog absorbs bursts) and
// resumes when a connection closes or the listener is closed.
type limitListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func newLimitListener(l net.Listener, n int) *limitListener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// CloseWrite keeps half-close working for hijacked client connections.
func (c *limitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// activityReader and activityWriter call touch after every successful transfer
// so one shared idle timer observes traffic in both directions of a tunnel.
type activityReader struct {
	r     io.Reader
	touch func()
}

func (a activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.touch()
	}
	return n, err
}

type activityWriter struct {
	w     io.Writer
	touch func()
}

func (a activityWriter) Write(p []byte) (int, error) {
	n, err := a.w.Write(p)
	if n > 0 {
		a.touch()
	}
	return n, err
}
