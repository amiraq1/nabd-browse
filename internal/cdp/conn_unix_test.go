//go:build unix

package cdp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWriteTimeoutWhenPeerNeverReads(t *testing.T) {
	c, _ := newFake(t, ConnOptions{WriteTimeout: 200 * time.Millisecond, MaxMessageBytes: 8 << 20})
	chunk := strings.Repeat("a", 1<<20)
	deadline := time.Now().Add(20 * time.Second)
	var err error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = c.Call(ctx, "", "Flood.flood", map[string]string{"x": chunk}, nil)
		cancel()
		if errors.Is(err, ErrClosed) {
			break
		}
	}
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("expected the write timeout to close the connection, last err = %v", err)
	}
}
