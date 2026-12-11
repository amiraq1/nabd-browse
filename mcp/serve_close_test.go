package mcp

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

type failingCloseBackend struct {
	*fakeMCPBackend
	closeErr error
}

func (f *failingCloseBackend) Close() error { return f.closeErr }

func TestServeReturnsBackendCloseError(t *testing.T) {
	tests := []struct {
		name     string
		closeErr error
	}{
		{name: "close succeeds", closeErr: nil},
		{name: "close fails", closeErr: errors.New("audit checkpoint write failed")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			be := &failingCloseBackend{
				fakeMCPBackend: &fakeMCPBackend{
					sessions: map[string]*fakeMCPSession{},
					store:    safety.NewApprovalStore(safety.ApprovalConfig{}),
				},
				closeErr: tc.closeErr,
			}
			srv, err := NewServer(Config{Backend: be, Stderr: &bytes.Buffer{}})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			// Empty input: Serve reaches EOF immediately and closes the backend.
			err = srv.Serve(context.Background(), strings.NewReader(""), &out)
			switch {
			case tc.closeErr == nil && err != nil:
				t.Fatalf("Serve() = %v, want nil", err)
			case tc.closeErr != nil && !errors.Is(err, tc.closeErr):
				t.Fatalf("Serve() = %v, want error wrapping %v", err, tc.closeErr)
			}
		})
	}
}
