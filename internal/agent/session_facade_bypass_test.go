//go:build nbrowse_dev_bypass

package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/session"
)

func TestOpenManagedForwardsDevBypassEgress(t *testing.T) {
	orig := openSession
	t.Cleanup(func() { openSession = orig })

	sentinel := errors.New("stop after capturing options")
	var got []bool
	openSession = func(_ context.Context, opts session.Options) (*session.Session, error) {
		got = append(got, opts.DevBypass)
		return nil, sentinel
	}

	if _, err := OpenManaged(context.Background(), SessionConfig{DevBypassEgress: false}); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
	if _, err := OpenManaged(context.Background(), SessionConfig{DevBypassEgress: true}); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
	if len(got) != 2 || got[0] || !got[1] {
		t.Fatalf("captured session.Options.DevBypass = %v, want [false true]", got)
	}
}
