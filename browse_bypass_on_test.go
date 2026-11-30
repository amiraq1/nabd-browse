//go:build nbrowse_dev_bypass

package nabdbrowse_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	nabdbrowse "github.com/amiraq1/nabd-browse"
)

func TestOpenWithControlDevBypassEgressRequiresExplicitOptionWithTag(t *testing.T) {
	missingExe := filepath.Join(t.TempDir(), "nonexistent-chrome")

	// Even in a -tags nbrowse_dev_bypass build, omitting DevBypassEgress stays fail-closed.
	_, _, err := nabdbrowse.OpenWithControl(context.Background(), nabdbrowse.Options{
		ExecPath: missingExe,
	})
	var pubErr *nabdbrowse.Error
	if !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodePolicyDenied || pubErr.Reason != "EGRESS_UNENFORCED" {
		t.Fatalf("err without DevBypassEgress = %v, want POLICY_DENIED (EGRESS_UNENFORCED)", err)
	}

	// Setting DevBypassEgress=true bypasses the unenforced egress gate and proceeds to engine launch.
	_, _, err = nabdbrowse.OpenWithControl(context.Background(), nabdbrowse.Options{
		ExecPath:        missingExe,
		DevBypassEgress: true,
	})
	if err == nil {
		t.Fatal("expected engine launch error with nonexistent executable")
	}
	if errors.As(err, &pubErr) && pubErr.Reason == "EGRESS_UNENFORCED" {
		t.Fatalf("expected DevBypassEgress=true to bypass egress gate under nbrowse_dev_bypass, got %v", err)
	}
	if !strings.Contains(err.Error(), "launch engine") {
		t.Fatalf("err = %v, expected progression to engine launch after egress bypass", err)
	}
}
