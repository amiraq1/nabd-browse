//go:build !nbrowse_dev_bypass

package nabdbrowse_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	nabdbrowse "github.com/amiraq1/nabd-browse"
)

func TestOpenWithControlDevBypassEgressDisabledInDefaultBuild(t *testing.T) {
	_, _, err := nabdbrowse.OpenWithControl(context.Background(), nabdbrowse.Options{
		ExecPath:        filepath.Join(t.TempDir(), "nonexistent-chrome"),
		DevBypassEgress: true,
	})
	var pubErr *nabdbrowse.Error
	if !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodePolicyDenied || pubErr.Reason != "EGRESS_UNENFORCED" {
		t.Fatalf("err = %v, want POLICY_DENIED (EGRESS_UNENFORCED) in default build even with DevBypassEgress=true", err)
	}
}
