package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

func TestConfineProfileDir(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "profiles")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{base, outside, filepath.Join(base, "existing")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	resolvedBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		profile   string
		requested string
		want      string // expected resolved path; empty means denied (unless noop)
		noop      bool   // empty requested: returns "" without error
	}{
		{name: "empty is a no-op", profile: "persistent", requested: "", noop: true},
		{name: "whitespace is a no-op", profile: "ephemeral", requested: "  ", noop: true},
		{name: "relative inside base", profile: "persistent", requested: "work", want: filepath.Join(resolvedBase, "work")},
		{name: "nested new dir", profile: "persistent", requested: "a/b/c", want: filepath.Join(resolvedBase, "a", "b", "c")},
		{name: "existing dir", profile: "persistent", requested: "existing", want: filepath.Join(resolvedBase, "existing")},
		{name: "absolute inside base", profile: "persistent", requested: filepath.Join(base, "abs"), want: filepath.Join(resolvedBase, "abs")},
		{name: "dotdot that stays inside", profile: "persistent", requested: "a/../b", want: filepath.Join(resolvedBase, "b")},
		{name: "ephemeral with dir denied", profile: "ephemeral", requested: "work"},
		{name: "empty profile with dir denied", profile: "", requested: "work"},
		{name: "base itself denied", profile: "persistent", requested: base},
		{name: "dot denied", profile: "persistent", requested: "."},
		{name: "dotdot escape denied", profile: "persistent", requested: ".." + string(filepath.Separator) + "outside"},
		{name: "deep dotdot escape denied", profile: "persistent", requested: "a/../../outside"},
		{name: "absolute outside denied", profile: "persistent", requested: outside},
		{name: "sibling prefix denied", profile: "persistent", requested: base + "-evil"},
		{name: "NUL byte denied", profile: "persistent", requested: "a\x00b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := confineProfileDir(base, tc.profile, tc.requested)
			switch {
			case tc.noop:
				if err != nil || got != "" {
					t.Fatalf("got (%q, %v), want no-op", got, err)
				}
			case tc.want == "":
				if err == nil {
					t.Fatalf("expected denial, got %q", got)
				}
				var se *safety.SafetyError
				if !errors.As(err, &se) {
					t.Fatalf("expected *safety.SafetyError, got %T: %v", err, err)
				}
			default:
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tc.want {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func TestConfineProfileDirRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "profiles")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{base, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Skipf("cannot create symlinks on this host (needs privilege on Windows): %v", err)
	}
	for _, req := range []string{"link", "link/sub", "link/new/deep"} {
		if got, err := confineProfileDir(base, "persistent", req); err == nil {
			t.Fatalf("%q escaped the base through a symlink: %q", req, got)
		}
	}
}

func TestResolveProfileBaseDirPrecedence(t *testing.T) {
	t.Setenv(EnvProfileBase, "")
	t.Setenv("XDG_STATE_HOME", "")
	if got := resolveProfileBaseDir("/explicit"); got != filepath.Clean("/explicit") {
		t.Fatalf("explicit: %q", got)
	}
	t.Setenv(EnvProfileBase, "/from-env")
	if got := resolveProfileBaseDir(""); got != filepath.Clean("/from-env") {
		t.Fatalf("env: %q", got)
	}
	t.Setenv(EnvProfileBase, "")
	t.Setenv("XDG_STATE_HOME", "/xdg")
	if got, want := resolveProfileBaseDir(""), filepath.Join("/xdg", "nbrowse", "profiles"); got != want {
		t.Fatalf("xdg: %q want %q", got, want)
	}
}
