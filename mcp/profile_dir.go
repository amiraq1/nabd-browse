package mcp

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// EnvProfileBase names the environment variable that sets the base directory
// under which MCP clients may place persistent browser profiles.
const EnvProfileBase = "NBROWSE_PROFILE_BASE"

// resolveProfileBaseDir returns the directory that confines browser_start's
// user_data_dir: explicit config, then $NBROWSE_PROFILE_BASE, then
// $XDG_STATE_HOME/nbrowse/profiles, then ~/.local/state/nbrowse/profiles.
func resolveProfileBaseDir(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return filepath.Clean(s)
	}
	if s := strings.TrimSpace(os.Getenv(EnvProfileBase)); s != "" {
		return filepath.Clean(s)
	}
	if s := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); s != "" {
		return filepath.Join(s, "nbrowse", "profiles")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "nbrowse-profiles")
	}
	return filepath.Join(home, ".local", "state", "nbrowse", "profiles")
}

// evalExisting resolves symlinks in p even when its tail does not exist yet:
// it resolves the longest existing ancestor and re-appends the missing tail.
func evalExisting(p string) (string, error) {
	p = filepath.Clean(p)
	var tail []string
	cur := p
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func profileDirDenied(msg string) error {
	return safety.NewPolicyDenied("PROFILE_DIR_NOT_ALLOWED", msg)
}

// confineProfileDir validates the user_data_dir requested through MCP. A
// profile directory is only accepted for persistent profiles, and only when it
// resolves (after filepath.Clean and symlink evaluation) to a location strictly
// inside the base directory. It returns the resolved path to use.
func confineProfileDir(base, profile, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return "", nil
	}
	if profile != agent.ProfilePersistent {
		return "", profileDirDenied("user_data_dir is only accepted with profile \"persistent\"")
	}
	if strings.ContainsRune(requested, 0) {
		return "", profileDirDenied("user_data_dir contains an invalid character")
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", profileDirDenied("profile base directory is not usable")
	}
	resolvedBase, err := evalExisting(baseAbs)
	if err != nil {
		return "", profileDirDenied("profile base directory is not usable")
	}
	cand := requested
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(baseAbs, cand)
	}
	resolved, err := evalExisting(filepath.Clean(cand))
	if err != nil {
		return "", profileDirDenied("user_data_dir cannot be resolved")
	}
	rel, err := filepath.Rel(resolvedBase, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", profileDirDenied("user_data_dir must be a subdirectory of the profile base directory (set " + EnvProfileBase + " to change it)")
	}
	return resolved, nil
}
