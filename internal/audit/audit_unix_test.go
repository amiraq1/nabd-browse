//go:build unix

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFilesAndDirectoryPermissions(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 1)
	l.Close()
	st, _ := os.Stat(e.dir)
	if st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", st.Mode().Perm())
	}
	for _, p := range []string{e.logPath(), e.cp} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", p, st.Mode().Perm())
		}
	}
}

func TestKeyFilePermissionsRejected(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "k", "audit.keys")
	k1, err := LoadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = k1
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v", st.Mode().Perm())
	}
	os.Chmod(path, 0o644)
	if _, err := LoadKeys(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("err = %v, want ErrKeyPermissions", err)
	}
}

func TestDirPermissions0755Rejected(t *testing.T) {
	e := newEnv(t)
	if err := os.MkdirAll(e.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(e.dir, 0o755)
	if _, err := Open(Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys}); err == nil {
		t.Fatal("Open must reject 0755 log directory")
	}

	e2 := newEnv(t)
	cpDir := filepath.Dir(e2.cp)
	if err := os.MkdirAll(cpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(cpDir, 0o755)
	if _, err := Open(Config{Dir: e2.dir, CheckpointPath: e2.cp, Keys: e2.keys}); err == nil {
		t.Fatal("Open must reject 0755 checkpoint parent directory")
	}
}

func TestSecondOpenIsLocked(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	defer l.Close()
	if _, err := Open(Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys}); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v", err)
	}
}

func TestF12SymlinkDirectoryKeyAndLogRejected(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(base, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	keys, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: symDir, CheckpointPath: filepath.Join(realDir, "cp.json"), Keys: keys}); err == nil {
		t.Fatal("Open must reject symlink log directory")
	}

	realKey := filepath.Join(realDir, "real.keys")
	if _, err := LoadOrCreateKeys(realKey); err != nil {
		t.Fatal(err)
	}
	symKey := filepath.Join(realDir, "sym.keys")
	if err := os.Symlink(realKey, symKey); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeys(symKey); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("LoadKeys on symlink err = %v, want ErrKeyPermissions", err)
	}
}
