//go:build unix

package audit

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func checkDirPerm(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("audit: directory %s must not be a symlink", dir)
	}
	if !st.IsDir() {
		return fmt.Errorf("audit: %s is not a directory", dir)
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok && int(statT.Uid) != os.Getuid() {
		return fmt.Errorf("audit: directory %s is not owned by current user", dir)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("audit: directory %s must not be accessible by group or others (mode %v)", dir, st.Mode().Perm())
	}
	return nil
}

func checkFilePerm(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s must not be a symlink", ErrKeyPermissions, path)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrKeyPermissions, path)
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok && int(statT.Uid) != os.Getuid() {
		return fmt.Errorf("%w: %s is not owned by current user", ErrKeyPermissions, path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %v", ErrKeyPermissions, path, st.Mode().Perm())
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	return nil
}
