//go:build unix

package proxy

import (
	"fmt"
	"os"
	"syscall"
)

func checkPathOwner(fi os.FileInfo, label string) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("proxy: %s not owned by current user", label)
	}
	return nil
}
