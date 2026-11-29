//go:build linux

package session

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxMemoryReaderCurrentProcessAndCgroupPriority(t *testing.T) {
	r := newPlatformMemoryReader("")
	sample, err := r.Read(t.Context(), os.Getpid())
	if err != nil {
		t.Fatalf("Read(/proc/self) failed: %v (sample=%+v)", err, sample)
	}
	if sample.Source != "pss" || sample.Bytes <= 0 || sample.Procs < 1 || sample.UnreadableProcs != 0 {
		t.Fatalf("unexpected sample: %+v", sample)
	}

	// Dedicated cgroup memory.current takes precedence when available.
	cg := filepath.Join(t.TempDir(), "memory.current")
	if err := os.WriteFile(cg, []byte("2097152\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := newPlatformMemoryReader(cg)
	sample2, err := r2.Read(t.Context(), os.Getpid())
	if err != nil {
		t.Fatalf("Read(cgroup) failed: %v", err)
	}
	if sample2.Source != "cgroup" || sample2.Bytes != 2097152 {
		t.Fatalf("expected cgroup sample, got %+v", sample2)
	}
}
