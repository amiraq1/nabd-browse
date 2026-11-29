package session

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseSMAPSRollupAndSMAPSFixtures(t *testing.T) {
	rollup := `55a4b2c00000-55a4b2c10000 ---p 00000000 00:00 0          [rollup]
Rss:                4096 kB
Pss:                1536 kB
Pss_Anon:            512 kB
Shared_Clean:       2048 kB
`
	got, err := ParseSMAPSRollupPSS(strings.NewReader(rollup))
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(1536 * 1024); got != want {
		t.Fatalf("rollup PSS = %d, want %d", got, want)
	}

	smaps := `7f0000000000-7f0000010000 r-xp 00000000 08:01 123 /lib/x.so
Size:                 64 kB
Rss:                  64 kB
Pss:                  16 kB
7f0000010000-7f0000020000 rw-p 00000000 00:00 0 [heap]
Size:                128 kB
Rss:                 128 kB
Pss:                 128 kB
`
	got2, err := ParseSMAPSPSS(strings.NewReader(smaps))
	if err != nil {
		t.Fatal(err)
	}
	if want2 := int64((16 + 128) * 1024); got2 != want2 {
		t.Fatalf("smaps PSS = %d, want %d", got2, want2)
	}

	if _, err := ParseSMAPSRollupPSS(strings.NewReader("Rss: 100 kB\n")); err == nil {
		t.Fatal("expected error when Pss is missing")
	}
}

func TestParseProcStatPPIDAndCgroup(t *testing.T) {
	// Process comm containing spaces and closing parentheses must parse safely.
	stat := []byte("1234 (chrome (worker) 1) S 999 1234 1234 0 -1 4194304")
	ppid, ok := ParseProcStatPPID(stat)
	if !ok || ppid != 999 {
		t.Fatalf("ppid=%d ok=%v, want 999 true", ppid, ok)
	}

	v, err := ParseCgroupMemoryCurrent(strings.NewReader("52428800\n"))
	if err != nil || v != 52428800 {
		t.Fatalf("cgroup=%d err=%v, want 52428800", v, err)
	}
	if _, err := ParseCgroupMemoryCurrent(strings.NewReader("max\n")); err == nil {
		t.Fatal("expected error for non-numeric memory.current")
	}

	// Verify readCgroupMemoryFile with a temp file.
	cgFile := filepath.Join(t.TempDir(), "memory.current")
	if err := os.WriteFile(cgFile, []byte("10485760\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := readCgroupMemoryFile(cgFile)
	if err != nil || sample.Bytes != 10485760 || sample.Source != "cgroup" {
		t.Fatalf("sample=%+v err=%v", sample, err)
	}
}

func TestPlatformMemoryReaderNonLinuxReturnsUnsupported(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux supports /proc PSS")
	}
	r := newPlatformMemoryReader("")
	_, err := r.Read(t.Context(), os.Getpid())
	if err != ErrPSSUnsupported {
		t.Fatalf("err = %v, want ErrPSSUnsupported", err)
	}
}
