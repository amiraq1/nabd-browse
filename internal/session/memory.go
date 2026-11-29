package session

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Memory measurement errors.
var (
	ErrPSSUnsupported   = errors.New("session: /proc PSS measurement is only supported on linux")
	ErrMemoryIncomplete = errors.New("session: memory measurement of engine process tree is incomplete")
)

// MemorySample holds a process-tree memory measurement in bytes.
type MemorySample struct {
	Bytes           int64
	Source          string // "cgroup" or "pss"
	Procs           int
	UnreadableProcs int
	Partial         bool
}

// MemoryReader measures total memory usage for the engine process tree rooted at pid.
type MemoryReader interface {
	Read(ctx context.Context, pid int) (MemorySample, error)
}

// MemoryReaderFunc adapts a function to MemoryReader.
type MemoryReaderFunc func(ctx context.Context, pid int) (MemorySample, error)

// Read implements MemoryReader.
func (f MemoryReaderFunc) Read(ctx context.Context, pid int) (MemorySample, error) {
	return f(ctx, pid)
}

// ParseCgroupMemoryCurrent parses a cgroup v2 memory.current value in bytes.
func ParseCgroupMemoryCurrent(r io.Reader) (int64, error) {
	b, err := io.ReadAll(io.LimitReader(r, 128))
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, errors.New("session: empty cgroup memory.current")
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("session: invalid cgroup memory.current %q", s)
	}
	return v, nil
}

// ParseSMAPSRollupPSS parses Pss (in bytes) from a /proc/<pid>/smaps_rollup file.
func ParseSMAPSRollupPSS(r io.Reader) (int64, error) {
	return parsePSSLines(r, true)
}

// ParseSMAPSPSS sums all Pss entries (in bytes) from a /proc/<pid>/smaps file.
func ParseSMAPSPSS(r io.Reader) (int64, error) {
	return parsePSSLines(r, false)
}

func parsePSSLines(r io.Reader, stopAtFirst bool) (int64, error) {
	sc := bufio.NewScanner(r)
	var totalKB int64
	found := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Pss:") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) < 2 {
			return 0, fmt.Errorf("session: malformed Pss line %q", line)
		}
		kb, err := strconv.ParseInt(fs[1], 10, 64)
		if err != nil || kb < 0 {
			return 0, fmt.Errorf("session: invalid Pss value in %q", line)
		}
		totalKB += kb
		found = true
		if stopAtFirst {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("session: no Pss entry found")
	}
	return totalKB * 1024, nil
}

// ParseProcStatPPID extracts the parent PID from /proc/<pid>/stat contents.
func ParseProcStatPPID(data []byte) (int, bool) {
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+1 >= len(s) {
		return 0, false
	}
	fs := strings.Fields(s[i+1:])
	if len(fs) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fs[1])
	if err != nil {
		return 0, false
	}
	return ppid, true
}

func readCgroupMemoryFile(path string) (MemorySample, error) {
	f, err := os.Open(path)
	if err != nil {
		return MemorySample{}, err
	}
	defer f.Close()
	n, err := ParseCgroupMemoryCurrent(f)
	if err != nil {
		return MemorySample{}, err
	}
	return MemorySample{Bytes: n, Source: "cgroup", Procs: 1}, nil
}
