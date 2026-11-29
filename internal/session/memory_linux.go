//go:build linux

package session

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
)

type linuxMemoryReader struct {
	cgroupPath string
}

func newPlatformMemoryReader(cgroupPath string) MemoryReader {
	return linuxMemoryReader{cgroupPath: cgroupPath}
}

func (l linuxMemoryReader) Read(ctx context.Context, rootPid int) (MemorySample, error) {
	if err := ctx.Err(); err != nil {
		return MemorySample{}, err
	}
	if l.cgroupPath != "" {
		if sample, err := readCgroupMemoryFile(l.cgroupPath); err == nil {
			return sample, nil
		}
	}
	if rootPid <= 0 {
		return MemorySample{}, fmt.Errorf("session: invalid root pid %d", rootPid)
	}
	pids, err := descendantPIDs(rootPid)
	if err != nil {
		return MemorySample{}, err
	}
	var sample MemorySample
	sample.Source = "pss"
	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return MemorySample{}, err
		}
		b, err := readProcPSS(pid)
		if err != nil {
			// A descendant exiting between listing /proc and reading smaps is transient
			// unless it is the root process itself; permission/other errors are unreadable.
			if pid != rootPid && errors.Is(err, fs.ErrNotExist) {
				sample.Partial = true
				continue
			}
			sample.Partial = true
			sample.UnreadableProcs++
			continue
		}
		sample.Bytes += b
		sample.Procs++
	}
	if sample.Procs == 0 || sample.UnreadableProcs > 0 {
		return sample, fmt.Errorf("%w: readable=%d unreadable=%d", ErrMemoryIncomplete, sample.Procs, sample.UnreadableProcs)
	}
	return sample, nil
}

func readProcPSS(pid int) (int64, error) {
	rollupPath := fmt.Sprintf("/proc/%d/smaps_rollup", pid)
	if f, err := os.Open(rollupPath); err == nil {
		b, perr := ParseSMAPSRollupPSS(f)
		f.Close()
		if perr == nil {
			return b, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errors.ErrUnsupported) {
		// Fall through to smaps only when smaps_rollup is unavailable; permission
		// errors on smaps_rollup will likely fail on smaps too, which is handled below.
	}

	smapsPath := fmt.Sprintf("/proc/%d/smaps", pid)
	f, err := os.Open(smapsPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return ParseSMAPSPSS(f)
}

func descendantPIDs(root int) ([]int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	ppid := map[int]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		if p, ok := ParseProcStatPPID(b); ok {
			ppid[pid] = p
		}
	}
	out := []int{root}
	seen := map[int]bool{root: true}
	for changed := true; changed; {
		changed = false
		for pid, p := range ppid {
			if !seen[pid] && seen[p] {
				seen[pid] = true
				out = append(out, pid)
				changed = true
			}
		}
	}
	sort.Ints(out)
	return out, nil
}
