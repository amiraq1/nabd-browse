//go:build linux

package engine

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func readProcTreeStats(rootPid int) (ResourceStats, error) {
	stats := ResourceStats{Pid: rootPid}
	if rootPid <= 0 {
		return stats, fmt.Errorf("engine: invalid pid %d", rootPid)
	}
	pids, err := collectDescendants(rootPid)
	if err != nil {
		return stats, err
	}
	for _, pid := range pids {
		if rss, rerr := readProcRSS(pid); rerr == nil {
			stats.RSSBytes += rss
		}
		if pss, perr := readProcPSS(pid); perr == nil {
			stats.PSSBytes += pss
		}
	}
	return stats, nil
}

func collectDescendants(root int) ([]int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	children := map[int][]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		rparen := strings.LastIndexByte(string(b), ')')
		if rparen < 0 || rparen+2 >= len(b) {
			continue
		}
		fields := strings.Fields(string(b[rparen+2:]))
		if len(fields) < 2 {
			continue
		}
		if ppid, err := strconv.Atoi(fields[1]); err == nil && ppid > 0 {
			children[ppid] = append(children[ppid], pid)
		}
	}
	seen := map[int]bool{root: true}
	queue := []int{root}
	var out []int
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		out = append(out, cur)
		for _, ch := range children[cur] {
			if !seen[ch] {
				seen[ch] = true
				queue = append(queue, ch)
			}
		}
	}
	return out, nil
}

func readProcRSS(pid int) (int64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			return parseProcKBLine(strings.TrimPrefix(line, "VmRSS:"))
		}
	}
	return 0, io.EOF
}

func readProcPSS(pid int) (int64, error) {
	if f, err := os.Open(fmt.Sprintf("/proc/%d/smaps_rollup", pid)); err == nil {
		b, perr := sumPSSPrefixLines(f)
		f.Close()
		if perr == nil {
			return b, nil
		}
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/smaps", pid))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return sumPSSPrefixLines(f)
}

func sumPSSPrefixLines(r io.Reader) (int64, error) {
	sc := bufio.NewScanner(r)
	var total int64
	found := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Pss:") {
			v, err := parseProcKBLine(strings.TrimPrefix(line, "Pss:"))
			if err == nil {
				total += v
				found = true
			}
		}
	}
	if !found {
		return 0, io.EOF
	}
	return total, sc.Err()
}

func parseProcKBLine(rest string) (int64, error) {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return 0, fmt.Errorf("missing size field")
	}
	kb, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, err
	}
	return kb * 1024, nil
}
