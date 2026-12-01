//go:build linux

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// readProcessRSSKB reads VmRSS and VmHWM (in KiB) from /proc/<pid>/status on Linux.
func readProcessRSSKB(pid int) (rssKB, hwmKB int64) {
	if pid <= 0 {
		return 0, 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "VmRSS:":
			if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				rssKB = v
			}
		case "VmHWM:":
			if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				hwmKB = v
			}
		}
	}
	return rssKB, hwmKB
}
