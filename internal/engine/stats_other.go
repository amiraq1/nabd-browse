//go:build !linux

package engine

func readProcTreeStats(rootPid int) (ResourceStats, error) {
	return ResourceStats{Pid: rootPid}, nil
}
