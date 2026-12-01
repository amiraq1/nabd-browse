//go:build !linux

package main

func readProcessRSSKB(int) (rssKB, hwmKB int64) {
	return 0, 0
}
