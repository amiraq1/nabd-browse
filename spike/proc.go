package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// kbField يقرأ حقلاً مثل VmRSS من /proc/<pid>/status (بالكيلوبايت). -1 عند الفشل.
func kbField(path, field string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), field+":") {
			fs := strings.Fields(sc.Text())
			if len(fs) >= 2 {
				v, _ := strconv.ParseInt(fs[1], 10, 64)
				return v
			}
		}
	}
	return -1
}

// descendants يرجع pid الجذر وكل أبنائه (عبر ppid في /proc/<pid>/stat).
func descendants(root int) []int {
	ents, _ := os.ReadDir("/proc")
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
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		fs := strings.Fields(s[i+1:])
		if len(fs) >= 2 {
			pp, _ := strconv.Atoi(fs[1])
			ppid[pid] = pp
		}
	}
	out := []int{root}
	set := map[int]bool{root: true}
	for changed := true; changed; {
		changed = false
		for pid, pp := range ppid {
			if !set[pid] && set[pp] {
				set[pid] = true
				out = append(out, pid)
				changed = true
			}
		}
	}
	sort.Ints(out)
	return out
}

type MemSample struct {
	GoRSSKB       int64 `json:"go_rss_kb"`
	GoPSSKB       int64 `json:"go_pss_kb"`
	BrowserRSSKB  int64 `json:"browser_rss_sum_kb"`
	BrowserPSSKB  int64 `json:"browser_pss_sum_kb"` // -1 إن تعذّر
	BrowserProcs  int   `json:"browser_procs"`
	UnreadableRSS int   `json:"unreadable_procs"`
}

func sampleMem(chromePid int) MemSample {
	m := MemSample{
		GoRSSKB: kbField("/proc/self/status", "VmRSS"),
		GoPSSKB: kbField("/proc/self/smaps_rollup", "Pss"),
	}
	pssOK := true
	for _, pid := range descendants(chromePid) {
		r := kbField(fmt.Sprintf("/proc/%d/status", pid), "VmRSS")
		if r < 0 {
			m.UnreadableRSS++
			continue
		}
		m.BrowserRSSKB += r
		m.BrowserProcs++
		p := kbField(fmt.Sprintf("/proc/%d/smaps_rollup", pid), "Pss")
		if p < 0 {
			pssOK = false
		} else {
			m.BrowserPSSKB += p
		}
	}
	if !pssOK {
		m.BrowserPSSKB = -1
	}
	return m
}

// scanPorts يحاول الاتصال بكل منفذ TCP على host ويرجع المفتوح منها.
func scanPorts(host string, lo, hi int) []int {
	var mu sync.Mutex
	var open []int
	sem := make(chan struct{}, 800)
	var wg sync.WaitGroup
	for p := lo; p <= hi; p++ {
		sem <- struct{}{}
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), 800*time.Millisecond)
			if err == nil {
				c.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

func diffPorts(before, after []int) []int {
	b := map[int]bool{}
	for _, p := range before {
		b[p] = true
	}
	var out []int
	for _, p := range after {
		if !b[p] {
			out = append(out, p)
		}
	}
	return out
}

func ctxT(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func percentile(sorted []float64, p float64) float64 {
	// طريقة أقرب رتبة (nearest-rank): الرتبة = ceil(p * n)
	n := len(sorted)
	if n == 0 {
		return 0
	}
	rank := int(p*float64(n) + 0.999999999)
	if rank < 1 {
		rank = 1
	}
	if rank > n {
		rank = n
	}
	return sorted[rank-1]
}
