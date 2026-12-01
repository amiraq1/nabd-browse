package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	targetFlag := flag.String("target", "", "existing CDP endpoint (e.g. ws://127.0.0.1:9222 or unix:///tmp/lp.sock)")
	spawnFlag := flag.Bool("spawn", false, "spawn lightpanda serve locally (enables proxy & canary leak tests)")
	binFlag := flag.String("bin", "", "path to lightpanda binary (used with --spawn; defaults to PATH)")
	transportFlag := flag.String("transport", "tcp", "spawn transport: tcp or unix")
	proxyFlag := flag.String("proxy-flag", "auto", "proxy CLI flag to probe in --spawn mode: auto | proxy-server | http-proxy")
	skipProxyFlag := flag.Bool("skip-proxy-test", false, "skip proxy/407/canary-leak suite in --spawn mode")
	outFlag := flag.String("out", "", "optional path to write JSON report")
	timeoutFlag := flag.Duration("timeout", 45*time.Second, "overall spike timeout")
	flag.Parse()

	if !*spawnFlag && *targetFlag == "" {
		fmt.Fprintln(os.Stderr, "usage: go run . --target ws://127.0.0.1:9222 | --target unix:///tmp/lp.sock | --spawn [--bin /path/to/lightpanda] [--transport unix|tcp]")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	ts, err := startTestServer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start local test server: %v\n", err)
		os.Exit(1)
	}
	defer ts.Close()

	rep := spikeReport{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Transport: *transportFlag,
		Binary:    *binFlag,
	}

	if *spawnFlag {
		rep.Mode = "spawn"
		eng, err := spawnLightpanda(ctx, *binFlag, *transportFlag)
		if err != nil {
			rep.add(stepResult{Name: "spawn_lightpanda", Status: "FAIL", Detail: err.Error()})
			finish(&rep, *outFlag)
			os.Exit(1)
		}
		rep.Target = eng.Target
		runCoreCDPTests(ctx, &rep, eng.Target, ts, eng.PID())
		eng.Stop()

		if !*skipProxyFlag {
			runProxyAndLeakSuite(ctx, &rep, *binFlag, *transportFlag, *proxyFlag, ts)
		}
	} else {
		rep.Mode = "attach"
		rep.Target = *targetFlag
		runCoreCDPTests(ctx, &rep, *targetFlag, ts, 0)
		rep.add(stepResult{
			Name:   "proxy_and_leak_suite",
			Status: "SKIP",
			Detail: "requires --spawn mode to pass --proxy-server / --http-proxy flags to lightpanda",
		})
	}

	finish(&rep, *outFlag)
}

func finish(rep *spikeReport, outPath string) {
	var pass, warn, fail, skip int
	for _, s := range rep.Steps {
		switch s.Status {
		case "PASS":
			pass++
		case "WARN":
			warn++
		case "FAIL":
			fail++
		case "SKIP":
			skip++
		}
	}
	fmt.Printf("\nSummary: PASS=%d WARN=%d FAIL=%d SKIP=%d\n", pass, warn, fail, skip)
	if outPath != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write report %s: %v\n", outPath, err)
		} else {
			fmt.Printf("Report written to %s\n", outPath)
		}
	}
	if fail > 0 {
		os.Exit(1)
	}
}
