//go:build !unix

package cdp

import "context"

// spawnLightpandaProcess is unavailable where the engine cannot be supervised
// (no process groups / parent-death signal). The Chromium pipe transport has
// the same restriction (see launch_other.go).
func spawnLightpandaProcess(ctx context.Context, o LightpandaOptions, exe string, args []string) (*Browser, error) {
	return nil, engineErr(EngineCodeUnsupported, exe,
		"Lightpanda supervision requires a unix host",
		"run on Linux or macOS; Windows is unsupported")
}
