package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// CapabilityCache caches connect-time Capabilities per engine + version + transport.
// Instances live on adapter structs to avoid hidden global mutable state.
type CapabilityCache struct {
	mu      sync.RWMutex
	entries map[string]Capabilities
}

// NewCapabilityCache constructs a clean per-adapter capability cache.
func NewCapabilityCache() *CapabilityCache {
	return &CapabilityCache{entries: make(map[string]Capabilities)}
}

func capabilityCacheKey(eng Kind, version, transport string) string {
	return fmt.Sprintf("%s|%s|%s", eng, strings.TrimSpace(version), strings.TrimSpace(transport))
}

// Get retrieves cached capabilities if previously probed for engine+version+transport.
func (c *CapabilityCache) Get(eng Kind, version, transport string) (Capabilities, bool) {
	if c == nil || strings.TrimSpace(version) == "" {
		return Capabilities{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.entries[capabilityCacheKey(eng, version, transport)]
	return v, ok
}

// Set stores probed capabilities keyed by engine+version+transport.
func (c *CapabilityCache) Set(caps Capabilities) {
	if c == nil || strings.TrimSpace(caps.Version) == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[capabilityCacheKey(caps.Engine, caps.Version, caps.Transport)] = caps
}

// Len returns the number of distinct cached (engine, version, transport) entries.
func (c *CapabilityCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

func probeOptionalLPSemanticDomain(ctx context.Context, _ Kind) bool {
	// Lightpanda's optional non-standard LP.* domain is intentionally not relied upon
	// by public API contracts; keep capability probe strictly informational and fail-safe.
	_ = ctx
	return false
}
