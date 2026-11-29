package agent

import (
	"context"
	"time"
)

// Default DOM-quiet stability constants from docs/design.md §6.1.
const (
	DefaultDOMQuiet        = 200 * time.Millisecond
	DefaultDOMQuietCeiling = 5 * time.Second
)

func waitDOMQuiet(ctx context.Context, client browserClient, sessionID string, quiet, ceiling time.Duration) bool {
	if quiet <= 0 {
		quiet = DefaultDOMQuiet
	}
	if ceiling <= 0 {
		ceiling = DefaultDOMQuietCeiling
	}
	if ceiling < quiet {
		ceiling = quiet
	}
	wctx, cancel := context.WithTimeout(ctx, ceiling+500*time.Millisecond)
	defer cancel()

	settled, err := client.WaitDOMQuiet(wctx, sessionID, quiet.Milliseconds(), ceiling.Milliseconds())
	if err != nil {
		// Reaching the ceiling or failing to observe quiet reports settled=false
		// without falsely claiming the action itself failed (§6.1, §6.6 item 4).
		return false
	}
	return settled
}
