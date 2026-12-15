package review

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/pirpc"
)

// liveStatsCollector caches pi's latest cumulative get_session_stats snapshot
// (the pi shape: stats.tokens is an object of numeric token counts and
// stats.toolCalls an integer) so status="active" archive uploads can carry
// live token and tool-call usage while a run is in flight (issue #379). The
// terminal status="closed" archive re-fetches the authoritative stats, so a
// stale cache here never wins at close. Refreshes are rate-limited to one
// in-flight RPC per interval and fail-open: any error leaves the previous
// snapshot intact and the run unaffected.
type liveStatsCollector struct {
	mu        sync.Mutex
	interval  time.Duration
	stats     map[string]any
	lastFetch time.Time
}

// newLiveStatsCollector builds a collector whose refreshes are spaced at
// least interval apart. Non-positive intervals fall back to
// liveStatsRefreshInterval.
func newLiveStatsCollector(interval time.Duration) *liveStatsCollector {
	if interval <= 0 {
		interval = liveStatsRefreshInterval
	}
	return &liveStatsCollector{interval: interval}
}

// snapshot returns the latest stats snapshot, or nil when no refresh has
// succeeded yet.
func (c *liveStatsCollector) snapshot() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// refreshAsync fetches a fresh get_session_stats snapshot in the background
// when the previous refresh is older than the collector's interval. The RPC
// runs off the caller's event loop so a slow/unresponsive pi can never stall
// transcript consumption; the fetch itself is bounded by liveStatsTimeout and
// detached from run cancellation (a run ending right after a turn still gets
// its in-flight snapshot, which the active-flush loop may post).
func (c *liveStatsCollector) refreshAsync(client *pirpc.Client) {
	c.mu.Lock()
	if !c.lastFetch.IsZero() && time.Since(c.lastFetch) < c.interval {
		c.mu.Unlock()
		return
	}
	c.lastFetch = time.Now()
	c.mu.Unlock()

	go func() {
		fetchCtx, cancel := context.WithTimeout(context.Background(), liveStatsTimeout)
		defer cancel()
		stats, err := client.Stats(fetchCtx)
		if err != nil || len(stats) == 0 {
			println("DBG refreshAsync failed:", err != nil, fmt.Sprint(err))
			return
		}
		println("DBG refreshAsync stored stats")
		c.mu.Lock()
		c.stats = stats
		c.mu.Unlock()
	}()
}
