// Package metrics provides a tiny, dependency-free Prometheus text-format
// registry for the egress-gate add-on.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"sync"
)

// Metrics counts egress-gate decisions, tunnel activity, TokenReview cache
// results, and tunnelled bytes.
type Metrics struct {
	mu        sync.Mutex
	active    int64
	allowed   map[string]int64 // reason -> count
	denied    map[string]int64 // reason -> count
	cacheHit  int64
	cacheMiss int64
	cacheErr  int64
	// bytesTx counts bytes sent from the tunnel target back to the client,
	// bytesRx counts bytes received from the client and forwarded upstream.
	bytesTx int64
	bytesRx int64
}

// New returns a ready-to-use Metrics.
func New() *Metrics {
	return &Metrics{
		allowed: map[string]int64{},
		denied:  map[string]int64{},
	}
}

// AddActive adjusts the active-tunnel gauge by delta.
func (m *Metrics) AddActive(delta int64) {
	m.mu.Lock()
	m.active += delta
	m.mu.Unlock()
}

// Allow counts an allowed request under the given reason.
func (m *Metrics) Allow(reason string) {
	m.mu.Lock()
	m.allowed[reason]++
	m.mu.Unlock()
}

// Deny counts a denied request under the given reason.
func (m *Metrics) Deny(reason string) {
	m.mu.Lock()
	m.denied[reason]++
	m.mu.Unlock()
}

// CacheHit records a TokenReview cache hit.
func (m *Metrics) CacheHit() {
	m.mu.Lock()
	m.cacheHit++
	m.mu.Unlock()
}

// CacheMiss records a TokenReview cache miss.
func (m *Metrics) CacheMiss() {
	m.mu.Lock()
	m.cacheMiss++
	m.mu.Unlock()
}

// CacheError records a TokenReview backend error.
func (m *Metrics) CacheError() {
	m.mu.Lock()
	m.cacheErr++
	m.mu.Unlock()
}

// AddBytes records tunnelled bytes in both directions.
func (m *Metrics) AddBytes(tx, rx int64) {
	m.mu.Lock()
	m.bytesTx += tx
	m.bytesRx += rx
	m.mu.Unlock()
}

// Render writes the metrics in Prometheus text exposition format.
func (m *Metrics) Render(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprintf(w, "# TYPE egress_gate_tunnels_active gauge\n")
	fmt.Fprintf(w, "egress_gate_tunnels_active %d\n", m.active)
	fmt.Fprintf(w, "# TYPE egress_gate_requests_total counter\n")
	for _, reason := range sortedKeys(m.allowed) {
		fmt.Fprintf(w, "egress_gate_requests_total{decision=\"allow\",reason=%q} %d\n", reason, m.allowed[reason])
	}
	for _, reason := range sortedKeys(m.denied) {
		fmt.Fprintf(w, "egress_gate_requests_total{decision=\"deny\",reason=%q} %d\n", reason, m.denied[reason])
	}
	fmt.Fprintf(w, "# TYPE egress_gate_tokenreview_cache_total counter\n")
	fmt.Fprintf(w, "egress_gate_tokenreview_cache_total{result=\"hit\"} %d\n", m.cacheHit)
	fmt.Fprintf(w, "egress_gate_tokenreview_cache_total{result=\"miss\"} %d\n", m.cacheMiss)
	fmt.Fprintf(w, "egress_gate_tokenreview_cache_total{result=\"error\"} %d\n", m.cacheErr)
	fmt.Fprintf(w, "# TYPE egress_gate_bytes_transferred_total counter\n")
	fmt.Fprintf(w, "egress_gate_bytes_transferred_total{direction=\"tx\"} %d\n", m.bytesTx)
	fmt.Fprintf(w, "egress_gate_bytes_transferred_total{direction=\"rx\"} %d\n", m.bytesRx)
}

func sortedKeys(m map[string]int64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
