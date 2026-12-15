package mcp

import (
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

// Prometheus metrics for the tool-call path. They register on the
// default registry, which is what the operational listener serves at
// GET /metrics (healthz.Mux(nil) gathers the default gatherer).
var (
	// toolCallsTotal counts tools/call decisions (allow, deny,
	// grant_required, upstream_error) per upstream server and tool.
	toolCallsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mcp_tool_calls_total",
			Help: "MCP tools/call decisions by server, tool, and decision (allow|deny|grant_required|upstream_error).",
		},
		[]string{"server", "tool", "decision"},
	)

	// toolCallDurationSeconds observes tools/call latency (from receipt
	// to the point the gateway commits to a response).
	toolCallDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "mcp_tool_call_duration_seconds",
			Help:    "MCP tools/call duration in seconds by server and tool.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		},
		[]string{"server", "tool"},
	)

	// upstreamErrorsTotal counts terminal upstream request failures
	// (handshake, tools/list, tools/call) per server.
	upstreamErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mcp_upstream_errors_total",
			Help: "Upstream MCP request failures by server.",
		},
		[]string{"server"},
	)
)

func init() {
	prometheus.MustRegister(toolCallsTotal, toolCallDurationSeconds, upstreamErrorsTotal)
}

// maxMetricLabelLen caps a Prometheus label value so a long name
// cannot bloat the registry.
const maxMetricLabelLen = 64

// metricLabel bounds a value for use as a Prometheus label value:
// empty → "unknown", characters outside a safe set (alphanumerics plus
// "_.-:") collapse to "_", and the result is truncated to
// maxMetricLabelLen bytes. Only names validated against configuration
// or the upstream tools list should reach the metrics registry; this
// is the last line of defense against caller-controlled strings.
func metricLabel(v string) string {
	if v == "" {
		return "unknown"
	}
	if len(v) > maxMetricLabelLen {
		v = v[:maxMetricLabelLen]
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '-', c == '.', c == ':':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
