package metrics

import (
	"strings"
	"testing"
)

func TestRenderPrometheusFormat(t *testing.T) {
	m := New()
	m.Allow("tunnel_established")
	m.Allow("tunnel_established")
	m.Deny("port_not_allowed")
	m.Deny("tunnel_limit")
	m.CacheHit()
	m.CacheMiss()
	m.CacheError()
	m.AddActive(3)
	m.AddBytes(100, 42)

	var b strings.Builder
	m.Render(&b)
	out := b.String()
	for _, want := range []string{
		"egress_gate_tunnels_active 3",
		`egress_gate_requests_total{decision="allow",reason="tunnel_established"} 2`,
		`egress_gate_requests_total{decision="deny",reason="port_not_allowed"} 1`,
		`egress_gate_requests_total{decision="deny",reason="tunnel_limit"} 1`,
		`egress_gate_tokenreview_cache_total{result="hit"} 1`,
		`egress_gate_tokenreview_cache_total{result="miss"} 1`,
		`egress_gate_tokenreview_cache_total{result="error"} 1`,
		`egress_gate_bytes_transferred_total{direction="tx"} 100`,
		`egress_gate_bytes_transferred_total{direction="rx"} 42`,
		"# TYPE egress_gate_requests_total counter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered metrics missing %q:\n%s", want, out)
		}
	}
	m.AddActive(-3)
	b.Reset()
	m.Render(&b)
	if !strings.Contains(b.String(), "egress_gate_tunnels_active 0") {
		t.Errorf("gauge not decremented:\n%s", b.String())
	}
}
