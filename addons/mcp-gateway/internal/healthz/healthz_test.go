package healthz

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestMuxHealthzOK(t *testing.T) {
	srv := httptest.NewServer(Mux(nil))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "ok") {
		t.Errorf("GET /healthz body = %q, want ok", body)
	}
}

func TestMuxMetricsExposesRegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	counter := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mcp_gateway_test_total",
		Help: "test counter",
	})
	if err := reg.Register(counter); err != nil {
		t.Fatalf("register counter: %v", err)
	}
	counter.Inc()

	srv := httptest.NewServer(Mux(reg))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "mcp_gateway_test_total 1") {
		t.Errorf("/metrics body must expose the registry counter, got:\n%s", body)
	}
	if !strings.Contains(string(body), "# TYPE mcp_gateway_test_total counter") {
		t.Errorf("/metrics body must include metric metadata, got:\n%s", body)
	}
}

func TestMuxUnknownPath404(t *testing.T) {
	srv := httptest.NewServer(Mux(nil))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/nope")
	if err != nil {
		t.Fatalf("GET /nope: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /nope = %d, want 404", resp.StatusCode)
	}
}

func TestStartBindAndStop(t *testing.T) {
	addr, stop, err := Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer stop()
	resp, err := http.Get("http://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", resp.StatusCode)
	}
}

func TestStartBindError(t *testing.T) {
	// Occupy the port, then try to bind it again.
	addr, stop, err := Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer stop()
	if _, _, err := Start(addr.String()); err == nil {
		t.Fatal("Start on an occupied address must fail")
	}
}
