// Package healthz provides the gateway's unauthenticated operational
// listener: GET /healthz → 200 and GET /metrics (Prometheus), on a plain
// HTTP port fully separate from the authenticated MCP listener.
package healthz

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Conservative fixed timeouts for the operational listener; vars so
// tests can shrink them.
var (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 10 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 2 * time.Second
)

// Mux returns the handler serving GET /healthz → 200 "ok" and
// GET /metrics from the provided Prometheus gatherer. Every other path
// 404s. The default process registry is used unless nil is passed.
func Mux(reg prometheus.Gatherer) *http.ServeMux {
	if reg == nil {
		reg = prometheus.DefaultGatherer
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

// Start binds addr synchronously (so callers can fail fast on a bind
// error) and serves Mux in a background goroutine. It returns the actual
// listener address (useful with a :0 port) and a stop function that
// gracefully shuts the server down.
func Start(addr string) (net.Addr, func(), error) {
	return StartWithHandler(addr, Mux(nil))
}

// StartWithHandler is Start with an explicit handler.
func StartWithHandler(addr string, h http.Handler) (net.Addr, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           h,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
	}
	go func() { _ = srv.Serve(ln) }()
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	return ln.Addr(), stop, nil
}
