// Command egress-sink receives Envoy AccessLogService (ALS) telemetry over
// gRPC (h2c) from the in-pod egress Envoy sidecars (HttpGrpcAccessLogConfig,
// pkg/render injectEgressSink) and lands structured outbound CONNECT/HTTP
// audit records — authority, response flags, byte counts, egress decision
// metadata — as stdout JSONL, for security auditing and allowlist tuning.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-sink/internal/als"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-sink/internal/sink"
)

func main() {
	var (
		grpcAddr = flag.String("grpc-addr", envOr("EGRESS_SINK_GRPC_ADDR", ":50051"), "gRPC h2c listen address for Envoy ALS")
		httpAddr = flag.String("http-addr", envOr("EGRESS_SINK_HTTP_ADDR", ":9090"), "HTTP listen address for /healthz and /metrics")
	)
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGoCollector(), prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}))
	metrics := als.NewMetrics(reg)

	out := sink.NewJSONLSink(os.Stdout)
	alsSrv := als.NewServer(out, logger, metrics)

	grpcLis, err := net.Listen("tcp", *grpcAddr)
	if err != nil {
		logger.Error("failed to listen on gRPC address", slog.String("addr", *grpcAddr), slog.Any("error", err))
		os.Exit(1)
	}
	// A busy sidecar can flush larger ALS batches; keep the default 4 MiB
	// recv cap from rejecting them (RESOURCE_EXHAUSTED would make Envoy drop
	// access logs fail-open, punching holes in the audit trail under load).
	grpcSrv := grpc.NewServer(grpc.MaxRecvMsgSize(64 << 20))
	alsv3.RegisterAccessLogServiceServer(grpcSrv, alsSrv)
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcSrv, hs)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, "ok")
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))

	httpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting gRPC Envoy ALS listener", slog.String("addr", *grpcAddr))
		if err := grpcSrv.Serve(grpcLis); err != nil {
			errCh <- fmt.Errorf("grpc serve: %w", err)
		}
	}()
	go func() {
		logger.Info("starting HTTP metrics/health listener", slog.String("addr", *httpAddr))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("http serve: %w", err)
		}
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	select {
	case <-sigCtx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		logger.Error("listener exited unexpectedly", slog.Any("error", err))
		stop()
	}

	hs.Shutdown()
	grpcStopCtx, grpcStopCancel := context.WithTimeout(context.Background(), 3*time.Second)
	stopped := make(chan struct{})
	go func() {
		grpcSrv.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-grpcStopCtx.Done():
		grpcSrv.Stop()
	}
	grpcStopCancel()

	drainCtx, drainCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer drainCancel()

	if err := out.Close(drainCtx); err != nil {
		logger.Warn("sink close/flush reported errors", slog.Any("error", err))
	}
	if err := httpSrv.Shutdown(drainCtx); err != nil {
		logger.Warn("http shutdown error", slog.Any("error", err))
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
