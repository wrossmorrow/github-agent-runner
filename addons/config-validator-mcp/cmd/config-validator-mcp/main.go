// Command config-validator-mcp serves a stateless Streamable HTTP MCP
// server exposing Envoy bootstrap, Kubernetes manifest, Helm chart, and
// GitHub Actions workflow validators. Validator binaries are pinned at
// image build time and resolved via PATH.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/config-validator-mcp/internal/mcp"
	"github.com/wrossmorrow/github-agent-runner/addons/config-validator-mcp/internal/validators"
)

func main() {
	var (
		listenAddr = flag.String("listen-addr", envOr("CONFIG_VALIDATOR_LISTEN_ADDR", ":8080"), "MCP listen address")
		healthAddr = flag.String("health-addr", envOr("CONFIG_VALIDATOR_HEALTH_ADDR", ":9090"), "unauthenticated /healthz and /metrics listen address")
		authFile   = flag.String("auth-token-file", os.Getenv("CONFIG_VALIDATOR_AUTH_TOKEN_FILE"), "optional file containing the required bearer token for /mcp")
		maxConcur  = flag.Int("max-concurrent", envInt("CONFIG_VALIDATOR_MAX_CONCURRENT", 8), "maximum simultaneous validator subprocesses")
		timeout    = flag.Duration("validate-timeout", envDuration("CONFIG_VALIDATOR_VALIDATE_TIMEOUT", 5*time.Second), "per-invocation validator timeout")
		schemaDir  = flag.String("schema-dir", envOr("CONFIG_VALIDATOR_SCHEMA_DIR", "/schemas"), "kubeconform schema directory")
		k8sVersion = flag.String("kubernetes-version", os.Getenv("CONFIG_VALIDATOR_K8S_VERSION"), "default kubeconform --kubernetes-version")
	)
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	authToken, err := resolveAuthToken(*authFile)
	if err != nil {
		logger.Error("failed to resolve auth token", slog.Any("error", err))
		os.Exit(1)
	}

	reg := mcp.NewRegistry()
	validators.Register(reg, validators.Config{
		Runner:         validators.NewExecRunner(*maxConcur, *timeout),
		EnvoyBin:       envOr("ENVOY_BIN", ""),
		EnvoyBinDir:    envOr("CONFIG_VALIDATOR_ENVOY_BIN_DIR", "/usr/local/bin"),
		KubeconformBin: envOr("KUBECONFORM_BIN", ""),
		HelmBin:        envOr("HELM_BIN", ""),
		ActionlintBin:  envOr("ACTIONLINT_BIN", ""),
		SchemaDir:      *schemaDir,
		DefaultK8sVer:  *k8sVersion,
	})

	srv := mcp.NewServer(reg, mcp.Options{
		Auth:          authToken,
		MaxBodyBytes:  2 << 20,
		CallTimeout:   *timeout,
		ServerName:    "config-validator-mcp",
		ServerVersion: "0.1.0",
	})

	mainSrv := &http.Server{Addr: *listenAddr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	healthSrv := &http.Server{Addr: *healthAddr, Handler: healthHandler(logger), ReadHeaderTimeout: 10 * time.Second}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting MCP listener", slog.String("addr", *listenAddr))
		if err := mainSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		logger.Info("starting health/metrics listener", slog.String("addr", *healthAddr))
		if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errCh:
		logger.Error("server failed", slog.Any("error", err))
		os.Exit(1)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = mainSrv.Shutdown(shutdownCtx)
	_ = healthSrv.Shutdown(shutdownCtx)
}

// healthHandler serves unauthenticated /healthz and a minimal /metrics
// endpoint on the health listener.
func healthHandler(logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(metricsText(logger)))
	})
	return mux
}

// resolveAuthToken returns the bearer token from CONFIG_VALIDATOR_AUTH_TOKEN
// or the file named by --auth-token-file. Empty means auth is disabled.
func resolveAuthToken(path string) (string, error) {
	if token := strings.TrimSpace(os.Getenv("CONFIG_VALIDATOR_AUTH_TOKEN")); token != "" {
		return token, nil
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return "", err
	}
	// Fail closed: the operator explicitly configured a token source, so an
	// empty/whitespace-only file must not silently disable authentication.
	if tok := strings.TrimSpace(string(data)); tok != "" {
		return tok, nil
	}
	return "", errors.New("auth token file is empty: " + path)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// metricsText renders a minimal Prometheus exposition payload from the Go
// runtime, avoiding an external metrics dependency.
func metricsText(logger *slog.Logger) string {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return "# TYPE config_validator_up gauge\nconfig_validator_up 1\n" +
		"# TYPE go_goroutines gauge\ngo_goroutines " + strconv.Itoa(runtime.NumGoroutine()) + "\n" +
		"# TYPE go_memstats_alloc_bytes gauge\ngo_memstats_alloc_bytes " + strconv.FormatUint(ms.Alloc, 10) + "\n"
}
