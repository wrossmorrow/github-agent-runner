// Command test-proofd serves the verifiable test-proof claims API
// (docs/notes/test-proofs.md): a SQLite-backed DSSE claim store exposing the
// v1/claims read + pre-signed-write contract, the trusted-key well-known
// endpoint, and /healthz.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/httpapi"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

func main() {
	var (
		httpAddr = flag.String("http-addr", envOr("TESTPROOF_HTTP_ADDR", ":8080"), "HTTP listen address for /v1/claims, /healthz, and the trusted-keys well-known endpoint")
		dbPath   = flag.String("db-path", envOr("TESTPROOF_DB_PATH", "/tmp/test-proof/claims.db"), "SQLite database file path")
		ttlFlag  = flag.String("claim-ttl", envOr("TESTPROOF_CLAIM_TTL", store.DefaultTTL.String()), "Default claim TTL applied when a payload omits expires_at")
		keysSpec = flag.String("trusted-keys", os.Getenv("TESTPROOF_TRUSTED_KEYS"), "Comma-separated keyid=base64(raw-ed25519-pubkey) entries trusted for pre-signed claims")
	)
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	// Fail loud on a malformed TTL rather than silently reverting to the
	// default: the flag exists to bound claim staleness.
	claimTTL, err := time.ParseDuration(*ttlFlag)
	if err != nil {
		logger.Warn("invalid claim TTL; using default",
			slog.String("value", *ttlFlag),
			slog.Duration("default", store.DefaultTTL),
			slog.Any("error", err))
		claimTTL = store.DefaultTTL
	}

	if dir := parentDir(*dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			logger.Error("failed to create database directory", slog.String("path", dir), slog.Any("error", err))
			os.Exit(1)
		}
	}
	trusted, err := httpapi.ParseTrustedKeys(*keysSpec)
	if err != nil {
		logger.Error("invalid trusted keys", slog.Any("error", err))
		os.Exit(1)
	}
	st, err := store.Open(*dbPath, claimTTL)
	if err != nil {
		logger.Error("failed to open claim store", slog.Any("error", err))
		os.Exit(1)
	}
	defer st.Close()

	srv := &http.Server{
		Addr:              *httpAddr,
		Handler:           httpapi.NewServer(st, trusted, logger).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("test-proofd listening",
			slog.String("addr", *httpAddr),
			slog.String("db_path", *dbPath),
			slog.Duration("claim_ttl", claimTTL),
			slog.Int("trusted_keys", len(trusted)))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		logger.Error("server failed", slog.Any("error", err))
		os.Exit(1)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", slog.Any("error", err))
			os.Exit(1)
		}
		logger.Info("test-proofd stopped")
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parentDir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return ""
}
