// Command test-proofd serves the verifiable test-proof claims API
// (docs/notes/test-proofs.md): a SQLite-backed DSSE claim store exposing the
// v1/claims read contract, the GitHub OIDC notary write path (POST
// /v1/claims + POST /v1/claims/pending single-flight leases), the pre-signed
// DSSE write path, the read-only MCP surface on /mcp (design note §5), the
// trusted-key well-known endpoint, and /healthz.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/httpapi"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/mcp"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/oidc"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

func main() {
	var (
		httpAddr = flag.String("http-addr", envOr("TESTPROOF_HTTP_ADDR", ":8080"), "HTTP listen address for /v1/claims, /healthz, and the trusted-keys well-known endpoint")
		dbPath   = flag.String("db-path", envOr("TESTPROOF_DB_PATH", "/tmp/test-proof/claims.db"), "SQLite database file path")
		ttlFlag  = flag.String("claim-ttl", envOr("TESTPROOF_CLAIM_TTL", store.DefaultTTL.String()), "Default claim TTL applied when a payload omits expires_at")
		keysSpec = flag.String("trusted-keys", os.Getenv("TESTPROOF_TRUSTED_KEYS"), "Comma-separated keyid=base64(raw-ed25519-pubkey) entries trusted for pre-signed claims")

		signingKeySpec = flag.String("signing-key", os.Getenv("TESTPROOF_SIGNING_KEY"), "Notary Ed25519 key: path to a key file (PKCS#8 PEM or raw 32-byte seed) or inline base64 raw seed. Enables notary mode; the private key never leaves the notary")
		jwksURL        = flag.String("oidc-jwks-url", envOr("TESTPROOF_OIDC_JWKS_URL", oidc.DefaultJWKSURL), "JWKS URL used to verify GitHub Actions OIDC tokens (override for tests / air-gapped installs)")
		audience       = flag.String("oidc-audience", envOr("TESTPROOF_OIDC_AUDIENCE", oidc.DefaultAudience), "Expected OIDC audience")
		reposSpec      = flag.String("oidc-repositories", os.Getenv("TESTPROOF_OIDC_REPOSITORIES"), "Comma-separated repository allowlist (e.g. wrossmorrow/github-agent-runner)")
		workflowSpec   = flag.String("oidc-workflow-refs", os.Getenv("TESTPROOF_OIDC_WORKFLOW_REFS"), "Comma-separated job_workflow_ref allowlist (e.g. owner/repo/.github/workflows/attest.yml@refs/heads/main)")
		refSpec        = flag.String("oidc-refs", os.Getenv("TESTPROOF_OIDC_REFS"), "Comma-separated ref allowlist (e.g. refs/heads/main)")
		eventSpec      = flag.String("oidc-events", os.Getenv("TESTPROOF_OIDC_EVENTS"), "Comma-separated event_name allowlist (e.g. workflow_dispatch)")
		allowAny       = flag.Bool("oidc-allow-any", envBool("TESTPROOF_OIDC_ALLOW_ANY", false), "Allow any GitHub Actions workflow (any repository) to attest via notary mode. The notary refuses to start with an empty allowlist unless this is set explicitly")
		leaseTTLFlag   = flag.String("lease-ttl", envOr("TESTPROOF_LEASE_TTL", store.DefaultLeaseTTL.String()), "Default single-flight pending-lease TTL")
		mcpTokenFile   = flag.String("mcp-auth-token-file", os.Getenv("TESTPROOF_MCP_AUTH_TOKEN_FILE"), "Path to a credential file whose bearer token authenticates the read-only MCP surface on /mcp. Unset disables /mcp entirely (fail closed); the file is re-read per request so a rotated projected Secret takes effect without a restart")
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
	leaseTTL, err := time.ParseDuration(*leaseTTLFlag)
	if err != nil {
		logger.Warn("invalid lease TTL; using default",
			slog.String("value", *leaseTTLFlag),
			slog.Duration("default", store.DefaultLeaseTTL),
			slog.Any("error", err))
		leaseTTL = store.DefaultLeaseTTL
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

	// Notary mode (design note §3.3) is opt-in via a signing key: without it
	// the server only serves pre-signed writes and reads.
	var notary *httpapi.Notary
	if signingKey := strings.TrimSpace(*signingKeySpec); signingKey != "" {
		signKey, err := httpapi.ParseSigningKey(signingKey)
		if err != nil {
			logger.Error("invalid signing key", slog.Any("error", err))
			os.Exit(1)
		}
		allow := oidc.Allowlist{
			Repositories:    splitList(*reposSpec),
			JobWorkflowRefs: splitList(*workflowSpec),
			Refs:            splitList(*refSpec),
			EventNames:      splitList(*eventSpec),
		}
		// Fail closed: an empty allowlist would let ANY GitHub Actions workflow
		// in ANY repository mint notary claims, so the notary refuses to start
		// unless the operator explicitly opts in via -oidc-allow-any.
		if len(allow.Repositories) == 0 && len(allow.JobWorkflowRefs) == 0 &&
			len(allow.Refs) == 0 && len(allow.EventNames) == 0 {
			if !*allowAny {
				logger.Error("notary enabled with an empty OIDC allowlist: refusing to start; configure at least one of -oidc-repositories/-oidc-workflow-refs/-oidc-refs/-oidc-events (or set TESTPROOF_OIDC_ALLOW_ANY=true to allow any workflow explicitly)")
				os.Exit(1)
			}
			logger.Error("notary enabled with no OIDC allowlist configured: any GitHub Actions workflow in any repository with the configured audience may attest claims")
		}
		verifier, err := oidc.NewVerifier(oidc.Options{
			JWKSURL:   *jwksURL,
			Audience:  *audience,
			Logger:    logger,
			Allowlist: allow,
		})
		if err != nil {
			logger.Error("invalid OIDC verifier configuration", slog.Any("error", err))
			os.Exit(1)
		}
		notary, err = httpapi.NewNotary(signKey, verifier)
		if err != nil {
			logger.Error("invalid notary configuration", slog.Any("error", err))
			os.Exit(1)
		}
	}

	st, err := store.Open(*dbPath, claimTTL)
	if err != nil {
		logger.Error("failed to open claim store", slog.Any("error", err))
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	// The HTTP API is built first so the MCP surface can verify stored
	// envelopes against the full published key set (trusted ∪ notary).
	api := httpapi.NewServer(httpapi.Options{
		Store:       st,
		TrustedKeys: trusted,
		Notary:      notary,
		LeaseTTL:    leaseTTL,
		Logger:      logger,
	})

	// Read-only MCP surface (design note §5): strictly two read tools
	// over the GET /v1/claims store read path, behind bearer-token auth
	// mirroring addons/mcp-gateway's MCP servers. Disabled (route not
	// registered) unless a token file is configured — the surface never
	// serves unauthenticated requests.
	var mcpHandler http.Handler
	mcpEnabled := false
	if tokenFile := strings.TrimSpace(*mcpTokenFile); tokenFile != "" {
		mcpSrv, err := mcp.NewServer(mcp.Options{
			Store:         st,
			Lookup:        api.LookupPublished,
			Authenticator: mcp.NewFileTokenAuthenticator(tokenFile),
			Logger:        logger,
		})
		if err != nil {
			logger.Error("invalid MCP configuration", slog.Any("error", err))
			os.Exit(1)
		}
		mcpHandler = mcpSrv.Handler()
		mcpEnabled = true
	}

	srv := &http.Server{
		Addr: *httpAddr,
		Handler: httpapi.NewServer(httpapi.Options{
			Store:       st,
			TrustedKeys: trusted,
			Notary:      notary,
			LeaseTTL:    leaseTTL,
			MCP:         mcpHandler,
			Logger:      logger,
		}).Handler(),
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
			slog.Duration("lease_ttl", leaseTTL),
			slog.Int("trusted_keys", len(trusted)),
			slog.Bool("notary_enabled", notary != nil),
			slog.Bool("mcp_enabled", mcpEnabled))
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

// envBool parses a boolean environment variable, falling back when unset or
// unparseable (mirrors the lenient envOr pattern for flags).
func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

// splitList parses a comma-separated allowlist spec into trimmed, non-empty
// values.
func splitList(spec string) []string {
	var out []string
	for _, item := range strings.Split(spec, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return slices.Clip(out)
}

func parentDir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return ""
}
