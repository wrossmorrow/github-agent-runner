// Command mcp-gateway is the in-cluster MCP gateway: it routes
// all runner MCP traffic (actions-runners and interactive sandboxes) to
// upstream MCP servers, authenticating callers via projected
// ServiceAccount tokens (audience "agentrunner-mcp-gateway") verified
// with TokenReview, and enforcing per-tool ACLs on tools/list and
// tools/call (issue #383).
//
// Wiring (issue #382) covers authentication, configuration
// loading, health/metrics, and graceful shutdown; the JSON-RPC router
// and ACL enforcement (issue #383) live in internal/mcp; dynamic
// ToolGrant enforcement for requireGrantTools-gated tools (issue #385)
// lives in internal/grants and is wired here behind --approval-wait.
//
// Usage:
//
//	mcp-gateway [--config path] [--addr :8443] [--health-addr :8080]
//	    [--tls-cert path --tls-key path] [--auth-audience <aud>]
//	    [--kubeconfig path] [--approval-wait 25s]
//
// Two listeners are bound: the MCP listener (--addr, TLS via
// --tls-cert/--tls-key or plaintext HTTP for in-cluster dev) which
// requires a verified bearer token on every request, and a dedicated
// plain-HTTP operational listener (--health-addr) serving /healthz and
// /metrics, fully separate from the authenticated surface.
package main

import (
	"context"
	"errors"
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

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/auth"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/grants"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/healthz"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/mcp"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// shutdownDrainTimeout bounds how long in-flight requests get to drain
// on SIGTERM/SIGINT before listeners are force-closed.
const shutdownDrainTimeout = 15 * time.Second

type runOptions struct {
	configPath   string
	addr         string
	healthAddr   string
	tlsCert      string
	tlsKey       string
	authAudience string
	kubeconfig   string
	approvalWait time.Duration
}

func main() {
	// Operational logs are JSON as well: stderr is uniformly NDJSON, so
	// a collector parsing the machine-readable audit stream is not
	// choked by text-format operational lines. Audit records are
	// identifiable within the stream by their "mcp tools/call" message
	// and decision field.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(os.Args[1:]); err != nil {
		slog.Error("mcp-gateway", "err", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("mcp-gateway", flag.ContinueOnError)
	var opts runOptions
	registerRunFlags(fs, &opts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.configPath == "" {
		return errors.New("--config is required")
	}
	if (opts.tlsCert == "") != (opts.tlsKey == "") {
		return errors.New("--tls-cert and --tls-key must be provided together")
	}
	return serve(context.Background(), opts)
}

// registerRunFlags registers the gateway CLI flags on fs, bound to opts.
func registerRunFlags(fs *flag.FlagSet, opts *runOptions) {
	fs.StringVar(&opts.configPath, "config", "", "path to the gateway YAML/JSON config (required)")
	fs.StringVar(&opts.addr, "addr", ":8443", "MCP listener address")
	fs.StringVar(&opts.healthAddr, "health-addr", ":8080", "health/metrics listener address")
	fs.StringVar(&opts.tlsCert, "tls-cert", "", "TLS certificate for the MCP listener (with --tls-key; unset serves plaintext HTTP)")
	fs.StringVar(&opts.tlsKey, "tls-key", "", "TLS private key for the MCP listener (with --tls-cert)")
	fs.StringVar(&opts.authAudience, "auth-audience", auth.DefaultAudience, "TokenReview audience for projected service account tokens")
	fs.StringVar(&opts.kubeconfig, "kubeconfig", "", "path to a kubeconfig (unset uses in-cluster config)")
	fs.DurationVar(&opts.approvalWait, "approval-wait", 0, "how long a denied grant-gated tools/call blocks for ToolGrant approval (0s records the pending grant and returns immediately)")
}

func serve(ctx context.Context, opts runOptions) error {
	cfg, err := config.LoadFile(opts.configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	slog.Info("config loaded", "upstreams", len(cfg.Upstreams), "acl_rules", len(cfg.ACL))

	restCfg, err := newRestConfig(opts.kubeconfig)
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("kubernetes clientset: %w", err)
	}
	dyn, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("kubernetes dynamic client: %w", err)
	}
	authn := auth.NewAuthenticator(cs.AuthenticationV1().TokenReviews(), opts.authAudience, auth.DefaultCacheTTL)

	// Dynamic ToolGrant enforcement (issue #385): a cluster-scoped
	// informer caches ToolGrant CRs (the gateway serves callers from every
	// namespace), denied grant-gated calls are recorded as pending ToolGrant
	// CRs, and --approval-wait blocks the denial for out-of-band approval.
	grantSrc, err := grants.StartSource(ctx, dyn, nil)
	if err != nil {
		return fmt.Errorf("toolgrant informer: %w", err)
	}
	escalator := grants.NewEscalator(dyn, grants.DefaultPendingTTL, nil)

	// Operational listener: /healthz + /metrics, unauthenticated, fully
	// separate from the MCP surface.
	healthLn, stopHealth, err := healthz.Start(opts.healthAddr)
	if err != nil {
		return fmt.Errorf("health listener: %w", err)
	}
	defer stopHealth()
	slog.Info("health listener", "addr", healthLn.String())

	// MCP listener: every request must carry a verified bearer token;
	// authenticated requests are then routed by the JSON-RPC/ACL
	// server built from the same config.
	mcpSrv0 := newMCPBridge(cfg, grants.NewGate(grantSrc, escalator, opts.approvalWait, nil))
	// Audit trail: every tools/call (allowed and denied) emits one
	// structured JSON audit record on stderr. Operational logs share
	// the fd but are JSON too (see main), so the whole stream is
	// machine-parseable NDJSON; audit records are separable by their
	// "mcp tools/call" message. The Prometheus metrics (registered on
	// the default registry) are served at /metrics on the operational
	// listener.
	mcpSrv0.SetAuditLogger(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	mcpSrv := &http.Server{
		Addr:              opts.addr,
		Handler:           mcpHandler(authn, mcpSrv0),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	ln, err := listenMCP(opts, mcpSrv, errCh)
	if err != nil {
		return fmt.Errorf("mcp listener: %w", err)
	}
	slog.Info("mcp listener", "addr", ln.Addr().String(), "tls", opts.tlsCert != "")

	// Graceful shutdown: drain both listeners on SIGTERM/SIGINT (or when
	// the caller's context is cancelled) with a bounded drain timeout.
	// The shutdown path runs exactly once, then run/serve returns and
	// main exits — the pod never hangs until the kubelet SIGKILLs it.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	var serveErr error
	select {
	case <-ctx.Done():
	case sig := <-sigCh:
		slog.Info("shutting down", "signal", sig.String())
	case serveErr = <-errCh:
		// A serve goroutine died unexpectedly (e.g. an invalid
		// --tls-cert/--tls-key makes ServeTLS return immediately).
		// Fail fast here (after draining) instead of running as a
		// zombie whose MCP port is dead while /healthz stays green.
		slog.Error("serve error; shutting down", "err", serveErr)
	}
	drainCtx, cancel := context.WithTimeout(context.Background(), shutdownDrainTimeout)
	defer cancel()
	stopHealth()
	if err := mcpSrv.Shutdown(drainCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return serveErr
}

// mcpBridge adapts grants.Gate to the mcp.GrantGate hook: the mcp
// package stays independent of the Kubernetes plumbing while tools/call
// can enforce dynamic ToolGrants.
type mcpBridge struct{ gate *grants.Gate }

func (b mcpBridge) Check(ctx context.Context, caller mcp.Caller, tool string) mcp.GrantDecision {
	d := b.gate.Check(ctx, caller.Namespace, caller.ServiceAccount, caller.Pod, tool)
	return mcp.GrantDecision{Allowed: d.Allowed, GrantRef: d.GrantRef, Reason: d.Reason}
}

// newMCPBridge builds the JSON-RPC router from the gateway config and
// installs the dynamic grant gate on it.
func newMCPBridge(cfg *config.Config, gate *grants.Gate) *mcp.Server {
	srv := mcp.NewServer(cfg)
	srv.SetGrantGate(mcpBridge{gate: gate})
	return srv
}

// mcpHandler is the authenticated MCP surface: it verifies the caller
// via TokenReview, then routes the verified request through the JSON-RPC
// server. Every unauthenticated or unverifiable caller is rejected
// (401 for token-level failures, 503 for TokenReview outages) — the
// router never runs for an unauthenticated request.
func mcpHandler(authn *auth.Authenticator, router *mcp.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			writeAuthError(w, r)
			return
		}
		caller, err := authn.Verify(r.Context(), token)
		if err != nil {
			if errors.Is(err, auth.ErrUnavailable) {
				http.Error(w, "token review unavailable", http.StatusServiceUnavailable)
				return
			}
			writeAuthError(w, r)
			return
		}
		slog.Debug("authenticated mcp call",
			"namespace", caller.Namespace,
			"service_account", caller.ServiceAccount,
			"pod", caller.PodName,
			"path", r.URL.Path)
		router.ServeJSONRPC(w, r, mcp.Caller{Namespace: caller.Namespace, ServiceAccount: caller.ServiceAccount, Pod: caller.PodName})
	})
}

func writeAuthError(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "missing or invalid bearer token", http.StatusUnauthorized)
}

// bearerToken extracts the token from `Authorization: Bearer <token>`.
// The scheme comparison is case-insensitive per RFC 9110.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

// listenMCP binds the MCP listener synchronously (fail fast on a bind
// error) and serves in a background goroutine: TLS when
// --tls-cert/--tls-key are set, plaintext HTTP otherwise (allowed for
// in-cluster dev). Serve errors that are not a clean shutdown
// (http.ErrServerClosed) are sent on errCh so serve() can fail fast
// instead of running as a zombie with a dead MCP surface and a green
// /healthz.
func listenMCP(opts runOptions, srv *http.Server, errCh chan<- error) (net.Listener, error) {
	ln, err := net.Listen("tcp", opts.addr)
	if err != nil {
		return nil, err
	}
	serveErr := func(err error) {
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}
	if opts.tlsCert != "" {
		go func() { serveErr(srv.ServeTLS(ln, opts.tlsCert, opts.tlsKey)) }()
	} else {
		go func() { serveErr(srv.Serve(ln)) }()
	}
	return ln, nil
}

func newRestConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}
