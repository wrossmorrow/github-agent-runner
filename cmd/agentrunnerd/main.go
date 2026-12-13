// Command agentrunnerd runs inside the `agent` native sidecar of an ARC v2
// runner pod, accepting POST /run (and alias POST /review) requests from the stock runner step.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/review"
)

const defaultAddr = "127.0.0.1:8788"

type reviewExecutor interface {
	Run(ctx context.Context, req review.Request, logOut io.Writer) (*review.Outcome, error)
}

func main() {
	addr := envOr("AGENTRUNNER_ADDR", defaultAddr)
	cfgPath := envOr("AGENTRUNNER_CONFIG", "/etc/agentrunner/config.json")
	tokenFile := envOr("AGENTRUNNER_GH_TOKEN_FILE", "/tokens/token")

	runToken, err := loadRunToken()
	if err != nil {
		log.Fatalf("loading run token: %v", err)
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}

	var protectedBranches []string
	if cfg.ProtectedBranches != nil {
		protectedBranches = *cfg.ProtectedBranches
	}

	// EGR-15b (issue #352): when the render opts into the github-auth broker
	// (spec.agent.githubBroker / --gh-broker), the agent container carries no
	// gh-token mount and AGENTRUNNER_GH_BROKER_URL points at the broker's
	// plain-HTTP loopback listener. All posting and read-only pre-fetches then
	// ride the broker; AGENTRUNNER_GH_TOKEN_FILE is unused in this mode.
	poster := &review.GhPoster{
		ProtectedBranches: protectedBranches,
		Redactor:          review.NewSecretRedactor(cfg),
	}
	if brokerURL := strings.TrimSpace(os.Getenv("AGENTRUNNER_GH_BROKER_URL")); brokerURL != "" {
		broker, err := review.NewGHBrokerClient(brokerURL)
		if err != nil {
			log.Fatalf("invalid AGENTRUNNER_GH_BROKER_URL: %v", err)
		}
		poster.Broker = broker
	} else {
		poster.TokenFile = tokenFile
	}

	runner := &review.Runner{
		Config: cfg,
		Poster: poster,
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           newMuxWithToken(runner, cfg, runToken),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("agentrunnerd listening on %s (model=%s mode=%s)", addr, cfg.Model, cfg.Mode)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}

func loadConfig(path string) (review.Config, error) {
	cfg := review.Config{
		Harness:    "pi",
		Mode:       v1alpha1.AgentModeReadOnly,
		AgentsDirs: []string{"/opt/agents", "/etc/agentrunner/prompts", "/etc/agentrunner"},
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		applyConfigEnvOverrides(&cfg)
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Mode == "" {
		cfg.Mode = v1alpha1.AgentModeReadOnly
	}
	if len(cfg.AgentsDirs) == 0 {
		cfg.AgentsDirs = []string{"/opt/agents", "/etc/agentrunner/prompts", "/etc/agentrunner"}
	}
	applyConfigEnvOverrides(&cfg)
	return cfg, nil
}

func applyConfigEnvOverrides(cfg *review.Config) {
	if envMode := os.Getenv("AGENTRUNNER_MODE"); envMode != "" {
		cfg.Mode = envMode
	}
	if rawBranches := os.Getenv("AGENTRUNNER_PROTECTED_BRANCHES"); rawBranches != "" {
		var branches []string
		for _, part := range strings.Split(rawBranches, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				branches = append(branches, trimmed)
			}
		}
		if len(branches) > 0 {
			cfg.ProtectedBranches = &branches
		}
	}
}

// loadRunToken resolves the optional bearer token required on POST /run and
// POST /review. When AGENTRUNNER_RUN_TOKEN_FILE is set, the token is read
// from that file (trailing whitespace trimmed); otherwise the value of
// AGENTRUNNER_RUN_TOKEN is used directly. When neither is set the endpoints
// remain unauthenticated (the daemon then relies on its 127.0.0.1 bind and
// the pod network boundary, as before).
func loadRunToken() (string, error) {
	if path := os.Getenv("AGENTRUNNER_RUN_TOKEN_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("reading %s: %w", path, err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", fmt.Errorf("%s is empty", path)
		}
		return token, nil
	}
	return os.Getenv("AGENTRUNNER_RUN_TOKEN"), nil
}

// requireBearer gates a handler behind an "Authorization: Bearer <token>"
// check, comparing tokens in constant time. The readiness probe (GET
// /healthz) is intentionally not wrapped.
func requireBearer(next http.HandlerFunc, token string) http.HandlerFunc {
	want := []byte(token)
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentrunnerd"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// newMux builds the daemon HTTP handler without run-token auth; main wires
// production through newMuxWithToken to enforce the optional bearer token.
func newMux(exec reviewExecutor, cfg review.Config) http.Handler {
	return newMuxWithToken(exec, cfg, "")
}

func newMuxWithToken(exec reviewExecutor, cfg review.Config, runToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	handler := handleRun(exec, cfg)
	if runToken != "" {
		handler = requireBearer(handler, runToken)
	}
	mux.HandleFunc("POST /run", handler)
	mux.HandleFunc("POST /review", handler)
	return mux
}

type resultTrailer struct {
	SessionID string `json:"sessionId,omitempty"`
	PRNumber  int    `json:"prNumber,omitempty"`
	ExitCode  int    `json:"exitCode"`
	// Status carries the daemon-stamped run status (COMPLETED | NOOP |
	// BLOCKED | FAILED) for write runs; reviewer runs leave it empty and
	// carry Verdict instead. Exactly one of the two is set per run kind.
	Status   string `json:"status,omitempty"`
	Verdict  string `json:"verdict,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Findings int    `json:"findings"`
	Turns    int    `json:"turns"`
	Error    string `json:"error,omitempty"`
	// PendingResolvedThreadIds lists allowlisted thread IDs that could not be
	// resolved in-pod; omitted when empty.
	PendingResolvedThreadIds []string `json:"pendingResolvedThreadIds,omitempty"`
}

func handleRun(exec reviewExecutor, cfg review.Config) http.HandlerFunc {
	effectiveMode := cfg.Mode
	if effectiveMode == "" {
		effectiveMode = v1alpha1.AgentModeReadOnly
	}
	return func(w http.ResponseWriter, r *http.Request) {
		switch effectiveMode {
		case v1alpha1.AgentModeReadOnly, v1alpha1.AgentModeSuggest, v1alpha1.AgentModeWriteBranch:
		default:
			http.Error(w, fmt.Sprintf("agent mode %q is not yet implemented", effectiveMode), http.StatusNotImplemented)
			return
		}
		var req review.Request
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("invalid JSON request: %v", err), http.StatusBadRequest)
			return
		}
		if req.Workspace == "" || req.Instructions == "" {
			http.Error(w, "workspace and instructions are required", http.StatusBadRequest)
			return
		}
		if err := review.ValidateModelOverride(cfg, req); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := review.CheckOutputSupport(req.Output); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, review.ErrOutputNotImplemented) {
				status = http.StatusNotImplemented
			}
			http.Error(w, err.Error(), status)
			return
		}
		if review.IsWriteOutput(req.Output) && effectiveMode != v1alpha1.AgentModeWriteBranch {
			http.Error(w, fmt.Sprintf("output %q requires agent mode %q (current mode: %q)", req.Output, v1alpha1.AgentModeWriteBranch, effectiveMode), http.StatusForbidden)
			return
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)

		fw := &flushWriter{w: w}
		if flusher, ok := w.(http.Flusher); ok {
			fw.flusher = flusher
		}

		outcome, err := exec.Run(r.Context(), req, fw)
		var trailer resultTrailer
		if err != nil {
			trailer = resultTrailer{ExitCode: 1, PRNumber: req.PRNumber, Error: err.Error()}
			if review.IsWriteOutput(req.Output) {
				// Writer runs report a run status, never a verdict.
				if errors.Is(err, review.ErrBlocked) {
					trailer.Status = review.RunStatusBlocked
				} else {
					trailer.Status = review.RunStatusFailed
				}
			}
			if outcome != nil {
				trailer.SessionID = outcome.SessionID
				if outcome.PRNumber > 0 {
					trailer.PRNumber = outcome.PRNumber
				}
				trailer.Turns = outcome.Turns
				if review.IsWriteOutput(req.Output) && outcome.Status != "" {
					trailer.Status = outcome.Status
				}
			}
			_, _ = fmt.Fprintf(fw, "::error::%s\n", err.Error())
		} else {
			var verdict, status string
			if review.IsWriteOutput(req.Output) {
				status = outcome.Status
				if status == "" && outcome.Result != nil {
					status = strings.ToUpper(strings.TrimSpace(outcome.Result.Status))
				}
			} else {
				verdict = outcome.Result.Verdict
			}
			trailer = resultTrailer{
				SessionID: outcome.SessionID,
				PRNumber:  outcome.PRNumber,
				ExitCode:  outcome.ExitCode,
				Status:    status,
				Verdict:   verdict,
				// Sanitize the summary the composite action appends to
				// $GITHUB_STEP_SUMMARY: strip external Camo image tags (EGR-15a).
				Summary:                  review.SanitizeOutboundMarkdown(outcome.Result.Summary),
				Findings:                 len(outcome.Result.Comments),
				Turns:                    outcome.Turns,
				PendingResolvedThreadIds: outcome.PendingResolvedThreadIds,
			}
			summaryLabel := verdict
			if status != "" {
				summaryLabel = status
			}
			_, _ = fmt.Fprintf(fw, "\nSummary (%s): %s\n", summaryLabel, outcome.Result.Summary)
		}

		b, _ := json.Marshal(trailer)
		_, _ = fmt.Fprintf(fw, "AGENTRUNNER_RESULT=%s\n", string(b))
	}
}

type flushWriter struct {
	mu      sync.Mutex
	w       io.Writer
	flusher http.Flusher
}

func (f *flushWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.w.Write(p)
	if f.flusher != nil {
		f.flusher.Flush()
	}
	return n, err
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
