package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/pirpc"
	"github.com/wrossmorrow/github-agent-runner/pkg/telemetry"
)

const (
	defaultMaxTransportRetries = 2
	defaultRetryBackoff        = 2 * time.Second

	transientRetryPrompt = "The previous response was interrupted by a transient network/socket error. Continue where you left off and finish the task."

	formatNudgePrompt = `Your previous response did not contain a valid JSON review object.
Do not run any more tools. Apply the verdict rules exactly: APPROVE when zero error and zero warning findings (info-only notes still count as APPROVE), REQUEST_CHANGES when at least one error finding or a concrete blocking issue exists, COMMENT for warning-only or non-blocking feedback.
Respond with ONLY a single valid JSON object matching:
{"verdict":"APPROVE"|"COMMENT"|"REQUEST_CHANGES","summary":"concise summary","comments":[{"path":"relative/path","line":1,"severity":"info"|"warning"|"error","body":"comment"}]}`

	formatSuggestNudgePrompt = `Your previous response did not contain a valid JSON review object.
Do not run any more tools. Apply the verdict rules exactly: APPROVE when zero error and zero warning findings (info-only notes still count as APPROVE), REQUEST_CHANGES when at least one error finding or a concrete blocking issue exists, COMMENT for warning-only or non-blocking feedback.
Suggestion discipline: "suggestion" is rendered verbatim inside a GitHub "suggestion" code block on the inline review comment - it must be exact, drop-in replacement lines with matching indentation, never English prose or a description of the fix; omit "suggestion" entirely if the change is not a verbatim code edit.
Respond with ONLY a single valid JSON object matching:
{"verdict":"APPROVE"|"COMMENT"|"REQUEST_CHANGES","summary":"concise summary","comments":[{"path":"relative/path","startLine":10,"line":12,"severity":"info"|"warning"|"error","body":"comment","suggestion":"optional exact replacement code rendered verbatim (never prose; omit if not a verbatim code edit)"}]}`

	formatWriteBranchNudgePrompt = `Your previous response did not contain the required final JSON summary object.
Do not run any more tools. Respond with ONLY a single valid JSON object matching:
{"status":"COMPLETED"|"NOOP","title":"concise commit/PR title","summary":"concise summary of edits made and checks run, or why there is nothing to do","comments":[]}`

	defaultSessionSinkFlushInterval = 5 * time.Second // fallback when env unset/unparseable
	sessionSinkActiveTimeout        = 5 * time.Second

	liveStatsRefreshInterval = 30 * time.Second // minimum gap between live get_session_stats refreshes
	liveStatsTimeout         = 2 * time.Second  // per-refresh RPC budget

	formatWriteBranchContinuePrompt = `You have not made any workspace edits yet.
Use your file and bash tools to implement the requested changes in the workspace, run the repository's validation/test commands, and then end your final response with a single valid JSON object matching:
{"status":"COMPLETED"|"NOOP","title":"concise commit/PR title","summary":"concise summary of edits made and checks run","comments":[]}
If there is legitimately nothing to do (the requested change is already in place, nothing to sync, nothing to revert), do not invent edits: end with {"status":"NOOP","title":"concise commit/PR title","summary":"why there is nothing to do","comments":[]}`

	formatWriteBranchForbiddenPathsNudgePrompt = `You have modified files that are out of scope for this bot branch:
%s

.github/workflows/** and CODEOWNERS files must never be edited by a bot branch. Revert exactly those files using your git tools (e.g. git checkout -- <path> for tracked files, or git rm / rm for files you added) and leave every other workspace change intact.
Then document the workflow/CODEOWNERS change you needed in the "summary" field of your final JSON object instead of making the edit — the PR summary will carry that note.
End your final response with a single valid JSON object matching:
{"status":"COMPLETED"|"NOOP","title":"concise commit/PR title","summary":"concise summary of edits made and checks run, including the workflow/CODEOWNERS change you documented instead of making","comments":[]}`
)

// Config holds runtime settings loaded by agentrunnerd from /etc/agentrunner/config.json.
type Config struct {
	PiBin                       string              `json:"piBin,omitempty"`
	PiArgs                      []string            `json:"piArgs,omitempty"`
	Harness                     string              `json:"harness"`
	Mode                        string              `json:"mode,omitempty"`
	Provider                    string              `json:"provider,omitempty"`
	Model                       string              `json:"model"`
	AllowedModels               []string            `json:"allowedModels,omitempty"`
	GatewayEndpoint             string              `json:"gatewayEndpoint"`
	SessionSinkEndpoint         string              `json:"sessionSinkEndpoint,omitempty"`
	SessionSinkAttachDirtyPatch bool                `json:"sessionSinkAttachDirtyPatch,omitempty"`
	SessionSinkMaxPatchBytes    int                 `json:"sessionSinkMaxPatchBytes,omitempty"`
	Limits                      v1alpha1.LimitsSpec `json:"limits,omitempty"`
	AgentsDirs                  []string            `json:"agentsDirs,omitempty"`
	ProtectedBranches           *[]string           `json:"protectedBranches,omitempty"`
	MCPServers                  []MCPServerConfig   `json:"mcpServers,omitempty"`
	Attribution                 map[string]string   `json:"attributionHeaders,omitempty"`
}

// MCPServerConfig configures an MCP server rendered into $PI_CODING_AGENT_DIR/mcp.json.
type MCPServerConfig struct {
	Name         string            `json:"name"`
	URL          string            `json:"url,omitempty"`
	Command      string            `json:"command,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	AuthTokenEnv string            `json:"authTokenEnv,omitempty"`
}

// Runner executes a single headless review against `pi --mode rpc`.
type Runner struct {
	Config            Config
	Poster            Poster
	RetryBackoff      time.Duration
	SessionSinkClient *http.Client
	// SessionSinkFlushInterval overrides the interval between incremental
	// status="active" transcript flushes. Zero falls back to
	// AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS, else the 5s default.
	SessionSinkFlushInterval time.Duration
}

// sessionSinkFlushIntervalFromEnv parses
// AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS, the deployment-level knob
// for the active session-sink flush cadence. Defaults to
// defaultSessionSinkFlushInterval (5s) when unset/unparseable and clamps into
// [1s, 60s], mirroring metricsIntervalFromEnv.
func sessionSinkFlushIntervalFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS"))
	if raw == "" {
		return defaultSessionSinkFlushInterval
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultSessionSinkFlushInterval
	}
	if n < 1 {
		n = 1
	}
	if n > 60 {
		n = 60
	}
	return time.Duration(n) * time.Second
}

// podRequestsFromEnv reads the AGENTRUNNER_POD_REQUESTS_* env triple the
// render injects into the agent sidecar (issue #498) and builds the
// SessionArchiveMetadata pod_requests record. Fail-open: any var unset,
// unparseable, or negative leaves PodRequests nil, and an all-zero record
// collapses to nil via normalizePodRequests. Non-k8s / GitHub-hosted runs
// never see the vars and omit pod_requests from the archive metadata.
func podRequestsFromEnv() *PodResourceRequests {
	read := func(name string) (int64, bool) {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			return 0, false
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return 0, false
		}
		return v, true
	}
	cpuMillis, ok := read("AGENTRUNNER_POD_REQUESTS_CPU_MILLIS")
	if !ok {
		return nil
	}
	memBytes, ok := read("AGENTRUNNER_POD_REQUESTS_MEM_BYTES")
	if !ok {
		return nil
	}
	ephemeralBytes, ok := read("AGENTRUNNER_POD_REQUESTS_EPHEMERAL_BYTES")
	if !ok {
		return nil
	}
	return normalizePodRequests(&PodResourceRequests{
		CPUMillis:      cpuMillis,
		MemBytes:       memBytes,
		EphemeralBytes: ephemeralBytes,
	})
}

// Run spawns `pi`, executes the review prompt, streams GitHub Actions log
// groups to logOut, optionally posts to GitHub, and returns the Outcome.
// For write outputs the returned Outcome carries the daemon-stamped run
// status in Outcome.Status (COMPLETED | NOOP | BLOCKED | FAILED).
func (r *Runner) Run(ctx context.Context, req Request, logOut io.Writer) (*Outcome, error) {
	outcome, err := r.run(ctx, req, logOut)
	if outcome != nil {
		outcome.Status = runStatusFor(req, outcome, err)
	}
	return outcome, err
}

// runStatusFor derives the daemon-stamped run status for write outputs:
// BLOCKED when the terminal error wraps ErrBlocked, FAILED for every other
// terminal error, and the normalized model-reported status (COMPLETED | NOOP)
// on success. Reviewer outputs get "" (they report Result.Verdict instead).
func runStatusFor(req Request, outcome *Outcome, err error) string {
	if !IsWriteOutput(req.Output) {
		return ""
	}
	if err != nil {
		if errors.Is(err, ErrBlocked) {
			return RunStatusBlocked
		}
		return RunStatusFailed
	}
	if outcome != nil && outcome.Result != nil {
		if s := normalizeWriterStatus(outcome.Result.Status); s != "" {
			return s
		}
	}
	return RunStatusFailed
}

// run executes the review step. The named returns let the deferred
// final-upload closure observe the exact terminal error and the returned
// outcome: failure is keyed off `err`, since every return path (including
// error paths) hands the caller a non-nil *Outcome literal.
func (r *Runner) run(ctx context.Context, req Request, logOut io.Writer) (outcome *Outcome, err error) {
	if logOut == nil {
		logOut = io.Discard
	}
	if strings.TrimSpace(req.Instructions) == "" {
		return nil, fmt.Errorf("instructions are required")
	}
	if err := ValidateModelOverride(r.Config, req); err != nil {
		return nil, err
	}

	req = HydrateFromEvent(req)
	if IsWriteOutput(req.Output) && !req.AllowDirty {
		dirty, err := listChangedPaths(ctx, req.Workspace)
		if err != nil {
			return &Outcome{PRNumber: req.PRNumber}, fmt.Errorf("checking workspace git status before write-branch run: %w", err)
		}
		if len(dirty) > 0 {
			return &Outcome{PRNumber: req.PRNumber}, fmt.Errorf("%w: workspace has pre-existing uncommitted changes before write-branch run (%d path(s), e.g. %q); ensure the workspace is clean before invoking write outputs", ErrBlocked, len(dirty), dirty[0])
		}
	}
	if req.Output == OutputReleaseDraft && req.BaseRef == "" {
		if prev := resolvePreviousTag(ctx, req.Workspace, req.Tag); prev != "" {
			req.BaseRef = prev
		}
	}

	var cancel context.CancelFunc
	if dur, err := time.ParseDuration(r.Config.Limits.MaxDuration); err == nil && dur > 0 {
		ctx, cancel = context.WithTimeout(ctx, dur)
		defer cancel()
	}

	agentsMD, err := AssembleSystemPrompt(r.Config.AgentsDirs, r.Config.Mode, req.Output)
	if err != nil {
		return &Outcome{PRNumber: req.PRNumber}, err
	}

	diffStat := readDiffStat(ctx, req.Workspace, req.BaseRef, req.HeadSHA)
	_, err = os.Stat(filepath.Join(req.Workspace, "AGENTS.md"))
	hasRepoAgentsMD := err == nil

	// For PR-review / suggest runs with a poster attached and a resolvable
	// token, pre-fetch the bot's own unresolved review threads so they can be
	// verified in the prompt and resolved after posting if fixed.
	priorThreads := fetchPriorBotThreads(ctx, r.Poster, req, logOut)

	// For write outputs (branch-commit/revert-pr), pre-fetch the inline
	// comment IDs of the PR's latest CHANGES_REQUESTED/COMMENTED review so
	// model-emitted thread replies
	// (Result.ThreadReplies) can later be validated against an in-pod
	// allowlist, mirroring PriorBotThreads. Fail-open: a prefetch failure is
	// logged and leaves the allowlist empty without failing the run.
	req.PriorReviewCommentIDs = prefetchPriorReviewCommentIDs(ctx, r.Poster, req, logOut)

	userPrompt := BuildUserPrompt(req, diffStat, hasRepoAgentsMD, priorThreads)
	req.PriorBotThreads = priorThreads

	sessionID, err := resolveSessionID(req.SessionID)
	if err != nil {
		return &Outcome{PRNumber: req.PRNumber}, err
	}
	req.SessionID = sessionID
	sessionKind := deriveSessionKind(r.Config.Mode, req.Output)
	sessionName := deriveSessionName(req, sessionID)
	startedAt := time.Now().UTC()

	gatewayToken := strings.TrimSpace(os.Getenv("AGENT_GATEWAY_TOKEN"))
	piDir, err := writePiConfigDir(r.Config, req, agentsMD, gatewayToken, sessionID, sessionKind, sessionName, logOut)
	if err != nil {
		return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber}, err
	}
	defer func() { _ = os.RemoveAll(piDir) }()
	sessionFile := filepath.Join(piDir, sessionID+".jsonl")

	effectiveModel := effectiveModel(r.Config, req)

	sinkEndpoint := strings.TrimSpace(r.Config.SessionSinkEndpoint)
	sinkToken := os.Getenv("SESSION_SINK_TOKEN")
	// secretRedactor is immutable per run: it scrubs configured secret values
	// and common token formats from the wip.patch.gz archive payload before
	// upload (fail-open: pattern-only when no literals are configured).
	secretRedactor := NewSecretRedactor(r.Config)

	telemetryCollector := newTelemetryCollector(req.Workspace)
	if telemetryCollector != nil {
		telemetryCollector.Start(ctx)
	}
	var turns atomic.Int64
	// liveStats caches pi's cumulative get_session_stats snapshot (tokens /
	// toolCalls) so active archive uploads surface live token and tool-call
	// usage while the run is in flight (issue #379).
	liveStats := newLiveStatsCollector(liveStatsRefreshInterval)
	var sinkWg sync.WaitGroup
	var sinkCancel context.CancelFunc
	// podRequests carries the rendered runner pod's total requested resources
	// (issue #498) into both the repeated active snapshots and the final
	// closed metadata. Fail-open: nil when the env vars are unset (local /
	// GitHub-hosted runs) or malformed.
	podRequests := podRequestsFromEnv()
	baseMeta := SessionArchiveMetadata{
		Status:      "active",
		SessionID:   sessionID,
		SessionKind: sessionKind,
		SessionName: sessionName,
		Repo:        req.Repo,
		PRNumber:    req.PRNumber,
		IssueNumber: req.IssueNumber,
		RunID:       req.RunID,
		HeadSHA:     req.HeadSHA,
		BaseRef:     req.BaseRef,
		Tag:         req.Tag,
		Provider:    providerName(r.Config),
		Model:       effectiveModel,
		Mode:        r.Config.Mode,
		Output:      req.Output,
		StartedAt:   startedAt,
		PodRequests: podRequests,
	}
	// Live metrics uploader reused on every active flush. It is shared across
	// flushes so an idle re-flush is a no-op; each flush PUTs the whole current
	// object (idempotent on the hub) so the time series grows monotonically.
	liveMetricsUploader := newMetricsUploader(hubBaseFromSinkEndpoint(sinkEndpoint), sessionID, sinkToken, r.SessionSinkClient)
	// postActive flushes baseMeta (+ current turn count + resource summary)
	// as a status="active" archive snapshot, then ships the incremental
	// metrics.jsonl.gz. Ticks fire on either transcript growth or new
	// telemetry samples (metricsUploader.Upload deduplicates unchanged
	// histories via its fingerprint cursor), so quiet stretches where pi does
	// not append to the transcript still flush. Live uploads are fail-open
	// and bounded by the same 5s active-flush budget.
	postActive := func() {
		if sinkEndpoint == "" {
			return
		}
		meta := baseMeta
		meta.Turns = int(turns.Load())
		meta.Stats = liveStats.snapshot()
		var snapshot []telemetry.Record
		if telemetryCollector != nil {
			snapshot = telemetryCollector.Snapshot()
			if len(snapshot) > 0 {
				samples := make([]ResourceSample, 0, len(snapshot))
				for _, rec := range snapshot {
					samples = append(samples, resourceSampleFromRecord(rec, sessionID))
				}
				meta.ResourceSummary = summarizeResourceSamples(samples)
			}
		}
		activeCtx, activeCancel := context.WithTimeout(context.Background(), sessionSinkActiveTimeout)
		defer activeCancel()
		if uerr := uploadSessionArchive(activeCtx, r.SessionSinkClient, sinkEndpoint, sinkToken, meta, sessionFile, nil, secretRedactor); uerr != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: session archive upload failed: %v\n", uerr)
		}
		if telemetryCollector != nil && len(snapshot) > 0 {
			if _, uerr := liveMetricsUploader.Upload(activeCtx, snapshot); uerr != nil {
				logMetricsWarning(logOut, uerr)
			}
		}
	}
	if sinkEndpoint != "" {
		postActive()

		interval := r.SessionSinkFlushInterval
		if interval <= 0 {
			interval = sessionSinkFlushIntervalFromEnv()
		}
		sinkCtx, cancel := context.WithCancel(context.Background())
		sinkCancel = cancel
		sinkWg.Add(1)
		go func() {
			defer sinkWg.Done()
			defer sinkCancel()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			lastSize := fileSizeOrZero(sessionFile)
			lastSampleCount := sampleCountOf(telemetryCollector)
			for {
				select {
				case <-sinkCtx.Done():
					return
				case <-ticker.C:
					size := fileSizeOrZero(sessionFile)
					sampleCount := sampleCountOf(telemetryCollector)
					if size <= lastSize && sampleCount <= lastSampleCount {
						continue
					}
					lastSize = size
					lastSampleCount = sampleCount
					postActive()
				}
			}
		}()
	}

	_, _ = fmt.Fprintf(logOut, "agentrunner: session=%s provider=%s model=%s gateway=%s hasGatewayToken=%v (len=%d)\n",
		sessionID, providerName(r.Config), effectiveModel, r.Config.GatewayEndpoint, gatewayToken != "", len(gatewayToken))

	bin := r.Config.PiBin
	if bin == "" {
		bin = "pi"
	}
	args := r.Config.PiArgs
	if len(args) == 0 {
		args = []string{"--mode", "rpc", "--session", sessionFile}
		if r.Config.GatewayEndpoint != "" && effectiveModel != "" {
			args = append(args, "--provider", providerName(r.Config), "--model", effectiveModel)
		}
	}

	env := buildChildEnv(r.Config, req, piDir)
	if sessionFile != "" {
		// Test helpers (and pi itself) need to know where the transcript lives.
		// The real pi child gets the path via --session; this mirrors it for the
		// test helper, which only sees the environment.
		env = append(env, "AGENTRUNNER_SESSION_FILE="+sessionFile)
	}
	client := pirpc.NewClient(bin, args, req.Workspace, env)
	client.Stderr = logOut

	// Register cleanup before Start so the incremental-flush goroutine is always
	// cancelled/waited and a matching status="closed" snapshot is posted even
	// when client.Start() fails: the initial status="active" snapshot is already
	// posted by then, so returning without a closed one would leave session-hub
	// with an open run.
	defer func() {
		// Stop the live-flush goroutine and wait for it before finalizeMetrics:
		// an in-flight live metrics PUT could otherwise land after the final
		// PUT and overwrite the hub's whole-object with a stale one (missing
		// Stop's final sample).
		if sinkCancel != nil {
			sinkCancel()
			sinkWg.Wait()
		}
		var resourceSummary *ResourceSummary
		if telemetryCollector != nil {
			ctx2, cancel2 := context.WithTimeout(context.Background(), metricsUploadTimeout)
			resourceSummary = finalizeMetrics(ctx2, telemetryCollector, hubBaseFromSinkEndpoint(sinkEndpoint), sessionID, sinkToken, r.SessionSinkClient, logOut)
			cancel2()
		}
		var stats map[string]any
		if sinkEndpoint != "" {
			statsCtx, statsCancel := context.WithTimeout(context.Background(), 2*time.Second)
			stats, _ = client.Stats(statsCtx)
			statsCancel()
		}
		_ = client.CloseStdin()
		_ = client.Stop()

		if sinkEndpoint != "" {
			endReason := "error"
			switch {
			case err == nil:
				endReason = "closed"
			case ctx.Err() == context.DeadlineExceeded:
				endReason = "timeout"
			}
			prNumber := req.PRNumber
			if outcome != nil && outcome.PRNumber > 0 {
				prNumber = outcome.PRNumber
			}
			// Fail-open dirty-workdir patch capture: only on failed/timed-out
			// write-branch runs with the opt-in flag enabled.
			var wipPatch []byte
			var wipPatchBaseSHA string
			if err != nil && IsWriteOutput(req.Output) && r.Config.SessionSinkAttachDirtyPatch {
				patchCtx, patchCancel := context.WithTimeout(context.Background(), 10*time.Second)
				wipPatch, wipPatchBaseSHA = captureDirtyWorkdirPatch(patchCtx, req.Workspace, r.Config.SessionSinkMaxPatchBytes, logOut)
				patchCancel()
			}

			meta := SessionArchiveMetadata{
				SessionID:   sessionID,
				SessionKind: sessionKind,
				SessionName: sessionName,
				Repo:        req.Repo,
				PRNumber:    prNumber,
				IssueNumber: req.IssueNumber,
				RunID:       req.RunID,
				HeadSHA:     req.HeadSHA,
				BaseRef:     req.BaseRef,
				Tag:         req.Tag,
				Provider:    providerName(r.Config),
				Model:       effectiveModel,
				Mode:        r.Config.Mode,
				Output:      req.Output,
				Status:      "closed",
				Turns:       int(turns.Load()),
				EndReason:   endReason,
				StartedAt:   startedAt,
				EndedAt:     time.Now().UTC(),
				Stats:       stats,
				PodRequests: podRequests,
			}
			if IsWriteOutput(req.Output) {
				meta.RunStatus = runStatusFor(req, outcome, err)
			} else if outcome != nil && outcome.Result != nil {
				meta.Verdict = outcome.Result.Verdict
			}
			if outcome != nil && outcome.Result != nil {
				meta.Findings = len(outcome.Result.Comments)
			}
			switch {
			case err != nil:
				meta.Error = boundSessionArchiveError(err)
				failedExitCode := 1
				meta.ExitCode = &failedExitCode
			case outcome != nil:
				outcomeExitCode := outcome.ExitCode
				meta.ExitCode = &outcomeExitCode
			}
			if len(wipPatch) > 0 {
				meta.HasWIPPatch = true
				meta.WIPPatchBaseSHA = wipPatchBaseSHA
			}
			meta.ResourceSummary = resourceSummary
			uploadCtx, uploadCancel := context.WithTimeout(context.Background(), 15*time.Second)
			if uerr := uploadSessionArchive(uploadCtx, r.SessionSinkClient, sinkEndpoint, os.Getenv("SESSION_SINK_TOKEN"), meta, sessionFile, wipPatch, secretRedactor); uerr != nil {
				_, _ = fmt.Fprintf(logOut, "agentrunner: warning: session archive upload failed: %v\n", uerr)
			}
			uploadCancel()
		}
	}()

	if err := client.Start(); err != nil {
		return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber}, fmt.Errorf("starting pi rpc: %w", err)
	}

	events, unsub := client.Subscribe()
	defer unsub()

	maxRetries := defaultMaxTransportRetries
	if r.Config.Limits.MaxTransportRetries != nil {
		maxRetries = *r.Config.Limits.MaxTransportRetries
		if maxRetries < 0 {
			maxRetries = 0
		}
	}
	backoff := r.RetryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}

	finalText, err := sendPromptWithTransportRetries(
		ctx, client, events, userPrompt, transientRetryPrompt, agentsMD, maxRetries, backoff, r.Config.Limits.MaxTurns, &turns, liveStats, logOut,
	)
	if err != nil {
		return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber, Turns: int(turns.Load())}, err
	}

	var reviewRes *Result
	if req.Output == OutputReleaseDraft {
		reviewRes, err = ExtractReleaseResult(finalText, req.Tag)
	} else {
		reviewRes, err = ExtractReviewResult(finalText, req.Output)
		if err == nil {
			err = validateWriteBranchStatus(req.Output, reviewRes)
		}
		if IsWriteOutput(req.Output) && ctx.Err() == nil && (r.Config.Limits.MaxTurns <= 0 || int(turns.Load()) < r.Config.Limits.MaxTurns) {
			// One corrective nudge for write runs whose final JSON is missing or
			// invalid on a clean workspace, or whose model-reported COMPLETED has
			// no workspace edits behind it ("make the edits or report NOOP").
			if changed, statusErr := listChangedPaths(ctx, req.Workspace); statusErr == nil && len(changed) == 0 {
				reportedStatus := ""
				if reviewRes != nil {
					reportedStatus = reviewRes.Status
				}
				if err != nil || reportedStatus == RunStatusCompleted {
					if err != nil {
						_, _ = fmt.Fprintln(logOut, "agentrunner: write-branch output missing final JSON and workspace has no edits; nudging to implement changes...")
					} else {
						_, _ = fmt.Fprintln(logOut, "agentrunner: write-branch reported COMPLETED but workspace has no edits; nudging to make the edits or report NOOP...")
					}
					contText, contErr := sendPromptWithTransportRetries(
						ctx, client, events, formatWriteBranchContinuePrompt, formatWriteBranchContinuePrompt, agentsMD, maxRetries, backoff, r.Config.Limits.MaxTurns, &turns, liveStats, logOut,
					)
					if contErr != nil {
						return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber, Turns: int(turns.Load())}, contErr
					}
					finalText = contText
					reviewRes, err = ExtractReviewResult(finalText, req.Output)
					if err == nil {
						err = validateWriteBranchStatus(req.Output, reviewRes)
					}
				}
			}
		}
		if err != nil && ctx.Err() == nil && (r.Config.Limits.MaxTurns <= 0 || int(turns.Load()) < r.Config.Limits.MaxTurns) {
			nudgePrompt := formatNudgeWithParseError(selectFormatNudgePrompt(r.Config.Mode, req.Output), err, IsWriteOutput(req.Output))
			_, _ = fmt.Fprintln(logOut, "agentrunner: assistant output missing valid final JSON; nudging once in-session...")
			nudgeText, nudgeErr := sendPromptWithTransportRetries(
				ctx, client, events, nudgePrompt, nudgePrompt, agentsMD, maxRetries, backoff, r.Config.Limits.MaxTurns, &turns, liveStats, logOut,
			)
			if nudgeErr != nil {
				return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber, Turns: int(turns.Load())}, nudgeErr
			}
			finalText = nudgeText
			reviewRes, err = ExtractReviewResult(finalText, req.Output)
			if err == nil {
				err = validateWriteBranchStatus(req.Output, reviewRes)
			}
		}
	}
	if err != nil {
		preview := strings.TrimSpace(finalText)
		if preview == "" {
			preview = "<empty>"
		} else if len(preview) > 400 {
			preview = preview[:400] + "..."
		}
		_, _ = fmt.Fprintf(logOut, "pi final assistant text: %s\n", preview)
		return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber, Turns: int(turns.Load())}, err
	}

	if IsWriteOutput(req.Output) {
		// Pre-check forbidden paths (CI workflows / CODEOWNERS) before the
		// poster is invoked: if dirty, send at most one corrective nudge turn
		// and refresh the result from the nudge response. Fall through to the
		// existing poster behavior when the nudge is skipped or fails — the
		// poster's own blocked-path validation is the final safety net.
		var forbidden []string
		if changed, statusErr := listChangedPaths(ctx, req.Workspace); statusErr != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not list workspace changes before posting: %v\n", statusErr)
		} else {
			forbidden = forbiddenChangedPaths(changed)
		}
		if len(forbidden) > 0 && ctx.Err() == nil && (r.Config.Limits.MaxTurns <= 0 || int(turns.Load()) < r.Config.Limits.MaxTurns) {
			pathsList := strings.Join(forbidden, ", ")
			nudgePrompt := fmt.Sprintf(formatWriteBranchForbiddenPathsNudgePrompt, pathsList)
			_, _ = fmt.Fprintf(logOut, "agentrunner: forbidden path(s) modified (%s); nudging once to revert...\n", pathsList)
			nudgeText, nudgeErr := sendPromptWithTransportRetries(
				ctx, client, events, nudgePrompt, nudgePrompt, agentsMD, maxRetries, backoff, r.Config.Limits.MaxTurns, &turns, liveStats, logOut,
			)
			if nudgeErr != nil {
				_, _ = fmt.Fprintf(logOut, "agentrunner: forbidden path nudge did not complete (%v); falling through to commit attempt\n", nudgeErr)
			} else {
				finalText = nudgeText
				if refreshed, extractErr := ExtractReviewResult(nudgeText, req.Output); extractErr != nil {
					_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not extract final JSON from forbidden-path nudge response (%v); keeping prior result\n", extractErr)
				} else if statusErr := validateWriteBranchStatus(req.Output, refreshed); statusErr != nil {
					_, _ = fmt.Fprintf(logOut, "agentrunner: warning: forbidden-path nudge response failed status validation (%v); keeping prior result\n", statusErr)
				} else {
					reviewRes = refreshed
				}
			}
		}
	}

	if r.Poster != nil {
		// Route the poster's fail-open warnings (e.g. review-thread resolution
		// failures) to the run's streamed log writer so they surface in the
		// GitHub Actions job log instead of the ephemeral agent container log.
		req.LogOut = logOut
		if err := r.Poster.PostReview(ctx, req, reviewRes); err != nil {
			return &Outcome{SessionID: sessionID, PRNumber: req.PRNumber, Turns: int(turns.Load())}, fmt.Errorf("posting review: %w", err)
		}
	}

	exitCode := 0
	if reviewRes.ShouldFail(req.FailOn) {
		exitCode = 1
	}

	prNumber := req.PRNumber
	if reviewRes.OpenedPRNumber > 0 {
		prNumber = reviewRes.OpenedPRNumber
	}

	outcome = &Outcome{
		SessionID:                sessionID,
		PRNumber:                 prNumber,
		Result:                   reviewRes,
		ExitCode:                 exitCode,
		Turns:                    int(turns.Load()),
		PendingResolvedThreadIds: reviewRes.PendingResolvedThreadIds,
	}
	return outcome, nil
}

// fetchPriorBotThreads resolves the token/ghBin from the attached poster (if
// any) and returns the bot's unresolved review threads for the PR. It is
// fail-open: any unavailability is logged and results in no threads, so the
// review proceeds without them.
func fetchPriorBotThreads(ctx context.Context, poster Poster, req Request, logOut io.Writer) []ReviewThread {
	if req.PRNumber <= 0 {
		return nil
	}
	if req.Output != OutputPRReview && req.Output != OutputSuggest {
		return nil
	}
	if poster == nil {
		return nil
	}
	ghBin := "gh"
	var token string
	var broker *GHBrokerClient
	if ghPoster, ok := poster.(*GhPoster); ok {
		if ghPoster.GHBin != "" {
			ghBin = ghPoster.GHBin
		}
		// EGR-15b: broker mode pre-fetches through the broker; no token read
		// (the agent container has no gh-token mount in broker-on renders).
		broker = ghPoster.Broker
		if broker == nil {
			if tok, err := ghPoster.readToken(); err == nil {
				token = strings.TrimSpace(tok)
			}
		}
	}
	if broker == nil && token == "" {
		return nil
	}
	var threads []ReviewThread
	var err error
	if broker != nil {
		threads, err = fetchUnresolvedBotThreadsBroker(ctx, broker, req.Repo, req.PRNumber)
	} else {
		threads, err = fetchUnresolvedBotThreads(ctx, ghBin, token, req.Repo, req.PRNumber)
	}
	if err != nil {
		if logOut != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not fetch unresolved bot review threads: %v (continuing without them)\n", err)
		}
		return nil
	}
	if len(threads) > 0 {
		if logOut != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: found %d unresolved bot review thread(s) for PR #%d\n", len(threads), req.PRNumber)
		}
	}
	return threads
}

// ghBinTokenResolver is implemented by posters that can supply the gh binary
// path and API token used for read-only in-pod pre-fetches (e.g. GhPoster).
type ghBinTokenResolver interface {
	ghBinToken() (bin, token string)
}

// ghBinToken resolves the gh binary (default "gh") and API token for
// read-only pre-fetches. Token read failures yield an empty token, which
// callers treat as "no pre-fetch possible".
func (p *GhPoster) ghBinToken() (string, string) {
	ghBin := p.GHBin
	if ghBin == "" {
		ghBin = "gh"
	}
	var token string
	if tok, err := p.readToken(); err == nil {
		token = strings.TrimSpace(tok)
	}
	return ghBin, token
}

// prefetchPriorReviewCommentIDs resolves the gh bin/token from the attached
// poster (if any) and returns the inline comment IDs of the PR's latest
// CHANGES_REQUESTED/COMMENTED review, forming the allowlist for writer
// Result.ThreadReplies. It mirrors
// fetchPriorBotThreads: it applies only to branch-commit runs with a PR
// (revert-pr opens a fresh PR and replies are never posted there) and never
// to conflict-fix (forceWithLease) rounds, which post no thread replies
// (postFixRoundFeedback skips them), so the fetch would be wasted work. It
// is fail-open — any unavailability (including a prefetch error) is logged
// and results in an empty allowlist, so the run always proceeds.
func prefetchPriorReviewCommentIDs(ctx context.Context, poster Poster, req Request, logOut io.Writer) []string {
	if req.PRNumber <= 0 || req.Output != OutputBranchCommit || req.ForceWithLease {
		return nil
	}
	if poster == nil {
		return nil
	}
	ghBin, token := "gh", ""
	broker, _ := poster.(*GhPoster)
	if broker != nil {
		ghBin, token = broker.ghBinToken()
		// EGR-15b: broker mode rides the broker's repo-pinned REST GETs; the
		// token is minted inside github-auth and never read client-side.
		if broker.Broker != nil {
			ids, err := fetchLatestReviewCommentIDsBroker(ctx, broker.Broker, req.Repo, req.PRNumber)
			if err != nil {
				if logOut != nil {
					_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not fetch latest review comment IDs: %v (continuing without an allowlist)\n", err)
				}
				return nil
			}
			if len(ids) > 0 && logOut != nil {
				_, _ = fmt.Fprintf(logOut, "agentrunner: found %d inline comment ID(s) from the latest review for PR #%d\n", len(ids), req.PRNumber)
			}
			return ids
		}
	} else if resolver, ok := poster.(ghBinTokenResolver); ok {
		ghBin, token = resolver.ghBinToken()
	}
	if token == "" {
		return nil
	}
	ids, err := fetchLatestReviewCommentIDs(ctx, ghBin, token, req.Repo, req.PRNumber)
	if err != nil {
		if logOut != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not fetch latest review comment IDs: %v (continuing without an allowlist)\n", err)
		}
		return nil
	}
	if len(ids) > 0 && logOut != nil {
		_, _ = fmt.Fprintf(logOut, "agentrunner: found %d inline comment ID(s) from the latest review for PR #%d\n", len(ids), req.PRNumber)
	}
	return ids
}

// formatNudgeWithParseError appends the concrete parse error and a targeted
// reminder to the selected format nudge prompt, so the in-session retry does
// not repeat the same JSON syntax mistake. Only a JSON syntax error gets the
// double-quote-escaping hint; other failures get a generic fix prompt.
// Write-branch runs additionally get told to leave "comments": [].
func formatNudgeWithParseError(base string, err error, writeBranch bool) string {
	var b strings.Builder
	b.WriteString(base)
	if err != nil {
		fmt.Fprintf(&b, "\n\nParse error: %v", err)
		// Only steer the retry toward double-quote escaping when the error is
		// a JSON syntax error (the classic summary-quote mistake); other
		// failures (e.g. type mismatches) get a generic fix prompt instead.
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) {
			b.WriteString("\nProperly escape any double quotes inside \"summary\".")
		} else {
			b.WriteString("\nFix the JSON error above.")
		}
	}
	if writeBranch {
		b.WriteString(" Leave \"comments\": [] in the final JSON object.")
	}
	return b.String()
}

// validateWriteBranchStatus fail-closed validates the model-reported writer
// status for write outputs: after trim + uppercase normalization the status
// must be COMPLETED or NOOP; anything else (including a legacy verdict-only
// JSON with no status) is an error so the runner nudges once, and a still
// invalid result after the nudge fails the run (FAILED). It is a no-op for
// non-write outputs.
func validateWriteBranchStatus(output string, res *Result) error {
	if !IsWriteOutput(output) {
		return nil
	}
	if res == nil {
		return fmt.Errorf("write-branch result is missing")
	}
	normalized := normalizeWriterStatus(res.Status)
	if normalized == "" {
		return fmt.Errorf("write-branch result status %q is not valid; expected \"COMPLETED\" or \"NOOP\"", strings.TrimSpace(res.Status))
	}
	res.Status = normalized
	return nil
}

func selectFormatNudgePrompt(mode, output string) string {
	switch {
	case IsWriteOutput(output):
		return formatWriteBranchNudgePrompt
	case mode == v1alpha1.AgentModeSuggest || output == OutputSuggest:
		return formatSuggestNudgePrompt
	default:
		return formatNudgePrompt
	}
}

func selectDefaultSystemPrompt(mode, output string) string {
	switch {
	case output == OutputReleaseDraft:
		return DefaultReleaseNotesSystemPrompt
	case IsWriteOutput(output):
		return DefaultWriteBranchSystemPrompt
	case mode == v1alpha1.AgentModeSuggest || output == OutputSuggest:
		return DefaultSuggestSystemPrompt
	default:
		return DefaultReviewerSystemPrompt
	}
}

func sendPromptWithTransportRetries(
	ctx context.Context,
	client *pirpc.Client,
	events <-chan pirpc.Event,
	initialMsg string,
	retryMsg string,
	systemPrompt string,
	maxRetries int,
	backoff time.Duration,
	maxTurns int,
	turns *atomic.Int64,
	liveStats *liveStatsCollector,
	logOut io.Writer,
) (string, error) {
	skipSend := false
	for attempt := 0; ; attempt++ {
		if !skipSend {
			msg := initialMsg
			if attempt > 0 {
				msg = retryMsg
			}
			promptCmd := map[string]any{
				"type":         "prompt",
				"message":      msg,
				"systemPrompt": systemPrompt,
			}

			res, err := client.Send(ctx, promptCmd)
			if err != nil {
				// Mirror streamUntilEnd's timeout semantics: when the run's
				// context expired while awaiting the response, report the
				// timeout itself rather than a generic send failure.
				if ctxErr := ctx.Err(); ctxErr != nil {
					return "", fmt.Errorf("review timed out or cancelled: %w", ctxErr)
				}
				return "", fmt.Errorf("sending prompt: %w", err)
			}
			if !res.Success && strings.Contains(strings.ToLower(res.Error), "already processing") {
				_, _ = fmt.Fprintln(logOut, "agentrunner: pi still processing; queuing prompt with streamingBehavior=followUp...")
				promptCmd["streamingBehavior"] = "followUp"
				res, err = client.Send(ctx, promptCmd)
				if err != nil {
					return "", fmt.Errorf("sending followUp prompt: %w", err)
				}
			}
			if !res.Success {
				return "", fmt.Errorf("prompt rejected: %s", res.Error)
			}
		}
		skipSend = false

		remainingTurns := 0
		if maxTurns > 0 {
			remainingTurns = maxTurns - int(turns.Load())
			if remainingTurns <= 0 {
				remainingTurns = 1
			}
		}

		// streamUntilEnd accumulates turns into the shared counter live as each
		// turn_start arrives, so the counter is already current when the attempt
		// returns: no post-stream Add here (that would double-count; issue #379).
		attemptText, _, err := streamUntilEnd(ctx, events, remainingTurns, maxTurns, client, logOut, turns, liveStats)
		if err == nil {
			return attemptText, nil
		}

		canRetry := attempt < maxRetries &&
			ctx.Err() == nil &&
			isTransientTransportError(err) &&
			(maxTurns <= 0 || int(turns.Load()) < maxTurns)
		if !canRetry {
			return "", err
		}

		delay := backoff * time.Duration(attempt+1)
		_, _ = fmt.Fprintf(logOut, "transient model transport error (%v); retrying in-session (%d/%d) after %s...\n", err, attempt+1, maxRetries, delay)
		piActive, waitErr := waitForBackoffOrActiveTurn(ctx, events, delay, turns, client, liveStats, logOut)
		if waitErr != nil {
			return "", waitErr
		}
		skipSend = piActive
	}
}

func waitForBackoffOrActiveTurn(
	ctx context.Context,
	events <-chan pirpc.Event,
	delay time.Duration,
	turns *atomic.Int64,
	client *pirpc.Client,
	liveStats *liveStatsCollector,
	logOut io.Writer,
) (bool, error) {
	timer := time.NewTimer(delay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timer.C:
			return false, nil
		case ev, ok := <-events:
			if !ok {
				return false, fmt.Errorf("pi rpc event stream closed unexpectedly")
			}
			evType, _ := ev["type"].(string)
			switch evType {
			case "auto_retry_start", "agent_start":
				_, _ = fmt.Fprintf(logOut, "agentrunner: pi became active during backoff (%s); awaiting active turn...\n", evType)
				return true, nil
			case "turn_start":
				turns.Add(1)
				// Keep live stats in step with the turn count so the active
				// archive snapshot does not lag a turn behind on retry paths.
				if liveStats != nil {
					liveStats.refreshAsync(client)
				}
				_, _ = fmt.Fprintln(logOut, "agentrunner: pi started next turn during backoff; awaiting active turn...")
				return true, nil
			case "session_closed":
				return false, fmt.Errorf("pi session closed during retry backoff (%v)", ev["endReason"])
			}
		}
	}
}

// streamUntilEnd consumes pi RPC events until agent_end or a terminal failure.
// remainingTurns is the per-attempt turn budget (leftover of the configured
// total); configuredMaxTurns is the configured total, used only for reporting
// so mid-run attempts quote the configured limit, not the leftover budget.
// liveTurns (optional) accumulates the run's total turn count as each
// turn_start arrives, so the session hub sees progress live; liveStats
// (optional) caches pi's cumulative token/tool-call stats alongside the turn
// increments for the active archive uploads (issue #379).
func streamUntilEnd(
	ctx context.Context,
	events <-chan pirpc.Event,
	remainingTurns int,
	configuredMaxTurns int,
	client *pirpc.Client,
	logOut io.Writer,
	liveTurns *atomic.Int64,
	liveStats *liveStatsCollector,
) (string, int, error) {
	turns := 0
	var lastAssistantText string
	var lastAssistantErr string
	var inGroup bool
	closeGroup := func() {
		if inGroup {
			_, _ = fmt.Fprintln(logOut, "::endgroup::")
			inGroup = false
		}
	}
	defer closeGroup()

	for {
		select {
		case <-ctx.Done():
			return "", turns, fmt.Errorf("review timed out or cancelled: %w", ctx.Err())
		case ev, ok := <-events:
			if !ok {
				return "", turns, fmt.Errorf("pi rpc event stream closed unexpectedly")
			}
			evType, _ := ev["type"].(string)
			switch evType {
			case "turn_start":
				turns++
				if liveTurns != nil {
					liveTurns.Add(1)
				}
				if liveStats != nil {
					liveStats.refreshAsync(client)
				}
				if remainingTurns > 0 && turns > remainingTurns {
					_ = client.Stop()
					reportedMax := configuredMaxTurns
					if reportedMax <= 0 {
						reportedMax = remainingTurns
					}
					return "", turns, fmt.Errorf("exceeded maxTurns (%d)", reportedMax)
				}
			case "tool_execution_start":
				closeGroup()
				toolName, _ := ev["toolName"].(string)
				_, _ = fmt.Fprintf(logOut, "::group::Tool: %s\n", toolName)
				inGroup = true
			case "tool_execution_end":
				if out, ok := ev["result"]; ok {
					b, _ := json.Marshal(out)
					_, _ = fmt.Fprintln(logOut, string(b))
				}
				closeGroup()
			case "message_end":
				text, errMsg := extractAssistantOutcome(ev["message"])
				if text != "" {
					lastAssistantText = text
				}
				if errMsg != "" {
					lastAssistantErr = errMsg
				}
			case "agent_end":
				closeGroup()
				text, errMsg := extractLastOutcomeFromAgentEnd(ev)
				if text != "" {
					lastAssistantText = text
				}
				if errMsg != "" {
					lastAssistantErr = errMsg
				}
				if lastAssistantErr != "" && lastAssistantText == "" {
					return "", turns, fmt.Errorf("pi model error: %s", lastAssistantErr)
				}
				return lastAssistantText, turns, nil
			case "session_closed":
				return "", turns, fmt.Errorf("pi session closed before agent_end (%v)", ev["endReason"])
			}
		}
	}
}

// transientHTTPStatusRegex matches transient HTTP/backend status indicators
// (408/429/502/503/504). Permanent codes (e.g. 400/401/403/404/422) are
// deliberately excluded. The http/status alternative is anchored to the
// start of the trimmed message (after the "pi model error:" prefix) so
// transient-looking indicators in a permanent error's body do not
// false-match. Note: a nested "code":"408" inside a permanent error's JSON
// message body still matches the first alternative; anchoring alone cannot
// exclude it, so the bounded retry path remains the safety net.
var transientHTTPStatusRegex = regexp.MustCompile(`(?i)("code"\s*:\s*"?(?:408|429|502|503|504)"?(?:[^0-9]|$)|^(?:http|status)(?:\s+(?:status|code|error))?\s*[:=]?\s*(?:408|429|502|503|504)(?:[^0-9]|$))`)

// bareTransientHTTPStatus matches a transient status code directly after the
// "pi model error:" prefix, e.g. "pi model error: 408: {...}".
var bareTransientHTTPStatusRegex = regexp.MustCompile(`(?i)^(?:408|429|502|503|504)(?:[^0-9]|$)`)

func isTransientTransportError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if !strings.HasPrefix(msg, "pi model error:") {
		return false
	}
	for _, marker := range []string{
		"und_err_socket",
		"econnreset",
		"etimedout",
		"socket hang up",
		"other side closed",
		"fetch failed",
		"terminated",
		"connection reset",
		"unexpected eof",
		"broken pipe",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	// Transient HTTP status codes formatted as HTTP/backend status indicators.
	// Anchored regexes avoid false-matching arbitrary numbers (e.g. line numbers
	// or token counts) inside permanent-error messages.
	if bareTransientHTTPStatusRegex.MatchString(strings.TrimSpace(msg[len("pi model error:"):])) {
		return true
	}
	if transientHTTPStatusRegex.MatchString(strings.TrimSpace(msg[len("pi model error:"):])) {
		return true
	}
	return false
}

func extractLastOutcomeFromAgentEnd(ev pirpc.Event) (string, string) {
	msgs, ok := ev["messages"].([]any)
	if !ok {
		return "", ""
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		text, errMsg := extractAssistantOutcome(msgs[i])
		if text != "" || errMsg != "" {
			return text, errMsg
		}
	}
	return "", ""
}

func extractAssistantOutcome(msgAny any) (string, string) {
	msg, ok := msgAny.(map[string]any)
	if !ok {
		return "", ""
	}
	if role, _ := msg["role"].(string); role != "" && role != "assistant" {
		return "", ""
	}
	var errMsg string
	if stopReason, _ := msg["stopReason"].(string); stopReason == "error" {
		errMsg, _ = msg["errorMessage"].(string)
		if errMsg == "" {
			errMsg = "assistant stopped with error"
		}
	} else if em, _ := msg["errorMessage"].(string); em != "" {
		errMsg = em
	}

	switch c := msg["content"].(type) {
	case string:
		return c, errMsg
	case []any:
		var parts []string
		for _, item := range c {
			block, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if block["type"] == "text" {
				if t, ok := block["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n"), errMsg
	default:
		return "", errMsg
	}
}

// strictSemverTagRegex matches strict vX.Y.Z tags only (e.g. v1.2.3),
// rejecting floating major tags like v0, partial tags like v0.1, and
// suffixed/prerelease tags like v1.0.0-rc1.
var strictSemverTagRegex = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)$`)

type semverTriple struct {
	major, minor, patch int
}

func parseSemverTag(tag string) (semverTriple, bool) {
	m := strictSemverTagRegex.FindStringSubmatch(tag)
	if m == nil {
		return semverTriple{}, false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return semverTriple{}, false
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return semverTriple{}, false
	}
	patch, err := strconv.Atoi(m[3])
	if err != nil {
		return semverTriple{}, false
	}
	return semverTriple{major, minor, patch}, true
}

func (s semverTriple) lessThan(other semverTriple) bool {
	if s.major != other.major {
		return s.major < other.major
	}
	if s.minor != other.minor {
		return s.minor < other.minor
	}
	return s.patch < other.patch
}

// previousSemverTag returns the highest strict vX.Y.Z tag strictly less than
// currentTag. Unlike git describe, this does not depend on tag ancestry, so it
// works when releases are cut as detached commits off main. Returns "" when
// currentTag is not a strict vX.Y.Z tag or no earlier semver tag exists.
func previousSemverTag(ctx context.Context, workspace, currentTag string) string {
	current, ok := parseSemverTag(strings.TrimSpace(currentTag))
	if !ok {
		return ""
	}
	cmd := exec.CommandContext(ctx, "git", buildGitArgs(workspace, []string{"tag", "-l", "v*.*.*"})...)
	cmd.Env = hardenedGitEnv("GIT_OPTIONAL_LOCKS=0")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	best := ""
	var bestSem semverTriple
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		candidate, ok := parseSemverTag(line)
		if !ok || !candidate.lessThan(current) {
			continue
		}
		if best == "" || bestSem.lessThan(candidate) {
			best = line
			bestSem = candidate
		}
	}
	return best
}

func resolvePreviousTag(ctx context.Context, workspace, currentTag string) string {
	if strings.TrimSpace(workspace) == "" {
		return ""
	}
	if prev := previousSemverTag(ctx, workspace, currentTag); prev != "" {
		return prev
	}
	candidates := []string{"HEAD^"}
	trimmedTag := strings.TrimSpace(currentTag)
	if trimmedTag != "" && !strings.HasPrefix(trimmedTag, "-") && !strings.ContainsAny(trimmedTag, " \t\n\r") {
		candidates = []string{trimmedTag + "^", "HEAD^"}
	}
	for _, ref := range candidates {
		cmd := exec.CommandContext(ctx, "git", buildGitArgs(workspace, []string{"describe", "--tags", "--abbrev=0", ref})...)
		cmd.Env = hardenedGitEnv("GIT_OPTIONAL_LOCKS=0")
		if out, err := cmd.Output(); err == nil {
			if prev := strings.TrimSpace(string(out)); prev != "" {
				return prev
			}
		}
	}
	return ""
}

func readDiffStat(ctx context.Context, workspace, baseRef, headSHA string) string {
	if workspace == "" || baseRef == "" {
		return ""
	}
	target := "HEAD"
	if headSHA != "" {
		target = headSHA
	}
	cmd := exec.CommandContext(ctx, "git", buildGitArgs(workspace, []string{"diff", "--stat", baseRef + "..." + target})...)
	cmd.Env = hardenedGitEnv("GIT_OPTIONAL_LOCKS=0")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return ""
	}
	return out.String()
}

func buildChildEnv(cfg Config, req Request, piDir string) []string {
	var env []string
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "SESSION_SINK_TOKEN=") ||
			strings.HasPrefix(entry, "AGENT_GATEWAY_TOKEN=") ||
			strings.HasPrefix(entry, "AGENTRUNNER_MCP_TOKEN_") {
			continue
		}
		env = append(env, entry)
	}
	add := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	add("PI_CODING_AGENT_DIR", piDir)
	add("PI_SKIP_VERSION_CHECK", "1")
	add("PI_MODEL", effectiveModel(cfg, req))
	add("PI_PROVIDER", cfg.Provider)
	add("AGENT_GATEWAY_ENDPOINT", cfg.GatewayEndpoint)
	add("AGENT_GITHUB_REPO", req.Repo)
	add("AGENT_GITHUB_RUN_ID", req.RunID)
	if req.PRNumber > 0 {
		add("AGENT_GITHUB_PR", fmt.Sprintf("%d", req.PRNumber))
	}
	return env
}

// sampleCountOf returns the total number of telemetry samples collected so
// far (0 when the collector is disabled/absent). The counter is monotonic,
// unlike the ring length, so it keeps growing once the ring saturates and the
// quiet-transcript flush ticker keeps firing for the whole run.
func sampleCountOf(collector *telemetry.Collector) int {
	if collector == nil {
		return 0
	}
	return collector.SampleCount()
}

// fileSizeOrZero returns the current size of path, or zero when it does not exist.
func fileSizeOrZero(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// effectiveModel returns the model to use for a run: the request's override when
// set, otherwise the deployment's configured model.
func effectiveModel(cfg Config, req Request) string {
	if m := strings.TrimSpace(req.Model); m != "" {
		return m
	}
	return cfg.Model
}

// ValidateModelOverride enforces the fail-closed allowlist: a request override is
// rejected unless it is an exact match in cfg.AllowedModels (or equals the
// configured model). An empty override is always allowed.
func ValidateModelOverride(cfg Config, req Request) error {
	m := strings.TrimSpace(req.Model)
	if m == "" || m == cfg.Model {
		return nil
	}
	for _, allowed := range cfg.AllowedModels {
		if allowed == m {
			return nil
		}
	}
	return fmt.Errorf("model override %q is not allowed (not configured or not in allowedModels)", req.Model)
}
