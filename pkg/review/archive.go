package review

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var safeSessionIDRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func resolveSessionID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return generateUUIDv4(), nil
	}
	if !safeSessionIDRegex.MatchString(trimmed) {
		return "", fmt.Errorf("invalid sessionId %q: must match [A-Za-z0-9_-]{1,128}", raw)
	}
	return trimmed, nil
}

// SessionArchiveMetadata captures generic run metadata sent alongside a compressed
// transcript to an optional HTTP sessionSink endpoint.
type SessionArchiveMetadata struct {
	Status      string `json:"status,omitempty"`
	SessionID   string `json:"session_id"`
	SessionKind string `json:"session_kind"`
	SessionName string `json:"session_name"`
	Repo        string `json:"repo,omitempty"`
	PRNumber    int    `json:"pr_number,omitempty"`
	IssueNumber int    `json:"issue_number,omitempty"`
	RunID       string `json:"run_id,omitempty"`
	HeadSHA     string `json:"head_sha,omitempty"`
	BaseRef     string `json:"base_ref,omitempty"`
	Tag         string `json:"tag,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Model       string `json:"model,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Output      string `json:"output,omitempty"`
	// Verdict carries the reviewer verdict (APPROVE | COMMENT |
	// REQUEST_CHANGES) for reviewer runs. Writer runs leave it empty and
	// carry RunStatus instead.
	Verdict string `json:"verdict,omitempty"`
	// RunStatus carries the daemon-stamped run status for writer runs
	// (COMPLETED | NOOP | BLOCKED | FAILED). The wire key is run_status
	// because Status above is the archive lifecycle state (active/closed).
	RunStatus string `json:"run_status,omitempty"`
	Findings  int    `json:"findings"`
	Turns     int    `json:"turns"`
	EndReason string `json:"end_reason,omitempty"`
	// Error carries the run's terminal error text (bounded to
	// maxSessionArchiveErrorBytes) on failed runs. Empty on successful runs,
	// so it is omitted via omitempty.
	Error string `json:"error,omitempty"`
	// ExitCode is the run's exit code (0 = clean success, 1 = fail-on tripped
	// or terminal error). Nil when not computed (e.g. active snapshots), so it
	// is omitted; 0 is emitted explicitly.
	ExitCode        *int           `json:"exit_code,omitempty"`
	StartedAt       time.Time      `json:"started_at"`
	EndedAt         time.Time      `json:"ended_at,omitzero"`
	Stats           map[string]any `json:"stats,omitempty"`
	HasWIPPatch     bool           `json:"has_wip_patch,omitempty"`
	WIPPatchBaseSHA string         `json:"wip_patch_base_sha,omitempty"`
	// ResourceSummary carries the delta-folded resource roll-up for the run
	// (CPU/throttle totals + peak mem/disk/pids/threads).
	ResourceSummary *ResourceSummary `json:"resource_summary,omitempty"`
	// PodRequests carries the total requested resources for the rendered
	// runner pod (issue #498), sourced from AGENTRUNNER_POD_REQUESTS_* env
	// vars the render injects into the agent sidecar. Nil on runs where the
	// requests are unknown (local runs, GitHub-hosted runners, or any
	// in-scope container without explicit requests) and on all-zero totals,
	// so it is omitted from metadata.json in those cases.
	PodRequests *PodResourceRequests `json:"pod_requests,omitempty"`
}

// PodResourceRequests carries the total requested compute for the runner pod
// the session ran in: the sum of resources.requests across ALL runner-pod
// containers (the main runner container plus every native sidecar in the
// pod spec — agent, github-auth, Envoy in both egress modes, and
// decision-point in dynamic-egress mode), following the Kubernetes/Autopilot
// scheduling math (max of the steady-state sum and the largest one-shot init
// container).

type PodResourceRequests struct {
	// CPUMillis is the total requested CPU in millicores (1000 = 1 vCPU).
	CPUMillis int64 `json:"cpu_millis,omitempty"`
	// MemBytes is the total requested memory in bytes (1Gi = 1073741824).
	MemBytes int64 `json:"mem_bytes,omitempty"`
	// EphemeralBytes is the total requested ephemeral storage in bytes.
	EphemeralBytes int64 `json:"ephemeral_bytes,omitempty"`
}

// normalizePodRequests collapses an unusable pod-request record to nil so
// "pod_requests":{} never serializes and negative (nonsensical) totals are
// never shipped: nil stays nil, any negative field collapses to nil (a
// parsed quantity is never negative upstream, so this is defensive), and an
// all-zero record collapses to nil. The argument is passed by value
// defensively; callers should assign the result back.
func normalizePodRequests(p *PodResourceRequests) *PodResourceRequests {
	if p == nil {
		return nil
	}
	if p.CPUMillis < 0 || p.MemBytes < 0 || p.EphemeralBytes < 0 {
		return nil
	}
	if p.CPUMillis == 0 && p.MemBytes == 0 && p.EphemeralBytes == 0 {
		return nil
	}
	return p
}

// maxSessionArchiveErrorBytes bounds the terminal error text shipped in
// SessionArchiveMetadata.Error so a pathological error cannot bloat metadata.
const maxSessionArchiveErrorBytes = 1024

// boundSessionArchiveError renders err as a single line bounded to
// maxSessionArchiveErrorBytes (byte-truncated on a rune boundary), or "" when
// err is nil.
func boundSessionArchiveError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) <= maxSessionArchiveErrorBytes {
		return msg
	}
	truncated := msg[:maxSessionArchiveErrorBytes]
	// Avoid emitting a trailing partial UTF-8 sequence.
	for len(truncated) > 0 && truncated[len(truncated)-1]&0xC0 == 0x80 {
		truncated = truncated[:len(truncated)-1]
	}
	if r, size := utf8.DecodeLastRuneInString(truncated); r == utf8.RuneError && size > 0 {
		truncated = truncated[:len(truncated)-size]
	}
	return truncated
}

func generateUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		now := time.Now().UnixNano()
		return fmt.Sprintf("ar-%x", now)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func deriveSessionKind(mode, output string) string {
	switch {
	case output == OutputReleaseDraft:
		return "release-draft"
	case IsWriteOutput(output):
		return "write-branch"
	case mode == "suggest" || output == OutputSuggest:
		return "suggest"
	default:
		return "review"
	}
}

func deriveSessionName(req Request, sessionID string) string {
	repo := strings.TrimSpace(req.Repo)
	switch {
	case repo != "" && req.PRNumber > 0:
		return fmt.Sprintf("%s#%d", repo, req.PRNumber)
	case repo != "" && req.IssueNumber > 0:
		return fmt.Sprintf("%s#%d", repo, req.IssueNumber)
	case repo != "" && strings.TrimSpace(req.Tag) != "":
		return fmt.Sprintf("%s@%s", repo, strings.TrimSpace(req.Tag))
	case repo != "" && strings.TrimSpace(req.RunID) != "":
		return fmt.Sprintf("%s@%s", repo, strings.TrimSpace(req.RunID))
	case repo != "":
		return repo
	default:
		return sessionID
	}
}

// defaultMaxWIPPatchBytes is the fallback cap on the uncompressed working-tree
// patch size in bytes when SessionSinkMaxPatchBytes is zero.
const defaultMaxWIPPatchBytes = 2 * 1024 * 1024

// captureDirtyWorkdirPatch produces a binary-safe diff of the workspace's
// uncommitted changes against HEAD. It never mutates the repository: it stages
// into a throwaway GIT_INDEX_FILE with a throwaway GIT_OBJECT_DIRECTORY (real
// objects reachable via GIT_ALTERNATE_OBJECT_DIRECTORIES). Returns a non-nil
// patch (uncompressed) and the HEAD sha when the workspace is dirty, and nil
// patch otherwise. All failure modes are fail-open (warning + nil patch).
func captureDirtyWorkdirPatch(ctx context.Context, workspace string, maxBytes int, logOut io.Writer) ([]byte, string) {
	warn := func(err error) {
		if logOut == nil {
			return
		}
		_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not capture dirty workdir patch: %v\n", err)
	}
	if strings.TrimSpace(workspace) == "" {
		return nil, ""
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxWIPPatchBytes
	}

	gitDirBytes, err := runPatchGit(ctx, workspace, "rev-parse", "--git-dir")
	if err != nil {
		warn(fmt.Errorf("resolving git dir: %w", err))
		return nil, ""
	}
	gitDir := strings.TrimSpace(string(gitDirBytes))
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(workspace, gitDir)
	}
	objectsDir := filepath.Join(gitDir, "objects")
	if st, err := os.Stat(objectsDir); err != nil || !st.IsDir() {
		warn(fmt.Errorf("git objects directory %q unavailable: %w", objectsDir, err))
		return nil, ""
	}

	baseSHABytes, err := runPatchGit(ctx, workspace, "rev-parse", "HEAD")
	if err != nil {
		warn(fmt.Errorf("resolving HEAD: %w", err))
		return nil, ""
	}
	baseSHA := strings.TrimSpace(string(baseSHABytes))

	tmpDir, err := os.MkdirTemp("", "agentrunner-patch-*")
	if err != nil {
		warn(err)
		return nil, ""
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	objectDir := filepath.Join(tmpDir, "objects")
	if err := os.MkdirAll(objectDir, 0o755); err != nil {
		warn(err)
		return nil, ""
	}
	indexFile := filepath.Join(tmpDir, "index")

	// EGR-13b review: `git add` executes planted clean/smudge filters from
	// .git/config (and config.worktree), so the staging side needs the same
	// .git validation as the commit/push path. Keep the archive's fail-open
	// posture: warn and skip the patch rather than failing the run.
	if err := validateGitDirConfig(ctx, workspace); err != nil {
		warn(fmt.Errorf("validating .git state before staging: %w", err))
		return nil, baseSHA
	}

	// Stage everything into the temp index without touching the real one,
	// excluding the telemetry collector's metrics.jsonl artifact.
	if _, err := runPatchGitWithEnv(ctx, workspace, []string{
		"GIT_INDEX_FILE=" + indexFile,
		"GIT_OBJECT_DIRECTORY=" + objectDir,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + objectsDir,
	}, "add", "-A", "--", ".", ":(exclude)metrics.jsonl"); err != nil {
		warn(fmt.Errorf("staging changes: %w", err))
		return nil, ""
	}
	patch, err := runPatchGitWithEnv(ctx, workspace, []string{
		"GIT_INDEX_FILE=" + indexFile,
		"GIT_OBJECT_DIRECTORY=" + objectDir,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + objectsDir,
	}, "diff", "--cached", "--binary", "HEAD")
	if err != nil {
		warn(fmt.Errorf("producing patch: %w", err))
		return nil, ""
	}
	if len(patch) == 0 {
		return nil, baseSHA
	}
	if len(patch) > maxBytes {
		if logOut != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: dirty workdir patch is %d bytes (cap %d bytes); skipping attachment\n", len(patch), maxBytes)
		}
		return nil, baseSHA
	}
	return patch, baseSHA
}

// runPatchGit runs a read-only git command against the workspace.
func runPatchGit(ctx context.Context, workspace string, args ...string) ([]byte, error) {
	return runPatchGitWithEnv(ctx, workspace, nil, args...)
}

func runPatchGitWithEnv(ctx context.Context, workspace string, extraEnv []string, args ...string) ([]byte, error) {
	fullArgs := buildGitArgs(workspace, args)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	env := hardenedGitEnv(extraEnv...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// uploadSessionArchive sends a fail-open multipart/form-data POST containing `metadata`
// (metadata.json) and, if present, `transcript` (transcript.jsonl.gz). When a
// non-empty patch is provided it is secret-redacted, gzipped, and attached as
// `patch` (wip.patch.gz). The redactor is nil-safe (pattern-only redaction).
func uploadSessionArchive(ctx context.Context, client *http.Client, endpoint, token string, meta SessionArchiveMetadata, sessionFile string, patch []byte, red *SecretRedactor) error {
	// Normalize before send so an all-zero/negative pod-request record never
	// serializes as "pod_requests":{} (or negative totals) on the wire.
	meta.PodRequests = normalizePodRequests(meta.PodRequests)
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal session metadata: %w", err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	metaHeader := make(textproto.MIMEHeader)
	metaHeader.Set("Content-Disposition", `form-data; name="metadata"; filename="metadata.json"`)
	metaHeader.Set("Content-Type", "application/json")
	metaPart, err := mw.CreatePart(metaHeader)
	if err != nil {
		return err
	}
	if _, err := metaPart.Write(metaBytes); err != nil {
		return err
	}

	if sessionFile != "" {
		if raw, err := os.ReadFile(sessionFile); err == nil && len(raw) > 0 {
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			if _, err := gz.Write(raw); err == nil {
				if err := gz.Close(); err == nil {
					trHeader := make(textproto.MIMEHeader)
					trHeader.Set("Content-Disposition", `form-data; name="transcript"; filename="transcript.jsonl.gz"`)
					trHeader.Set("Content-Type", "application/gzip")
					trPart, err := mw.CreatePart(trHeader)
					if err != nil {
						return err
					}
					if _, err := trPart.Write(gzBuf.Bytes()); err != nil {
						return err
					}
				}
			}
		}
	}

	if len(patch) > 0 {
		// The workdir diff can carry secrets the agent wrote into the
		// workspace; scrub them before the bytes leave the pod.
		patch = []byte(red.Redact(string(patch)))
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(patch); err == nil {
			if err := gz.Close(); err == nil {
				patchHeader := make(textproto.MIMEHeader)
				patchHeader.Set("Content-Disposition", `form-data; name="patch"; filename="wip.patch.gz"`)
				patchHeader.Set("Content-Type", "application/gzip")
				patchPart, err := mw.CreatePart(patchHeader)
				if err != nil {
					return err
				}
				if _, err := patchPart.Write(gzBuf.Bytes()); err != nil {
					return err
				}
			}
		}
	}

	if err := mw.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if meta.SessionID != "" {
		req.Header.Set("X-Session-Id", meta.SessionID)
	}
	if tok := strings.TrimSpace(token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sessionSink returned HTTP %d", resp.StatusCode)
	}
	return nil
}
