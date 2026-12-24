// Package sessionhub implements the session-hub internal API: the
// whole-archive upload endpoint (POST /internal/archive) used by runner
// clients (agentrunnerd, pkg/review) plus the optional incremental
// transcript delta endpoint (POST /internal/sessions/{sessionID}/events)
// introduced in issue #154.
//
// The delta endpoint lets clients push only the transcript bytes appended
// since the last acknowledged offset, with idempotent retries, per-session
// serialization, and live per-line fan-out to watchers, while
// POST /internal/archive keeps its exact prior semantics (initial
// status="active" snapshot, repeated full active snapshots with replace
// semantics, and a final authoritative status="closed" archive).
package sessionhub

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// MaxEventsBodyBytes bounds the decoded (post-decompression) request body of
// POST /internal/sessions/{sessionID}/events via http.MaxBytesReader.
const MaxEventsBodyBytes = 8 << 20 // 8 MiB

// sessionIDPattern is the format rule for session ID path segments and
// metadata, matching the runner client's safeSessionIDRegex.
var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// validSessionID reports whether id conforms to the session ID format rule
// [A-Za-z0-9_-]{1,128}.
func validSessionID(id string) bool {
	return sessionIDPattern.MatchString(id)
}

// ResourceSummary mirrors the metadata resource_summary shape shipped by the
// runner client (pkg/review.ResourceSummary): delta-folded CPU/throttle totals
// plus peak mem/disk/pids/threads roll-ups.
type ResourceSummary struct {
	CPUSec        float64 `json:"cpu_sec,omitempty"`
	ThrottledSec  float64 `json:"throttled_sec,omitempty"`
	PeakMemBytes  int64   `json:"peak_mem_bytes,omitempty"`
	PeakDiskBytes int64   `json:"peak_disk_bytes,omitempty"`
	PeakPids      int64   `json:"peak_pids,omitempty"`
	PeakThreads   int64   `json:"peak_threads,omitempty"`
}

// PodResourceRequests mirrors the metadata pod_requests shape shipped by
// the runner client (pkg/review.PodResourceRequests): total requested CPU,
// memory, and ephemeral storage for the rendered runner pod.
type PodResourceRequests struct {
	CPUMillis      int64 `json:"cpu_millis,omitempty"`
	MemBytes       int64 `json:"mem_bytes,omitempty"`
	EphemeralBytes int64 `json:"ephemeral_bytes,omitempty"`
}

// ArchiveMetadata is the metadata.json part of a POST /internal/archive
// multipart upload. Status is "active" for initial and repeated full
// snapshots and "closed" for the final authoritative archive. It mirrors the
// runner client's pkg/review.SessionArchiveMetadata (plus the terminal
// error/exit_code fields the final closed archive carries), so no shipped
// metadata field is silently dropped.
type ArchiveMetadata struct {
	Status      string `json:"status,omitempty"`
	SessionID   string `json:"session_id"`
	SessionKind string `json:"session_kind,omitempty"`
	SessionName string `json:"session_name,omitempty"`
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
	Verdict     string `json:"verdict,omitempty"`
	// RunStatus carries the daemon-stamped run status for writer runs
	// (COMPLETED | NOOP | BLOCKED | FAILED). The wire key is run_status
	// because Status above is the archive lifecycle state (active/closed).
	RunStatus       string           `json:"run_status,omitempty"`
	Findings        int              `json:"findings"`
	Turns           int              `json:"turns"`
	EndReason       string           `json:"end_reason,omitempty"`
	Error           string           `json:"error,omitempty"`
	ExitCode        *int             `json:"exit_code,omitempty"`
	StartedAt       time.Time        `json:"started_at"`
	EndedAt         time.Time        `json:"ended_at,omitzero"`
	HasWIPPatch     bool             `json:"has_wip_patch,omitempty"`
	WIPPatchBaseSHA string           `json:"wip_patch_base_sha,omitempty"`
	ResourceSummary *ResourceSummary `json:"resource_summary,omitempty"`
	// PodRequests carries the total requested resources for the rendered
	// runner pod (issue #498). Nil on runs where the requests are unknown
	// (local runs, GitHub-hosted runners, or any in-scope container without
	// explicit requests) and on all-zero totals, so it is omitted from
	// metadata.json in those cases.
	PodRequests *PodResourceRequests `json:"pod_requests,omitempty"`
	Stats       map[string]any       `json:"stats,omitempty"`
}

// EventsRequest is the JSON body of POST /internal/sessions/{sessionID}/events.
//
// Offset is the UTF-8 byte length of the stored transcript the chunk follows;
// Chunk is the raw transcript bytes (well-formed JSONL, UTF-8) appended since
// that offset. Turns and ResourceSummary are optional metadata updates; a nil
// pointer leaves the stored value untouched.
type EventsRequest struct {
	Offset          int64            `json:"offset"`
	Turns           *int             `json:"turns,omitempty"`
	ResourceSummary *ResourceSummary `json:"resource_summary,omitempty"`
	Chunk           string           `json:"chunk"`
}

// EventsResponse is the JSON body returned for a 2xx delta response.
type EventsResponse struct {
	NextOffset int64 `json:"next_offset"`
}

// conflictResponse is the 409 body returned when req.offset does not match
// the stored transcript size, so the client can rewind or resync via
// POST /internal/archive.
type conflictResponse struct {
	ExpectedOffset int64 `json:"expected_offset"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// authorizeInternal checks the bearer token used by the runner client
// (Authorization: Bearer $SESSION_SINK_TOKEN) for internal API routes. It
// reports whether the request is authorized, having already written a 401
// response when not.
func authorizeInternal(w http.ResponseWriter, r *http.Request, token string) bool {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(hdr, prefix) {
		writeError(w, http.StatusUnauthorized, "missing bearer token")
		return false
	}
	got := strings.TrimSpace(hdr[len(prefix):])
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid bearer token")
		return false
	}
	return true
}
