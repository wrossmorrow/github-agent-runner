package review

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/telemetry"
)

const (
	// maxMetricsSamples caps the per-session resource-sample object; over
	// budget the oldest samples are thinned evenly across the whole buffer so
	// the object stays far below the hub's 32 MiB cap without dropping the
	// newest points.
	maxMetricsSamples = 128
	// maxMetricsUploadBytes is the hub's 32 MiB object cap. Over budget the
	// upload is skipped fail-open (collection to the local file still happens).
	maxMetricsUploadBytes = 32 << 20
)

// metricsUploadTimeout bounds the fail-open metrics PUT so a slow hub can
// never add noticeable latency to job shutdown.
const metricsUploadTimeout = 15 * time.Second

// ResourceProcStat mirrors telemetry.ProcStat in the hub's metrics.jsonl.gz
// schema.
type ResourceProcStat struct {
	Name     string `json:"name"`
	CPUUsec  int64  `json:"cpu_usec"`
	MemBytes int64  `json:"mem_bytes"`
}

// ResourceSample is one flat, versioned resource sample in the hub's
// sessions/<id>/metrics.jsonl.gz object. cpu_usec / throttled_usec are
// cumulative monotonic cgroup counters (consumers take deltas).
type ResourceSample struct {
	V             int                `json:"v,omitempty"`
	TS            string             `json:"ts,omitempty"`
	CPUUsec       int64              `json:"cpu_usec,omitempty"`
	ThrottledUsec int64              `json:"throttled_usec,omitempty"`
	MemBytes      int64              `json:"mem_bytes,omitempty"`
	MemLimit      int64              `json:"mem_limit,omitempty"`
	MemPeak       int64              `json:"mem_peak,omitempty"`
	DiskUsed      int64              `json:"disk_used,omitempty"`
	DiskLimit     int64              `json:"disk_limit,omitempty"`
	Pids          int64              `json:"pids,omitempty"`
	Threads       int64              `json:"threads,omitempty"`
	TopProcs      []ResourceProcStat `json:"top_procs,omitempty"`
	SessionID     string             `json:"session_id,omitempty"`
}

// ResourceSummary is the rolled-up per-session resource profile persisted into
// metadata.json so list endpoints expose it without reading the time series.
type ResourceSummary struct {
	CPUSec        float64 `json:"cpu_sec,omitempty"`
	ThrottledSec  float64 `json:"throttled_sec,omitempty"`
	PeakMemBytes  int64   `json:"peak_mem_bytes,omitempty"`
	PeakDiskBytes int64   `json:"peak_disk_bytes,omitempty"`
	PeakPids      int64   `json:"peak_pids,omitempty"`
	PeakThreads   int64   `json:"peak_threads,omitempty"`
}

// resourceSampleFromRecord converts a telemetry record into the hub schema.
func resourceSampleFromRecord(rec telemetry.Record, sessionID string) ResourceSample {
	s := ResourceSample{
		V:             rec.V,
		TS:            rec.TS,
		CPUUsec:       rec.CPUUsec,
		ThrottledUsec: rec.ThrottledUsec,
		MemBytes:      rec.MemBytes,
		MemLimit:      rec.MemLimit,
		MemPeak:       rec.MemPeak,
		DiskUsed:      rec.DiskUsed,
		DiskLimit:     rec.DiskLimit,
		Pids:          int64(rec.Pids),
		Threads:       int64(rec.Threads),
		SessionID:     sessionID,
	}
	if len(rec.TopProcs) > 0 {
		s.TopProcs = make([]ResourceProcStat, 0, len(rec.TopProcs))
		for _, p := range rec.TopProcs {
			s.TopProcs = append(s.TopProcs, ResourceProcStat{Name: p.Name, CPUUsec: p.CPUUsec, MemBytes: p.MemBytes})
		}
	}
	return s
}

// cumulativeDelta returns the per-interval delta for a monotonic cumulative
// counter: cur - prev when the counter increased, or cur itself when it reset.
func cumulativeDelta(prev, cur int64, hasPrev bool) int64 {
	if !hasPrev {
		return cur
	}
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// summarizeResourceSamples rolls samples into a ResourceSummary. CPU/throttled
// are delta-folded across the full in-order history (counter resets contribute
// the current segment's value); peaks are the max of max(mem_bytes, mem_peak),
// disk_used, pids, and threads. Returns nil for empty input.
func summarizeResourceSamples(samples []ResourceSample) *ResourceSummary {
	if len(samples) == 0 {
		return nil
	}
	sum := &ResourceSummary{}
	for i, s := range samples {
		var prevCPU, prevThr int64
		prevHas := i > 0
		if i > 0 {
			prevCPU, prevThr = samples[i-1].CPUUsec, samples[i-1].ThrottledUsec
		}
		sum.CPUSec += float64(cumulativeDelta(prevCPU, s.CPUUsec, prevHas)) / 1e6
		sum.ThrottledSec += float64(cumulativeDelta(prevThr, s.ThrottledUsec, prevHas)) / 1e6
		mem := s.MemBytes
		if s.MemPeak > mem {
			mem = s.MemPeak
		}
		if mem > sum.PeakMemBytes {
			sum.PeakMemBytes = mem
		}
		if s.DiskUsed > sum.PeakDiskBytes {
			sum.PeakDiskBytes = s.DiskUsed
		}
		if s.Pids > sum.PeakPids {
			sum.PeakPids = s.Pids
		}
		if s.Threads > sum.PeakThreads {
			sum.PeakThreads = s.Threads
		}
	}
	return sum
}

// thinResourceSamples keeps at most max samples by evenly stride-selecting
// across the buffer (first and newest samples retained).
func thinResourceSamples(samples []ResourceSample, max int) []ResourceSample {
	if max < 2 || len(samples) <= max {
		return samples
	}
	out := make([]ResourceSample, 0, max)
	last := len(samples) - 1
	for i := 0; i < max; i++ {
		idx := i * last / (max - 1)
		out = append(out, samples[idx])
	}
	return out
}

// gzipResourceMetrics gzips the flat JSONL sample history.
func gzipResourceMetrics(samples []ResourceSample) ([]byte, error) {
	var buf bytes.Buffer
	for _, s := range samples {
		line, err := json.Marshal(s)
		if err != nil {
			return nil, fmt.Errorf("marshal resource sample: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(buf.Bytes()); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("gzip resource metrics: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip resource metrics: %w", err)
	}
	return gz.Bytes(), nil
}

// resourceSampleFingerprint fingerprints a full-field sample for dedupe.
func resourceSampleFingerprint(s ResourceSample) string {
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// hubBaseFromSinkEndpoint derives the session-hub base URL from the configured
// session sink endpoint (e.g. "https://hub.example.com/internal/archive").
// Returns "" when the endpoint is unusable or carries no host.
func hubBaseFromSinkEndpoint(endpoint string) string {
	end := strings.TrimSpace(endpoint)
	if end == "" {
		return ""
	}
	u, err := url.Parse(end)
	if err != nil || u.Host == "" {
		return ""
	}
	path := strings.TrimRight(u.Path, "/")
	for _, suf := range []string{"/internal/archive", "/archive"} {
		if strings.HasSuffix(path, suf) {
			path = strings.TrimSuffix(path, suf)
			break
		}
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}
	return strings.TrimSuffix(scheme+"://"+u.Host+path, "/")
}

// metricsUploader ships a session's metrics.jsonl.gz to the session hub. The
// cursor (shipped fingerprints) only advances on a successful PUT; any failure
// leaves the upload state untouched so a later flush re-sends the samples.
type metricsUploader struct {
	hubBase   string
	sessionID string
	token     string
	client    *http.Client
	shipped   map[string]bool
}

// newMetricsUploader builds a fail-open metrics uploader. A blank hubBase
// yields a no-op uploader.
func newMetricsUploader(hubBase, sessionID, token string, client *http.Client) *metricsUploader {
	if client == nil {
		client = &http.Client{Timeout: metricsUploadTimeout}
	}
	return &metricsUploader{
		hubBase:   hubBase,
		sessionID: sessionID,
		token:     token,
		client:    client,
		shipped:   map[string]bool{},
	}
}

// Upload converts records, thins, and PUTs the whole gzipped object. The
// fingerprint cursor is only used to short-circuit the PUT when the history
// is identical to what was already shipped (an idle re-flush); the object
// itself always carries the full current history, so the hub's
// sessions/<id>/metrics.jsonl.gz reflects the whole run, not just the last
// tick. It returns the number of samples shipped. A blank hubBase or empty
// history is a no-op.
func (u *metricsUploader) Upload(ctx context.Context, records []telemetry.Record) (int, error) {
	if u == nil || u.hubBase == "" || len(records) == 0 {
		return 0, nil
	}
	samples := make([]ResourceSample, 0, len(records))
	fresh := 0
	for _, rec := range records {
		s := resourceSampleFromRecord(rec, u.sessionID)
		fp := resourceSampleFingerprint(s)
		if fp == "" {
			continue
		}
		samples = append(samples, s)
		if !u.shipped[fp] {
			fresh++
		}
	}
	if len(samples) == 0 {
		return 0, nil
	}
	if fresh == 0 {
		return 0, nil
	}
	thinned := thinResourceSamples(samples, maxMetricsSamples)
	gz, err := gzipResourceMetrics(thinned)
	if err != nil {
		return 0, err
	}
	if len(gz) > maxMetricsUploadBytes {
		return 0, fmt.Errorf("metrics object %d bytes exceeds 32 MiB cap", len(gz))
	}
	url := fmt.Sprintf("%s/internal/sessions/%s/objects/metrics.jsonl.gz", u.hubBase, u.sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(gz))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/gzip")
	if u.token != "" {
		req.Header.Set("Authorization", "Bearer "+u.token)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("metrics upload returned HTTP %d", resp.StatusCode)
	}
	// Advance the cursor only after a successful upload. All converted samples
	// are marked shipped (even those thinned out of the object) so an idle
	// re-flush with an unchanged history is a no-op.
	for _, s := range samples {
		if fp := resourceSampleFingerprint(s); fp != "" {
			u.shipped[fp] = true
		}
	}
	return len(thinned), nil
}

// uploadMetricsForJob is the fail-open final upload for a completed job. The
// gauge of samples is read from the collector's snapshot (including the final
// sample appended by Stop). Every failure is logged only.
func uploadMetricsForJob(ctx context.Context, collector *telemetry.Collector, hubBase, sessionID, token string, client *http.Client, logOut io.Writer) *ResourceSummary {
	if collector == nil {
		return nil
	}
	snapshot := collector.Snapshot()
	if len(snapshot) == 0 {
		return nil
	}
	samples := make([]ResourceSample, 0, len(snapshot))
	for _, rec := range snapshot {
		samples = append(samples, resourceSampleFromRecord(rec, sessionID))
	}
	summary := summarizeResourceSamples(samples)
	u := newMetricsUploader(hubBase, sessionID, token, client)
	if _, err := u.Upload(ctx, snapshot); err != nil {
		logMetricsWarning(logOut, err)
	}
	return summary
}

func logMetricsWarning(logOut io.Writer, err error) {
	if logOut == nil || err == nil {
		return
	}
	_, _ = fmt.Fprintf(logOut, "agentrunner: warning: metrics upload failed: %v\n", err)
}

// metricsEnabledFromEnv reports whether resource telemetry is enabled. Enabled
// by default; AGENTRUNNER_METRICS_ENABLED=0/false/no/off disables it.
func metricsEnabledFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AGENTRUNNER_METRICS_ENABLED"))) {
	case "0", "false", "no", "off", "disabled":
		return false
	}
	return true
}

// metricsIntervalFromEnv parses AGENTRUNNER_METRICS_INTERVAL_SECONDS, defaulting
// to 5s and clamping into [1s, 60s].
func metricsIntervalFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS"))
	if raw == "" {
		return 5 * time.Second
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 5 * time.Second
	}
	if n < 1 {
		n = 1
	}
	if n > 60 {
		n = 60
	}
	return time.Duration(n) * time.Second
}

// newTelemetryCollector builds a container-scoped collector for the job. It
// returns nil when telemetry is disabled or the workspace is empty.
func newTelemetryCollector(workspace string) *telemetry.Collector {
	if !metricsEnabledFromEnv() {
		return nil
	}
	if strings.TrimSpace(workspace) == "" {
		return nil
	}
	c, err := telemetry.NewCollector(telemetry.Options{
		Path:     filepath.Join(workspace, "metrics.jsonl"),
		Interval: metricsIntervalFromEnv(),
	})
	if err != nil {
		return nil
	}
	return c
}

// finalizeMetrics stops the collector (adding the final sample), computes the
// resource summary from the full in-order history, and fail-opens the hub
// upload. Returns the summary, or nil when disabled.
func finalizeMetrics(ctx context.Context, collector *telemetry.Collector, hubBase, sessionID, token string, client *http.Client, logOut io.Writer) *ResourceSummary {
	if collector == nil {
		return nil
	}
	collector.Stop()
	return uploadMetricsForJob(ctx, collector, hubBase, sessionID, token, client, logOut)
}
