package review

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/telemetry"
)

func testRecord(ts string, cpuUsec, throttledUsec, memBytes, memPeak, diskUsed int64, pids, threads int, topProcs []telemetry.ProcStat) telemetry.Record {
	return telemetry.Record{
		V:             1,
		TS:            ts,
		CPUUsec:       cpuUsec,
		ThrottledUsec: throttledUsec,
		MemBytes:      memBytes,
		MemLimit:      4_000_000_000,
		MemPeak:       memPeak,
		DiskUsed:      diskUsed,
		DiskLimit:     8_000_000_000,
		Pids:          pids,
		Threads:       threads,
		TopProcs:      topProcs,
	}
}

func TestSummarizeResourceSamples(t *testing.T) {
	if got := summarizeResourceSamples(nil); got != nil {
		t.Fatalf("nil input: got %+v, want nil", got)
	}
	samples := []ResourceSample{
		{TS: "2026-05-06T12:00:01Z", CPUUsec: 1_000_000, ThrottledUsec: 250_000, MemBytes: 100, MemPeak: 200, DiskUsed: 10, Pids: 2, Threads: 3},
		{TS: "2026-05-06T12:00:02Z", CPUUsec: 2_000_000, ThrottledUsec: 500_000, MemBytes: 800, MemPeak: 900, DiskUsed: 20, Pids: 4, Threads: 5},
		{TS: "2026-05-06T12:00:03Z", CPUUsec: 3_000_000, ThrottledUsec: 1_000_000, MemBytes: 300, DiskUsed: 900, Pids: 6, Threads: 7},
	}
	got := summarizeResourceSamples(samples)
	if got == nil {
		t.Fatal("expected summary, got nil")
	}
	if got.CPUSec != 3.0 {
		t.Fatalf("CPUSec = %v, want 3.0", got.CPUSec)
	}
	if got.ThrottledSec != 1.0 {
		t.Fatalf("ThrottledSec = %v, want 1.0", got.ThrottledSec)
	}
	if got.PeakMemBytes != 900 {
		t.Fatalf("PeakMemBytes = %d, want 900", got.PeakMemBytes)
	}
	if got.PeakDiskBytes != 900 {
		t.Fatalf("PeakDiskBytes = %d, want 900", got.PeakDiskBytes)
	}
	if got.PeakPids != 6 || got.PeakThreads != 7 {
		t.Fatalf("peaks = pids %d threads %d, want 6/7", got.PeakPids, got.PeakThreads)
	}
}

func TestSummarizeResourceSamplesCounterReset(t *testing.T) {
	samples := []ResourceSample{
		{TS: "2026-05-06T12:00:01Z", CPUUsec: 1_000_000},
		{TS: "2026-05-06T12:00:02Z", CPUUsec: 5_000_000},
		{TS: "2026-05-06T12:00:03Z", CPUUsec: 2_000_000}, // reset (new container)
		{TS: "2026-05-06T12:00:04Z", CPUUsec: 8_000_000},
	}
	got := summarizeResourceSamples(samples)
	if got == nil {
		t.Fatal("expected summary")
	}
	// deltas: 1.0, 4.0, 2.0 (reset), 6.0 = 13.0s
	if got.CPUSec != 13.0 {
		t.Fatalf("CPUSec = %v, want 13.0", got.CPUSec)
	}
}

func TestThinResourceSamplesKeepsNewest(t *testing.T) {
	samples := make([]ResourceSample, 0, 200)
	for i := 0; i < 200; i++ {
		samples = append(samples, ResourceSample{TS: fmt.Sprintf("2026-05-06T12:00:%02dZ", i%60), CPUUsec: int64(i * 1000)})
	}
	thinned := thinResourceSamples(samples, maxMetricsSamples)
	if len(thinned) != maxMetricsSamples {
		t.Fatalf("thinned len = %d, want %d", len(thinned), maxMetricsSamples)
	}
	if thinned[0].CPUUsec != samples[0].CPUUsec {
		t.Fatalf("first retained sample = %+v, want %+v", thinned[0], samples[0])
	}
	if thinned[len(thinned)-1].CPUUsec != samples[len(samples)-1].CPUUsec {
		t.Fatalf("newest retained sample = %+v, want %+v", thinned[len(thinned)-1], samples[len(samples)-1])
	}
}

func TestGzipResourceMetricsRoundTrip(t *testing.T) {
	samples := []ResourceSample{
		{V: 1, TS: "2026-05-06T12:00:01Z", CPUUsec: 1_000_000, ThrottledUsec: 250_000, MemBytes: 100, Pids: 2, Threads: 3, SessionID: "sess-1"},
		{V: 1, TS: "2026-05-06T12:00:02Z", CPUUsec: 2_000_000, ThrottledUsec: 500_000, MemBytes: 200, Pids: 4, Threads: 5, SessionID: "sess-1"},
	}
	gz, err := gzipResourceMetrics(samples)
	if err != nil {
		t.Fatalf("gzipResourceMetrics: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("read gunzipped: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("decoded %d lines, want 2 (%q)", len(lines), raw)
	}
	for i, sample := range samples {
		var back ResourceSample
		if err := json.Unmarshal([]byte(lines[i]), &back); err != nil {
			t.Fatalf("line %d not valid JSON: %v", i, err)
		}
		if back.TS != sample.TS || back.CPUUsec != sample.CPUUsec || back.V != sample.V || back.SessionID != sample.SessionID {
			t.Fatalf("line %d = %+v, want %+v", i, back, sample)
		}
	}
}

func TestMetricsUploaderSuccessfulPUT(t *testing.T) {
	var gotPath, gotCT, gotAuth string
	var gotBytes []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotBytes, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	u := newMetricsUploader(server.URL, "sess-1", "secret", nil)
	recs := []telemetry.Record{
		testRecord("2026-05-06T12:00:01Z", 1_000_000, 250_000, 100, 200, 10, 2, 3, nil),
		testRecord("2026-05-06T12:00:02Z", 2_000_000, 500_000, 200, 400, 20, 4, 5, nil),
	}
	n, err := u.Upload(context.Background(), recs)
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if n != 2 {
		t.Fatalf("uploaded %d samples, want 2", n)
	}
	if gotPath != "/internal/sessions/sess-1/objects/metrics.jsonl.gz" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotAuth != "Bearer secret" || gotCT != "application/gzip" {
		t.Fatalf("auth = %q ct = %q", gotAuth, gotCT)
	}
	// Round-trip the uploaded object.
	zr, err := gzip.NewReader(bytes.NewReader(gotBytes))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 2 {
		t.Fatalf("decoded %d lines, want 2", len(lines))
	}
}

func TestMetricsUploaderDedupeIdenticalSamples(t *testing.T) {
	var puts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts++
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u := newMetricsUploader(server.URL, "sess-1", "", nil)
	rec := testRecord("2026-05-06T12:00:01Z", 1_000_000, 250_000, 100, 200, 10, 2, 3, nil)
	if _, err := u.Upload(context.Background(), []telemetry.Record{rec}); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	// Identical snapshot re-flush (e.g. Flush then CloseSession on same ref)
	// must not re-ship or double-count.
	n, err := u.Upload(context.Background(), []telemetry.Record{rec})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if n != 0 {
		t.Fatalf("second identical upload = %d samples, want 0", n)
	}
	if puts != 1 {
		t.Fatalf("PUT calls = %d, want 1", puts)
	}
}

func TestMetricsUploaderCursorOnlyOnSuccess(t *testing.T) {
	var puts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts++
		if puts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u := newMetricsUploader(server.URL, "sess-1", "", nil)
	rec := testRecord("2026-05-06T12:00:01Z", 1_000_000, 250_000, 100, 200, 10, 2, 3, nil)

	if _, err := u.Upload(context.Background(), []telemetry.Record{rec}); err == nil {
		t.Fatal("first upload should fail (500)")
	}
	n, err := u.Upload(context.Background(), []telemetry.Record{rec})
	if err != nil {
		t.Fatalf("second upload should succeed: %v", err)
	}
	if n != 1 {
		t.Fatalf("re-sent samples = %d, want 1 (failed upload must not advance the cursor)", n)
	}
	if puts != 2 {
		t.Fatalf("PUT calls = %d, want 2", puts)
	}
}

func TestMetricsUploaderWholeObjectOnNewSamples(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u := newMetricsUploader(server.URL, "sess-1", "", nil)
	rec1 := testRecord("2026-05-06T12:00:01Z", 1_000_000, 250_000, 100, 200, 10, 2, 3, nil)
	rec2 := testRecord("2026-05-06T12:00:02Z", 2_000_000, 500_000, 200, 400, 20, 4, 5, nil)
	if _, err := u.Upload(context.Background(), []telemetry.Record{rec1}); err != nil {
		t.Fatalf("first upload: %v", err)
	}
	if _, err := u.Upload(context.Background(), []telemetry.Record{rec1, rec2}); err != nil {
		t.Fatalf("second upload: %v", err)
	}
	if _, err := u.Upload(context.Background(), []telemetry.Record{rec1, rec2}); err != nil {
		t.Fatalf("third upload: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("PUT calls = %d, want 2 (whole-object re-sends, idle re-flush skipped)", len(bodies))
	}
	for i, body := range bodies {
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("gzip reader %d: %v", i, err)
		}
		raw, err := io.ReadAll(gz)
		_ = gz.Close()
		if err != nil {
			t.Fatalf("read body %d: %v", i, err)
		}
		lines := nonEmptyLines(string(raw))
		if i == 0 && len(lines) != 1 {
			t.Fatalf("first body has %d lines, want 1", len(lines))
		}
		if i == 1 && len(lines) != 2 {
			t.Fatalf("second body must re-send the whole object (got %d lines); it double-counts if it only carries new samples", len(lines))
		}
	}
}

func TestMetricsUploaderRetriesAfterFailureWithoutDuplicates(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	var puts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		puts++
		fail := puts == 1
		if !fail {
			bodies = append(bodies, body)
		}
		mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u := newMetricsUploader(server.URL, "sess-1", "", nil)
	rec := testRecord("2026-05-06T12:00:01Z", 1_000_000, 250_000, 100, 200, 10, 2, 3, nil)
	if _, err := u.Upload(context.Background(), []telemetry.Record{rec}); err == nil {
		t.Fatal("first upload should fail (500)")
	}
	// A later flush re-sends the full history (not the delta): the failed
	// sample must not be dropped nor duplicated.
	n, err := u.Upload(context.Background(), []telemetry.Record{rec})
	if err != nil {
		t.Fatalf("second upload: %v", err)
	}
	if n != 1 {
		t.Fatalf("re-sent %d samples, want 1", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("successful bodies = %d, want 1", len(bodies))
	}
	// Parse the sent object: exactly one sample line.
	gz, err := gzip.NewReader(bytes.NewReader(bodies[0]))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	raw, err := io.ReadAll(gz)
	_ = gz.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if lines := nonEmptyLines(string(raw)); len(lines) != 1 {
		t.Fatalf("final object has %d lines, want 1 (no duplicates)", len(lines))
	}
}

func TestMetricsUploaderRejectedWithoutPanicking(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	u := newMetricsUploader(server.URL, "sess-1", "", nil)
	// 401: no panic, error surfaced, samples NOT marked shipped.
	if _, err := u.Upload(context.Background(), []telemetry.Record{testRecord("2026-05-06T12:00:01Z", 1, 0, 1, 1, 1, 1, 1, nil)}); err == nil {
		t.Fatal("expected error for 401")
	}
	if len(u.shipped) != 0 {
		t.Fatalf("401 must not advance the cursor: shipped=%d", len(u.shipped))
	}
	// Hub unreachable: same fail-open behavior (error, not panic).
	u2 := newMetricsUploader("http://127.0.0.1:1", "sess-1", "", nil)
	if _, err := u2.Upload(context.Background(), []telemetry.Record{testRecord("2026-05-06T12:00:01Z", 1, 0, 1, 1, 1, 1, 1, nil)}); err == nil {
		t.Fatal("expected error for unreachable hub")
	}
}

func TestMetricsUploaderBlankHubIsNoop(t *testing.T) {
	u := newMetricsUploader("", "sess-1", "", nil)
	n, err := u.Upload(context.Background(), []telemetry.Record{testRecord("2026-05-06T12:00:01Z", 1, 0, 1, 1, 1, 1, 1, nil)})
	if err != nil || n != 0 {
		t.Fatalf("blank hubBase: n=%d err=%v, want 0/nil", n, err)
	}
}

func TestHubBaseFromSinkEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://hub.example.com/internal/archive":     "https://hub.example.com",
		"https://hub.example.com/internal/archive/":    "https://hub.example.com",
		"https://hub.example.com/internal/archive?x=1": "https://hub.example.com", // query/fragment dropped
		"https://hub.example.com":                      "https://hub.example.com",
		"not-a-url":                                    "",
		"":                                             "",
	}
	for in, want := range cases {
		if got := hubBaseFromSinkEndpoint(in); got != want {
			t.Fatalf("hubBaseFromSinkEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMetricsEnabledFromEnv(t *testing.T) {
	t.Setenv("AGENTRUNNER_METRICS_ENABLED", "")
	if !metricsEnabledFromEnv() {
		t.Fatal("enabled by default")
	}
	for _, v := range []string{"0", "false", "no", "off", "disabled", "FALSE"} {
		t.Setenv("AGENTRUNNER_METRICS_ENABLED", v)
		if metricsEnabledFromEnv() {
			t.Fatalf("disabled for %q", v)
		}
	}
	t.Setenv("AGENTRUNNER_METRICS_ENABLED", "1")
	if !metricsEnabledFromEnv() {
		t.Fatal("enabled for 1")
	}
}

func TestMetricsIntervalFromEnv(t *testing.T) {
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "")
	if got := metricsIntervalFromEnv(); got != 5*time.Second {
		t.Fatalf("default = %v, want 5s", got)
	}
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "2")
	if got := metricsIntervalFromEnv(); got != 2*time.Second {
		t.Fatalf("explicit = %v, want 2s", got)
	}
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "0")
	if got := metricsIntervalFromEnv(); got != 1*time.Second {
		t.Fatalf("clamp low = %v, want 1s", got)
	}
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "999")
	if got := metricsIntervalFromEnv(); got != 60*time.Second {
		t.Fatalf("clamp high = %v, want 60s", got)
	}
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "garbage")
	if got := metricsIntervalFromEnv(); got != 5*time.Second {
		t.Fatalf("garbage = %v, want 5s", got)
	}
}

func TestUploadMetricsForJobFailOpen(t *testing.T) {
	// Hub unreachable: warning in log, job completes, summary still returned.
	collector, err := telemetry.NewCollector(telemetry.Options{
		Path:     strings.Join([]string{t.TempDir(), "metrics.jsonl"}, "/"),
		Interval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	collector.Start(context.Background())
	collector.Stop() // final sample
	var log bytes.Buffer
	summary := uploadMetricsForJob(context.Background(), collector, "http://127.0.0.1:1", "sess-1", "", nil, &log)
	if summary == nil {
		t.Fatal("expected summary from final sample")
	}
	if !strings.Contains(log.String(), "metrics upload failed") {
		t.Fatalf("expected fail-open warning, got %q", log.String())
	}
	// Hub url blank: silent no-op.
	var quiet bytes.Buffer
	if got := uploadMetricsForJob(context.Background(), collector, "", "sess-1", "", nil, &quiet); got == nil {
		t.Fatal("expected summary even when hub unconfigured")
	}
	if quiet.Len() != 0 {
		t.Fatalf("blank hub should upload nothing silently, wrote %q", quiet.String())
	}
}

func TestRunnerMetricsCollectionFailOpen(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "")
	t.Setenv("AGENTRUNNER_METRICS_ENABLED", "")

	workspace := t.TempDir()
	sinkClient := &http.Client{
		Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "sink unavailable", http.StatusInternalServerError)
		})},
	}

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: "http://session-hub.invalid/internal/archive",
		},
		SessionSinkClient: sinkClient,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    workspace,
		Instructions: "Check tests",
	}, &logs)
	if err != nil {
		t.Fatalf("expected fail-open metrics upload to not fail the run, got %v", err)
	}
	if outcome == nil {
		t.Fatal("expected outcome")
	}

	metricsPath := filepath.Join(workspace, "metrics.jsonl")
	raw, err := os.ReadFile(metricsPath)
	if err != nil {
		t.Fatalf("metrics.jsonl missing in workspace: %v", err)
	}
	lines := nonEmptyLines(string(raw))
	if len(lines) == 0 {
		t.Fatal("metrics.jsonl is empty (expected at least the final sample)")
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &decoded); err != nil {
		t.Fatalf("final metrics line not valid JSON: %v", err)
	}
	if decoded["v"] != float64(1) {
		t.Fatalf("final sample v = %v, want 1", decoded["v"])
	}
	if _, ok := decoded["ts"].(string); !ok {
		t.Fatalf("final sample missing RFC3339 ts: %v", decoded)
	}
	if !strings.Contains(logs.String(), "metrics upload failed") {
		t.Fatalf("expected fail-open metrics warning in logs, got:\n%s", logs.String())
	}
}

func nonEmptyLines(raw string) []string {
	var lines []string
	for _, ln := range strings.Split(raw, "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	return lines
}

func TestRunnerMetricsCollectionDisabled(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "")
	t.Setenv("AGENTRUNNER_METRICS_ENABLED", "0")

	workspace := t.TempDir()
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
		},
	}

	var logs safeBuffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    workspace,
		Instructions: "Check tests",
	}, &logs); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workspace, "metrics.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("metrics.jsonl should not be created when disabled (err=%v)", err)
	}
}
