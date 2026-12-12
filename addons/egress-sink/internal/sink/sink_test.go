package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-sink/internal/als"
)

func TestJSONLSinkOneLinePerRecord(t *testing.T) {
	var buf bytes.Buffer
	s := NewJSONLSink(&buf)
	ts := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	mustWrite(t, s, als.EgressRecord{
		NodeID:      "arc-runners.reviewer",
		NodeCluster: "agentrunner-egress",
		Timestamp:   ts,
		Method:      "CONNECT",
		Authority:   "api.github.com:443",
	})
	mustWrite(t, s, als.EgressRecord{
		NodeID:        "arc-runners.reviewer",
		Timestamp:     ts,
		Authority:     "pypi.org:443",
		ResponseFlags: []string{"UpstreamRequestTimeout"},
		Egress: map[string]any{
			"decision": "EGRESS_HOST_NOT_ALLOWED",
			"caller": map[string]any{
				"namespace": "arc-runners",
			},
		},
	})

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d: %q", len(lines), buf.String())
	}

	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("line 1 is not valid JSON: %v", err)
	}
	if first["method"] != "CONNECT" || first["authority"] != "api.github.com:443" || first["node_id"] != "arc-runners.reviewer" {
		t.Fatalf("unexpected line 1: %+v", first)
	}
	if _, present := first["egress"]; present {
		t.Fatal("expected egress omitted when absent")
	}

	var second map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("line 2 is not valid JSON: %v", err)
	}
	egress, ok := second["egress"].(map[string]any)
	if !ok || egress["decision"] != "EGRESS_HOST_NOT_ALLOWED" {
		t.Fatalf("unexpected egress payload: %+v", second["egress"])
	}
	caller, ok := egress["caller"].(map[string]any)
	if !ok || caller["namespace"] != "arc-runners" {
		t.Fatalf("unexpected nested egress payload: %+v", egress["caller"])
	}
	if flags, ok := second["response_flags"].([]any); !ok || len(flags) != 1 || flags[0] != "UpstreamRequestTimeout" {
		t.Fatalf("unexpected response_flags payload: %+v", second["response_flags"])
	}
}

func TestJSONLSinkConcurrentWrites(t *testing.T) {
	var buf bytes.Buffer
	s := NewJSONLSink(&buf)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mustWrite(t, s, als.EgressRecord{Timestamp: time.Unix(int64(i), 0).UTC(), Authority: "example.com:443"})
		}(i)
	}
	wg.Wait()
	if lines := strings.Count(buf.String(), "\n"); lines != 16 {
		t.Fatalf("expected 16 JSONL lines, got %d", lines)
	}
}

func mustWrite(t *testing.T, s *JSONLSink, rec als.EgressRecord) {
	t.Helper()
	if err := s.Write(context.Background(), rec); err != nil {
		t.Fatalf("sink.Write: %v", err)
	}
}
