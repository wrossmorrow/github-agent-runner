// Package sink lands parsed egress audit records. The v1 reference sink is
// stdout JSONL (one JSON record per log entry) — deliberately CGO-free so the
// add-on stays a pure-Go, trivially containerizable receiver. Local DuckDB /
// MotherDuck flush is documented future work (the usage-sink escape hatch
// pattern).
package sink

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sync"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-sink/internal/als"
)

// Sink persists or forwards parsed EgressRecord events.
type Sink interface {
	Write(ctx context.Context, rec als.EgressRecord) error
	Flush(ctx context.Context) error
	Close(ctx context.Context) error
}

// JSONLSink writes one JSON line per EgressRecord to w.
type JSONLSink struct {
	mu  sync.Mutex
	enc *json.Encoder
}

// NewJSONLSink constructs a JSONLSink writing to w (defaults to os.Stdout
// when nil).
func NewJSONLSink(w io.Writer) *JSONLSink {
	if w == nil {
		w = os.Stdout
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &JSONLSink{enc: enc}
}

func (s *JSONLSink) Write(_ context.Context, rec als.EgressRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc.Encode(rec)
}

func (s *JSONLSink) Flush(context.Context) error { return nil }

func (s *JSONLSink) Close(context.Context) error { return nil }

var _ Sink = (*JSONLSink)(nil)
