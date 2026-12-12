package als

import (
	"context"
	"errors"
	"io"
	"log/slog"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"github.com/prometheus/client_golang/prometheus"
)

// Writer consumes parsed EgressRecord entries synchronously from the ALS
// stream (the v1 JSONL stdout sink is fast; a queue is unnecessary in a
// pure-Go reference receiver).
type Writer interface {
	Write(ctx context.Context, rec EgressRecord) error
}

// Metrics tracks egress-sink ALS ingestion outcomes.
type Metrics struct {
	Records       *prometheus.CounterVec // record_type label
	Skipped       *prometheus.CounterVec // reason label
	StreamsOpened prometheus.Counter
	StreamsClosed prometheus.Counter
	WriteErrors   prometheus.Counter
}

// NewMetrics registers the egress-sink ALS Prometheus counters on reg (or
// prometheus.DefaultRegisterer if nil).
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	m := &Metrics{
		Records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "egress_sink_records_total",
			Help: "Total egress audit records received from Envoy ALS, by record type.",
		}, []string{"record_type"}),
		Skipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "egress_sink_records_skipped_total",
			Help: "Total ALS log entries counted and skipped, by reason.",
		}, []string{"reason"}),
		StreamsOpened: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "egress_sink_streams_opened_total",
			Help: "Total StreamAccessLogs streams opened by Envoy.",
		}),
		StreamsClosed: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "egress_sink_streams_closed_total",
			Help: "Total StreamAccessLogs streams closed (EOF or error) by Envoy.",
		}),
		WriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "egress_sink_write_errors_total",
			Help: "Total errors encountered while writing egress records to the sink.",
		}),
	}
	reg.MustRegister(m.Records, m.Skipped, m.StreamsOpened, m.StreamsClosed, m.WriteErrors)
	return m
}

// Server implements envoy.service.accesslog.v3.AccessLogService for the
// egress-sink: every batch entry becomes one structured audit record stamped
// with the stream's per-deployment node attribution.
type Server struct {
	alsv3.UnimplementedAccessLogServiceServer

	writer  Writer
	logger  *slog.Logger
	metrics *Metrics
}

// NewServer constructs the egress-sink ALS gRPC handler.
func NewServer(writer Writer, logger *slog.Logger, metrics *Metrics) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{writer: writer, logger: logger, metrics: metrics}
}

// StreamAccessLogs receives Envoy HTTP access log batches and writes one
// audit record per log entry. Malformed entries (no common properties and no
// request properties) are counted and skipped — the stream keeps serving.
func (s *Server) StreamAccessLogs(stream alsv3.AccessLogService_StreamAccessLogsServer) error {
	if s.metrics != nil {
		s.metrics.StreamsOpened.Inc()
		defer s.metrics.StreamsClosed.Inc()
	}
	// streamNode caches this stream's Identifier node attribution (Envoy
	// sends it on the first message of the stream). It is function-local:
	// Envoy opens at least one stream per sidecar worker thread, so a
	// Server-wide cache would stamp records with another deployment's node.
	var streamNode *corev3.Node
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&alsv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		if node := msg.GetIdentifier().GetNode(); node != nil {
			streamNode = node
		}
		for _, entry := range msg.GetHttpLogs().GetLogEntry() {
			rec, ok := ParseHTTPEntry(entry)
			if !ok {
				if s.metrics != nil {
					s.metrics.Skipped.WithLabelValues("malformed").Inc()
				}
				s.logger.Warn("skipping malformed egress ALS entry")
				continue
			}
			id, cluster, metadata := NodeAttribution(streamNode)
			rec.NodeID = id
			rec.NodeCluster = cluster
			rec.NodeMetadata = metadata
			if s.metrics != nil {
				s.metrics.Records.WithLabelValues("http").Inc()
			}
			if s.writer == nil {
				continue
			}
			if err := s.writer.Write(stream.Context(), rec); err != nil {
				if s.metrics != nil {
					s.metrics.WriteErrors.Inc()
				}
				s.logger.Warn("failed to write egress record", slog.Any("error", err))
			}
		}
	}
}
