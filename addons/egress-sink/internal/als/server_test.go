package als

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"
)

type captureWriter struct {
	mu      sync.Mutex
	records []EgressRecord
	err     error
}

func (c *captureWriter) Write(_ context.Context, rec EgressRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	c.records = append(c.records, rec)
	return nil
}

func nodeIdentifier() *alsv3.StreamAccessLogsMessage_Identifier {
	return &alsv3.StreamAccessLogsMessage_Identifier{
		Node: &corev3.Node{
			Id:      "arc-runners.reviewer",
			Cluster: "agentrunner-egress",
			Metadata: &structpb.Struct{
				Fields: map[string]*structpb.Value{
					"namespace":  structpb.NewStringValue("arc-runners"),
					"deployment": structpb.NewStringValue("reviewer"),
				},
			},
		},
		LogName: "agentrunner-egress-sink",
	}
}

// TestStreamAccessLogsEndToEnd drives a synthetic Envoy ALS stream through
// bufconn: node attribution lands on every record, CONNECT tunnels with an
// empty :path serialize with their full field set, entries missing the egress
// metadata namespace parse cleanly, and malformed entries are counted and
// skipped without tearing down the stream.
func TestStreamAccessLogsEndToEnd(t *testing.T) {
	lis := bufconn.Listen(1024 * 1024)
	cw := &captureWriter{}
	reg := prometheus.NewRegistry()
	metrics := NewMetrics(reg)
	alsSrv := NewServer(cw, nil, metrics)

	grpcSrv := grpc.NewServer()
	alsv3.RegisterAccessLogServiceServer(grpcSrv, alsSrv)
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := alsv3.NewAccessLogServiceClient(conn)
	stream, err := client.StreamAccessLogs(context.Background())
	if err != nil {
		t.Fatalf("StreamAccessLogs: %v", err)
	}

	// First message carries the node attribution; the second proves the
	// attribution persists across batches.
	err = stream.Send(&alsv3.StreamAccessLogsMessage{
		Identifier: nodeIdentifier(),
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
			HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
				LogEntry: []*accesslogv3.HTTPAccessLogEntry{
					sampleConnectEntry("api.github.com:443", true),
					{}, // malformed: no common_properties, no request
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	err = stream.Send(&alsv3.StreamAccessLogsMessage{
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
			HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
				LogEntry: []*accesslogv3.HTTPAccessLogEntry{
					sampleConnectEntry("pypi.org:443", false), // no egress namespace
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}

	cw.mu.Lock()
	defer cw.mu.Unlock()
	if len(cw.records) != 2 {
		t.Fatalf("expected 2 records (malformed skipped), got %d: %+v", len(cw.records), cw.records)
	}

	connect := cw.records[0]
	if connect.Method != "CONNECT" || connect.Path != "" || connect.Authority != "api.github.com:443" {
		t.Fatalf("unexpected CONNECT record: %+v", connect)
	}
	if connect.NodeID != "arc-runners.reviewer" || connect.NodeCluster != "agentrunner-egress" {
		t.Fatalf("unexpected node attribution: %+v", connect)
	}
	if connect.NodeMetadata["namespace"] != "arc-runners" || connect.NodeMetadata["deployment"] != "reviewer" {
		t.Fatalf("unexpected node metadata: %+v", connect.NodeMetadata)
	}
	if connect.Egress["decision"] != "EGRESS_ALLOWED_GRANT" {
		t.Fatalf("unexpected egress metadata: %+v", connect.Egress)
	}

	plain := cw.records[1]
	if plain.Egress != nil {
		t.Fatalf("expected absent egress metadata, got %+v", plain.Egress)
	}
	if plain.NodeID != "arc-runners.reviewer" || plain.NodeMetadata["deployment"] != "reviewer" {
		t.Fatalf("expected node attribution on every record: %+v", plain)
	}

	if got := testutil.ToFloat64(metrics.Records.WithLabelValues("http")); got != 2 {
		t.Fatalf("expected 2 http records counted, got %v", got)
	}
	if got := testutil.ToFloat64(metrics.Skipped.WithLabelValues("malformed")); got != 1 {
		t.Fatalf("expected 1 malformed entry counted, got %v", got)
	}
	if got := testutil.ToFloat64(metrics.StreamsOpened); got != 1 {
		t.Fatalf("expected 1 stream opened, got %v", got)
	}
	if got := testutil.ToFloat64(metrics.StreamsClosed); got != 1 {
		t.Fatalf("expected 1 stream closed, got %v", got)
	}
}

func nodeIdentifierFor(id, cluster string) *alsv3.StreamAccessLogsMessage_Identifier {
	return &alsv3.StreamAccessLogsMessage_Identifier{
		Node: &corev3.Node{
			Id:      id,
			Cluster: cluster,
			Metadata: &structpb.Struct{
				Fields: map[string]*structpb.Value{
					"namespace": structpb.NewStringValue(strings.SplitN(id, ".", 2)[0]),
				},
			},
		},
		LogName: "agentrunner-egress-sink",
	}
}

// TestStreamAccessLogsConcurrentStreamsKeepAttribution drives two concurrent
// streams (one per sidecar worker thread / deployment) with different node
// attribution interleaved with each other's batches: each record must carry
// its own stream's node, never another deployment's (regression test for the
// Server-wide node cache corrupting per-tenant attribution).
func TestStreamAccessLogsConcurrentStreamsKeepAttribution(t *testing.T) {
	lis := bufconn.Listen(1024 * 1024)
	cw := &captureWriter{}
	reg := prometheus.NewRegistry()
	alsSrv := NewServer(cw, nil, NewMetrics(reg))

	grpcSrv := grpc.NewServer()
	alsv3.RegisterAccessLogServiceServer(grpcSrv, alsSrv)
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	streams := []struct {
		nodeID    string
		cluster   string
		authority string
	}{
		{"ns-a.deploy-a", "agentrunner-egress", "api.github.com:443"},
		{"ns-b.deploy-b", "agentrunner-egress", "pypi.org:443"},
	}

	var wg sync.WaitGroup
	for i := range streams {
		s := streams[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := alsv3.NewAccessLogServiceClient(conn)
			stream, err := client.StreamAccessLogs(context.Background())
			if err != nil {
				t.Errorf("StreamAccessLogs: %v", err)
				return
			}
			if err := stream.Send(&alsv3.StreamAccessLogsMessage{
				Identifier: nodeIdentifierFor(s.nodeID, s.cluster),
				LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
					HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
						LogEntry: []*accesslogv3.HTTPAccessLogEntry{sampleConnectEntry(s.authority, false)},
					},
				},
			}); err != nil {
				t.Errorf("stream.Send(identifier): %v", err)
				return
			}
			// Second batch without a new identifier: the cached node must still
			// be this stream's own, not the other stream's.
			if err := stream.Send(&alsv3.StreamAccessLogsMessage{
				LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
					HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
						LogEntry: []*accesslogv3.HTTPAccessLogEntry{sampleConnectEntry(s.authority, false)},
					},
				},
			}); err != nil {
				t.Errorf("stream.Send(batch): %v", err)
				return
			}
			if _, err := stream.CloseAndRecv(); err != nil {
				t.Errorf("CloseAndRecv: %v", err)
			}
		}()
	}
	wg.Wait()

	cw.mu.Lock()
	defer cw.mu.Unlock()
	if len(cw.records) != 4 {
		t.Fatalf("expected 4 records (2 streams x 2 batches), got %d: %+v", len(cw.records), cw.records)
	}
	byNode := map[string][]EgressRecord{}
	for _, rec := range cw.records {
		byNode[rec.NodeID] = append(byNode[rec.NodeID], rec)
		if rec.NodeMetadata["namespace"] == "" {
			t.Fatalf("record missing node metadata namespace: %+v", rec)
		}
	}
	for _, s := range streams {
		recs := byNode[s.nodeID]
		if len(recs) != 2 {
			t.Fatalf("expected 2 records for %s, got %d (byNode: %d nodes: %+v)", s.nodeID, len(recs), len(byNode), byNode)
		}
		for _, rec := range recs {
			if rec.Authority != s.authority || rec.NodeCluster != s.cluster {
				t.Fatalf("cross-stream attribution corruption: %+v", rec)
			}
		}
	}
}

// TestStreamAccessLogsWriteErrorsCounted verifies a failing sink is counted,
// never panics, and never kills the stream.
func TestStreamAccessLogsWriteErrorsCounted(t *testing.T) {
	lis := bufconn.Listen(1024 * 1024)
	cw := &captureWriter{err: errors.New("sink down")}
	reg := prometheus.NewRegistry()
	metrics := NewMetrics(reg)
	alsSrv := NewServer(cw, nil, metrics)

	grpcSrv := grpc.NewServer()
	alsv3.RegisterAccessLogServiceServer(grpcSrv, alsSrv)
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	stream, err := alsv3.NewAccessLogServiceClient(conn).StreamAccessLogs(context.Background())
	if err != nil {
		t.Fatalf("StreamAccessLogs: %v", err)
	}
	if err := stream.Send(&alsv3.StreamAccessLogsMessage{
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
			HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
				LogEntry: []*accesslogv3.HTTPAccessLogEntry{sampleConnectEntry("api.github.com:443", true)},
			},
		},
	}); err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}

	if got := testutil.ToFloat64(metrics.WriteErrors); got != 1 {
		t.Fatalf("expected 1 write error counted, got %v", got)
	}
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if len(cw.records) != 0 {
		t.Fatalf("expected no records captured, got %+v", cw.records)
	}
}
