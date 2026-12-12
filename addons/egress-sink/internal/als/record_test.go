package als

import (
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// sampleConnectEntry models a CONNECT tunnel access log entry: method CONNECT,
// empty :path, the authority carrying the CONNECT target, and decision-point
// egress metadata attached (dynamic mode).
func sampleConnectEntry(authority string, withEgress bool) *accesslogv3.HTTPAccessLogEntry {
	common := &accesslogv3.AccessLogCommon{
		StartTime: timestamppb.New(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)),
		Duration:  durationpb.New(2*time.Minute + 500*time.Millisecond),
		ResponseFlags: &accesslogv3.ResponseFlags{
			UpstreamRequestTimeout: true,
		},
		UpstreamRemoteAddress: &corev3.Address{
			Address: &corev3.Address_SocketAddress{
				SocketAddress: &corev3.SocketAddress{
					Address:       "93.184.216.34",
					PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 443},
				},
			},
		},
	}
	if withEgress {
		common.Metadata = &corev3.Metadata{
			FilterMetadata: map[string]*structpb.Struct{
				egressMetadataKey: {
					Fields: map[string]*structpb.Value{
						"decision": structpb.NewStringValue("EGRESS_ALLOWED_GRANT"),
						"caller": structpb.NewStructValue(&structpb.Struct{
							Fields: map[string]*structpb.Value{
								"namespace": structpb.NewStringValue("arc-runners"),
								"pod":       structpb.NewStringValue("runner-abc"),
							},
						}),
					},
				},
			},
		}
	}
	return &accesslogv3.HTTPAccessLogEntry{
		CommonProperties: common,
		Request: &accesslogv3.HTTPRequestProperties{
			RequestMethod:    corev3.RequestMethod_CONNECT,
			Authority:        authority,
			Path:             "", // CONNECT tunnels carry no :path
			RequestId:        "egress-req-1",
			RequestBodyBytes: 1024,
		},
		Response: &accesslogv3.HTTPResponseProperties{
			ResponseCode:      wrapperspb.UInt32(200),
			ResponseBodyBytes: 20480,
		},
	}
}

func TestParseHTTPEntryConnectTunnel(t *testing.T) {
	rec, ok := ParseHTTPEntry(sampleConnectEntry("api.github.com:443", true))
	if !ok {
		t.Fatal("expected CONNECT entry to parse")
	}
	if rec.Method != "CONNECT" {
		t.Fatalf("expected method CONNECT, got %q", rec.Method)
	}
	if rec.Path != "" {
		t.Fatalf("expected empty CONNECT :path, got %q", rec.Path)
	}
	if rec.Authority != "api.github.com:443" || rec.ResponseCode != 200 ||
		rec.BytesReceived != 1024 || rec.BytesSent != 20480 {
		t.Fatalf("unexpected core fields: %+v", rec)
	}
	if rec.DurationMs != 120500 {
		t.Fatalf("unexpected duration_ms: %d", rec.DurationMs)
	}
	if rec.UpstreamHost != "93.184.216.34:443" {
		t.Fatalf("unexpected upstream host: %q", rec.UpstreamHost)
	}
	wantFlags := []string{"upstream_request_timeout"}
	if len(rec.ResponseFlags) != 1 || rec.ResponseFlags[0] != wantFlags[0] {
		t.Fatalf("unexpected response flags: %+v", rec.ResponseFlags)
	}
	if rec.Egress == nil {
		t.Fatal("expected egress metadata on the record")
	}
	if rec.Egress["decision"] != "EGRESS_ALLOWED_GRANT" {
		t.Fatalf("unexpected egress decision: %+v", rec.Egress)
	}
	caller, ok := rec.Egress["caller"].(map[string]any)
	if !ok || caller["namespace"] != "arc-runners" || caller["pod"] != "runner-abc" {
		t.Fatalf("unexpected nested egress caller: %+v", rec.Egress["caller"])
	}
}

func TestParseHTTPEntryMissingEgressMetadata(t *testing.T) {
	// Entries without the "egress" filter_metadata namespace (static mode, or
	// a decision point that attached no caller identity) must parse cleanly.
	rec, ok := ParseHTTPEntry(sampleConnectEntry("pypi.org:443", false))
	if !ok {
		t.Fatal("expected entry without egress metadata to parse")
	}
	if rec.Egress != nil {
		t.Fatalf("expected nil egress metadata, got %+v", rec.Egress)
	}
	if rec.Authority != "pypi.org:443" {
		t.Fatalf("unexpected authority: %q", rec.Authority)
	}
}

func TestParseHTTPEntryUnauthorizedDetails(t *testing.T) {
	// The message-typed unauthorized_details flag (set by ext_authz on
	// denial) must be surfaced, not silently dropped by the bool-only
	// reflection filter: EXTERNAL_SERVICE is the dynamic-mode egress denial
	// path this collector exists to audit.
	newEntry := func(reason accesslogv3.ResponseFlags_Unauthorized_Reason) *accesslogv3.HTTPAccessLogEntry {
		entry := sampleConnectEntry("api.github.com:443", true)
		entry.GetCommonProperties().ResponseFlags.UnauthorizedDetails = &accesslogv3.ResponseFlags_Unauthorized{
			Reason: reason,
		}
		return entry
	}

	rec, ok := ParseHTTPEntry(newEntry(accesslogv3.ResponseFlags_Unauthorized_EXTERNAL_SERVICE))
	if !ok {
		t.Fatal("expected entry to parse")
	}
	want := []string{"upstream_request_timeout", "unauthorized_external_service"}
	if len(rec.ResponseFlags) != len(want) || rec.ResponseFlags[0] != want[0] || rec.ResponseFlags[1] != want[1] {
		t.Fatalf("expected response flags %v, got %+v", want, rec.ResponseFlags)
	}

	rec, ok = ParseHTTPEntry(newEntry(accesslogv3.ResponseFlags_Unauthorized_REASON_UNSPECIFIED))
	if !ok {
		t.Fatal("expected entry to parse")
	}
	want = []string{"upstream_request_timeout", "unauthorized_details"}
	if len(rec.ResponseFlags) != len(want) || rec.ResponseFlags[0] != want[0] || rec.ResponseFlags[1] != want[1] {
		t.Fatalf("expected response flags %v, got %+v", want, rec.ResponseFlags)
	}
}

func TestParseHTTPEntryMalformed(t *testing.T) {
	if _, ok := ParseHTTPEntry(nil); ok {
		t.Fatal("expected nil entry to be malformed")
	}
	if _, ok := ParseHTTPEntry(&accesslogv3.HTTPAccessLogEntry{}); ok {
		t.Fatal("expected entry with neither common_properties nor request to be malformed")
	}
}

func TestNodeAttribution(t *testing.T) {
	if id, cluster, meta := NodeAttribution(nil); id != "" || cluster != "" || meta != nil {
		t.Fatalf("expected empty attribution for nil node, got %q %q %+v", id, cluster, meta)
	}
	node := &corev3.Node{
		Id:      "arc-runners.reviewer",
		Cluster: "agentrunner-egress",
		Metadata: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"namespace":  structpb.NewStringValue("arc-runners"),
				"deployment": structpb.NewStringValue("reviewer"),
			},
		},
	}
	id, cluster, meta := NodeAttribution(node)
	if id != "arc-runners.reviewer" || cluster != "agentrunner-egress" {
		t.Fatalf("unexpected node id/cluster: %q %q", id, cluster)
	}
	if meta["namespace"] != "arc-runners" || meta["deployment"] != "reviewer" {
		t.Fatalf("unexpected node metadata: %+v", meta)
	}
}
