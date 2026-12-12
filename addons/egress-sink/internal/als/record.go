// Package als implements the Envoy AccessLogService (ALS) receiver for the
// egress-sink reference add-on: it parses structured HTTPAccessLogEntry
// protobufs (HttpGrpcAccessLogConfig carries no json_format) into the audit
// records landed on stdout JSONL by internal/sink.
package als

import (
	"strconv"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
)

// egressMetadataKey is the dynamic-metadata namespace the egress decision
// point attaches its caller-identity / allow-deny metadata to. On the ALS
// path it rides in common_properties.metadata.filter_metadata["egress"] (the
// ALS-path carrier for %DYNAMIC_METADATA(egress)%, superseding the stdout
// entry's string form). The namespace is optional: static-mode Envoy never
// runs the decision point, and a decision point that attaches no identity
// leaves the namespace absent — both must parse cleanly.
const egressMetadataKey = "egress"

// EgressRecord is one structured egress audit record: the outbound
// CONNECT/HTTP access-log facts (authority, response flags, byte counts,
// duration, upstream host), the decision-point egress metadata when present,
// and the per-deployment attribution Envoy carries on every StreamAccessLogs
// stream (node.id / node.cluster / node.metadata from the bootstrap).
type EgressRecord struct {
	NodeID       string         `json:"node_id,omitempty"`
	NodeCluster  string         `json:"node_cluster,omitempty"`
	NodeMetadata map[string]any `json:"node_metadata,omitempty"`

	Timestamp     time.Time `json:"timestamp"`
	Method        string    `json:"method,omitempty"`
	Authority     string    `json:"authority,omitempty"`
	Path          string    `json:"path,omitempty"`
	RequestID     string    `json:"request_id,omitempty"`
	ResponseCode  uint32    `json:"response_code"`
	ResponseFlags []string  `json:"response_flags,omitempty"`
	DurationMs    int64     `json:"duration_ms"`
	BytesReceived uint64    `json:"bytes_received"`
	BytesSent     uint64    `json:"bytes_sent"`
	UpstreamHost  string    `json:"upstream_host,omitempty"`

	// Egress carries the decision-point caller-identity metadata from
	// common_properties.metadata.filter_metadata["egress"] when present
	// (empty/absent otherwise — CONNECT tunnels denied before routing still
	// produce records, so absence is normal, not malformed).
	Egress map[string]any `json:"egress,omitempty"`
}

// ParseHTTPEntry extracts an EgressRecord from an Envoy HTTPAccessLogEntry.
// CONNECT tunnels (method CONNECT with an empty :path) are ordinary records:
// the authority carries the CONNECT target. An entry with neither common
// properties nor request properties carries no auditable content and reports
// ok=false (malformed — the caller counts and skips it).
func ParseHTTPEntry(entry *accesslogv3.HTTPAccessLogEntry) (EgressRecord, bool) {
	if entry == nil || (entry.GetRequest() == nil && entry.GetCommonProperties() == nil) {
		return EgressRecord{}, false
	}

	rec := EgressRecord{}
	if common := entry.GetCommonProperties(); common != nil {
		if start := common.GetStartTime(); start != nil {
			rec.Timestamp = start.AsTime().UTC()
		}
		if d := common.GetDuration(); d != nil {
			rec.DurationMs = d.AsDuration().Milliseconds()
		}
		rec.ResponseFlags = responseFlagNames(common.GetResponseFlags())
		rec.UpstreamHost = addressHostPort(common.GetUpstreamRemoteAddress())
		rec.Egress = structToMap(common.GetMetadata().GetFilterMetadata()[egressMetadataKey])
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}

	if req := entry.GetRequest(); req != nil {
		if method := req.GetRequestMethod(); method != corev3.RequestMethod_METHOD_UNSPECIFIED {
			rec.Method = method.String()
		}
		rec.Authority = req.GetAuthority()
		rec.Path = req.GetPath()
		rec.RequestID = req.GetRequestId()
		rec.BytesReceived = req.GetRequestBodyBytes()
	}
	if resp := entry.GetResponse(); resp != nil {
		rec.ResponseCode = resp.GetResponseCode().GetValue()
		rec.BytesSent = resp.GetResponseBodyBytes()
	}
	return rec, true
}

// NodeAttribution pulls the per-deployment attribution off the stream's
// Identifier node block (enrichEgressSinkNode on the Envoy side sets
// node.id = "<ns>.<deployment-name>", node.cluster = "agentrunner-egress",
// and node.metadata = {namespace, deployment}).
func NodeAttribution(node *corev3.Node) (id, cluster string, metadata map[string]any) {
	if node == nil {
		return "", "", nil
	}
	return node.GetId(), node.GetCluster(), structToMap(node.GetMetadata())
}

// responseFlagNames serializes the Envoy ResponseFlags bitset to the proto
// field names (lower_snake_case) of every flag set on the entry (e.g.
// ["upstream_request_timeout"]) via protobuf reflection, so newly added flags
// need no receiver change. The one message-typed flag, unauthorized_details
// (set by ext_authz on denial, notably reason EXTERNAL_SERVICE on the
// dynamic-mode egress denial path), is surfaced explicitly since reflection
// over bool fields alone would silently drop it.
func responseFlagNames(flags *accesslogv3.ResponseFlags) []string {
	if flags == nil {
		return nil
	}
	var names []string
	flags.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() == protoreflect.BoolKind && v.Bool() {
			names = append(names, string(fd.Name()))
		}
		return true
	})
	if details := flags.GetUnauthorizedDetails(); details != nil {
		if details.GetReason() == accesslogv3.ResponseFlags_Unauthorized_EXTERNAL_SERVICE {
			names = append(names, "unauthorized_external_service")
		} else {
			names = append(names, "unauthorized_details")
		}
	}
	return names
}

func addressHostPort(addr *corev3.Address) string {
	if addr == nil {
		return ""
	}
	sa := addr.GetSocketAddress()
	if sa == nil {
		return ""
	}
	if sa.GetPortValue() > 0 {
		return sa.GetAddress() + ":" + strconv.FormatUint(uint64(sa.GetPortValue()), 10)
	}
	return sa.GetAddress()
}

// structToMap deep-converts a structpb value tree to plain Go values for
// JSON serialization.
func structToMap(s *structpb.Struct) map[string]any {
	if s == nil {
		return nil
	}
	out := make(map[string]any, len(s.GetFields()))
	for k, v := range s.GetFields() {
		out[k] = structValueToAny(v)
	}
	return out
}

func structValueToAny(v *structpb.Value) any {
	if v == nil {
		return nil
	}
	switch kind := v.GetKind().(type) {
	case *structpb.Value_NullValue:
		return nil
	case *structpb.Value_NumberValue:
		return kind.NumberValue
	case *structpb.Value_StringValue:
		return kind.StringValue
	case *structpb.Value_BoolValue:
		return kind.BoolValue
	case *structpb.Value_StructValue:
		return structToMap(kind.StructValue)
	case *structpb.Value_ListValue:
		values := kind.ListValue.GetValues()
		out := make([]any, 0, len(values))
		for _, item := range values {
			out = append(out, structValueToAny(item))
		}
		return out
	}
	return nil
}

// compile-time guard that the proto reflection imports stay used.
var _ proto.Message = (*accesslogv3.HTTPAccessLogEntry)(nil)
