package v1alpha1

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// projectedToken tests (issue #381): the mutually exclusive
// authSecretRef/projectedToken pair, the audience/expirationSeconds
// validation matrix, inline MCP server coverage, and CRD schema parity
// between config/crd/** and charts/**/crds/** (the automerge policy blocks
// the chart copies for the bot, so both must ship byte-identically).

func TestProjectedTokenMCPServerValidate(t *testing.T) {
	valid := &AgenticRunnerMCPServer{
		Metadata: ObjectMeta{Name: "docs"},
		Spec: AgenticRunnerMCPServerSpec{
			URL:            "https://mcp.example.com/mcp",
			ProjectedToken: &ProjectedTokenSpec{Audience: "https://mcp.example.com"},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid projectedToken MCP server, got %v", err)
	}

	cases := []struct {
		name    string
		spec    AgenticRunnerMCPServerSpec
		wantErr string
	}{
		{
			name: "mutually exclusive with authSecretRef",
			spec: AgenticRunnerMCPServerSpec{
				URL:            "https://mcp.example.com/mcp",
				AuthSecretRef:  &SecretRef{Name: "tok"},
				ProjectedToken: &ProjectedTokenSpec{Audience: "aud"},
			},
			wantErr: "mutually exclusive",
		},
		{
			name:    "projectedToken on stdio server",
			spec:    AgenticRunnerMCPServerSpec{Command: "/usr/local/bin/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "aud"}},
			wantErr: "projectedToken is only valid when url is set",
		},
		{
			name:    "empty audience",
			spec:    AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "  "}},
			wantErr: "audience is required",
		},
		{
			name:    "audience with whitespace",
			spec:    AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "aud ience"}},
			wantErr: "must not contain whitespace",
		},
		{
			name:    "expirationSeconds below floor",
			spec:    AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "aud", ExpirationSeconds: 599}},
			wantErr: "must be 0 (default 3600) or between 600 and 86400",
		},
		{
			name:    "expirationSeconds above ceiling",
			spec:    AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "aud", ExpirationSeconds: 86401}},
			wantErr: "must be 0 (default 3600) or between 600 and 86400",
		},
		{
			name:    "expirationSeconds 600 lower bound valid",
			spec:    AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "aud", ExpirationSeconds: 600}},
			wantErr: "",
		},
		{
			name:    "expirationSeconds 86400 upper bound valid",
			spec:    AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", ProjectedToken: &ProjectedTokenSpec{Audience: "aud", ExpirationSeconds: 86400}},
			wantErr: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := &AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "docs"}, Spec: tc.spec}
			err := srv.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid spec, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestProjectedTokenDeploymentValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*AgenticRunnerDeployment)
		wantErr string
	}{
		{
			name: "gateway mutually exclusive with authSecretRef",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Gateway.AuthSecretRef = &SecretRef{Name: "gw-tok"}
				d.Spec.Agent.Gateway.ProjectedToken = &ProjectedTokenSpec{Audience: "aud"}
			},
			wantErr: "spec.agent.gateway: authSecretRef and projectedToken are mutually exclusive",
		},
		{
			name: "gateway empty audience",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Gateway.ProjectedToken = &ProjectedTokenSpec{}
			},
			wantErr: "spec.agent.gateway.projectedToken.audience is required",
		},
		{
			name: "gateway expirationSeconds out of range",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Gateway.ProjectedToken = &ProjectedTokenSpec{Audience: "aud", ExpirationSeconds: 300}
			},
			wantErr: "spec.agent.gateway.projectedToken.expirationSeconds 300",
		},
		{
			name: "sessionSink mutually exclusive with authSecretRef",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.SessionSink = &SessionSinkSpec{
					Endpoint:       "https://sink.example.com/ingest",
					AuthSecretRef:  &SecretRef{Name: "sink-tok"},
					ProjectedToken: &ProjectedTokenSpec{Audience: "aud"},
				}
			},
			wantErr: "spec.agent.sessionSink: authSecretRef and projectedToken are mutually exclusive",
		},
		{
			name: "sessionSink audience with whitespace",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.SessionSink = &SessionSinkSpec{
					Endpoint:       "https://sink.example.com/ingest",
					ProjectedToken: &ProjectedTokenSpec{Audience: "aud\nience"},
				}
			},
			wantErr: "must not contain whitespace",
		},
		{
			name: "inline mcpServers projectedToken coverage",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServers = []InlineMCPServerSpec{
					{
						Name: "docs",
						AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{
							URL:            "https://mcp.example.com/mcp",
							AuthSecretRef:  &SecretRef{Name: "tok"},
							ProjectedToken: &ProjectedTokenSpec{Audience: "aud"},
						},
					},
				}
			},
			wantErr: "spec.agent.mcpServers[0]: authSecretRef and projectedToken are mutually exclusive",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := validDeployment()
			tc.mutate(obj)
			err := obj.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// A valid projectedToken gateway + sessionSink deployment passes.
	ok := validDeployment()
	ok.Spec.Agent.Gateway.ProjectedToken = &ProjectedTokenSpec{Audience: "https://agent-gateway.internal"}
	ok.Spec.Agent.SessionSink = &SessionSinkSpec{
		Endpoint:       "https://sink.example.com/ingest",
		ProjectedToken: &ProjectedTokenSpec{Audience: "sink", ExpirationSeconds: 7200},
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("expected valid projectedToken deployment, got %v", err)
	}
}

// TestProjectedTokenCRDSchemaParity pins the projectedToken schema in both
// CRD copies (config/crd/** and charts/**/crds/**, which .github/automerge-
// policy.json blocks for the bot so both must ship byte-identically in the
// same change): the schema exists under the MCP-server spec, the inline
// mcpServers items, agent.gateway, and agent.sessionSink; audience and
// expirationSeconds carry the right types; and the config/chart copies of
// each CRD are byte-identical.
func TestProjectedTokenCRDSchemaParity(t *testing.T) {
	crdPaths := []string{
		"../../config/crd/agenticrunnermcpservers.yaml",
		"../../charts/agentrunner-controller/crds/agenticrunnermcpservers.yaml",
		"../../config/crd/agenticrunnerdeployments.yaml",
		"../../charts/agentrunner-controller/crds/agenticrunnerdeployments.yaml",
	}
	files := map[string][]byte{}
	for _, path := range crdPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		files[path] = data
	}
	// Byte-identical pairs (the bot cannot edit the chart copies, so any
	// drift between the two directories is a release blocker).
	for _, pair := range [][2]string{
		{crdPaths[0], crdPaths[1]},
		{crdPaths[2], crdPaths[3]},
	} {
		if !bytes.Equal(files[pair[0]], files[pair[1]]) {
			t.Errorf("%s and %s must be byte-identical (automerge policy blocks chart edits)", pair[0], pair[1])
		}
	}

	checkSchema := func(t *testing.T, crd map[string]any, trail ...string) {
		t.Helper()
		schema, ok := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)["schema"]
		if !ok {
			t.Fatal("crd missing schema")
		}
		pt := dig(schema, append([]string{"openAPIV3Schema", "properties"}, trail...)...)
		if pt == nil {
			t.Fatalf("CRD missing projectedToken schema at %v", trail)
		}
		ptMap, ok := pt.(map[string]any)
		if !ok {
			t.Fatalf("projectedToken at %v is not a schema object", trail)
		}
		if got := ptMap["type"]; got != "object" {
			t.Errorf("projectedToken at %v: type = %v, want object", trail, got)
		}
		req, _ := ptMap["required"].([]any)
		if len(req) != 1 || req[0] != "audience" {
			t.Errorf("projectedToken at %v: required = %v, want [audience]", trail, req)
		}
		props, _ := ptMap["properties"].(map[string]any)
		aud, ok := props["audience"].(map[string]any)
		if !ok || aud["type"] != "string" {
			t.Errorf("projectedToken at %v: audience schema = %#v, want type: string", trail, props["audience"])
		}
		// minLength + maxLength + OpenAPI pattern close the admission-vs-Go
		// gap for audience without consuming CEL cost budget (a CEL regex
		// inside an unbounded array trips the API server's 100x CEL cost
		// estimator rejection).
		if aud["minLength"] != float64(1) {
			t.Errorf("projectedToken at %v: audience minLength = %v, want 1", trail, aud["minLength"])
		}
		if aud["maxLength"] != float64(256) {
			t.Errorf("projectedToken at %v: audience maxLength = %v, want 256", trail, aud["maxLength"])
		}
		if aud["pattern"] != `^[^ \t\n\r]+$` {
			t.Errorf("projectedToken at %v: audience pattern = %q, want %q", trail, aud["pattern"], `^[^ \t\n\r]+$`)
		}
		exp, ok := props["expirationSeconds"].(map[string]any)
		if !ok || exp["type"] != "integer" {
			t.Errorf("projectedToken at %v: expirationSeconds schema = %#v, want type: integer", trail, props["expirationSeconds"])
		}
		if exp["minimum"] != float64(0) || exp["maximum"] != float64(86400) {
			t.Errorf("projectedToken at %v: expirationSeconds bounds = %v..%v, want 0..86400", trail, exp["minimum"], exp["maximum"])
		}
		// CEL rule closing the expirationSeconds [1, 599] gap between the
		// structural schema bounds and validateProjectedTokenAuth.
		vals, _ := ptMap["x-kubernetes-validations"].([]any)
		if len(vals) != 1 {
			t.Fatalf("projectedToken at %v: x-kubernetes-validations = %#v, want exactly one rule (audience uses OpenAPI pattern, not CEL)", trail, ptMap["x-kubernetes-validations"])
		}
		expRule, ok := vals[0].(map[string]any)
		if !ok {
			t.Fatalf("projectedToken at %v: validation rule is not a map: %#v", trail, vals[0])
		}
		wantRule := "!has(self.expirationSeconds) || self.expirationSeconds == 0 || self.expirationSeconds >= 600"
		if expRule["rule"] != wantRule {
			t.Errorf("projectedToken at %v: expirationSeconds rule = %q, want %q", trail, expRule["rule"], wantRule)
		} else if msg, _ := expRule["message"].(string); !strings.Contains(msg, "600 and 86400") {
			t.Errorf("projectedToken at %v: rule message = %v, want it to mention the 600 and 86400 bounds", trail, expRule["message"])
		}
	}

	// The mutual-exclusion rule on the parent object closes the
	// admission-vs-Go-validation parity gap for the authSecretRef /
	// projectedToken pair: validateProjectedTokenAuth rejects an object
	// carrying both, and render would resolve authSecretRef as the
	// winner, so admitting such an object would produce a perpetual
	// reconcile error instead of an admission failure.
	checkMutualExclusion := func(t *testing.T, parent any, trail string) {
		t.Helper()
		parentMap, ok := parent.(map[string]any)
		if !ok {
			t.Fatalf("missing parent schema object at %s", trail)
		}
		vals, _ := parentMap["x-kubernetes-validations"].([]any)
		want := "!(has(self.authSecretRef) && has(self.projectedToken))"
		for _, v := range vals {
			rule, _ := v.(map[string]any)
			if rule["rule"] == want {
				if msg, _ := rule["message"].(string); !strings.Contains(msg, "mutually exclusive") {
					t.Errorf("%s: mutual-exclusion rule message = %v, want it to mention mutual exclusion", trail, rule["message"])
				}
				return
			}
		}
		t.Errorf("%s: missing mutual-exclusion rule %q (got %v)", trail, want, parentMap["x-kubernetes-validations"])
	}

	for _, path := range crdPaths {
		t.Run(path, func(t *testing.T) {
			var crd map[string]any
			if err := yaml.Unmarshal(files[path], &crd); err != nil {
				t.Fatalf("unmarshal %s: %v", path, err)
			}
			if !strings.Contains(path, "deployments") {
				checkSchema(t, crd, "spec", "properties", "projectedToken")
				ver := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
				checkMutualExclusion(t, dig(ver["schema"], "openAPIV3Schema", "properties", "spec"), "MCPServer spec")
			}
			if strings.Contains(path, "deployments") {
				checkSchema(t, crd, "spec", "properties", "agent", "properties", "gateway", "properties", "projectedToken")
				checkSchema(t, crd, "spec", "properties", "agent", "properties", "sessionSink", "properties", "projectedToken")
				checkSchema(t, crd, "spec", "properties", "agent", "properties", "mcpServers", "items", "properties", "projectedToken")
				ver := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
				agent := dig(ver["schema"], "openAPIV3Schema", "properties", "spec", "properties", "agent", "properties")
				checkMutualExclusion(t, dig(agent, "gateway"), "agent.gateway")
				checkMutualExclusion(t, dig(agent, "sessionSink"), "agent.sessionSink")
				checkMutualExclusion(t, dig(agent, "mcpServers", "items"), "agent.mcpServers items")
				// Bound mcpServers array so CEL rules inside items stay well within
				// the Kubernetes API server's CEL cost budget.
				if maxItems := dig(agent, "mcpServers", "maxItems"); maxItems != float64(64) {
					t.Errorf("agent.mcpServers maxItems = %v, want 64", maxItems)
				}
			}
		})
	}
}

// TestProjectedTokenAudienceRuleSemantics pins the OpenAPI pattern on
// projectedToken.audience in the CRDs, asserting that clean audiences match
// while whitespace-bearing or empty audiences are rejected.
func TestProjectedTokenAudienceRuleSemantics(t *testing.T) {
	data, err := os.ReadFile("../../config/crd/agenticrunnerdeployments.yaml")
	if err != nil {
		t.Fatalf("read CRD: %v", err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatalf("unmarshal CRD: %v", err)
	}
	ver := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
	aud, ok := dig(ver["schema"], "openAPIV3Schema", "properties", "spec", "properties", "agent", "properties", "gateway", "properties", "projectedToken", "properties", "audience").(map[string]any)
	if !ok {
		t.Fatal("CRD missing projectedToken.audience schema under agent.gateway")
	}
	pattern, _ := aud["pattern"].(string)
	want := `^[^ \t\n\r]+$`
	if pattern != want {
		t.Fatalf("audience pattern = %q, want %q", pattern, want)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("compile audience regex: %v", err)
	}
	cases := []struct {
		audience     string
		wantAdmitted bool
	}{
		{"kubernetes", true},
		{"https://mcp.example.com", true},
		{"has space", false},
		{"tab\there", false},
		{"new\nline", false},
		{"carriage\rreturn", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := re.MatchString(tc.audience); got != tc.wantAdmitted {
			t.Errorf("audience %q: rule admitted = %v, want %v", tc.audience, got, tc.wantAdmitted)
		}
	}
}
