package v1alpha1

import (
	"strings"
	"testing"
)

func validToolchain() *AgenticRunnerToolchain {
	return &AgenticRunnerToolchain{
		TypeMeta: TypeMeta{APIVersion: Group + "/" + Version, Kind: "AgenticRunnerToolchain"},
		Metadata: ObjectMeta{Name: "go-1.23"},
		Spec: AgenticRunnerToolchainSpec{
			Image:           "ghcr.io/org/agentrunner-go:1.23",
			EgressAllowlist: []string{"proxy.golang.org", "sum.golang.org"},
			AgentsMD:        "Run `go test -race ./...`",
		},
	}
}

func validDeployment() *AgenticRunnerDeployment {
	return &AgenticRunnerDeployment{
		TypeMeta: TypeMeta{APIVersion: Group + "/" + Version, Kind: "AgenticRunnerDeployment"},
		Metadata: ObjectMeta{Name: "go-reviewer", Namespace: "actions-runners"},
		Spec: AgenticRunnerDeploymentSpec{
			Runner: RunnerSpec{
				GitHubConfigURL:    "https://github.com/my-org/my-repo",
				RunnerScaleSetName: "agentic-go-review",
				MinRunners:         0,
				MaxRunners:         5,
			},
			ToolchainRef: LocalRef{Name: "go-1.23"},
			Agent: AgentSpec{
				Harness: "pi",
				Model:   "claude-sonnet-4-5",
				Gateway: GatewaySpec{Endpoint: "https://agent-gateway.internal/v1"},
				Limits: LimitsSpec{
					MaxTurns:    25,
					MaxDuration: "10m",
					MaxCostUSD:  2.0,
				},
			},
		},
	}
}

func TestToolchainValidate(t *testing.T) {
	if err := validToolchain().Validate(); err != nil {
		t.Fatalf("expected valid toolchain, got %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*AgenticRunnerToolchain)
		wantErr string
	}{
		{
			name:    "missing name",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Metadata.Name = "" },
			wantErr: "metadata.name",
		},
		{
			name:    "missing image",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.Image = "  " },
			wantErr: "spec.image",
		},
		{
			name:    "bad egress entry with path",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.EgressAllowlist = []string{"proxy.golang.org/foo"} },
			wantErr: "egressAllowlist",
		},
		{
			name:    "leading-dot egress entry",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.EgressAllowlist = []string{".example.com"} },
			wantErr: "leading-dot",
		},
		{
			name:    "bare wildcard egress entry",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.EgressAllowlist = []string{"*"} },
			wantErr: "bare wildcard",
		},
		{
			name:    "port-qualified egress entry",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.EgressAllowlist = []string{"example.com:8443"} },
			wantErr: "ports and schemes are not allowed",
		},
		{
			name:    "tld-only wildcard egress entry",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.EgressAllowlist = []string{"*.com"} },
			wantErr: "multi-label DNS domain",
		},
		{
			name:    "mid-label wildcard egress entry",
			mutate:  func(tc *AgenticRunnerToolchain) { tc.Spec.EgressAllowlist = []string{"foo.*.example.com"} },
			wantErr: "valid DNS hostname",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := validToolchain()
			tc.mutate(obj)
			err := obj.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestDeploymentValidate(t *testing.T) {
	if err := validDeployment().Validate(); err != nil {
		t.Fatalf("expected valid deployment, got %v", err)
	}

	for _, mode := range []string{AgentModeReadOnly, AgentModeSuggest, AgentModeWriteBranch} {
		obj := validDeployment()
		obj.Spec.Agent.Mode = mode
		obj.Spec.Agent.EgressAllowlist = []string{"staging.internal.example"}
		obj.Spec.Runner.ServiceAccountName = "deploy-verifier.ro"
		if err := obj.Validate(); err != nil {
			t.Fatalf("expected valid deployment with mode %q, got %v", mode, err)
		}
	}

	zeroRetries := 0
	withZeroRetries := validDeployment()
	withZeroRetries.Spec.Agent.Limits.MaxTransportRetries = &zeroRetries
	if err := withZeroRetries.Validate(); err != nil {
		t.Fatalf("expected maxTransportRetries=0 to be valid, got %v", err)
	}

	customProtected := []string{"main", "release"}
	withCustomProtected := validDeployment()
	withCustomProtected.Spec.Agent.ProtectedBranches = &customProtected
	if err := withCustomProtected.Validate(); err != nil {
		t.Fatalf("expected custom protectedBranches to be valid, got %v", err)
	}

	for _, mode := range []string{"", EgressModeStatic, EgressModeDynamic} {
		withEgress := validDeployment()
		withEgress.Spec.Agent.Egress = &EgressSpec{Mode: mode}
		if err := withEgress.Validate(); err != nil {
			t.Fatalf("expected egress mode %q to be valid, got %v", mode, err)
		}
		want := mode
		if want == "" {
			want = EgressModeStatic
		}
		if got := withEgress.Spec.Agent.EgressMode(); got != want {
			t.Fatalf("expected egress mode %q to resolve to %q, got %q", mode, want, got)
		}
	}

	// Unset egress spec defaults to static; the deprecated backend: envoy
	// alias resolves to dynamic.
	if got := validDeployment().Spec.Agent.EgressMode(); got != EgressModeStatic {
		t.Fatalf("expected unset egress to resolve to %q, got %q", EgressModeStatic, got)
	}
	withBackendAlias := validDeployment()
	withBackendAlias.Spec.Agent.Egress = &EgressSpec{Backend: EgressBackendEnvoy}
	if err := withBackendAlias.Validate(); err != nil {
		t.Fatalf("expected deprecated backend: envoy to be valid, got %v", err)
	}
	if got := withBackendAlias.Spec.Agent.EgressMode(); got != EgressModeDynamic {
		t.Fatalf("expected backend: envoy to resolve to %q, got %q", EgressModeDynamic, got)
	}

	// Explicit mode wins over the deprecated backend alias when they agree.
	withBoth := validDeployment()
	withBoth.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeDynamic, Backend: EgressBackendEnvoy}
	if err := withBoth.Validate(); err != nil {
		t.Fatalf("expected mode: dynamic + backend: envoy to be valid, got %v", err)
	}
	if got := withBoth.Spec.Agent.EgressMode(); got != EgressModeDynamic {
		t.Fatalf("expected explicit mode to win, got %q", got)
	}

	// extProcUnixSocket selects the ext_proc transport and is only valid in
	// dynamic mode (static renders have no decision-point): unset (UDS
	// default) renders valid, and either explicit value under a static shape
	// is rejected (the transport cannot be selected there).
	udsTrue, udsFalse := true, false
	withUDS := validDeployment()
	withUDS.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeDynamic, ExtProcUnixSocket: &udsTrue}
	if err := withUDS.Validate(); err != nil {
		t.Fatalf("expected dynamic + extProcUnixSocket: true to be valid, got %v", err)
	}
	withUDSAlias := validDeployment()
	withUDSAlias.Spec.Agent.Egress = &EgressSpec{Backend: EgressBackendEnvoy, ExtProcUnixSocket: &udsTrue}
	if err := withUDSAlias.Validate(); err != nil {
		t.Fatalf("expected backend: envoy + extProcUnixSocket: true to be valid, got %v", err)
	}
	withTCP := validDeployment()
	withTCP.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeDynamic, ExtProcUnixSocket: &udsFalse}
	if err := withTCP.Validate(); err != nil {
		t.Fatalf("expected dynamic + extProcUnixSocket: false to be valid, got %v", err)
	}
	withUDSDefault := validDeployment()
	withUDSDefault.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeDynamic}
	if err := withUDSDefault.Validate(); err != nil {
		t.Fatalf("expected dynamic + unset extProcUnixSocket (UDS default) to be valid, got %v", err)
	}
	withStaticFalse := validDeployment()
	withStaticFalse.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeStatic, ExtProcUnixSocket: &udsFalse}
	err := withStaticFalse.Validate()
	if err == nil || !strings.Contains(err.Error(), "extProcUnixSocket") || !strings.Contains(err.Error(), EgressModeDynamic) {
		t.Fatalf("expected static + extProcUnixSocket: false (TCP opt-out) to be rejected naming field and required mode, got %v", err)
	}
	withUDSStatic := validDeployment()
	withUDSStatic.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeStatic, ExtProcUnixSocket: &udsTrue}
	if err := withUDSStatic.Validate(); err == nil || !strings.Contains(err.Error(), "extProcUnixSocket") {
		t.Fatalf("expected static + extProcUnixSocket: true to be rejected, got %v", err)
	}
	withUDSUnsetMode := validDeployment()
	withUDSUnsetMode.Spec.Agent.Egress = &EgressSpec{ExtProcUnixSocket: &udsTrue}
	if err := withUDSUnsetMode.Validate(); err == nil || !strings.Contains(err.Error(), "extProcUnixSocket") {
		t.Fatalf("expected unset mode (static) + extProcUnixSocket: true to be rejected, got %v", err)
	}
	// Helper polarity: only an explicit false opts into the legacy TCP
	// transport; nil (UDS default) and true both select UDS.
	if !withTCP.Spec.Agent.Egress.ExtProcTCPEnabled() {
		t.Fatal("expected ExtProcTCPEnabled() true for explicit false")
	}
	if withUDS.Spec.Agent.Egress.ExtProcTCPEnabled() || withUDSDefault.Spec.Agent.Egress.ExtProcTCPEnabled() {
		t.Fatal("expected explicit true / unset extProcUnixSocket to select UDS, not TCP")
	}
	if (EgressSpec{}).ExtProcTCPEnabled() || (EgressSpec{ExtProcUnixSocket: &udsTrue}).ExtProcTCPEnabled() {
		t.Fatal("expected unset/true egress.extProcUnixSocket to not enable TCP")
	}

	emptyProtected := []string{}
	withEmptyProtected := validDeployment()
	withEmptyProtected.Spec.Agent.ProtectedBranches = &emptyProtected
	if err := withEmptyProtected.Validate(); err != nil {
		t.Fatalf("expected empty protectedBranches slice to be valid, got %v", err)
	}

	withAllowedModels := validDeployment()
	withAllowedModels.Spec.Agent.AllowedModels = []string{"claude-haiku-4-5", "flint"}
	if err := withAllowedModels.Validate(); err != nil {
		t.Fatalf("expected valid allowedModels to pass validation, got %v", err)
	}

	withSessionSink := validDeployment()
	withSessionSink.Spec.Agent.SessionSink = &SessionSinkSpec{
		Endpoint:      "http://session-hub.session-system.svc.cluster.local:8080/v1/sessions",
		AuthSecretRef: &SecretRef{Name: "session-sink-token"},
	}
	if err := withSessionSink.Validate(); err != nil {
		t.Fatalf("expected valid sessionSink to pass validation, got %v", err)
	}

	withAttachDirtyPatch := validDeployment()
	withAttachDirtyPatch.Spec.Agent.SessionSink = &SessionSinkSpec{
		Endpoint:             "http://session-hub.session-system.svc.cluster.local:8080/v1/sessions",
		AttachDirtyPatch:     true,
		MaxPatchBytes:        1024,
		FlushIntervalSeconds: 60,
	}
	if err := withAttachDirtyPatch.Validate(); err != nil {
		t.Fatalf("expected sessionSink with attachDirtyPatch and positive maxPatchBytes to pass validation, got %v", err)
	}

	withZeroFlushInterval := validDeployment()
	withZeroFlushInterval.Spec.Agent.SessionSink = &SessionSinkSpec{
		Endpoint:             "http://session-hub.session-system.svc.cluster.local:8080/v1/sessions",
		FlushIntervalSeconds: 0,
	}
	if err := withZeroFlushInterval.Validate(); err != nil {
		t.Fatalf("expected sessionSink with zero flushIntervalSeconds (default) to pass validation, got %v", err)
	}

	withRunAuth := validDeployment()
	withRunAuth.Spec.Agent.RunAuthSecretRef = &SecretRef{Name: "run-token"}
	if err := withRunAuth.Validate(); err != nil {
		t.Fatalf("expected valid runAuthSecretRef to pass validation, got %v", err)
	}

	negRetries := -1
	badProtected := []string{"main", "bad branch"}
	cases := []struct {
		name    string
		mutate  func(*AgenticRunnerDeployment)
		wantErr string
	}{
		{
			name:    "missing name",
			mutate:  func(d *AgenticRunnerDeployment) { d.Metadata.Name = "" },
			wantErr: "metadata.name",
		},
		{
			name:    "invalid githubConfigUrl",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Runner.GitHubConfigURL = "ftp://github.com/org" },
			wantErr: "githubConfigUrl",
		},
		{
			name:    "missing runnerScaleSetName",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Runner.RunnerScaleSetName = "" },
			wantErr: "runnerScaleSetName",
		},
		{
			name: "maxRunners less than minRunners",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Runner.MinRunners = 4
				d.Spec.Runner.MaxRunners = 2
			},
			wantErr: "maxRunners",
		},
		{
			name:    "missing toolchainRef",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.ToolchainRef.Name = "" },
			wantErr: "toolchainRef",
		},
		{
			name:    "unsupported harness",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Harness = "other" },
			wantErr: "harness",
		},
		{
			name:    "missing model",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Model = "" },
			wantErr: "model",
		},
		{
			name:    "bad gateway endpoint",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Gateway.Endpoint = "not-a-url" },
			wantErr: "gateway.endpoint",
		},
		{
			name:    "negative maxTurns",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Limits.MaxTurns = -1 },
			wantErr: "maxTurns",
		},
		{
			name:    "negative maxCostUsd",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Limits.MaxCostUSD = -0.5 },
			wantErr: "maxCostUsd",
		},
		{
			name:    "bad maxDuration",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Limits.MaxDuration = "forever" },
			wantErr: "maxDuration",
		},
		{
			name:    "negative contextWindow",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Limits.ContextWindow = -1 },
			wantErr: "contextWindow",
		},
		{
			name:    "negative maxTokens",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Limits.MaxTokens = -1 },
			wantErr: "maxTokens",
		},
		{
			name: "maxTokens exceeds contextWindow",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Limits.ContextWindow = 8192
				d.Spec.Agent.Limits.MaxTokens = 16384
			},
			wantErr: "maxTokens must be <=",
		},
		{
			name:    "unsupported agent mode",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Mode = "autonomous" },
			wantErr: "spec.agent.mode",
		},
		{
			name: "runAuthSecretRef missing name",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.RunAuthSecretRef = &SecretRef{}
			},
			wantErr: "spec.agent.runAuthSecretRef.name is required",
		},
		{
			name: "invalid agent egressAllowlist",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.EgressAllowlist = []string{"https://staging.example.com/health"}
			},
			wantErr: "spec.agent.egressAllowlist",
		},
		{
			name: "invalid agent egress mode",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Egress = &EgressSpec{Mode: "haproxy"}
			},
			wantErr: "spec.agent.egress.mode",
		},
		{
			name: "squid backend rejected",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Egress = &EgressSpec{Backend: EgressBackendSquid}
			},
			wantErr: "Squid was removed",
		},
		{
			name: "conflicting mode and backend",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Egress = &EgressSpec{Mode: EgressModeStatic, Backend: EgressBackendEnvoy}
			},
			wantErr: "conflicting spec.agent.egress settings",
		},
		{
			name: "unknown backend rejected",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.Egress = &EgressSpec{Backend: "haproxy"}
			},
			wantErr: "spec.agent.egress.backend",
		},
		{
			name: "leading-dot agent egressAllowlist entry",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.EgressAllowlist = []string{".example.com"}
			},
			wantErr: "leading-dot",
		},
		{
			name: "leading-dot inline MCP server allowlist entry",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServers = []InlineMCPServerSpec{
					{Name: "docs", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", EgressAllowlist: []string{".docs.example.com"}}},
				}
			},
			wantErr: "leading-dot",
		},
		{
			name:    "invalid serviceAccountName with slash",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Runner.ServiceAccountName = "ns/sa" },
			wantErr: "serviceAccountName",
		},
		{
			name:    "invalid serviceAccountName uppercase and underscore",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Runner.ServiceAccountName = "Deploy_Verifier" },
			wantErr: "serviceAccountName",
		},
		{
			name:    "invalid serviceAccountName leading hyphen",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Runner.ServiceAccountName = "-bad" },
			wantErr: "serviceAccountName",
		},
		{
			name:    "negative maxTransportRetries",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.Limits.MaxTransportRetries = &negRetries },
			wantErr: "maxTransportRetries",
		},
		{
			name:    "invalid protectedBranches entry with whitespace",
			mutate:  func(d *AgenticRunnerDeployment) { d.Spec.Agent.ProtectedBranches = &badProtected },
			wantErr: "protectedBranches",
		},
		{
			name: "blank protectedBranches entry",
			mutate: func(d *AgenticRunnerDeployment) {
				blank := []string{"   "}
				d.Spec.Agent.ProtectedBranches = &blank
			},
			wantErr: "protectedBranches",
		},
		{
			name: "invalid sessionSink endpoint",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.SessionSink = &SessionSinkSpec{Endpoint: "not-a-url"}
			},
			wantErr: "sessionSink.endpoint",
		},
		{
			name: "negative sessionSink maxPatchBytes",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.SessionSink = &SessionSinkSpec{Endpoint: "http://session-hub.session-system.svc.cluster.local:8080/v1/sessions", MaxPatchBytes: -1}
			},
			wantErr: "maxPatchBytes",
		},
		{
			name: "sessionSink flushIntervalSeconds below range",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.SessionSink = &SessionSinkSpec{Endpoint: "http://session-hub.session-system.svc.cluster.local:8080/v1/sessions", FlushIntervalSeconds: -1}
			},
			wantErr: "flushIntervalSeconds",
		},
		{
			name: "sessionSink flushIntervalSeconds above range",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.SessionSink = &SessionSinkSpec{Endpoint: "http://session-hub.session-system.svc.cluster.local:8080/v1/sessions", FlushIntervalSeconds: 61}
			},
			wantErr: "flushIntervalSeconds",
		},
		{
			name: "duplicate inline mcpServers name",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServers = []InlineMCPServerSpec{
					{Name: "docs", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/1"}},
					{Name: "docs", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/2"}},
				}
			},
			wantErr: "duplicate spec.agent.mcpServers name",
		},
		{
			name: "invalid mcpServerRefs name",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServerRefs = []LocalRef{{Name: "Invalid_Upper"}}
			},
			wantErr: "mcpServerRefs",
		},
		{
			name: "duplicate mcpServerRefs name",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServerRefs = []LocalRef{{Name: "docs"}, {Name: "docs"}}
			},
			wantErr: "duplicate spec.agent.mcpServerRefs name",
		},
		{
			name: "normalized collision in mcpServerRefs",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServerRefs = []LocalRef{{Name: "foo-bar"}, {Name: "foo_bar"}}
			},
			wantErr: "token-env normalization",
		},
		{
			name: "normalized collision in inline mcpServers",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServers = []InlineMCPServerSpec{
					{Name: "foo-bar", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/1"}},
					{Name: "foo_bar", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/2"}},
				}
			},
			wantErr: "token-env normalization",
		},
		{
			name: "blank allowedModels entry",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.AllowedModels = []string{"flint", "   "}
			},
			wantErr: "allowedModels",
		},
		{
			name: "allowedModels entry with whitespace",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.AllowedModels = []string{"bad model"}
			},
			wantErr: "allowedModels",
		},
		{
			name: "allowedModels entry leading hyphen",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.AllowedModels = []string{"-flint"}
			},
			wantErr: "allowedModels",
		},
		{
			name: "normalized collision across mcpServerRefs and inline mcpServers",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.MCPServerRefs = []LocalRef{{Name: "foo-bar"}}
				d.Spec.Agent.MCPServers = []InlineMCPServerSpec{
					{Name: "foo_bar", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/2"}},
				}
			},
			wantErr: "token-env normalization",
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

	overrideDep := validDeployment()
	overrideDep.Spec.Agent.MCPServerRefs = []LocalRef{{Name: "foo-bar"}}
	overrideDep.Spec.Agent.MCPServers = []InlineMCPServerSpec{
		{Name: "foo-bar", AgenticRunnerMCPServerSpec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/override"}},
	}
	if err := overrideDep.Validate(); err != nil {
		t.Fatalf("expected exact-name inline MCP override to pass validation, got %v", err)
	}
}

func TestMCPServerValidate(t *testing.T) {
	httpSrv := &AgenticRunnerMCPServer{
		Metadata: ObjectMeta{Name: "internal-docs", Namespace: "actions-runners"},
		Spec: AgenticRunnerMCPServerSpec{
			URL:           "http://docs-mcp.platform.svc.cluster.local:8080/mcp",
			AuthSecretRef: &SecretRef{Name: "docs-mcp-token"},
			AgentsMD:      "Use internal-docs.",
		},
	}
	if err := httpSrv.Validate(); err != nil {
		t.Fatalf("expected valid remote HTTP MCP server, got %v", err)
	}

	stdioSrv := &AgenticRunnerMCPServer{
		Metadata: ObjectMeta{Name: "local-tool", Namespace: "actions-runners"},
		Spec: AgenticRunnerMCPServerSpec{
			Command: "/usr/local/bin/my-mcp",
			Args:    []string{"--stdio"},
		},
	}
	if err := stdioSrv.Validate(); err != nil {
		t.Fatalf("expected valid stdio MCP server, got %v", err)
	}

	cases := []struct {
		name    string
		srv     AgenticRunnerMCPServer
		wantErr string
	}{
		{
			name:    "invalid name",
			srv:     AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "-bad"}, Spec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com"}},
			wantErr: "metadata.name",
		},
		{
			name:    "both url and command set",
			srv:     AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "docs"}, Spec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com", Command: "mcp"}},
			wantErr: "exactly one of url or command",
		},
		{
			name:    "neither url nor command set",
			srv:     AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "docs"}},
			wantErr: "exactly one of url or command",
		},
		{
			name:    "command contains spaces",
			srv:     AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "docs"}, Spec: AgenticRunnerMCPServerSpec{Command: "npx -y foo"}},
			wantErr: "without whitespace",
		},
		{
			name:    "authSecretRef on stdio server",
			srv:     AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "docs"}, Spec: AgenticRunnerMCPServerSpec{Command: "/usr/local/bin/mcp", AuthSecretRef: &SecretRef{Name: "tok"}}},
			wantErr: "only valid when url is set",
		},
		{
			name:    "leading-dot egressAllowlist entry",
			srv:     AgenticRunnerMCPServer{Metadata: ObjectMeta{Name: "docs"}, Spec: AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com/mcp", EgressAllowlist: []string{".mcp.example.com"}}},
			wantErr: "leading-dot",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.srv.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestBuildCacheValidate(t *testing.T) {
	byoPVC := &AgenticRunnerBuildCache{
		Metadata: ObjectMeta{Name: "shared-cache", Namespace: "actions-runners"},
		Spec: AgenticRunnerBuildCacheSpec{
			PersistentVolumeClaim: &PVCBuildCacheSpec{ClaimName: "existing-rwx-pvc"},
			SubPath:               "go-cache",
		},
	}
	if err := byoPVC.Validate(); err != nil {
		t.Fatalf("expected valid BYO PVC cache, got %v", err)
	}
	if byoPVC.IsManagedPVC() {
		t.Fatal("expected BYO PVC IsManagedPVC=false")
	}
	if got := byoPVC.ResolvedClaimName(); got != "existing-rwx-pvc" {
		t.Fatalf("ResolvedClaimName = %q, want existing-rwx-pvc", got)
	}

	managedPVC := &AgenticRunnerBuildCache{
		Metadata: ObjectMeta{Name: "managed-cache", Namespace: "actions-runners"},
		Spec: AgenticRunnerBuildCacheSpec{
			PersistentVolumeClaim: &PVCBuildCacheSpec{
				StorageClassName: "standard-rwx",
				Size:             "20Gi",
				AccessModes:      []string{"ReadWriteMany"},
			},
		},
	}
	if err := managedPVC.Validate(); err != nil {
		t.Fatalf("expected valid managed PVC cache, got %v", err)
	}
	if !managedPVC.IsManagedPVC() {
		t.Fatal("expected managed PVC IsManagedPVC=true")
	}
	if got := managedPVC.ResolvedClaimName(); got != "managed-cache" {
		t.Fatalf("ResolvedClaimName = %q, want managed-cache", got)
	}

	hostCache := &AgenticRunnerBuildCache{
		Metadata: ObjectMeta{Name: "node-nvme", Namespace: "actions-runners"},
		Spec: AgenticRunnerBuildCacheSpec{
			HostPath: &HostPathBuildCacheSpec{Path: "/var/lib/agentrunner-cache", Type: "DirectoryOrCreate"},
			ReadOnly: true,
		},
	}
	if err := hostCache.Validate(); err != nil {
		t.Fatalf("expected valid hostPath cache, got %v", err)
	}
	if hostCache.IsManagedPVC() || hostCache.ResolvedClaimName() != "" {
		t.Fatal("expected hostPath IsManagedPVC=false and ResolvedClaimName=''")
	}

	pureRemote := &AgenticRunnerBuildCache{
		Metadata: ObjectMeta{Name: "bazel-remote"},
		Spec: AgenticRunnerBuildCacheSpec{
			Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
				Endpoint:      "http://bazel-remote.infra.svc:8080",
				Prefix:        "go-v1",
				AuthSecretRef: &SecretRef{Name: "bazel-remote-rw", Key: "basic"},
				AuthScheme:    "basic",
			}},
		},
	}
	if err := pureRemote.Validate(); err != nil {
		t.Fatalf("pure remote BuildCache failed validation: %v", err)
	}
	hybridCache := &AgenticRunnerBuildCache{
		Metadata: ObjectMeta{Name: "hybrid-cache"},
		Spec: AgenticRunnerBuildCacheSpec{
			PersistentVolumeClaim: &PVCBuildCacheSpec{ClaimName: "deps-pvc"},
			Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
				Endpoint: "http://bazel-remote.infra.svc:8080",
			}},
		},
	}
	if err := hybridCache.Validate(); err != nil {
		t.Fatalf("hybrid BuildCache failed validation: %v", err)
	}

	cases := []struct {
		name    string
		cache   AgenticRunnerBuildCache
		wantErr string
	}{
		{
			name:    "invalid metadata.name",
			cache:   AgenticRunnerBuildCache{Metadata: ObjectMeta{Name: "Bad_Name"}, Spec: AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "/tmp/cache"}}},
			wantErr: "metadata.name",
		},
		{
			name:    "neither backend set",
			cache:   AgenticRunnerBuildCache{Metadata: ObjectMeta{Name: "shared-cache"}},
			wantErr: "at least one of persistentVolumeClaim, hostPath, or remote.http",
		},
		{
			name: "both backends set",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					PersistentVolumeClaim: &PVCBuildCacheSpec{ClaimName: "pvc"},
					HostPath:              &HostPathBuildCacheSpec{Path: "/tmp/cache"},
				},
			},
			wantErr: "must not set both persistentVolumeClaim and hostPath",
		},
		{
			name: "empty remote block",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{Remote: &RemoteBuildCacheSpec{}},
			},
			wantErr: "spec.remote must set http",
		},
		{
			name: "remote http userinfo rejected",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint: "http://user:pass@bazel-remote.infra.svc:8080",
					}},
				},
			},
			wantErr: "must not contain userinfo",
		},
		{
			name: "remote http authScheme without authSecretRef",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint:   "http://bazel-remote.infra.svc:8080",
						AuthScheme: "basic",
					}},
				},
			},
			wantErr: "authScheme requires spec.remote.http.authSecretRef",
		},
		{
			name: "remote http unsupported authScheme",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint:      "http://bazel-remote.infra.svc:8080",
						AuthSecretRef: &SecretRef{Name: "cache-cred"},
						AuthScheme:    "digest",
					}},
				},
			},
			wantErr: "unsupported spec.remote.http.authScheme",
		},
		{
			name: "remote http unsupported protocol",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint: "http://bazel-remote.infra.svc:8080",
						Protocol: "grpc",
					}},
				},
			},
			wantErr: "unsupported spec.remote.http.protocol \"grpc\" (supported: bazel-remote, webdav, http)",
		},
		{
			name: "remote http protocol with quotes rejected",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint: "http://bazel-remote.infra.svc:8080",
						Protocol: "'webdav'",
					}},
				},
			},
			wantErr: "unsupported spec.remote.http.protocol",
		},
		{
			name: "remote http prefix with double quotes rejected",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint: "http://bazel-remote.infra.svc:8080",
						Prefix:   `go"v1`,
					}},
				},
			},
			wantErr: "spec.remote.http.prefix must not contain quote characters",
		},
		{
			name: "remote http prefix with single quotes rejected",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
						Endpoint: "http://bazel-remote.infra.svc:8080",
						Prefix:   "go'v1",
					}},
				},
			},
			wantErr: "spec.remote.http.prefix must not contain quote characters",
		},
		{
			name: "pvc both claimName and size",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					PersistentVolumeClaim: &PVCBuildCacheSpec{ClaimName: "pvc", Size: "10Gi"},
				},
			},
			wantErr: "exactly one of claimName or size",
		},
		{
			name: "pvc neither claimName nor size",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{PersistentVolumeClaim: &PVCBuildCacheSpec{}},
			},
			wantErr: "exactly one of claimName or size",
		},
		{
			name: "pvc claimName with storageClassName",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					PersistentVolumeClaim: &PVCBuildCacheSpec{ClaimName: "pvc", StorageClassName: "sc"},
				},
			},
			wantErr: "storageClassName and accessModes",
		},
		{
			name: "pvc invalid size",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					PersistentVolumeClaim: &PVCBuildCacheSpec{Size: "0Gi"},
				},
			},
			wantErr: "size",
		},
		{
			name: "pvc invalid accessMode",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec: AgenticRunnerBuildCacheSpec{
					PersistentVolumeClaim: &PVCBuildCacheSpec{Size: "10Gi", AccessModes: []string{"ReadWriteAll"}},
				},
			},
			wantErr: "accessModes",
		},
		{
			name: "hostPath relative path",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "var/cache"}},
			},
			wantErr: "hostPath.path",
		},
		{
			name: "hostPath traversal",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "/var/../etc"}},
			},
			wantErr: "hostPath.path",
		},
		{
			name: "hostPath invalid type",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "/var/cache", Type: "File"}},
			},
			wantErr: "hostPath.type",
		},
		{
			name: "subPath traversal",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "/var/cache"}, SubPath: "a/../b"},
			},
			wantErr: "spec.subPath",
		},
		{
			name: "subPath leading slash",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "/var/cache"}, SubPath: "/abs"},
			},
			wantErr: "spec.subPath",
		},
		{
			name: "subPath with quotes rejected",
			cache: AgenticRunnerBuildCache{
				Metadata: ObjectMeta{Name: "shared-cache"},
				Spec:     AgenticRunnerBuildCacheSpec{HostPath: &HostPathBuildCacheSpec{Path: "/var/cache"}, SubPath: `a"b`},
			},
			wantErr: "spec.subPath must not contain quote characters",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cache.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// Deployment buildCacheRef validation
	depOK := validDeployment()
	depOK.Spec.BuildCacheRef = &BuildCacheRef{Name: "shared-cache", SubPath: "repo-a/go"}
	if err := depOK.Validate(); err != nil {
		t.Fatalf("expected valid buildCacheRef, got %v", err)
	}

	depBadName := validDeployment()
	depBadName.Spec.BuildCacheRef = &BuildCacheRef{Name: "-bad"}
	if err := depBadName.Validate(); err == nil || !strings.Contains(err.Error(), "spec.buildCacheRef.name") {
		t.Fatalf("expected buildCacheRef.name error, got %v", err)
	}

	depBadSubPath := validDeployment()
	depBadSubPath.Spec.BuildCacheRef = &BuildCacheRef{Name: "shared-cache", SubPath: "../escape"}
	if err := depBadSubPath.Validate(); err == nil || !strings.Contains(err.Error(), "spec.buildCacheRef.subPath") {
		t.Fatalf("expected buildCacheRef.subPath error, got %v", err)
	}

	// Quotes in spec.buildCacheRef.subPath are rejected so the rendered
	// command strings built from these paths never contain quotes.
	depQuotedSubPath := validDeployment()
	depQuotedSubPath.Spec.BuildCacheRef = &BuildCacheRef{Name: "shared-cache", SubPath: `repo"a`}
	if err := depQuotedSubPath.Validate(); err == nil || !strings.Contains(err.Error(), "spec.buildCacheRef.subPath must not contain quote characters") {
		t.Fatalf("expected buildCacheRef.subPath quote error, got %v", err)
	}
	depSingleQuotedSubPath := validDeployment()
	depSingleQuotedSubPath.Spec.BuildCacheRef = &BuildCacheRef{Name: "shared-cache", SubPath: "repo'a"}
	if err := depSingleQuotedSubPath.Validate(); err == nil || !strings.Contains(err.Error(), "spec.buildCacheRef.subPath must not contain quote characters") {
		t.Fatalf("expected buildCacheRef.subPath quote error, got %v", err)
	}
}

// TestBuildCacheRemoteHTTPProtocol guards spec.remote.http.protocol:
// "" (default, keeps today's bazel-remote/GOCACHEPROG behavior),
// "bazel-remote", "webdav", and "http" are valid; any other value is
// rejected with an error naming the field and the supported values.
func TestBuildCacheRemoteHTTPProtocol(t *testing.T) {
	for _, protocol := range []string{"", "bazel-remote", "webdav", "http"} {
		cache := &AgenticRunnerBuildCache{
			Metadata: ObjectMeta{Name: "shared-cache"},
			Spec: AgenticRunnerBuildCacheSpec{
				Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
					Endpoint: "http://bazel-remote.infra.svc:8080",
					Protocol: protocol,
				}},
			},
		}
		if err := cache.Validate(); err != nil {
			t.Fatalf("expected protocol %q to be valid, got %v", protocol, err)
		}
	}
	for _, protocol := range []string{"grpc", "WebDAV", "HTTPS", "bazelremote", "'webdav'", `"http"`} {
		cache := &AgenticRunnerBuildCache{
			Metadata: ObjectMeta{Name: "shared-cache"},
			Spec: AgenticRunnerBuildCacheSpec{
				Remote: &RemoteBuildCacheSpec{HTTP: &RemoteHTTPBuildCacheSpec{
					Endpoint: "http://bazel-remote.infra.svc:8080",
					Protocol: protocol,
				}},
			},
		}
		err := cache.Validate()
		if err == nil || !strings.Contains(err.Error(), "unsupported spec.remote.http.protocol") {
			t.Fatalf("expected protocol %q to be rejected naming the field, got %v", protocol, err)
		}
	}
}

// TestDeploymentValidateGitHubBrokerMode guards spec.agent.githubBrokerMode:
// unset (default derivation), read-only, write, release, and release-draft
// are valid; any other value (including near-misses like "Release" or
// "read_write") is rejected with an error naming the field and the supported
// set.
func TestDeploymentValidateGitHubBrokerMode(t *testing.T) {
	for _, mode := range []string{"", GHBrokerModeReadOnly, GHBrokerModeWrite, GHBrokerModeRelease, GHBrokerModeReleaseDraft} {
		obj := validDeployment()
		obj.Spec.Agent.GitHubBrokerMode = mode
		if err := obj.Validate(); err != nil {
			t.Fatalf("expected githubBrokerMode %q to be valid, got %v", mode, err)
		}
	}
	for _, mode := range []string{"release-notes", "Release", "read_write", "read-only ", "readonly"} {
		obj := validDeployment()
		obj.Spec.Agent.GitHubBrokerMode = mode
		err := obj.Validate()
		if err == nil || !strings.Contains(err.Error(), "spec.agent.githubBrokerMode") {
			t.Fatalf("expected githubBrokerMode %q to be rejected naming the field, got %v", mode, err)
		}
	}
}
