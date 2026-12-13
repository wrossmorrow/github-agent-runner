// Command agentrunner-render compiles AgenticRunnerToolchain and
// AgenticRunnerDeployment inputs into ARC v2 + ConfigMap + NetworkPolicy JSON.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
	yamlv2 "go.yaml.in/yaml/v2"
	"sigs.k8s.io/yaml"
)

type multiStringFlag []string

func (f *multiStringFlag) String() string { return strings.Join(*f, ",") }

func (f *multiStringFlag) Set(s string) error {
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*f = append(*f, part)
		}
	}
	return nil
}

func main() {
	example := flag.Bool("example", false, "render a built-in Go reviewer example")
	asList := flag.Bool("list", false, "wrap output in a Kubernetes v1 List (for kubectl apply -f -)")
	summary := flag.Bool("summary", false, "print a one-line-per-object summary (including resolved MCP server names) instead of full JSON output")
	toolchainPath := flag.String("toolchain", "", "path to AgenticRunnerToolchain JSON")
	deploymentPath := flag.String("deployment", "", "path to AgenticRunnerDeployment JSON")
	var mcpPaths multiStringFlag
	flag.Var(&mcpPaths, "mcp", "path to an AgenticRunnerMCPServer YAML manifest (repeatable or comma-separated)")
	buildCachePath := flag.String("build-cache", "", "path to an AgenticRunnerBuildCache YAML/JSON manifest")

	repoURL := flag.String("repo-url", "", "override spec.runner.githubConfigUrl")
	gateway := flag.String("gateway", "", "override spec.agent.gateway.endpoint")
	model := flag.String("model", "", "override spec.agent.model")
	image := flag.String("image", "", "override toolchain spec.image")
	githubAuthImage := flag.String("github-auth-image", "", "override github-auth sidecar image")
	githubAppID := flag.String("github-app-id", "", "override spec.agent.githubAppId")
	githubInstallID := flag.String("github-install-id", "", "override spec.agent.githubAppInstallationId")
	namespace := flag.String("namespace", "", "override deployment metadata.namespace")
	arcVersion := flag.String("arc-version", render.DefaultARCVersion, "ARC controller version stamped onto AutoscalingRunnerSet labels")
	arcControllerNS := flag.String("arc-controller-namespace", render.DefaultARCControllerNamespace, "namespace of the ARC controller ServiceAccount")
	arcControllerSA := flag.String("arc-controller-sa", render.DefaultARCControllerSA, "ARC controller ServiceAccount name")
	var kubernetesAPIEgressCIDRs multiStringFlag
	flag.Var(&kubernetesAPIEgressCIDRs, "kubernetes-api-egress-cidrs", "Comma-separated CIDRs allowed for Kubernetes API server egress in dynamic-mode renders (empty + strict renders the fail-closed 192.0.2.1/32 placeholder).")
	var egressDNSAllowCIDRs multiStringFlag
	flag.Var(&egressDNSAllowCIDRs, "egress-dns-allow-cidrs", "Comma-separated CIDRs allowed for DNS (port 53) egress on top of cluster DNS (kube-dns + GKE NodeLocal DNSCache 169.254.20.10/32).")
	var egressPrivateAllowCIDRs multiStringFlag
	flag.Var(&egressPrivateAllowCIDRs, "egress-private-allow-cidrs", "Comma-separated CIDRs allowed for internet :443/endpoint-port egress despite strict mode (escape hatch for non-K8s private endpoints: private-VPC gateways, .internal hostnames on NO_PROXY). No-op with --egress-strict-private-block=false; cloud-metadata CIDRs are never carved out. Invalid entries are ignored (fail-closed: the corresponding ranges stay blocked).")
	egressStrictPrivateBlock := flag.Bool("egress-strict-private-block", true, "Block private egress (default on, EGR-05b): RFC1918, link-local 169.254.0.0/16 (including 169.254.169.254/32 cloud metadata), and CGNAT 100.64.0.0/10 are excluded from the internet egress rule. Pass --egress-strict-private-block=false only as an explicit opt-out; prefer --egress-private-allow-cidrs to re-allow specific private ranges.")
	egressGateAddress := flag.String("egress-gate-address", "", "host:port of the cluster egress-gate Service (1B-Gate / EGR-01). Empty disables egress gating (default off).")
	egressGateNamespace := flag.String("egress-gate-namespace", render.DefaultEgressGateNamespace, "Namespace hosting the egress-gate Service, used for the NetworkPolicy egress rule and the UpstreamTlsContext SNI (egress-gate.<ns>.svc). A namespace embedded in a cluster-scoped --egress-gate-address (<svc>.<ns>.svc) wins over this flag for both.")
	egressGateCAConfigMap := flag.String("egress-gate-ca-configmap", "", "ConfigMap name (in the runner namespace) containing the ca.crt key trusted by in-pod Envoy when dialing egress-gate over TLS.")
	egressGateAudience := flag.String("egress-gate-audience", render.DefaultEgressGateAudience, "Projected ServiceAccount token audience for egress-gate TokenReview auth.")
	var egressGateDNSServers multiStringFlag
	flag.Var(&egressGateDNSServers, "egress-gate-dns-servers", "Comma-separated cluster DNS resolver IPs (e.g. the kube-dns/CoreDNS Service ClusterIP and/or the GKE NodeLocal DNSCache link-local address 169.254.20.10) pinned as dnsConfig.nameservers on gated runner pods (EGR-03). Required when egress gating is enabled.")
	egressSinkAddress := flag.String("egress-sink-address", "", "host:port of the optional Envoy ALS (AccessLogService) egress sink (docs/notes/future-addons.md §3.4). Empty disables the sink (default off). Fail-open: Envoy drops ALS logs when the sink is unreachable; egress is never blocked by sink health.")
	egressSinkNamespace := flag.String("egress-sink-namespace", render.DefaultEgressSinkNamespace, "Namespace hosting the egress-sink, used for the NetworkPolicy sink egress rule. A namespace embedded in a cluster-scoped --egress-sink-address (<svc>.<ns>.svc) wins over this flag.")
	ghBroker := flag.Bool("gh-broker", false, "Opt the render into the EGR-15b GitHub broker rewiring (issue #352): drops the agent container's gh-token mount, points the agent at the in-pod gh-broker loopback URL (AGENTRUNNER_GH_BROKER_URL), and wires GH_BROKER_MODE into the github-auth sidecar. Off by default: broker-off renders stay byte-identical. Deployments can also opt in individually via spec.agent.githubBroker.")
	flag.Parse()

	var tc *v1alpha1.AgenticRunnerToolchain
	var dep *v1alpha1.AgenticRunnerDeployment
	var err error

	if *example {
		dep, tc = exampleObjects()
	} else {
		if *toolchainPath == "" || *deploymentPath == "" {
			fmt.Fprintln(os.Stderr, "usage: agentrunner-render --example | -toolchain <file.json> -deployment <file.json>")
			os.Exit(2)
		}
		tc, err = readJSON[v1alpha1.AgenticRunnerToolchain](*toolchainPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reading toolchain: %v\n", err)
			os.Exit(1)
		}
		dep, err = readJSON[v1alpha1.AgenticRunnerDeployment](*deploymentPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reading deployment: %v\n", err)
			os.Exit(1)
		}
	}

	var mcpServers []*v1alpha1.AgenticRunnerMCPServer
	if len(mcpPaths) > 0 {
		mcpServers, err = loadMCPServers(mcpPaths)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loading MCP manifest: %v\n", err)
			os.Exit(1)
		}
	}
	var buildCache *v1alpha1.AgenticRunnerBuildCache
	if *buildCachePath != "" {
		buildCache, err = loadBuildCache(*buildCachePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loading build cache manifest: %v\n", err)
			os.Exit(1)
		}
	}

	if *repoURL != "" {
		dep.Spec.Runner.GitHubConfigURL = *repoURL
	}
	if *gateway != "" {
		dep.Spec.Agent.Gateway.Endpoint = *gateway
	}
	if *model != "" {
		dep.Spec.Agent.Model = *model
	}
	if *image != "" {
		tc.Spec.Image = *image
	}
	if *githubAppID != "" {
		dep.Spec.Agent.GitHubAppID = *githubAppID
	}
	if *githubInstallID != "" {
		dep.Spec.Agent.GitHubInstallID = *githubInstallID
	}
	if *namespace != "" {
		dep.Metadata.Namespace = *namespace
	}

	opts := render.Options{
		DefaultGitHubAuthImage:      *githubAuthImage,
		ARCVersion:                  *arcVersion,
		ARCControllerNamespace:      *arcControllerNS,
		ARCControllerServiceAccount: *arcControllerSA,
		MCPServers:                  mcpServers,
		BuildCache:                  buildCache,
		KubernetesAPIEgressCIDRs:    kubernetesAPIEgressCIDRs,
		EgressDNSAllowCIDRs:         egressDNSAllowCIDRs,
		EgressPrivateAllowCIDRs:     egressPrivateAllowCIDRs,
		EgressStrictPrivateBlock:    egressStrictPrivateBlock,
		EgressGateAddress:           *egressGateAddress,
		EgressGateNamespace:         *egressGateNamespace,
		EgressGateCAConfigMap:       *egressGateCAConfigMap,
		EgressGateAudience:          *egressGateAudience,
		EgressGateDNSServers:        egressGateDNSServers,
		EgressSinkAddress:           *egressSinkAddress,
		EgressSinkNamespace:         *egressSinkNamespace,
		GitHubBroker:                *ghBroker,
	}

	bundle, err := render.Render(dep, tc, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "render failed: %v\n", err)
		os.Exit(1)
	}

	if *summary {
		if err := printSummary(os.Stdout, bundle); err != nil {
			fmt.Fprintf(os.Stderr, "writing summary: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var out any = bundle.Objects()
	if *asList {
		out = bundle.List()
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encoding output: %v\n", err)
		os.Exit(1)
	}
}

// requireSingleDocument rejects multi-document YAML files. The YAML
// unmarshal calls below only read the first document of a stream, so without
// this guard a kubectl-style multi-document manifest would render as if the
// trailing documents did not exist. Streaming the document stream is used
// instead of a line-scan for "---"/"..." markers, which would false-positive
// on a line that is exactly "---" inside a block scalar.
func requireSingleDocument(raw []byte, path string) error {
	dec := yamlv2.NewDecoder(bytes.NewReader(raw))
	documents := 0
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
		documents++
	}
	if documents > 1 {
		return fmt.Errorf("multiple YAML documents in %s (expected a single AgenticRunnerMCPServer manifest, got %d)", path, documents)
	}
	return nil
}

// loadMCPServers reads, parses, and validates AgenticRunnerMCPServer YAML
// manifests. Each failure is wrapped with the offending path for a clear CLI error.
func loadMCPServers(paths []string) ([]*v1alpha1.AgenticRunnerMCPServer, error) {
	var servers []*v1alpha1.AgenticRunnerMCPServer
	seen := map[string]bool{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		if err := requireSingleDocument(raw, path); err != nil {
			return nil, err
		}
		var header struct {
			Kind string `json:"kind"`
		}
		if err := yaml.Unmarshal(raw, &header); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		if header.Kind != "AgenticRunnerMCPServer" {
			return nil, fmt.Errorf("unexpected kind %q in %s (expected \"AgenticRunnerMCPServer\")", header.Kind, path)
		}
		var m v1alpha1.AgenticRunnerMCPServer
		if err := yaml.UnmarshalStrict(raw, &m); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("invalid manifest %s: %w", path, err)
		}
		if seen[m.Metadata.Name] {
			return nil, fmt.Errorf("duplicate MCP manifest for server %q (%s)", m.Metadata.Name, path)
		}
		seen[m.Metadata.Name] = true
		servers = append(servers, &m)
	}
	return servers, nil
}

// printSummary writes a compact kind/name list (plus resolved MCP server
// names, when any) for the rendered bundle.
func printSummary(w io.Writer, bundle *render.Bundle) error {
	for _, obj := range bundle.Objects() {
		name := ""
		if meta, ok := obj["metadata"].(map[string]any); ok {
			if n, ok := meta["name"].(string); ok {
				name = n
			}
		}
		kind, _ := obj["kind"].(string)
		if _, err := fmt.Fprintf(w, "%s/%s\n", kind, name); err != nil {
			return err
		}
	}
	if len(bundle.MCPServerNames) > 0 {
		if _, err := fmt.Fprintf(w, "MCP servers: %s\n", strings.Join(bundle.MCPServerNames, ", ")); err != nil {
			return err
		}
	}
	if bundle.BuildCacheName != "" {
		if _, err := fmt.Fprintf(w, "Build cache: %s\n", bundle.BuildCacheName); err != nil {
			return err
		}
	}
	return nil
}

func loadBuildCache(path string) (*v1alpha1.AgenticRunnerBuildCache, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if err := requireSingleDocument(raw, path); err != nil {
		return nil, err
	}
	var header struct {
		Kind string `json:"kind"`
	}
	if err := yaml.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if header.Kind != "AgenticRunnerBuildCache" {
		return nil, fmt.Errorf("unexpected kind %q in %s (expected \"AgenticRunnerBuildCache\")", header.Kind, path)
	}
	var bc v1alpha1.AgenticRunnerBuildCache
	if err := yaml.UnmarshalStrict(raw, &bc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if err := bc.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", path, err)
	}
	return &bc, nil
}

func readJSON[T any](path string) (*T, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func exampleObjects() (*v1alpha1.AgenticRunnerDeployment, *v1alpha1.AgenticRunnerToolchain) {
	tc := &v1alpha1.AgenticRunnerToolchain{
		TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.Group + "/" + v1alpha1.Version, Kind: "AgenticRunnerToolchain"},
		Metadata: v1alpha1.ObjectMeta{Name: "go-1.26"},
		Spec: v1alpha1.AgenticRunnerToolchainSpec{
			Image: "ghcr.io/wrossmorrow/agentrunner-golang:1.26",
			Resources: v1alpha1.ResourceRequirements{
				Requests: map[string]string{"cpu": "2", "memory": "4Gi"},
				Limits:   map[string]string{"cpu": "4", "memory": "8Gi"},
			},
			EgressAllowlist: []string{"proxy.golang.org", "sum.golang.org"},
			AgentsMD:        "Toolchain: Go 1.26, golangci-lint, protoc, buf, git, gh.\nPrefer `go test -race ./...` when validating Go changes.",
		},
	}
	dep := &v1alpha1.AgenticRunnerDeployment{
		TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.Group + "/" + v1alpha1.Version, Kind: "AgenticRunnerDeployment"},
		Metadata: v1alpha1.ObjectMeta{Name: "go-reviewer", Namespace: "actions-runners"},
		Spec: v1alpha1.AgenticRunnerDeploymentSpec{
			Runner: v1alpha1.RunnerSpec{
				GitHubConfigURL:    "https://github.com/my-org/my-repo",
				GitHubConfigSecret: "arc-github-auth",
				RunnerScaleSetName: "agentic-go-review",
				MinRunners:         0,
				MaxRunners:         5,
			},
			ToolchainRef: v1alpha1.LocalRef{Name: "go-1.26"},
			Agent: v1alpha1.AgentSpec{
				Harness: "pi",
				Model:   "claude-sonnet-4-5",
				Gateway: v1alpha1.GatewaySpec{
					Endpoint:      "https://agent-gateway.internal/v1",
					AuthSecretRef: &v1alpha1.SecretRef{Name: "agent-gateway-token"},
				},
				Limits: v1alpha1.LimitsSpec{
					MaxTurns:    25,
					MaxDuration: "10m",
					MaxCostUSD:  2.00,
				},
				SystemPromptRef:    &v1alpha1.ConfigMapKeyRef{ConfigMapName: "org-review-policy"},
				GitHubAppSecretRef: &v1alpha1.SecretRef{Name: "review-bot-app-key"},
			},
		},
	}
	return dep, tc
}
