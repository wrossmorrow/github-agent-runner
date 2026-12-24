package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/egresswire"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"
)

// wantServerOptionsPayload is the expected server-options payload: the
// in-repo egresswire module's TCP-mode rendering (extproc_port pinned to the
// settled 8443; vendored from wrossmorrow/agentrunner-envoyegress). Pre-swap
// this repo vendored the payload verbatim in
// testdata/decision-point-server-options.yaml; since issue #307 the render
// source is egresswire, and the parity tests pin the payload against it.
func wantServerOptionsPayload(t *testing.T) string {
	t.Helper()
	payload, err := egresswire.DecisionPointServerOptionsForTCP(envoyExtProcPort)
	if err != nil {
		t.Fatalf("render expected server-options payload: %v", err)
	}
	return payload
}

func sampleInputs() (*v1alpha1.AgenticRunnerDeployment, *v1alpha1.AgenticRunnerToolchain) {
	tc := &v1alpha1.AgenticRunnerToolchain{
		Metadata: v1alpha1.ObjectMeta{Name: "go-1.23"},
		Spec: v1alpha1.AgenticRunnerToolchainSpec{
			Image: "ghcr.io/org/agentrunner-go:1.23",
			Resources: v1alpha1.ResourceRequirements{
				Requests: map[string]string{"cpu": "2", "memory": "4Gi"},
				Limits:   map[string]string{"cpu": "4", "memory": "8Gi"},
			},
			EgressAllowlist: []string{"proxy.golang.org", "sum.golang.org"},
			AgentsMD:        "Prefer `go test -race ./...`.",
		},
	}
	dep := &v1alpha1.AgenticRunnerDeployment{
		Metadata: v1alpha1.ObjectMeta{Name: "go-reviewer", Namespace: "actions-runners"},
		Spec: v1alpha1.AgenticRunnerDeploymentSpec{
			Runner: v1alpha1.RunnerSpec{
				GitHubConfigURL:    "https://github.com/my-org/my-repo",
				GitHubConfigSecret: "arc-github-auth",
				RunnerScaleSetName: "agentic-go-review",
				MinRunners:         0,
				MaxRunners:         5,
			},
			ToolchainRef: v1alpha1.LocalRef{Name: "go-1.23"},
			Agent: v1alpha1.AgentSpec{
				Harness: "pi",
				Model:   "claude-sonnet-4-5",
				Gateway: v1alpha1.GatewaySpec{
					Endpoint: "https://agent-gateway.internal:8443/v1",
					// EGR-14a: deliberately tokenless. Credentialed endpoints
					// (authSecretRef) rewrite config.json URLs and the Envoy
					// bootstrap; the tokenless path must stay byte-identical,
					// so the shape/allowlist tests below use this fixture and
					// dedicated credential tests cover the authSecretRef path.
				},
				Limits: v1alpha1.LimitsSpec{
					MaxTurns:            25,
					MaxDuration:         "10m",
					MaxCostUSD:          2.0,
					MaxTransportRetries: intPtr(3),
				},
				SystemPromptRef:    &v1alpha1.ConfigMapKeyRef{ConfigMapName: "org-review-policy"},
				AgentsMD:           "Deployment override guidance.",
				GitHubAppSecretRef: &v1alpha1.SecretRef{Name: "review-bot-key"},
				GitHubAppID:        "12345",
				GitHubInstallID:    "67890",
			},
		},
	}
	return dep, tc
}

// staticEgressBootstrap returns the generated static-mode Envoy bootstrap
// YAML from a rendered bundle.
func staticEgressBootstrap(t *testing.T, bundle *Bundle) string {
	t.Helper()
	if bundle.EnvoyBootstrapConfigMap == nil {
		t.Fatal("bundle missing envoy bootstrap ConfigMap")
	}
	data, _ := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	return data["envoy.yaml"]
}

// wantStaticEgressHost asserts that host appears as an allowlisted virtual
// host in the generated static-mode bootstrap. Each virtual host lists the
// bare host plus one host:<port> domain per allowed CONNECT port (443 plus
// any explicitly pinned endpoint port), so match on the leading bare host.
func wantStaticEgressHost(t *testing.T, bootstrap, host string) {
	t.Helper()
	if !strings.Contains(bootstrap, "domains: ['"+host+"',") {
		t.Fatalf("static envoy bootstrap missing allowlisted host %q:\n%s", host, bootstrap)
	}
}

func TestRenderARCv2AndSidecars(t *testing.T) {
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	if got := len(bundle.Objects()); got != 6 {
		t.Fatalf("expected 6 objects, got %d", got)
	}
	if bundle.List()["kind"] != "List" {
		t.Fatalf("expected List kind, got %v", bundle.List()["kind"])
	}
	if bundle.ARCControllerRole["kind"] != "Role" || bundle.ARCControllerRoleBinding["kind"] != "RoleBinding" {
		t.Fatalf("expected Role and RoleBinding, got %v / %v", bundle.ARCControllerRole["kind"], bundle.ARCControllerRoleBinding["kind"])
	}
	subjects := bundle.ARCControllerRoleBinding["subjects"].([]K8sObject)
	if subjects[0]["name"] != DefaultARCControllerSA || subjects[0]["namespace"] != DefaultARCControllerNamespace {
		t.Fatalf("unexpected RoleBinding subject: %#v", subjects)
	}

	// Verify Agent ConfigMap
	agentData := bundle.AgentConfigMap["data"].(map[string]string)
	var rtCfg AgentRuntimeConfig
	if err := json.Unmarshal([]byte(agentData["config.json"]), &rtCfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	if rtCfg.Model != "claude-sonnet-4-5" || rtCfg.GatewayEndpoint != "https://agent-gateway.internal:8443/v1" || rtCfg.Mode != v1alpha1.AgentModeReadOnly {
		t.Fatalf("unexpected runtime config: %+v", rtCfg)
	}
	if rtCfg.Limits.MaxTransportRetries == nil || *rtCfg.Limits.MaxTransportRetries != 3 {
		t.Fatalf("expected Limits.MaxTransportRetries=3 in config.json, got %+v", rtCfg.Limits.MaxTransportRetries)
	}
	if !strings.Contains(agentData["15-toolchain-crd.md"], "go test -race") {
		t.Fatalf("missing toolchain agentsMd fragment: %q", agentData["15-toolchain-crd.md"])
	}
	if !strings.Contains(agentData["20-deployment.md"], "Deployment override") {
		t.Fatalf("missing deployment agentsMd fragment: %q", agentData["20-deployment.md"])
	}

	// Verify the generated static-mode Envoy bootstrap allowlist includes
	// cluster defaults, the toolchain allowlist, and the gateway host
	bootstrapYAML := staticEgressBootstrap(t, bundle)
	for _, want := range []string{
		"api.github.com", "proxy.golang.org", "agent-gateway.internal",
		"upgrade_type: \"CONNECT\"",
		"EGRESS_HOST_NOT_ALLOWED", "x-agentrunner-egress-reason",
	} {
		if !strings.Contains(bootstrapYAML, want) {
			t.Fatalf("static envoy bootstrap missing %q:\n%s", want, bootstrapYAML)
		}
	}
	if bundle.DecisionPointServerOptionsConfigMap != nil {
		t.Fatal("static mode must not render the decision-point server-options ConfigMap")
	}

	// Verify AutoscalingRunnerSet PodSpec & ARC version label
	arsMeta := bundle.AutoscalingRunnerSet["metadata"].(K8sObject)
	arsLabels := arsMeta["labels"].(map[string]string)
	if arsLabels["app.kubernetes.io/version"] != DefaultARCVersion {
		t.Fatalf("expected app.kubernetes.io/version=%q, got %q", DefaultARCVersion, arsLabels["app.kubernetes.io/version"])
	}
	spec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)
	if bundle.AutoscalingRunnerSet["kind"] != "AutoscalingRunnerSet" {
		t.Fatalf("unexpected kind: %v", bundle.AutoscalingRunnerSet["kind"])
	}
	podSpec := spec["template"].(K8sObject)["spec"].(K8sObject)
	if podSpec["securityContext"].(K8sObject)["fsGroup"] != SharedFSGroup {
		t.Fatalf("expected fsGroup %d", SharedFSGroup)
	}
	if _, hasSA := podSpec["serviceAccountName"]; hasSA {
		t.Fatalf("expected serviceAccountName omitted when unset, got %v", podSpec["serviceAccountName"])
	}

	containers := podSpec["containers"].([]K8sObject)
	if len(containers) != 1 || containers[0]["image"] != DefaultRunnerImage {
		t.Fatalf("expected single stock runner container, got %#v", containers)
	}
	runnerCmd, _ := containers[0]["command"].([]string)
	if len(runnerCmd) != 1 || runnerCmd[0] != "/home/runner/run.sh" {
		t.Fatalf("expected runner command [/home/runner/run.sh], got %#v", containers[0]["command"])
	}
	runnerMounts := containers[0]["volumeMounts"].([]K8sObject)
	if len(runnerMounts) != 1 || runnerMounts[0]["mountPath"] != SharedWorkPath {
		t.Fatalf("runner should only mount %s, got %#v", SharedWorkPath, runnerMounts)
	}

	inits := podSpec["initContainers"].([]K8sObject)
	if len(inits) != 3 {
		t.Fatalf("expected 3 native sidecars, got %d", len(inits))
	}
	byName := map[string]K8sObject{}
	for _, ic := range inits {
		if ic["restartPolicy"] != "Always" {
			t.Fatalf("sidecar %v missing restartPolicy: Always", ic["name"])
		}
		if ic["imagePullPolicy"] != DefaultImagePullPolicy {
			t.Fatalf("sidecar %v imagePullPolicy = %v, want %s", ic["name"], ic["imagePullPolicy"], DefaultImagePullPolicy)
		}
		byName[ic["name"].(string)] = ic
	}

	agent := byName["agent"]
	if agent["image"] != tc.Spec.Image {
		t.Fatalf("agent image = %v, want %v", agent["image"], tc.Spec.Image)
	}
	agentEnv := map[string]string{}
	for _, e := range agent["env"].([]K8sObject) {
		if v, ok := e["value"].(string); ok {
			agentEnv[e["name"].(string)] = v
		}
	}
	if agentEnv["AGENTRUNNER_MODE"] != v1alpha1.AgentModeReadOnly {
		t.Fatalf("AGENTRUNNER_MODE = %q, want %q", agentEnv["AGENTRUNNER_MODE"], v1alpha1.AgentModeReadOnly)
	}
	if agentEnv["AGENTRUNNER_CACHE_DIR"] != "/home/runner/_work/_cache" {
		t.Fatalf("AGENTRUNNER_CACHE_DIR = %q, want %q", agentEnv["AGENTRUNNER_CACHE_DIR"], "/home/runner/_work/_cache")
	}
	wantNoProxy := "localhost,127.0.0.1,::1,agent-gateway.internal"
	if agentEnv["NO_PROXY"] != wantNoProxy || agentEnv["no_proxy"] != wantNoProxy {
		t.Fatalf("expected NO_PROXY/no_proxy=%q, got NO_PROXY=%q no_proxy=%q", wantNoProxy, agentEnv["NO_PROXY"], agentEnv["no_proxy"])
	}
	if !strings.Contains(agentEnv["JAVA_TOOL_OPTIONS"], "http.nonProxyHosts=localhost|127.0.0.1|agent-gateway.internal") {
		t.Fatalf("expected JAVA_TOOL_OPTIONS to bypass gateway host, got %q", agentEnv["JAVA_TOOL_OPTIONS"])
	}
	agentProbe := agent["readinessProbe"].(K8sObject)
	if agentProbe["exec"] == nil {
		t.Fatalf("expected agent exec readinessProbe for loopback, got %#v", agentProbe)
	}
	var sawWork, sawTokensRO bool
	for _, vm := range agent["volumeMounts"].([]K8sObject) {
		if vm["name"] == "work" && vm["mountPath"] == SharedWorkPath {
			sawWork = true
		}
		if vm["name"] == "gh-token" && vm["readOnly"] == true {
			sawTokensRO = true
		}
	}
	if !sawWork || !sawTokensRO {
		t.Fatalf("agent mounts missing work=%v or ro tokens=%v", sawWork, sawTokensRO)
	}

	ghAuth := byName["github-auth"]
	if ghAuth["readinessProbe"] == nil {
		t.Fatal("expected github-auth readinessProbe")
	}
	var sawKeyDir bool
	for _, vm := range ghAuth["volumeMounts"].([]K8sObject) {
		if vm["name"] == "gh-app-key" && vm["mountPath"] == "/run/secrets/gh-app" && vm["readOnly"] == true {
			sawKeyDir = true
		}
	}
	if !sawKeyDir {
		t.Fatalf("expected gh-app-key mounted at /run/secrets/gh-app, got %#v", ghAuth["volumeMounts"])
	}
	envMap := map[string]string{}
	for _, e := range ghAuth["env"].([]K8sObject) {
		envMap[e["name"].(string)] = e["value"].(string)
	}
	if envMap["GITHUB_APP_PRIVATE_KEY_PATH"] != "/run/secrets/gh-app/private-key.pem" {
		t.Fatalf("unexpected key path env: %v", envMap)
	}
	if envMap["GITHUB_REPO_NAME"] != "my-org/my-repo" {
		t.Fatalf("unexpected GITHUB_REPO_NAME: %v", envMap)
	}

	// Verify NetworkPolicy includes custom gateway port 8443: the sample
	// gateway host (agent-gateway.internal) is external, so 8443 belongs in
	// the internet-wide ports rule (EGR-06 keeps external endpoints there).
	npEgress := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	portList := npEgress[1]["ports"].([]K8sObject)
	if len(portList) != 2 || portList[1]["port"] != 8443 {
		t.Fatalf("expected NetworkPolicy to allow 443 and 8443, got %#v", portList)
	}
}

// TestNetworkPolicyClusterEndpointScoping covers EGR-06: gateway,
// sessionSink, and MCP endpoints whose host is a cluster service DNS name
// (<svc>.<ns>.svc...) must get dedicated namespaceSelector-scoped egress
// rules carrying exactly the endpoint's port, instead of joining the
// internet-wide portsRule. The global rule keeps only 443 + genuinely
// external endpoint ports.
func TestNetworkPolicyClusterEndpointScoping(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:      "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions",
		AuthSecretRef: &v1alpha1.SecretRef{Name: "session-sink-secret", Key: "bearer"},
	}

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	// Global ports rule: only 443 (8443/8090 are in-cluster endpoints now).
	globalPorts := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)[1]["ports"].([]K8sObject)
	if len(globalPorts) != 1 || globalPorts[0]["port"] != 443 {
		t.Fatalf("global ports rule must carry only 443 for in-cluster endpoints, got %#v", globalPorts)
	}

	if !netPolicyHasScopedPort(t, bundle, "actions-runners", 8443) {
		t.Fatal("in-cluster gateway must get a namespaceSelector rule for actions-runners:8443")
	}
	if !netPolicyHasScopedPort(t, bundle, "session-system", 8090) {
		t.Fatal("in-cluster sessionSink must get a namespaceSelector rule for session-system:8090")
	}

	// Static and dynamic renders scope in-cluster endpoints identically.
	dynDep, dynTC := sampleInputs()
	dynDep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
	dynDep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	dynBundle, err := Render(dynDep, dynTC, Options{})
	if err != nil {
		t.Fatalf("dynamic Render failed: %v", err)
	}
	if !netPolicyHasScopedPort(t, dynBundle, "actions-runners", 8443) {
		t.Fatal("dynamic render must scope the in-cluster gateway port too")
	}
	if portListContains(dynBundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)[1]["ports"].([]K8sObject), 8443) {
		t.Fatal("dynamic global ports rule must not carry the in-cluster gateway port")
	}

	// A port shared by an in-cluster and an external endpoint stays in the
	// global rule (the external host still needs it) AND gets the scoped rule.
	sharedDep, sharedTC := sampleInputs()
	sharedDep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:      "https://external-sink.example.com:8443/v1",
		AuthSecretRef: &v1alpha1.SecretRef{Name: "session-sink-secret", Key: "bearer"},
	}
	sharedBundle, err := Render(sharedDep, sharedTC, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if ports := netPolicyTCPPorts(sharedBundle); !containsInt(ports, 8443) {
		t.Fatalf("external endpoint on :8443 must stay in the global ports rule, got %v", ports)
	}

	// Review follow-up: trailing-dot FQDN spellings and the bare
	// <svc>.<ns>.svc form must also scope to a namespaceSelector rule
	// instead of silently falling back into the internet-wide portsRule.
	// The trailing-dot case renders in dynamic mode: static mode now
	// hard-fails trailing-dot endpoint hosts (TestStaticBootstrapRejects
	// TrailingDotHosts) because the rendered bootstrap cannot match the
	// dotted SNI/:authority the agent actually dials with; the NetworkPolicy
	// scoping itself is mode-independent.
	for _, tc := range []struct{ name, endpoint string }{
		{"trailing-dot-fqdn", "https://agent-gateway.actions-runners.svc.cluster.local.:8443/v1"},
		{"bare-svc-form", "https://agent-gateway.actions-runners.svc:8443/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variant, variantTC := sampleInputs()
			variant.Spec.Agent.Gateway.Endpoint = tc.endpoint
			variant.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
			variantBundle, err := Render(variant, variantTC, Options{})
			if err != nil {
				t.Fatalf("Render failed: %v", err)
			}
			if !netPolicyHasScopedPort(t, variantBundle, "actions-runners", 8443) {
				t.Fatalf("endpoint %q must get a namespaceSelector rule for actions-runners:8443", tc.endpoint)
			}
			if portListContains(variantBundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)[1]["ports"].([]K8sObject), 8443) {
				t.Fatalf("global ports rule must not carry the in-cluster %q port", tc.endpoint)
			}
		})
	}
}

// TestNetworkPolicyDefaultDenyIngress covers EGR-07a: the runner egress
// NetworkPolicy must carry policyTypes [Ingress, Egress] with no ingress
// rules, so all pod-to-pod ingress on the runner pod is default-denied.
// The default dynamic-mode topology serves ext_proc on a pod-private Unix
// socket, so there is no ext_proc listener on the pod network to shield
// anymore; default-deny still covers the :9090 metrics listener and any
// future in-pod listener. The legacy TCP opt-out
// (spec.agent.egress.extProcUnixSocket: false) binds 0.0.0.0:8443 on the
// pod network, where this shield keeps other pods from reaching it. The
// posture is mode-independent: both static and dynamic renders get it
// (K8s CNIs exempt node-local kubelet probes, so liveness/readiness/startup
// probes are unaffected).
func TestNetworkPolicyDefaultDenyIngress(t *testing.T) {
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}

	dynDep, dynTC := sampleInputs()
	dynDep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	dynBundle, err := Render(dynDep, dynTC, Options{})
	if err != nil {
		t.Fatalf("dynamic Render failed: %v", err)
	}

	for name, bundle := range map[string]*Bundle{"static": staticBundle, "dynamic": dynBundle} {
		spec := bundle.NetworkPolicy["spec"].(K8sObject)
		if _, ok := spec["ingress"]; ok {
			t.Errorf("%s: NetworkPolicy spec must not carry an ingress key (default-deny), got %#v", name, spec["ingress"])
		}
		types, ok := spec["policyTypes"].([]string)
		if !ok {
			t.Fatalf("%s: policyTypes missing or wrong type: %#v", name, spec["policyTypes"])
		}
		if len(types) != 2 || types[0] != "Ingress" || types[1] != "Egress" {
			t.Errorf("%s: policyTypes = %#v, want [Ingress Egress]", name, types)
		}
		// The egress rules must still be rendered (default-deny ingress must
		// not drop the egress half of the policy).
		if len(spec["egress"].([]K8sObject)) == 0 {
			t.Errorf("%s: NetworkPolicy spec must still carry egress rules", name)
		}
	}
}

// TestClusterServiceNamespace pins the recognized cluster service DNS
// spellings: canonical <svc>.<ns>.svc[.<cluster-domain>...] with any number
// of trailing labels, the bare <svc>.<ns>.svc form, trailing-dot FQDNs
// (normalized), and the deliberate rejects (single-label cluster domains,
// empty namespace labels, non-cluster hosts).
func TestClusterServiceNamespace(t *testing.T) {
	tests := []struct{ host, want string }{
		{"gw.agentrunner-egress.svc.cluster.local", "agentrunner-egress"},
		{"GW.Agentrunner-Egress.SVC.Cluster.Local", "agentrunner-egress"},
		{"gw.agentrunner-egress.svc.cluster.local.", "agentrunner-egress"},
		{" gw.agentrunner-egress.svc.cluster.local ", "agentrunner-egress"},
		{"gw.ns.svc.custom.domain", "ns"},
		{"gw.ns.svc", "ns"},
		{"gw.ns.svc.", "ns"},
		{"gw.ns.svc.local", ""},        // "svc" not in suffix position: unsupported
		{"svc.ns.svc", "ns"},           // "svc" in suffix position; ambiguous but scoped
		{"svc..svc.cluster.local", ""}, // empty namespace label
		{"gw..svc", ""},                // empty namespace label (bare form)
		{"ns.svc", ""},                 // too few labels
		{"gw.ns.internal", ""},
		{"example.com", ""},
		{"svc", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := clusterServiceNamespace(tc.host); got != tc.want {
			t.Errorf("clusterServiceNamespace(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func intPtr(v int) *int { return &v }

func boolPtr(v bool) *bool { return &v }

// TestRenderContainerResources pins the explicit small resources blocks on
// every helper container in the runner pod (GKE Autopilot defaults
// resource-less containers to 500m CPU / 2Gi memory / 1Gi ephemeral-storage,
// which massively over-reserves per runner pod). The agent sidecar is
// excluded: its resources pass through from the toolchain CRD.
func TestRenderContainerResources(t *testing.T) {
	// listenerContainer extracts the fixed `listener` container from the
	// rendered spec.listenerTemplate (the ARC v2 listener Deployment's pod
	// template; the injected container is named `listener`).
	listenerContainer := func(t *testing.T, bundle *Bundle) K8sObject {
		t.Helper()
		lt, ok := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["listenerTemplate"].(K8sObject)
		if !ok {
			t.Fatalf("missing spec.listenerTemplate: %#v", bundle.AutoscalingRunnerSet["spec"].(K8sObject)["listenerTemplate"])
		}
		containers, ok := lt["spec"].(K8sObject)["containers"].([]K8sObject)
		if !ok || len(containers) != 1 {
			t.Fatalf("listenerTemplate.spec.containers: expected exactly one container, got %#v", lt["spec"].(K8sObject)["containers"])
		}
		c := containers[0]
		if c["name"] != "listener" {
			t.Fatalf("listenerTemplate container name = %v, want listener", c["name"])
		}
		return c
	}

	check := func(t *testing.T, name string, c K8sObject, wantReq, wantLim K8sObject) {
		t.Helper()
		res, ok := c["resources"].(K8sObject)
		if !ok || len(res) == 0 {
			t.Fatalf("container %q: missing resources block: %#v", name, c["resources"])
		}
		for section, want := range map[string]K8sObject{"requests": wantReq, "limits": wantLim} {
			got, ok := res[section].(K8sObject)
			if !ok || len(got) == 0 {
				t.Fatalf("container %q: missing resources.%s: %#v", name, section, res[section])
			}
			for _, key := range []string{"cpu", "memory", "ephemeral-storage"} {
				if got[key] != want[key] {
					t.Fatalf("container %q resources.%s.%s = %v, want %v", name, section, key, got[key], want[key])
				}
			}
			if len(got) != 3 {
				t.Fatalf("container %q resources.%s has unexpected keys: %#v", name, section, got)
			}
		}
	}
	wantDP := K8sObject{"cpu": "50m", "memory": "64Mi", "ephemeral-storage": "128Mi"}
	wantDPLim := K8sObject{"cpu": "250m", "memory": "256Mi", "ephemeral-storage": "256Mi"}
	wantRunner := K8sObject{"cpu": "100m", "memory": "512Mi", "ephemeral-storage": "1Gi"}
	wantRunnerLim := K8sObject{"cpu": "1", "memory": "2Gi", "ephemeral-storage": "1Gi"}
	wantGhAuth := K8sObject{"cpu": "25m", "memory": "32Mi", "ephemeral-storage": "64Mi"}
	wantGhAuthLim := K8sObject{"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "64Mi"}
	wantListener := K8sObject{"cpu": "50m", "memory": "64Mi", "ephemeral-storage": "64Mi"}
	wantListenerLim := K8sObject{"cpu": "200m", "memory": "128Mi", "ephemeral-storage": "64Mi"}

	t.Run("static-mode", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		wantEnvoy := K8sObject{"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "128Mi"}
		wantEnvoyLim := K8sObject{"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "256Mi"}
		check(t, "envoy", sidecarByName(t, podSpec, "envoy"), wantEnvoy, wantEnvoyLim)
		check(t, "github-auth", sidecarByName(t, podSpec, "github-auth"), wantGhAuth, wantGhAuthLim)
		check(t, "runner", podSpec["containers"].([]K8sObject)[0], wantRunner, wantRunnerLim)
		check(t, "listener", listenerContainer(t, bundle), wantListener, wantListenerLim)

		// agent sidecar resources come from the toolchain pass-through, not the
		// small defaults (no ephemeral-storage in the toolchain spec here).
		agent := sidecarByName(t, podSpec, "agent")
		agentRes := agent["resources"].(K8sObject)
		got, ok := agentRes["requests"].(map[string]string)
		if !ok {
			t.Fatalf("agent requests should be the toolchain map, got %#v", agentRes["requests"])
		}
		if got["cpu"] != "2" || got["memory"] != "4Gi" {
			t.Fatalf("agent requests should pass through toolchain values, got %#v", got)
		}
		if _, has := got["ephemeral-storage"]; has {
			t.Fatal("agent resources must not inject small default ephemeral-storage")
		}
	})

	t.Run("dynamic-mode", func(t *testing.T) {
		bundle, _, _ := envoyRenderBundle(t)
		podSpec := envoyPodSpec(t, bundle)
		check(t, "decision-point", sidecarByName(t, podSpec, "decision-point"), wantDP, wantDPLim)
		wantEnvoy := K8sObject{"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "128Mi"}
		wantEnvoyLim := K8sObject{"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "256Mi"}
		check(t, "envoy", sidecarByName(t, podSpec, "envoy"), wantEnvoy, wantEnvoyLim)
		check(t, "github-auth", sidecarByName(t, podSpec, "github-auth"), wantGhAuth, wantGhAuthLim)
		check(t, "runner", podSpec["containers"].([]K8sObject)[0], wantRunner, wantRunnerLim)
		check(t, "listener", listenerContainer(t, bundle), wantListener, wantListenerLim)
	})

	// Pin the per-deployment override (issue #376): spec.runner.listenerResources
	// replaces the default listener resources block verbatim; each of
	// requests/limits passes through as map[string]string with no invented
	// defaults or key validation (toolchain-pass-through contract).
	t.Run("listener-resources-override", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Runner.ListenerResources = &v1alpha1.ResourceRequirements{
			Requests: map[string]string{"cpu": "100m", "memory": "256Mi"},
		}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		c := listenerContainer(t, bundle)
		res, ok := c["resources"].(K8sObject)
		if !ok {
			t.Fatalf("listener container missing resources block: %#v", c["resources"])
		}
		req, ok := res["requests"].(map[string]string)
		if !ok || req["cpu"] != "100m" || req["memory"] != "256Mi" || len(req) != 2 {
			t.Fatalf("listener requests should pass through verbatim, got %#v", res["requests"])
		}
		if _, has := res["limits"]; has {
			t.Fatalf("unset limits must not render a block, got %#v", res["limits"])
		}
		if _, has := req["ephemeral-storage"]; has {
			t.Fatalf("override must not inject the default ephemeral-storage key, got %#v", req)
		}
	})

	// Pin the deliberate behavior when the (optional) toolchain resources are
	// omitted: the agent sidecar renders with no resources block at all (on
	// GKE Autopilot the platform defaults then apply); sizing an arbitrary
	// agent workload is left to the toolchain author rather than defaulted.
	t.Run("agent-without-toolchain-resources", func(t *testing.T) {
		dep, tc := sampleInputs()
		tc.Spec.Resources = v1alpha1.ResourceRequirements{}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		agent := sidecarByName(t, podSpec, "agent")
		if _, has := agent["resources"]; has {
			t.Fatalf("agent should render without a resources block when the toolchain omits resources, got %#v", agent["resources"])
		}
		// Helper containers keep their fixed small blocks regardless.
		wantEnvoy := K8sObject{"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "128Mi"}
		wantEnvoyLim := K8sObject{"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "256Mi"}
		check(t, "envoy", sidecarByName(t, podSpec, "envoy"), wantEnvoy, wantEnvoyLim)
		check(t, "github-auth", sidecarByName(t, podSpec, "github-auth"), wantGhAuth, wantGhAuthLim)
		check(t, "runner", podSpec["containers"].([]K8sObject)[0], wantRunner, wantRunnerLim)
	})
}

// TestRenderPodRequestsEnv pins the issue #498 pod_requests telemetry: the
// render sums resources.requests across EVERY container in the rendered
// runner pod spec and injects the totals as AGENTRUNNER_POD_REQUESTS_* env
// on the agent sidecar. Envoy contributes in both modes (issue #500);
// a toolchain without requests leaves the totals unknown, so no env is
// injected at all rather than under-reporting.
func TestRenderPodRequestsEnv(t *testing.T) {
	const (
		envCPU = "AGENTRUNNER_POD_REQUESTS_CPU_MILLIS"
		envMem = "AGENTRUNNER_POD_REQUESTS_MEM_BYTES"
		envEph = "AGENTRUNNER_POD_REQUESTS_EPHEMERAL_BYTES"
	)

	hasAnyPodRequestsEnv := func(t *testing.T, podSpec K8sObject) bool {
		t.Helper()
		env := containerEnvByName(sidecarByName(t, podSpec, "agent"))
		for _, k := range []string{envCPU, envMem, envEph} {
			if _, ok := env[k]; ok {
				return true
			}
		}
		return false
	}

	// Dynamic mode: runner 100m + github-auth 25m + toolchain agent 2 (2000m)
	// + decision-point 50m + envoy 100m = 2275m; memory
	// 512Mi+32Mi+4Gi+64Mi+128Mi = 5066719232; ephemeral
	// 1Gi+64Mi+128Mi+128Mi = 1409286144.
	t.Run("dynamic-mode", func(t *testing.T) {
		bundle, _, _ := envoyRenderBundle(t)
		podSpec := envoyPodSpec(t, bundle)
		env := containerEnvByName(sidecarByName(t, podSpec, "agent"))
		if env[envCPU] != "2275" {
			t.Fatalf("%s = %q, want 2275", envCPU, env[envCPU])
		}
		if env[envMem] != "5066719232" {
			t.Fatalf("%s = %q, want 5066719232", envMem, env[envMem])
		}
		if env[envEph] != "1409286144" {
			t.Fatalf("%s = %q, want 1409286144", envEph, env[envEph])
		}
	})

	// Static mode (issue #500): the envoy enforcement sidecar consumes real
	// schedulable capacity here too, so it is IN scope: runner 100m +
	// github-auth 25m + envoy 100m + toolchain agent 2000m = 2225m;
	// memory 512Mi+32Mi+128Mi+4Gi = 4999610368; ephemeral
	// 1Gi+64Mi+128Mi = 1275068416.
	t.Run("static-mode-includes-envoy", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		env := containerEnvByName(sidecarByName(t, podSpec, "agent"))
		if env[envCPU] != "2225" {
			t.Fatalf("%s = %q, want 2225", envCPU, env[envCPU])
		}
		if env[envMem] != "4999610368" {
			t.Fatalf("%s = %q, want 4999610368", envMem, env[envMem])
		}
		if env[envEph] != "1275068416" {
			t.Fatalf("%s = %q, want 1275068416", envEph, env[envEph])
		}
	})

	// Unknown => omit: a toolchain without requests renders the agent
	// sidecar resource-less, so the true totals are unknowable and no env is
	// injected (rather than under-reporting).
	t.Run("toolchain-without-resources-omits-env", func(t *testing.T) {
		dep, tc := sampleInputs()
		tc.Spec.Resources = v1alpha1.ResourceRequirements{}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		if hasAnyPodRequestsEnv(t, podSpec) {
			t.Fatal("agent sidecar must not carry AGENTRUNNER_POD_REQUESTS_* env when the toolchain omits requests")
		}
	})

	// Unknown => omit also covers a toolchain that sets only limits (no
	// requests block on the agent sidecar).
	t.Run("toolchain-limits-only-omits-env", func(t *testing.T) {
		dep, tc := sampleInputs()
		tc.Spec.Resources = v1alpha1.ResourceRequirements{
			Limits: map[string]string{"cpu": "4", "memory": "8Gi"},
		}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		if hasAnyPodRequestsEnv(t, podSpec) {
			t.Fatal("agent sidecar must not carry AGENTRUNNER_POD_REQUESTS_* env when the toolchain sets only limits")
		}
	})
}

// auditExpectedTotals independently recomputes the expected
// AGENTRUNNER_POD_REQUESTS_* totals from a rendered pod spec, mirroring
// podRequestsTotals's Kubernetes/Autopilot scheduling math: plain containers
// and initContainers with restartPolicy: Always (native sidecars) sum into
// the steady state; any other initContainer is one-shot and feeds a
// per-dimension max, and the expectation is max(steady_sum,
// max_one_shot_init) per dimension. ok is false when any container lacks a
// parseable requests block — the documented unknown ⇒ omit contract where
// the render omits the env entirely instead of under-reporting. Requests
// blocks missing individual keys contribute 0 for those dimensions (K8s
// treats unspecified request keys as 0).
func auditExpectedTotals(t *testing.T, podSpec K8sObject) (want [3]int64, ok bool) {
	t.Helper()
	dims := []struct {
		key  string
		pick func(resource.Quantity) int64
	}{
		{"cpu", func(q resource.Quantity) int64 { return q.MilliValue() }},
		{"memory", func(q resource.Quantity) int64 { return q.Value() }},
		{"ephemeral-storage", func(q resource.Quantity) int64 { return q.Value() }},
	}
	var steady, maxOneShot [3]int64
	for _, key := range []string{"containers", "initContainers"} {
		list, _ := podSpec[key].([]K8sObject)
		for _, c := range list {
			// Accept both representations of requests: literal K8sObject
			// builders and the toolchain pass-through's map[string]string
			// (same shapes containerRequestTotals decodes in production).
			var reqs map[string]any
			res, hasRes := c["resources"].(K8sObject)
			if hasRes {
				switch r := res["requests"].(type) {
				case K8sObject:
					reqs = make(map[string]any, len(r))
					for k, v := range r {
						reqs[k] = v
					}
				case map[string]string:
					reqs = make(map[string]any, len(r))
					for k, v := range r {
						reqs[k] = v
					}
				}
			}
			if reqs == nil {
				// Unknown: the render omits the env entirely; the audit
				// asserts env absence instead of fataling.
				return [3]int64{}, false
			}
			var totals [3]int64
			for i, dim := range dims {
				raw, exists := reqs[dim.key]
				if !exists {
					continue
				}
				q, err := resource.ParseQuantity(fmt.Sprint(raw))
				if err != nil {
					return [3]int64{}, false
				}
				totals[i] = dim.pick(q)
			}
			if key == "containers" || c["restartPolicy"] == "Always" {
				for i := range totals {
					steady[i] += totals[i]
				}
				continue
			}
			for i := range totals {
				if totals[i] > maxOneShot[i] {
					maxOneShot[i] = totals[i]
				}
			}
		}
	}
	for i := range steady {
		if maxOneShot[i] > steady[i] {
			steady[i] = maxOneShot[i]
		}
	}
	return steady, true
}

// TestRenderPodRequestsSpecAudit is the issue #500 anti-drift guard: for
// BOTH egress modes it recomputes the expected AGENTRUNNER_POD_REQUESTS_*
// totals over every container in the rendered runner pod spec (containers +
// initContainers) — the same scope the render sums over — using the same
// classification podRequestsTotals applies (steady-state sum plus per-dimension
// max(steady, one-shot init)), and asserts the injected env equals that
// expectation. Any container added to the runner pod spec in the future that
// escapes the sum fails this test instead of silently under-reporting. A
// resource-less pod-spec container (the agent sidecar when the toolchain
// omits resources) makes the totals unknown, and the guard then asserts the
// env is absent — the documented unknown ⇒ omit contract. The listener
// container lives in the listenerTemplate Deployment, not the runner pod, so
// it never appears in podSpec.
func TestRenderPodRequestsSpecAudit(t *testing.T) {
	const (
		envCPU = "AGENTRUNNER_POD_REQUESTS_CPU_MILLIS"
		envMem = "AGENTRUNNER_POD_REQUESTS_MEM_BYTES"
		envEph = "AGENTRUNNER_POD_REQUESTS_EPHEMERAL_BYTES"
	)

	audit := func(t *testing.T, bundle *Bundle) {
		t.Helper()
		podSpec := envoyPodSpec(t, bundle)
		seen := 0
		for _, key := range []string{"containers", "initContainers"} {
			list, _ := podSpec[key].([]K8sObject)
			seen += len(list)
		}
		if seen < 2 {
			t.Fatalf("expected multiple containers in the runner pod spec, saw %d", seen)
		}
		want, known := auditExpectedTotals(t, podSpec)
		env := containerEnvByName(sidecarByName(t, podSpec, "agent"))
		if !known {
			// Unknown ⇒ omit: some pod-spec container has no parseable
			// requests block, so the render must omit the env entirely.
			for _, key := range []string{envCPU, envMem, envEph} {
				if got, ok := env[key]; ok {
					t.Fatalf("%s = %q, want absent (a pod-spec container has no requests block; totals unknown ⇒ omit)", key, got)
				}
			}
			return
		}
		for i, key := range []string{envCPU, envMem, envEph} {
			if got := env[key]; got != strconv.FormatInt(want[i], 10) {
				t.Fatalf("%s = %q, want %d (max(steady-state sum, one-shot init totals) over pod-spec containers' resources.requests)", key, got, want[i])
			}
		}
	}

	t.Run("static-mode", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		audit(t, bundle)
	})

	t.Run("dynamic-mode", func(t *testing.T) {
		bundle, _, _ := envoyRenderBundle(t)
		audit(t, bundle)
	})

	t.Run("static-mode-resource-less-toolchain-takes-unknown-path", func(t *testing.T) {
		// Exercises the audit closure's unknown ⇒ omit branch: with the
		// toolchain setting no resources at all, the agent sidecar renders
		// without a resources block, totals are unknown, and the env must
		// be absent (the sampleInputs/envoyRenderBundle fixtures above all
		// set requests, so they always take the known path).
		dep, tc := sampleInputs()
		tc.Spec.Resources = v1alpha1.ResourceRequirements{}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := envoyPodSpec(t, bundle)
		if _, known := auditExpectedTotals(t, podSpec); known {
			t.Fatal("expected unknown totals for a resource-less toolchain, got known")
		}
		audit(t, bundle)
	})
}

// TestAuditExpectedTotals pins the audit's independent reimplementation of
// podRequestsTotals's K8s/Autopilot scheduling math: steady-state sum over
// containers + restartPolicy: Always initContainers, per-dimension
// max(steady, one-shot init) over remaining initContainers, and unknown
// (⇒ omit) when any container lacks a parseable requests block.
func TestAuditExpectedTotals(t *testing.T) {
	podSpec := func(cs, ics []K8sObject) K8sObject {
		return K8sObject{"containers": cs, "initContainers": ics}
	}
	reqs := func(cpu, mem, eph string) K8sObject {
		return K8sObject{"resources": K8sObject{"requests": map[string]string{
			"cpu": cpu, "memory": mem, "ephemeral-storage": eph,
		}}}
	}
	const (
		gib = 1073741824
		mib = 1048576
	)

	t.Run("steady-sum-beats-smaller-one-shots", func(t *testing.T) {
		// steady = 100m/1Gi/1Gi (container) + 50m/128Mi/64Mi (Always
		// sidecar) = 150m/1Gi+128Mi/1Gi+64Mi; one-shot 2000m/512Mi/512Mi
		// exceeds steady on CPU only, so the other dims keep the sum.
		spec := podSpec(
			[]K8sObject{reqs("100m", "1Gi", "1Gi")},
			[]K8sObject{
				{"name": "sidecar", "restartPolicy": "Always", "resources": reqs("50m", "128Mi", "64Mi")["resources"]},
				{"name": "one-shot", "resources": reqs("2", "512Mi", "512Mi")["resources"]},
			},
		)
		got, ok := auditExpectedTotals(t, spec)
		if !ok {
			t.Fatal("expected known totals")
		}
		wantCPU := int64(2000)
		wantMem := int64(gib + 128*mib)
		wantEph := int64(gib + 64*mib)
		if got != [3]int64{wantCPU, wantMem, wantEph} {
			t.Fatalf("totals = %v, want [%d %d %d]", got, wantCPU, wantMem, wantEph)
		}
	})

	t.Run("one-shot-beats-steady-per-dimension", func(t *testing.T) {
		// steady = 100m/512Mi/512Mi; one-shot 4/8Gi/4Gi exceeds every
		// dimension, so the max wins outright.
		spec := podSpec(
			[]K8sObject{reqs("100m", "512Mi", "512Mi")},
			[]K8sObject{{"name": "one-shot", "resources": reqs("4", "8Gi", "4Gi")["resources"]}},
		)
		got, ok := auditExpectedTotals(t, spec)
		if !ok {
			t.Fatal("expected known totals")
		}
		want := [3]int64{4000, 8 * gib, 4 * gib}
		if got != want {
			t.Fatalf("totals = %v, want %v", got, want)
		}
	})

	t.Run("multiple-one-shots-max-per-dimension", func(t *testing.T) {
		// steady = 100m/512Mi/512Mi; one-shot maxes independently per
		// dimension: cpu 2, memory 4Gi, ephemeral 1Gi.
		spec := podSpec(
			[]K8sObject{reqs("100m", "512Mi", "512Mi")},
			[]K8sObject{
				{"name": "a", "resources": reqs("2", "512Mi", "64Mi")["resources"]},
				{"name": "b", "resources": reqs("1", "4Gi", "1Gi")["resources"]},
			},
		)
		got, ok := auditExpectedTotals(t, spec)
		if !ok {
			t.Fatal("expected known totals")
		}
		want := [3]int64{2000, 4 * gib, gib}
		if got != want {
			t.Fatalf("totals = %v, want %v", got, want)
		}
	})

	t.Run("missing-request-key-counts-as-zero", func(t *testing.T) {
		spec := podSpec(
			[]K8sObject{{"resources": K8sObject{"requests": map[string]string{"cpu": "250m"}}}},
			[]K8sObject{{"restartPolicy": "Always", "resources": reqs("100m", "64Mi", "64Mi")["resources"]}},
		)
		got, ok := auditExpectedTotals(t, spec)
		if !ok {
			t.Fatal("expected known totals")
		}
		want := [3]int64{350, 64 * mib, 64 * mib}
		if got != want {
			t.Fatalf("totals = %v, want %v", got, want)
		}
	})

	t.Run("no-resources-block-is-unknown", func(t *testing.T) {
		spec := podSpec(
			[]K8sObject{reqs("100m", "1Gi", "1Gi")},
			[]K8sObject{{"name": "agent"}},
		)
		if got, ok := auditExpectedTotals(t, spec); ok || got != ([3]int64{}) {
			t.Fatalf("expected unknown totals, got %v, ok=%v", got, ok)
		}
	})

	t.Run("limits-only-block-is-unknown", func(t *testing.T) {
		spec := podSpec(
			[]K8sObject{{"resources": K8sObject{"limits": map[string]string{"cpu": "1"}}}},
			[]K8sObject{},
		)
		if got, ok := auditExpectedTotals(t, spec); ok || got != ([3]int64{}) {
			t.Fatalf("expected unknown totals, got %v, ok=%v", got, ok)
		}
	})

	t.Run("unparseable-quantity-is-unknown", func(t *testing.T) {
		spec := podSpec(
			[]K8sObject{{"resources": K8sObject{"requests": map[string]string{"cpu": "lots"}}}},
			[]K8sObject{},
		)
		if got, ok := auditExpectedTotals(t, spec); ok || got != ([3]int64{}) {
			t.Fatalf("expected unknown totals, got %v, ok=%v", got, ok)
		}
	})
}

func TestRenderToolchainMismatch(t *testing.T) {
	dep, tc := sampleInputs()
	tc.Metadata.Name = "python-3.12"
	if _, err := Render(dep, tc, Options{}); err == nil {
		t.Fatal("expected toolchain mismatch error")
	}
}

func TestRenderGitHubAppEnvResolution(t *testing.T) {
	findEnv := func(b *Bundle, name string) (K8sObject, bool) {
		inits := b.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
		for _, ic := range inits {
			if ic["name"] != "github-auth" {
				continue
			}
			for _, e := range ic["env"].([]K8sObject) {
				if e["name"] == name {
					return e, true
				}
			}
		}
		return nil, false
	}

	t.Run("secret fallback when inline and configmap omitted", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.GitHubAppID = ""
		dep.Spec.Agent.GitHubInstallID = ""

		b, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		appIDEnv, ok := findEnv(b, "GITHUB_APP_ID")
		if !ok {
			t.Fatal("missing GITHUB_APP_ID")
		}
		secRef := appIDEnv["valueFrom"].(K8sObject)["secretKeyRef"].(K8sObject)
		if secRef["name"] != "review-bot-key" || secRef["key"] != "github_app_id" || secRef["optional"] != true {
			t.Fatalf("unexpected secretKeyRef: %#v", secRef)
		}
	})

	t.Run("configmap takes precedence over secret fallback", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.GitHubAppID = ""
		dep.Spec.Agent.GitHubInstallID = ""
		dep.Spec.Agent.GitHubAppConfigMapRef = &v1alpha1.ConfigMapKeyRef{ConfigMapName: "review-bot-meta"}

		b, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		installEnv, ok := findEnv(b, "GITHUB_APP_INSTALLATION_ID")
		if !ok {
			t.Fatal("missing GITHUB_APP_INSTALLATION_ID")
		}
		cmRef := installEnv["valueFrom"].(K8sObject)["configMapKeyRef"].(K8sObject)
		if cmRef["name"] != "review-bot-meta" || cmRef["key"] != "github_app_installation_id" || cmRef["optional"] != true {
			t.Fatalf("unexpected configMapKeyRef: %#v", cmRef)
		}
	})
}

func TestRenderModeEgressAndServiceAccount(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Mode = v1alpha1.AgentModeSuggest
	dep.Spec.Agent.EgressAllowlist = []string{"staging.internal.example", "proxy.golang.org"}
	dep.Spec.Runner.ServiceAccountName = "deploy-verifier-ro"

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	var rtCfg AgentRuntimeConfig
	agentData := bundle.AgentConfigMap["data"].(map[string]string)
	if err := json.Unmarshal([]byte(agentData["config.json"]), &rtCfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	if rtCfg.Mode != v1alpha1.AgentModeSuggest {
		t.Fatalf("config.json mode = %q, want %q", rtCfg.Mode, v1alpha1.AgentModeSuggest)
	}

	bootstrapYAML := staticEgressBootstrap(t, bundle)
	if !strings.Contains(bootstrapYAML, "domains: ['staging.internal.example', 'staging.internal.example:443']") {
		t.Fatalf("static envoy bootstrap missing deployment egress host:\n%s", bootstrapYAML)
	}
	if got := strings.Count(bootstrapYAML, "domains: ['proxy.golang.org',"); got != 1 {
		t.Fatalf("expected deduplicated proxy.golang.org virtual host, got %d occurrences:\n%s", got, bootstrapYAML)
	}

	podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
	if podSpec["serviceAccountName"] != "deploy-verifier-ro" {
		t.Fatalf("serviceAccountName = %v, want deploy-verifier-ro", podSpec["serviceAccountName"])
	}
	var agentMode string
	for _, ic := range podSpec["initContainers"].([]K8sObject) {
		if ic["name"] != "agent" {
			continue
		}
		for _, e := range ic["env"].([]K8sObject) {
			if e["name"] == "AGENTRUNNER_MODE" {
				agentMode, _ = e["value"].(string)
			}
		}
	}
	if agentMode != v1alpha1.AgentModeSuggest {
		t.Fatalf("AGENTRUNNER_MODE = %q, want %q", agentMode, v1alpha1.AgentModeSuggest)
	}
}

func TestRenderProtectedBranches(t *testing.T) {
	t.Run("omitted stays nil in config.json", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		var rtCfg AgentRuntimeConfig
		if err := json.Unmarshal([]byte(bundle.AgentConfigMap["data"].(map[string]string)["config.json"]), &rtCfg); err != nil {
			t.Fatalf("unmarshal config.json: %v", err)
		}
		if rtCfg.ProtectedBranches != nil {
			t.Fatalf("expected omitted ProtectedBranches to stay nil, got %v", *rtCfg.ProtectedBranches)
		}
	})

	t.Run("custom list is preserved in config.json", func(t *testing.T) {
		dep, tc := sampleInputs()
		custom := []string{"main", "release"}
		dep.Spec.Agent.ProtectedBranches = &custom
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		var rtCfg AgentRuntimeConfig
		if err := json.Unmarshal([]byte(bundle.AgentConfigMap["data"].(map[string]string)["config.json"]), &rtCfg); err != nil {
			t.Fatalf("unmarshal config.json: %v", err)
		}
		if rtCfg.ProtectedBranches == nil || len(*rtCfg.ProtectedBranches) != 2 || (*rtCfg.ProtectedBranches)[1] != "release" {
			t.Fatalf("expected custom protectedBranches, got %+v", rtCfg.ProtectedBranches)
		}
	})

	t.Run("explicit empty slice renders empty JSON array", func(t *testing.T) {
		dep, tc := sampleInputs()
		empty := []string{}
		dep.Spec.Agent.ProtectedBranches = &empty
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		cfgJSON := bundle.AgentConfigMap["data"].(map[string]string)["config.json"]
		if !strings.Contains(cfgJSON, `"protectedBranches": []`) {
			t.Fatalf("expected explicit empty protectedBranches array in config.json, got:\n%s", cfgJSON)
		}
		var rtCfg AgentRuntimeConfig
		if err := json.Unmarshal([]byte(cfgJSON), &rtCfg); err != nil {
			t.Fatalf("unmarshal config.json: %v", err)
		}
		if rtCfg.ProtectedBranches == nil || len(*rtCfg.ProtectedBranches) != 0 {
			t.Fatalf("expected empty non-nil ProtectedBranches slice, got %+v", rtCfg.ProtectedBranches)
		}
	})
}

func TestRenderAllowedModels(t *testing.T) {
	t.Run("omitted stays nil in config.json", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		var rtCfg AgentRuntimeConfig
		if err := json.Unmarshal([]byte(bundle.AgentConfigMap["data"].(map[string]string)["config.json"]), &rtCfg); err != nil {
			t.Fatalf("unmarshal config.json: %v", err)
		}
		if rtCfg.AllowedModels != nil {
			t.Fatalf("expected omitted allowedModels to stay nil, got %v", rtCfg.AllowedModels)
		}
	})

	t.Run("configured list is propagated to config.json", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.AllowedModels = []string{"claude-haiku-4-5", "flint"}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		cfgJSON := bundle.AgentConfigMap["data"].(map[string]string)["config.json"]
		if !strings.Contains(cfgJSON, `"allowedModels"`) || !strings.Contains(cfgJSON, `"claude-haiku-4-5"`) || !strings.Contains(cfgJSON, `"flint"`) {
			t.Fatalf("expected allowedModels in config.json, got:\n%s", cfgJSON)
		}
		var rtCfg AgentRuntimeConfig
		if err := json.Unmarshal([]byte(cfgJSON), &rtCfg); err != nil {
			t.Fatalf("unmarshal config.json: %v", err)
		}
		if len(rtCfg.AllowedModels) != 2 || rtCfg.AllowedModels[0] != "claude-haiku-4-5" || rtCfg.AllowedModels[1] != "flint" {
			t.Fatalf("expected allowedModels [claude-haiku-4-5 flint], got %+v", rtCfg.AllowedModels)
		}
	})
}

func TestRenderSessionSink(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint: "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions",
		// EGR-14a: tokenless here — credentialed session sinks (and the
		// SESSION_SINK_TOKEN env removal) are covered by the dedicated
		// credential-proxy tests in envoy_credential_proxy_test.go.
	}

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	var rtCfg AgentRuntimeConfig
	if err := json.Unmarshal([]byte(bundle.AgentConfigMap["data"].(map[string]string)["config.json"]), &rtCfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	if rtCfg.SessionSinkEndpoint != "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions" {
		t.Fatalf("SessionSinkEndpoint = %q, want configured URL", rtCfg.SessionSinkEndpoint)
	}
	if rtCfg.Attribution["sessionKind"] != "x-session-kind" || rtCfg.Attribution["sessionName"] != "x-session-name" {
		t.Fatalf("missing session attribution headers in config.json: %+v", rtCfg.Attribution)
	}

	// The session sink is an in-cluster endpoint (EGR-06): its http:// port
	// gets a namespaceSelector-scoped rule instead of the internet-wide ports
	// rule, and — because in-cluster/NO_PROXY hosts get no plain-HTTP allow
	// route (EGR-10a) — its vhost lists only the bare host plus :443; the
	// explicit :8090 port is denied (the vhost carries only the per-host 403
	// deny route, and unmatched absolute-form requests fall through to the
	// deny-all 403 — same EGRESS_HOST_NOT_ALLOWED posture either way).
	if !strings.Contains(staticEgressBootstrap(t, bundle), "domains: ['session-hub.session-system.svc.cluster.local', 'session-hub.session-system.svc.cluster.local:443']") {
		t.Fatalf("static envoy bootstrap missing sessionSink domain:\n%s", staticEgressBootstrap(t, bundle))
	}

	// The session sink is an in-cluster endpoint (EGR-06): its port gets a
	// namespaceSelector-scoped rule instead of the internet-wide ports rule.
	egressRules := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	ports := egressRules[1]["ports"].([]K8sObject)
	for _, p := range ports {
		if p["port"] == 8090 {
			t.Fatalf("sessionSink port 8090 must not ride the global ports rule (EGR-06): %#v", ports)
		}
	}
	if !netPolicyHasScopedPort(t, bundle, "session-system", 8090) {
		t.Fatalf("NetworkPolicy missing namespaceSelector rule for session-system:8090, egress=%#v", egressRules)
	}

	findAgentEnv := func(b *Bundle, name string) (K8sObject, bool) {
		inits := b.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
		for _, ic := range inits {
			if ic["name"] != "agent" {
				continue
			}
			for _, e := range ic["env"].([]K8sObject) {
				if e["name"] == name {
					return e, true
				}
			}
		}
		return nil, false
	}

	if env, ok := findAgentEnv(bundle, "NO_PROXY"); !ok || !strings.Contains(env["value"].(string), "session-hub.session-system.svc.cluster.local") {
		t.Fatalf("NO_PROXY missing sessionSink host: %#v", env)
	}
	if _, ok := findAgentEnv(bundle, "SESSION_SINK_TOKEN"); ok {
		t.Fatal("tokenless session sink must not render SESSION_SINK_TOKEN")
	}
}

func TestRenderSessionSinkAttachDirtyPatch(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:         "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions",
		AttachDirtyPatch: true,
		MaxPatchBytes:    1234,
	}

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	cfgJSON := bundle.AgentConfigMap["data"].(map[string]string)["config.json"]
	if !strings.Contains(cfgJSON, `"sessionSinkAttachDirtyPatch": true`) {
		t.Fatalf("expected sessionSinkAttachDirtyPatch in config.json, got:\n%s", cfgJSON)
	}
	if !strings.Contains(cfgJSON, `"sessionSinkMaxPatchBytes": 1234`) {
		t.Fatalf("expected sessionSinkMaxPatchBytes in config.json, got:\n%s", cfgJSON)
	}
	var rtCfg AgentRuntimeConfig
	if err := json.Unmarshal([]byte(cfgJSON), &rtCfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	if !rtCfg.SessionSinkAttachDirtyPatch {
		t.Fatalf("SessionSinkAttachDirtyPatch = false, want true")
	}
	if rtCfg.SessionSinkMaxPatchBytes != 1234 {
		t.Fatalf("SessionSinkMaxPatchBytes = %d, want 1234", rtCfg.SessionSinkMaxPatchBytes)
	}
}

func TestRenderSessionSinkFlushIntervalSeconds(t *testing.T) {
	findAgentEnv := func(b *Bundle, name string) (K8sObject, bool) {
		inits := b.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
		for _, ic := range inits {
			if ic["name"] != "agent" {
				continue
			}
			for _, e := range ic["env"].([]K8sObject) {
				if e["name"] == name {
					return e, true
				}
			}
		}
		return nil, false
	}

	t.Run("flushIntervalSeconds renders agent env var", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
			Endpoint:             "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions",
			FlushIntervalSeconds: 30,
		}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		env, ok := findAgentEnv(bundle, "AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS")
		if !ok {
			t.Fatal("missing AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS env var")
		}
		if env["value"] != "30" {
			t.Fatalf("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS = %v, want 30", env["value"])
		}
	})

	t.Run("unset flushIntervalSeconds omits env var", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
			Endpoint: "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions",
		}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		if _, ok := findAgentEnv(bundle, "AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS"); ok {
			t.Fatal("expected no AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS env var when unset")
		}
	})
}

func TestRenderMCPServers(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.MCPServerRefs = []v1alpha1.LocalRef{{Name: "internal-docs"}, {Name: "local-mcp"}}
	dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{
		{
			Name: "internal-docs", // override referenced server inline
			AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL:           "http://docs-mcp-v2.platform.svc.cluster.local:8095/mcp",
				AuthSecretRef: &v1alpha1.SecretRef{Name: "docs-mcp-v2-secret"},
				AgentsMD:      "Prefer internal-docs v2 endpoints.",
			},
		},
	}

	available := []*v1alpha1.AgenticRunnerMCPServer{
		{
			Metadata: v1alpha1.ObjectMeta{Name: "internal-docs", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL: "http://docs-mcp-v1.platform.svc.cluster.local:8080/mcp",
			},
		},
		{
			Metadata: v1alpha1.ObjectMeta{Name: "local-mcp", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerMCPServerSpec{
				Command:         "/usr/local/bin/local-mcp",
				Args:            []string{"--readonly"},
				EgressAllowlist: []string{"mcp-helper.internal.example"},
			},
		},
	}

	bundle, err := Render(dep, tc, Options{MCPServers: available})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	agentData := bundle.AgentConfigMap["data"].(map[string]string)
	if !strings.Contains(agentData["18-mcp-internal-docs.md"], "Prefer internal-docs v2 endpoints") {
		t.Fatalf("expected inline override agentsMd in 18-mcp-internal-docs.md, got %q", agentData["18-mcp-internal-docs.md"])
	}

	var rtCfg AgentRuntimeConfig
	if err := json.Unmarshal([]byte(agentData["config.json"]), &rtCfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	if len(rtCfg.MCPServers) != 2 {
		t.Fatalf("expected 2 resolved MCPServers, got %+v", rtCfg.MCPServers)
	}
	if rtCfg.MCPServers[0].Name != "internal-docs" ||
		// EGR-14a: the credentialed MCP URL is rewritten to its loopback
		// credential-proxy URL (base path preserved) and its
		// AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS env handle is cleared.
		rtCfg.MCPServers[0].URL != "http://127.0.0.1:10001/mcp/internal-docs/mcp" ||
		rtCfg.MCPServers[0].AuthTokenEnv != "" {
		t.Fatalf("unexpected inline-overridden MCPServer[0]: %+v", rtCfg.MCPServers[0])
	}
	if rtCfg.MCPServers[1].Name != "local-mcp" || rtCfg.MCPServers[1].Command != "/usr/local/bin/local-mcp" {
		t.Fatalf("unexpected MCPServer[1]: %+v", rtCfg.MCPServers[1])
	}

	bootstrapYAML := staticEgressBootstrap(t, bundle)
	// EGR-14a: this MCP carries an authSecretRef, so the bootstrap carries the
	// injected credential proxy and its YAML is re-marshaled (block-style
	// domain lists) — match on the bare host, not the rendered domain list.
	for _, want := range []string{"docs-mcp-v2.platform.svc.cluster.local", "mcp-helper.internal.example"} {
		if !strings.Contains(bootstrapYAML, want) {
			t.Fatalf("static envoy bootstrap missing host %q:\n%s", want, bootstrapYAML)
		}
	}

	// The MCP endpoint is an in-cluster endpoint (EGR-06): its port gets a
	// namespaceSelector-scoped rule instead of the internet-wide ports rule.
	egressRules := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	ports := egressRules[1]["ports"].([]K8sObject)
	for _, p := range ports {
		if p["port"] == 8095 {
			t.Fatalf("MCP port 8095 must not ride the global ports rule (EGR-06): %#v", ports)
		}
	}
	if !netPolicyHasScopedPort(t, bundle, "platform", 8095) {
		t.Fatalf("NetworkPolicy missing namespaceSelector rule for platform:8095, egress=%#v", egressRules)
	}

	findAgentEnv := func(name string) (K8sObject, bool) {
		inits := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
		for _, ic := range inits {
			if ic["name"] != "agent" {
				continue
			}
			for _, e := range ic["env"].([]K8sObject) {
				if e["name"] == name {
					return e, true
				}
			}
		}
		return nil, false
	}
	if env, ok := findAgentEnv("NO_PROXY"); !ok || !strings.Contains(env["value"].(string), "docs-mcp-v2.platform.svc.cluster.local") {
		t.Fatalf("NO_PROXY missing MCP host: %#v", env)
	}
	// EGR-14a: credentialed MCPs no longer render AGENTRUNNER_MCP_TOKEN_* env
	// vars — the bearer token rides the envoy credential-injection proxy.
	if _, ok := findAgentEnv("AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS"); ok {
		t.Fatal("credentialed MCP must not render AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS")
	}
}

func TestRenderMCPExternalNotInNoProxy(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{
		{
			Name: "internal-docs",
			AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL: "http://docs-mcp.platform.svc.cluster.local:8080/mcp",
			},
		},
		{
			Name: "external-saas",
			AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL: "https://mcp.external.example/mcp",
			},
		},
	}

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	bootstrapYAML := staticEgressBootstrap(t, bundle)
	for _, want := range []string{"docs-mcp.platform.svc.cluster.local", "mcp.external.example"} {
		wantStaticEgressHost(t, bootstrapYAML, want)
	}

	agentEnv := map[string]string{}
	inits := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
	for _, ic := range inits {
		if ic["name"] != "agent" {
			continue
		}
		for _, e := range ic["env"].([]K8sObject) {
			if v, ok := e["value"].(string); ok {
				agentEnv[e["name"].(string)] = v
			}
		}
	}

	for _, key := range []string{"NO_PROXY", "no_proxy", "JAVA_TOOL_OPTIONS"} {
		val := agentEnv[key]
		if !strings.Contains(val, "docs-mcp.platform.svc.cluster.local") {
			t.Fatalf("%s missing internal MCP host: %q", key, val)
		}
		if strings.Contains(val, "mcp.external.example") {
			t.Fatalf("%s must not bypass proxy for external MCP host: %q", key, val)
		}
	}
}

func TestIsInternalHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{host: "docs-mcp.platform.svc.cluster.local", want: true},
		{host: "docs-mcp.platform.svc", want: true},
		{host: "agent-gateway.internal", want: true},
		{host: "host.docker.internal", want: true},
		{host: "docs-mcp", want: true},
		{host: "127.0.0.1", want: true},
		{host: "10.0.0.5", want: true},
		{host: "192.168.1.10", want: true},
		{host: "::1", want: true},
		{host: "169.254.169.254", want: false},
		{host: "fe80::1", want: false},
		{host: "mcp.linear.app", want: false},
		{host: "8.8.8.8", want: false},
		{host: "2001:4860:4860::8888", want: false},
		{host: "", want: false},
	}

	for _, tc := range cases {
		if got := isInternalHost(tc.host); got != tc.want {
			t.Errorf("isInternalHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestRenderBuildCacheAndSecurityContext(t *testing.T) {
	t.Run("fsGroupChangePolicy OnRootMismatch is always set", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		secCtx := podSpec["securityContext"].(K8sObject)
		if secCtx["fsGroup"] != SharedFSGroup {
			t.Fatalf("expected fsGroup=%d, got %v", SharedFSGroup, secCtx["fsGroup"])
		}
		if secCtx["fsGroupChangePolicy"] != "OnRootMismatch" {
			t.Fatalf("expected fsGroupChangePolicy=OnRootMismatch, got %v", secCtx["fsGroupChangePolicy"])
		}
	})

	t.Run("BYO PVC mounts on agent sidecar only with composed subPath and readOnly override", func(t *testing.T) {
		dep, tc := sampleInputs()
		ro := true
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{
			Name:     "shared-cache",
			SubPath:  "my-repo",
			ReadOnly: &ro,
		}
		cache := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "shared-cache", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				PersistentVolumeClaim: &v1alpha1.PVCBuildCacheSpec{ClaimName: "filestore-pvc"},
				SubPath:               "go",
			},
		}

		bundle, err := Render(dep, tc, Options{BuildCache: cache})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		if bundle.BuildCacheName != "shared-cache" {
			t.Fatalf("expected BuildCacheName=shared-cache, got %q", bundle.BuildCacheName)
		}

		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		vols := podSpec["volumes"].([]K8sObject)
		var foundVol K8sObject
		for _, v := range vols {
			if v["name"] == "build-cache" {
				foundVol = v
				break
			}
		}
		if foundVol == nil {
			t.Fatalf("expected build-cache volume in podSpec.volumes: %#v", vols)
		}
		pvc := foundVol["persistentVolumeClaim"].(K8sObject)
		if pvc["claimName"] != "filestore-pvc" || pvc["readOnly"] != true {
			t.Fatalf("unexpected PVC volume source: %#v", pvc)
		}

		inits := podSpec["initContainers"].([]K8sObject)
		agentMounts := inits[2]["volumeMounts"].([]K8sObject)
		var foundAgentMount K8sObject
		for _, m := range agentMounts {
			if m["name"] == "build-cache" {
				foundAgentMount = m
				break
			}
		}
		if foundAgentMount == nil {
			t.Fatalf("expected build-cache mount on agent sidecar: %#v", agentMounts)
		}
		if foundAgentMount["mountPath"] != SharedCachePath || foundAgentMount["subPath"] != "go/my-repo" || foundAgentMount["readOnly"] != true {
			t.Fatalf("unexpected agent build-cache mount: %#v", foundAgentMount)
		}

		runnerMounts := podSpec["containers"].([]K8sObject)[0]["volumeMounts"].([]K8sObject)
		for _, m := range runnerMounts {
			if m["name"] == "build-cache" {
				t.Fatalf("did not expect build-cache mount on runner container: %#v", runnerMounts)
			}
		}
	})

	t.Run("hostPath backend and BuildCachePVC helper", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{Name: "node-cache"}
		hostCache := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "node-cache", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				HostPath: &v1alpha1.HostPathBuildCacheSpec{Path: "/var/lib/agentrunner-cache"},
			},
		}
		bundle, err := Render(dep, tc, Options{BuildCache: hostCache})
		if err != nil {
			t.Fatalf("Render hostPath failed: %v", err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		var foundHost K8sObject
		for _, v := range podSpec["volumes"].([]K8sObject) {
			if v["name"] == "build-cache" {
				foundHost = v["hostPath"].(K8sObject)
			}
		}
		if foundHost["path"] != "/var/lib/agentrunner-cache" || foundHost["type"] != "DirectoryOrCreate" {
			t.Fatalf("unexpected hostPath volume: %#v", foundHost)
		}
		if pvc := BuildCachePVC(hostCache, "actions-runners"); pvc != nil {
			t.Fatalf("expected BuildCachePVC=nil for hostPath, got %#v", pvc)
		}

		managed := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "shared-rwx", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				PersistentVolumeClaim: &v1alpha1.PVCBuildCacheSpec{
					StorageClassName: "standard-rwx",
					Size:             "25Gi",
				},
			},
		}
		pvcObj := BuildCachePVC(managed, "actions-runners")
		if pvcObj == nil {
			t.Fatal("expected managed PVC manifest")
		}
		if pvcObj["metadata"].(K8sObject)["name"] != "shared-rwx" {
			t.Fatalf("unexpected PVC name: %#v", pvcObj["metadata"])
		}
		spec := pvcObj["spec"].(K8sObject)
		if spec["storageClassName"] != "standard-rwx" {
			t.Fatalf("unexpected storageClassName: %#v", spec)
		}
		modes := spec["accessModes"].([]string)
		if len(modes) != 1 || modes[0] != "ReadWriteMany" {
			t.Fatalf("expected default ReadWriteMany accessMode, got %#v", modes)
		}
		storage := spec["resources"].(K8sObject)["requests"].(K8sObject)["storage"]
		if storage != "25Gi" {
			t.Fatalf("expected storage 25Gi, got %v", storage)
		}
	})

	t.Run("missing or mismatched buildCache returns error", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{Name: "shared-cache"}
		if _, err := Render(dep, tc, Options{}); err == nil || !strings.Contains(err.Error(), "shared-cache") {
			t.Fatalf("expected missing buildCache error, got %v", err)
		}

		other := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "wrong-name"},
			Spec:     v1alpha1.AgenticRunnerBuildCacheSpec{HostPath: &v1alpha1.HostPathBuildCacheSpec{Path: "/tmp/c"}},
		}
		if _, err := Render(dep, tc, Options{BuildCache: other}); err == nil || !strings.Contains(err.Error(), "wrong-name") {
			t.Fatalf("expected mismatched buildCache error, got %v", err)
		}
	})
}

// TestRenderStaticEnvoyModeUnchanged pins the default (static) render shape:
// an unset egress, an explicit mode: static, and mode: static alongside
// dynamic-only options (decision-point image, proctor address, Kubernetes-API
// CIDRs) must all produce the identical static-mode bundle. Squid is gone
// (EGR-00): backend: squid is rejected by Validate, so there is no longer a
// backend axis to keep unchanged.
func TestRenderStaticEnvoyModeUnchanged(t *testing.T) {
	baseDep, baseTC := sampleInputs()
	baseBundle, err := Render(baseDep, baseTC, Options{})
	if err != nil {
		t.Fatalf("baseline Render failed: %v", err)
	}
	baseJSON, err := json.Marshal(baseBundle.Objects())
	if err != nil {
		t.Fatalf("marshal baseline bundle: %v", err)
	}

	cases := []struct {
		name    string
		egress  *v1alpha1.EgressSpec
		options Options
	}{
		{name: "egress unset", egress: nil},
		{name: "explicit static mode", egress: &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeStatic}},
		{name: "explicit static mode with dynamic-only options set",
			egress: &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeStatic},
			options: Options{
				DefaultDecisionPointImage: "ghcr.io/org/decision-point:custom",
				EgressProctorAddress:      "proctor.example.com:9443",
				KubernetesAPIEgressCIDRs:  []string{"10.0.0.0/8"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dep, toolchain := sampleInputs()
			dep.Spec.Agent.Egress = tc.egress
			bundle, err := Render(dep, toolchain, tc.options)
			if err != nil {
				t.Fatalf("Render failed: %v", err)
			}
			if bundle.DecisionPointServiceAccount != nil || bundle.DecisionPointRole != nil || bundle.DecisionPointRoleBinding != nil || bundle.DecisionPointServerOptionsConfigMap != nil {
				t.Fatal("static mode must not emit decision-point objects")
			}
			got, err := json.Marshal(bundle.Objects())
			if err != nil {
				t.Fatalf("marshal bundle: %v", err)
			}
			if !bytes.Equal(got, baseJSON) {
				t.Fatalf("rendered bundle changed for static mode; diff:\nbase: %s\ngot:  %s", baseJSON, got)
			}
		})
	}

	// The deprecated backend: envoy alias must render the dynamic shape, not
	// the static one.
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Backend: v1alpha1.EgressBackendEnvoy}
	alias, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if alias.DecisionPointServiceAccount == nil {
		t.Fatal("backend: envoy alias must render the dynamic (decision-point) shape")
	}
}

// TestRenderStaticEnvoyShape pins the static-mode (default) pod shape:
// exactly one enforcement native sidecar (envoy), the 6-object bundle (no
// decision-point SA/Role/RoleBinding, no server-options ConfigMap), no
// kube-api-token volume, automount disabled, and a generated bootstrap that
// enforces the merged allowlist without ext_proc.
func TestRenderStaticEnvoyShape(t *testing.T) {
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	// Object set: exactly 6 objects in apply order.
	objects := bundle.Objects()
	if len(objects) != 6 {
		t.Fatalf("expected 6 objects, got %d", len(objects))
	}
	type objRef struct{ kind, name string }
	var refs []objRef
	for _, obj := range objects {
		kind, _ := obj["kind"].(string)
		name := obj["metadata"].(K8sObject)["name"].(string)
		refs = append(refs, objRef{kind, name})
	}
	want := []objRef{
		{"ConfigMap", "go-reviewer-agent-config"},
		{"ConfigMap", "go-reviewer-envoy-bootstrap"},
		{"NetworkPolicy", "go-reviewer-egress"},
		{"Role", "agentic-go-review-arc-manager"},
		{"RoleBinding", "agentic-go-review-arc-manager"},
		{"AutoscalingRunnerSet", "agentic-go-review"},
	}
	for i, w := range want {
		if refs[i] != w {
			t.Fatalf("object %d = %+v, want %+v", i, refs[i], w)
		}
	}

	podSpec := envoyPodSpec(t, bundle)
	inits := podSpec["initContainers"].([]K8sObject)
	var envoyCount int
	for _, ic := range inits {
		switch ic["name"] {
		case "envoy":
			envoyCount++
			if ic["restartPolicy"] != "Always" {
				t.Fatalf("envoy missing restartPolicy: Always (native sidecar)")
			}
		case "decision-point", "egress-proxy":
			t.Fatalf("%s sidecar must not render in static mode", ic["name"])
		}
	}
	if envoyCount != 1 {
		t.Fatalf("expected exactly one envoy native sidecar, got %d", envoyCount)
	}

	// No Kubernetes API access: no SA, automount off, and no projected
	// kube-api-token / server-options volumes.
	if _, ok := podSpec["serviceAccountName"]; ok {
		t.Fatalf("static pod must not set serviceAccountName, got %v", podSpec["serviceAccountName"])
	}
	if got := podSpec["automountServiceAccountToken"]; got != false {
		t.Fatalf("static pod automountServiceAccountToken = %#v, want false", got)
	}
	if got := podSpec["enableServiceLinks"]; got != false {
		t.Fatalf("static pod enableServiceLinks = %#v, want false", got)
	}
	vols := map[string]K8sObject{}
	for _, v := range podSpec["volumes"].([]K8sObject) {
		vols[v["name"].(string)] = v
	}
	for _, gone := range []string{"kube-api-token", "server-options", "egress-config", "proctor-ca", "proctor-token"} {
		if _, ok := vols[gone]; ok {
			t.Fatalf("static pod must not define the %q volume", gone)
		}
	}
	if bootstrapVol := vols["envoy-bootstrap"]["configMap"].(K8sObject); bootstrapVol["name"] != "go-reviewer-envoy-bootstrap" {
		t.Fatalf("envoy-bootstrap volume = %#v", vols["envoy-bootstrap"])
	}

	// Proxy env targets the loopback Envoy listener.
	agent := sidecarByName(t, podSpec, "agent")
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		for _, e := range agent["env"].([]K8sObject) {
			if e["name"] == key {
				if v, _ := e["value"].(string); v != "http://127.0.0.1:10000" {
					t.Fatalf("%s = %q, want http://127.0.0.1:10000", key, v)
				}
			}
		}
	}

	// Generated bootstrap: no ext_proc / decision-point plumbing (config-level
	// keys, not prose), the CONNECT invariants (including the absence of any
	// host-port stripping, which would make the port-scoped CONNECT route
	// unreachable), per-host virtual_hosts with :443-scoped CONNECT routes, and
	// the catch-all 403.
	y := staticEgressBootstrap(t, bundle)
	for _, unwanted := range []string{
		"name: envoy.filters.http.ext_proc",
		"strip_matching_host_port: true",
		"strip_any_host_port: true",
		"name: decision-point",
	} {
		if strings.Contains(y, unwanted) {
			t.Fatalf("static bootstrap must not contain %q", unwanted)
		}
	}
	for _, want := range []string{
		"port_value: 10000",
		"upgrade_type: \"CONNECT\"",
		"dns_cache_config:\n            name: egress-dns-cache",
		"domains: ['api.github.com', 'api.github.com:443']",
		"domains: ['proxy.golang.org', 'proxy.golang.org:443']",
		// The gateway endpoint pins a non-443 HTTPS port, so its virtual host
		// enumerates both allowed CONNECT ports (and its route regex allows
		// both, and nothing else).
		"domains: ['agent-gateway.internal', 'agent-gateway.internal:443', 'agent-gateway.internal:8443']",
		"regex: '(?i)^agent-gateway\\.internal(:443|:8443)$'",
		"connect_matcher: {}",
		// EGR-10a: the CONNECT authority regex must require an explicit
		// allowed port — a port-less alternative would let `CONNECT host`
		// (and every non-:443 target) through the allow route.
		"regex: '(?i)^api\\.github\\.com:443$'",
		"domains: [\"*\"]",
		"direct_response:",
		"status: 403",
		"x-agentrunner-egress-reason",
		"EGRESS_HOST_NOT_ALLOWED",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("static bootstrap missing %q:\n%s", want, y)
		}
	}
}

func TestOptionsEgressDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.DefaultEnvoyImage != DefaultEnvoyImage {
		t.Fatalf("expected DefaultEnvoyImage=%q, got %q", DefaultEnvoyImage, o.DefaultEnvoyImage)
	}
	if o.DefaultDecisionPointImage != DefaultDecisionPointImage {
		t.Fatalf("expected DefaultDecisionPointImage=%q, got %q", DefaultDecisionPointImage, o.DefaultDecisionPointImage)
	}
	if o.EgressProxyPort != DefaultEgressProxyPort {
		t.Fatalf("expected EgressProxyPort=%d, got %d", DefaultEgressProxyPort, o.EgressProxyPort)
	}
	if o.EgressProctorAddress != DefaultEgressProctorAddress {
		t.Fatalf("expected EgressProctorAddress=%q, got %q", DefaultEgressProctorAddress, o.EgressProctorAddress)
	}
	if o.EgressStrictPrivateBlock == nil || !*o.EgressStrictPrivateBlock {
		t.Fatal("expected EgressStrictPrivateBlock to default to true (default-on strict private block, EGR-05b)")
	}
	if len(o.KubernetesAPIEgressCIDRs) != 0 {
		t.Fatalf("expected KubernetesAPIEgressCIDRs to default to empty, got %v", o.KubernetesAPIEgressCIDRs)
	}
}

// TestStaticBootstrapAuthorityRegexesArePortScoped covers EGR-10a against
// the RENDERED static bootstrap (the regex builders live in the in-repo
// pkg/egresswire module, vendored from agentrunner-envoyegress, since issue
// #306): because the
// static bootstrap deliberately does NOT strip the host/authority port, the
// per-host CONNECT route regex must accept only an explicit allowed port
// (:443 plus any pinned external HTTPS endpoint port), and the plain-HTTP
// allow route must stay scoped to the host's declared http:// ports. A
// port-less alternative would silently allow CONNECT to allowlisted hosts on
// ANY port (the regression strip_any_host_port caused).
// TestStaticBootstrapRejectsTrailingDotHosts pins the trailing-dot FQDN
// posture for the static-mode bootstrap: a trailing-dot endpoint spelling
// (e.g. https://gw.ns.svc.cluster.local.:8443/v1) must hard-fail Render
// with an actionable message instead of being silently normalized. Go
// preserves the trailing dot when dialing (SNI / CONNECT :authority keep
// it), so a dot-less normalization would render a bootstrap whose
// :authority regexes and server_names never match — a per-host 403 deny
// with no render- or apply-time signal. Dynamic mode keeps working (the
// NetworkPolicy namespaceSelector scoping is mode-independent).
func TestStaticBootstrapRejectsTrailingDotHosts(t *testing.T) {
	for _, tc := range []struct{ name, endpoint, clusterAllowlistEntry, wantHost string }{
		{"gateway-endpoint", "https://agent-gateway.actions-runners.svc.cluster.local.:8443/v1", "", "agent-gateway.actions-runners.svc.cluster.local."},
		{"cluster-allowlist-entry", "", "sum.golang.org.", "sum.golang.org."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dep, tc2 := sampleInputs()
			opts := Options{}
			if tc.endpoint != "" {
				dep.Spec.Agent.Gateway.Endpoint = tc.endpoint
			}
			if tc.clusterAllowlistEntry != "" {
				opts = Options{ClusterEgressAllowlist: []string{tc.clusterAllowlistEntry}}
			}
			_, err := Render(dep, tc2, opts)
			if err == nil {
				t.Fatal("static Render must fail closed on a trailing-dot FQDN host")
			}
			for _, want := range []string{"trailing-dot", "drop the trailing dot", tc.wantHost} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("static Render error must be actionable (want %q in %q)", want, err)
				}
			}

			// Dynamic mode renders fine: the NetworkPolicy scoping is
			// unaffected by this static-bootstrap validation.
			dynDep, dynTC := sampleInputs()
			dynDep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
			if tc.endpoint != "" {
				dynDep.Spec.Agent.Gateway.Endpoint = tc.endpoint
			}
			if _, err := Render(dynDep, dynTC, opts); err != nil {
				t.Fatalf("dynamic Render must not be affected by the static trailing-dot validation: %v", err)
			}
		})
	}
}

func TestStaticBootstrapAuthorityRegexesArePortScoped(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.EgressAllowlist = append(dep.Spec.Agent.EgressAllowlist, "*.example.com")
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint: "http://sink.example.com:8080/ingest",
	}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	y := staticEgressBootstrap(t, bundle)

	routeRegex := func(t *testing.T, routeName string) string {
		t.Helper()
		idx := strings.Index(y, "- name: "+routeName+"\n")
		if idx < 0 {
			t.Fatalf("rendered static bootstrap missing route %q", routeName)
		}
		m := regexp.MustCompile(`regex: '([^']+)'`).FindStringSubmatch(y[idx:])
		if m == nil {
			t.Fatalf("route %q has no safe_regex", routeName)
		}
		return m[1]
	}

	t.Run("CONNECT regex is port-scoped", func(t *testing.T) {
		// agent-gateway.internal pins explicit non-443 HTTPS port 8443.
		re := regexp.MustCompile(routeRegex(t, "allow-agent-gateway.internal-connect"))
		for _, allow := range []string{"agent-gateway.internal:443", "agent-gateway.internal:8443", "AGENT-GATEWAY.INTERNAL:443"} {
			if !re.MatchString(allow) {
				t.Errorf("regex %q must allow CONNECT authority %q", re.String(), allow)
			}
		}
		for _, deny := range []string{"agent-gateway.internal", "agent-gateway.internal:22", "agent-gateway.internal:9090", "agent-gateway.internal:4433", "notagent-gateway.internal:443"} {
			if re.MatchString(deny) {
				t.Errorf("regex %q must reject CONNECT authority %q", re.String(), deny)
			}
		}
		// Wildcard allowlist entry: any subdomain's :443, never the bare apex.
		wild := regexp.MustCompile(routeRegex(t, "allow-*.example.com-connect"))
		for _, allow := range []string{"runner.example.com:443", "a.b.example.com:443"} {
			if !wild.MatchString(allow) {
				t.Errorf("wildcard regex %q must allow CONNECT authority %q", wild.String(), allow)
			}
		}
		for _, deny := range []string{"example.com:443", "runner.example.com:22"} {
			if wild.MatchString(deny) {
				t.Errorf("wildcard regex %q must reject CONNECT authority %q", wild.String(), deny)
			}
		}
	})

	t.Run("plain-HTTP regex requires the declared port", func(t *testing.T) {
		// sink.example.com pins only explicit http port 8080: port 80 must not
		// be silently opened (no implicit-80 allow).
		re := regexp.MustCompile(routeRegex(t, "allow-sink.example.com-plain-http"))
		if !re.MatchString("sink.example.com:8080") {
			t.Errorf("plain-HTTP regex %q must allow sink.example.com:8080", re.String())
		}
		for _, deny := range []string{"sink.example.com", "sink.example.com:80", "sink.example.com:443"} {
			if re.MatchString(deny) {
				t.Errorf("plain-HTTP regex %q must reject %q", re.String(), deny)
			}
		}
	})
}

// --- Envoy egress (issue #208, EGR-00) ---

// TestStaticEnvoyPlainHTTPPosture pins the plain-HTTP posture of the
// generated static-mode bootstrap (EGR-10a):
//   - an external host that is the target of an http:// endpoint keeps the
//     absolute-form allow route — :authority-scoped to the implicit :80 plus
//     the host's explicitly pinned http ports — and gets a host:<port> vhost
//     domain per explicit http endpoint port, so the http://host:8080/
//     authority matches the vhost (and the NetworkPolicy port
//     egressDomainsAndPorts opens for it is not dead weight),
//   - an allowlisted host without an external http:// endpoint never gets
//     the plain-HTTP allow route; it gets a per-host 403 deny route instead.
func TestStaticEnvoyPlainHTTPPosture(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint: "http://sink.example.com:8080/ingest",
	}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	y := staticEgressBootstrap(t, bundle)

	// http endpoint host: explicit port gets its own vhost domain, keeps the
	// :authority-scoped absolute-form allow route (with mandatory prefix: "/"
	// path_specifier and scoped strictly to :8080 without opening :80), and
	// CONNECT stays scoped to :443 only (an http endpoint port must not open a
	// CONNECT tunnel on that port).
	for _, want := range []string{
		"domains: ['sink.example.com', 'sink.example.com:443', 'sink.example.com:8080']",
		"allow-sink.example.com-plain-http\n                          match:\n                            prefix: \"/\"\n",
		`regex: '(?i)^sink\.example\.com:8080$'`,
		"regex: '(?i)^sink\\.example\\.com:443$'",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("static bootstrap missing %q:\n%s", want, y)
		}
	}
	if strings.Contains(y, "google_re2") {
		t.Fatalf("static bootstrap must not emit deprecated google_re2 field:\n%s", y)
	}

	// Hosts with no external http endpoint: no plain-HTTP allow route (the
	// trailing newline keeps the check from matching the -deny route name
	// below), and the per-host 403 deny route stands in its place.
	for _, gone := range []string{
		"name: allow-agent-gateway.internal-plain-http\n",
		"name: allow-proxy.golang.org-plain-http\n",
		"name: allow-sum.golang.org-plain-http\n",
	} {
		if strings.Contains(y, gone) {
			t.Fatalf("static bootstrap must not contain %q (EGR-10a: omit the plain-HTTP route unless an external http:// endpoint is configured):\n%s", gone, y)
		}
	}
	for _, want := range []string{
		"allow-agent-gateway.internal-plain-http-deny\n",
		"allow-proxy.golang.org-plain-http-deny\n",
		"allow-sum.golang.org-plain-http-deny\n",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("static bootstrap missing %q:\n%s", want, y)
		}
	}

	// The NetworkPolicy opens the pinned http endpoint port, matching the
	// vhost domain that now routes it.
	found := false
	for _, r := range bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject) {
		for _, p := range r["ports"].([]K8sObject) {
			if p["port"] == 8080 {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("NetworkPolicy must open http endpoint port 8080: %#v", bundle.NetworkPolicy["spec"].(K8sObject)["egress"])
	}
}

// TestStaticEnvoyPlainHTTPImplicitPort pins the ratified :80 posture for an
// implicit-port external http:// endpoint (issue #310):
//   - an UNGATED render hard-fails: the internet NetworkPolicy rule is
//     443-only (egresswire.InternetEgressRule NoPort80), so the endpoint
//     would render an Envoy route the pod policy then blackholes;
//   - a GATED render still keeps the implicit-:80 plain-HTTP allow route on
//     the bare-host vhost domain (authority "host") without emitting an
//     :80-suffixed domain — under gating reachability is settled by the
//     gate's --allowed-ports (an operator can add 80 there), not by the
//     NetworkPolicy, and doctor's k8s.egress_gate.external_non443_endpoint
//     check WARNs on the default (443-only) gate configuration.
func TestStaticEnvoyPlainHTTPImplicitPort(t *testing.T) {
	newInputs := func() (*v1alpha1.AgenticRunnerDeployment, *v1alpha1.AgenticRunnerToolchain) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
			Endpoint: "http://sink.example.com/ingest",
		}
		return dep, tc
	}

	// Ungated: the endpoint is unreachable under the 443-only posture, so
	// Render must fail loudly instead of routing a blackholed request.
	dep, tc := newInputs()
	_, err := Render(dep, tc, Options{})
	if err == nil || !strings.Contains(err.Error(), "port 80") || !strings.Contains(err.Error(), "spec.agent.sessionSink.endpoint") {
		t.Fatalf("ungated implicit-:80 external http endpoint must hard-fail at render time (issue #310), got err=%v", err)
	}

	// Gated: the bootstrap keeps the implicit-:80 allow route, and the
	// NetworkPolicy carries no 0.0.0.0/0 and no TCP 80 anywhere.
	dep, tc = newInputs()
	bundle, err := Render(dep, tc, Options{
		EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
		EgressGateCAConfigMap: "egress-gate-ca",
		EgressGateDNSServers:  []string{"169.254.20.10"},
	})
	if err != nil {
		t.Fatalf("gated Render failed: %v", err)
	}
	y := staticEgressBootstrap(t, bundle)
	for _, want := range []string{
		"domains: ['sink.example.com', 'sink.example.com:443']",
		"allow-sink.example.com-plain-http\n",
		`regex: '(?i)^sink\.example\.com(?::80)?$'`,
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("static bootstrap missing %q:\n%s", want, y)
		}
	}
	if strings.Contains(y, "'sink.example.com:80'") {
		t.Fatalf("implicit-port http endpoint must not emit a host:80 vhost domain:\n%s", y)
	}
	for i, rule := range bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject) {
		for _, p := range rule["ports"].([]K8sObject) {
			if proto, _ := p["protocol"].(string); p["port"] == 80 && (proto == "TCP" || proto == "") {
				t.Fatalf("gated NetworkPolicy rule %d allows TCP 80 (ratified 443-only posture, issue #310): %#v", i, rule["ports"])
			}
		}
		for _, entry := range rule["to"].([]K8sObject) {
			if ipBlock, _ := entry["ipBlock"].(K8sObject); ipBlock != nil && ipBlock["cidr"] == "0.0.0.0/0" {
				t.Fatalf("gated NetworkPolicy rule %d keeps a 0.0.0.0/0 peer (EGR-01): %#v", i, entry)
			}
		}
	}
}

// TestRenderRejectsExternalPlainHTTP80Endpoint is the issue #310 render-time
// guard: external (non-cluster) endpoints whose effective port is 80 —
// implicit :80 (http:// with no port) or an explicit :80 for any scheme
// (including https://host:80) — hard-fail in both
// egress modes because the ungated internet NetworkPolicy rule (443 +
// explicit non-80 endpoint ports only) would blackhole them. In-cluster
// endpoints (namespaceSelector-scoped rules, EGR-06), external endpoints on
// other explicit ports, and gated renders all keep working.
func TestRenderRejectsExternalPlainHTTP80Endpoint(t *testing.T) {
	gateOpts := Options{
		EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
		EgressGateCAConfigMap: "egress-gate-ca",
		EgressGateDNSServers:  []string{"169.254.20.10"},
	}

	t.Run("rejects", func(t *testing.T) {
		cases := []struct {
			name    string
			mode    string
			mutate  func(dep *v1alpha1.AgenticRunnerDeployment)
			wantSub string // label the error must name
		}{
			{
				name: "gateway implicit :80, static",
				mutate: func(dep *v1alpha1.AgenticRunnerDeployment) {
					dep.Spec.Agent.Gateway.Endpoint = "http://gw.example.com/v1"
				},
				wantSub: "spec.agent.gateway.endpoint",
			},
			{
				name: "sink implicit :80, dynamic",
				mode: v1alpha1.EgressModeDynamic,
				mutate: func(dep *v1alpha1.AgenticRunnerDeployment) {
					dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{Endpoint: "http://sink.example.com/ingest"}
				},
				wantSub: "spec.agent.sessionSink.endpoint",
			},
			{
				name: "sink explicit :80, static",
				mutate: func(dep *v1alpha1.AgenticRunnerDeployment) {
					dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{Endpoint: "http://sink.example.com:80/ingest"}
				},
				wantSub: "sink.example.com:80",
			},
			{
				name: "mcp implicit :80, static",
				mutate: func(dep *v1alpha1.AgenticRunnerDeployment) {
					dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{{
						Name:                       "docs",
						AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{URL: "http://mcp.example.com/mcp"},
					}}
				},
				wantSub: "mcpServers[0].url",
			},
			{
				name: "gateway explicit :80 https, static",
				mutate: func(dep *v1alpha1.AgenticRunnerDeployment) {
					dep.Spec.Agent.Gateway.Endpoint = "https://gw.example.com:80/v1"
				},
				wantSub: "gw.example.com:80",
			},
			{
				name: "mcp explicit :80 https, dynamic",
				mode: v1alpha1.EgressModeDynamic,
				mutate: func(dep *v1alpha1.AgenticRunnerDeployment) {
					dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{{
						Name:                       "docs",
						AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{URL: "https://mcp.example.com:80/mcp"},
					}}
				},
				wantSub: "mcpServers[0].url",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dep, toolchain := sampleInputs()
				if tc.mode != "" {
					dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: tc.mode}
				}
				tc.mutate(dep)
				_, err := Render(dep, toolchain, Options{})
				if err == nil {
					t.Fatalf("expected render-time rejection for external :80 endpoint")
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("error must name %q, got %v", tc.wantSub, err)
				}
				if !strings.Contains(err.Error(), "443-only") {
					t.Fatalf("error must cite the ratified 443-only posture, got %v", err)
				}
			})
		}
	})

	t.Run("in-cluster-80-still-renders", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
			Endpoint: "http://sink.actions-runners.svc/ingest",
		}
		if _, err := Render(dep, tc, Options{}); err != nil {
			t.Fatalf("in-cluster http:// :80 endpoint must keep rendering (EGR-06 scoped rule): %v", err)
		}
	})

	t.Run("external-non-80-http-still-renders", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
			Endpoint: "http://sink.example.com:8080/ingest",
		}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("external :8080 http endpoint must keep rendering (extras path): %v", err)
		}
		var saw8080 bool
		for _, r := range bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject) {
			for _, p := range r["ports"].([]K8sObject) {
				if p["port"] == 8080 {
					saw8080 = true
				}
				if proto, _ := p["protocol"].(string); p["port"] == 80 && (proto == "TCP" || proto == "") {
					t.Fatalf("NetworkPolicy must never open TCP 80 (ratified 443-only posture, issue #310): %#v", r["ports"])
				}
			}
		}
		if !saw8080 {
			t.Fatalf("NetworkPolicy must open the explicit :8080 endpoint port: %#v", bundle.NetworkPolicy["spec"].(K8sObject)["egress"])
		}
	})

	t.Run("gated-implicit-80-still-renders", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
			Endpoint: "http://sink.example.com/ingest",
		}
		if _, err := Render(dep, tc, gateOpts); err != nil {
			t.Fatalf("gated render must not hard-fail (gate --allowed-ports settles reachability): %v", err)
		}
	})
}

// TestStaticEnvoyPlainHTTPInternalHostDeny pins that an internal (NO_PROXY
// class) http:// endpoint host does NOT get the plain-HTTP allow route
// (docs/SECURITY.md EGR-10a omits it for non-external endpoints): internal
// http traffic goes direct, so the vhost only carries the 403 deny route for
// absolute-form requests to that host.
func TestStaticEnvoyPlainHTTPInternalHostDeny(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint: "http://sink.internal:8080/ingest",
	}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	y := staticEgressBootstrap(t, bundle)
	if strings.Contains(y, "name: allow-sink.internal-plain-http\n") {
		t.Fatalf("internal http endpoint must not get a plain-HTTP allow route (EGR-10a):\n%s", y)
	}
	if !strings.Contains(y, "allow-sink.internal-plain-http-deny\n") {
		t.Fatalf("static bootstrap missing %q:\n%s", "allow-sink.internal-plain-http-deny\n", y)
	}
}

func envoyRenderBundle(t *testing.T) (*Bundle, *v1alpha1.AgenticRunnerDeployment, *v1alpha1.AgenticRunnerToolchain) {
	t.Helper()
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	return bundle, dep, tc
}

func envoyPodSpec(t *testing.T, bundle *Bundle) K8sObject {
	t.Helper()
	return bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
}

func sidecarByName(t *testing.T, podSpec K8sObject, name string) K8sObject {
	t.Helper()
	for _, ic := range podSpec["initContainers"].([]K8sObject) {
		if ic["name"] == name {
			return ic
		}
	}
	t.Fatalf("initContainer %q not found", name)
	return nil
}

func asMap(t *testing.T, v any, path string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected map, got %T (%#v)", path, v, v)
	}
	return m
}

// matchLabel reads one label out of a selector's matchLabels, accepting both
// map[string]string (local rule literals) and map[string]any (objects that
// round-tripped through pkg/egresswire) representations.
func matchLabel(t *testing.T, v any, path, label string) string {
	t.Helper()
	switch labels := v.(type) {
	case map[string]string:
		return labels[label]
	case map[string]any:
		if got, ok := labels[label].(string); ok {
			return got
		}
		return ""
	default:
		t.Fatalf("%s.matchLabels: expected labels map, got %T (%#v)", path, v, v)
		return ""
	}
}

// TestEnvoyBootstrapParity guards the load-bearing invariants of the vendored
// Envoy bootstrap (pkg/render/testdata/envoy-bootstrap.yaml, verbatim copy of
// the in-repo pkg/egresswire module's templates/envoy-bootstrap.yaml — itself
// a verbatim copy of upstream wrossmorrow/agentrunner-envoyegress
// deploy/envoy/proctor-bootstrap.yaml's envoy.yaml payload; the render copy
// differs only by its missing trailing newline). It
// mirrors the sibling repo's deploy/manifests_test.go: if a vendoring refresh
// drops one of these invariants, envoy either fails to load the config or
// silently misbehaves (fail-closed on a healthy config). The pins include the
// upstream SNI re-check topology (tls_inspect + sni_ext_proc internal
// listeners; the CONNECT route must hop through them, not dial the upstream
// directly).
func TestEnvoyBootstrapParity(t *testing.T) {
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(envoyBootstrapYAML), &bootstrap); err != nil {
		t.Fatalf("vendored envoy bootstrap does not parse as YAML: %v", err)
	}

	statics := asMap(t, bootstrap["static_resources"], "static_resources")
	clusters, _ := statics["clusters"].([]any)
	byClusterName := map[string]map[string]any{}
	for _, raw := range clusters {
		c := asMap(t, raw, "cluster")
		byClusterName[c["name"].(string)] = c
	}

	// ext_proc cluster: STATIC pod-private Unix-socket pipe endpoint (the
	// upstream v0.1.0+ default topology) with h2c via
	// typed_extension_protocol_options (the non-deprecated form), and no
	// loopback TCP socket_address left for it.
	dpCluster := byClusterName["decision-point"]
	if dpCluster == nil {
		t.Fatal("missing decision-point ext_proc cluster")
	}
	protoOpts := asMap(t, dpCluster["typed_extension_protocol_options"], "decision-point.typed_extension_protocol_options")
	h2c, ok := protoOpts["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]
	if !ok {
		t.Fatalf("ext_proc cluster missing h2c typed_extension_protocol_options: %#v", protoOpts)
	}
	h2cCfg := asMap(t, h2c, "h2c options")
	if asMap(t, h2cCfg["explicit_http_config"], "explicit_http_config")["http2_protocol_options"] == nil {
		t.Fatal("ext_proc cluster explicit_http_config missing http2_protocol_options")
	}
	endpoints, _ := asMap(t, dpCluster["load_assignment"], "load_assignment")["endpoints"].([]any)
	if len(endpoints) != 1 {
		t.Fatalf("expected 1 ext_proc lb endpoint group, got %d", len(endpoints))
	}
	lbEndpoint := asMap(t, asMap(t, endpoints[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
	address := asMap(t, asMap(t, lbEndpoint["endpoint"], "endpoint")["address"], "address")
	if address["socket_address"] != nil {
		t.Fatalf("ext_proc cluster must not carry a socket_address endpoint, got %#v", address)
	}
	if got := asMap(t, address["pipe"], "address.pipe")["path"]; got != "/var/run/decision-point/extproc.sock" {
		t.Fatalf("ext_proc cluster pipe path = %v, want /var/run/decision-point/extproc.sock", got)
	}

	// dynamic_forward_proxy cluster: egress-dns-cache, V4_ONLY.
	dfpCluster := byClusterName["dynamic_forward_proxy_cluster"]
	if dfpCluster == nil {
		t.Fatal("missing dynamic_forward_proxy_cluster")
	}
	clusterType := asMap(t, dfpCluster["cluster_type"], "cluster_type")
	if asMap(t, clusterType, "cluster_type")["name"] != "envoy.clusters.dynamic_forward_proxy" {
		t.Fatal("dynamic_forward_proxy_cluster has wrong cluster type name")
	}
	clusterCache := asMap(t, asMap(t, asMap(t, clusterType["typed_config"], "typed_config")["dns_cache_config"], "dns_cache_config"), "dns_cache_config")
	if clusterCache["name"] != "egress-dns-cache" || clusterCache["dns_lookup_family"] != "V4_ONLY" {
		t.Fatalf("cluster dns_cache_config = %#v, want egress-dns-cache/V4_ONLY", clusterCache)
	}

	// bootstrap_extensions must enable the internal-listener extension: without
	// it Envoy rejects the tls_inspect/sni_ext_proc internal listeners below.
	extensions, _ := bootstrap["bootstrap_extensions"].([]any)
	foundInternalListenerExt := false
	for _, raw := range extensions {
		ext := asMap(t, raw, "bootstrap_extension")
		if ext["name"] != "envoy.bootstrap.internal_listener" {
			continue
		}
		foundInternalListenerExt = true
		if got := asMap(t, ext["typed_config"], "internal_listener typed_config")["@type"]; got !=
			"type.googleapis.com/envoy.extensions.bootstrap.internal_listener.v3.InternalListener" {
			t.Fatalf("envoy.bootstrap.internal_listener typed_config @type = %v", got)
		}
	}
	if !foundInternalListenerExt {
		t.Fatal("bootstrap_extensions must enable envoy.bootstrap.internal_listener (tls_inspect/sni_ext_proc internal listeners)")
	}

	// Internal (in-process) clusters for the SNI re-check hop: each endpoint is
	// an envoy_internal_address naming the target internal listener — no socket,
	// nothing leaves the process.
	for name, wantListener := range map[string]string{
		"tls_inspect_cluster":  "tls_inspect",
		"sni_ext_proc_cluster": "sni_ext_proc",
	} {
		c := byClusterName[name]
		if c == nil {
			t.Fatalf("missing internal cluster %s", name)
		}
		if c["type"] != "STATIC" {
			t.Errorf("cluster %s type = %v, want STATIC (internal listener endpoint)", name, c["type"])
		}
		endpoints, _ := asMap(t, c["load_assignment"], "load_assignment")["endpoints"].([]any)
		if len(endpoints) != 1 {
			t.Fatalf("cluster %s must have exactly one endpoint group", name)
		}
		lbEndpoint := asMap(t, asMap(t, endpoints[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
		addr := asMap(t, asMap(t, lbEndpoint["endpoint"], "endpoint")["address"], "address")
		if got := asMap(t, addr["envoy_internal_address"], "envoy_internal_address")["server_listener_name"]; got != wantListener {
			t.Errorf("cluster %s endpoint = %#v, want envoy_internal_address{server_listener_name: %q}", name, addr, wantListener)
		}
	}

	// Listeners: egress (the socket listener) plus the tls_inspect and
	// sni_ext_proc internal listeners of the SNI re-check hop.
	listeners, _ := statics["listeners"].([]any)
	if len(listeners) != 3 {
		t.Fatalf("expected 3 listeners (egress, tls_inspect, sni_ext_proc), got %d", len(listeners))
	}
	byListenerName := map[string]map[string]any{}
	for _, raw := range listeners {
		l := asMap(t, raw, "listener")
		byListenerName[l["name"].(string)] = l
	}

	// Egress listener: loopback-only 127.0.0.1:10000 (envoy probes must be
	// exec), a socket listener (not internal).
	egress := byListenerName["egress"]
	if egress == nil {
		t.Fatal("missing egress listener")
	}
	if _, ok := egress["internal_listener"].(map[string]any); ok {
		t.Fatal("egress must remain the socket listener (127.0.0.1:10000), not an internal listener")
	}
	lSock := asMap(t, asMap(t, egress["address"], "listener address")["socket_address"], "listener socket_address")
	if lSock["address"] != "127.0.0.1" || lSock["port_value"] != float64(10000) {
		t.Fatalf("egress listener address = %v, want 127.0.0.1:10000", lSock)
	}

	// Filter chain: ext_proc (ExternalProcessor) before dynamic_forward_proxy,
	// router terminal; 45s timeouts (> escalation hold); fail-closed.
	chainFilter := asMap(t, egress["filter_chains"].([]any)[0], "filter_chain")
	networkFilter := asMap(t, chainFilter["filters"].([]any)[0], "network filter")
	if networkFilter["name"] != "envoy.filters.network.http_connection_manager" {
		t.Fatalf("filter chain entry = %v, want the http_connection_manager", networkFilter["name"])
	}
	filters := asMap(t, networkFilter["typed_config"], "hcm typed_config")
	hcmFilters, _ := asMap(t, filters, "hcm typed_config")["http_filters"].([]any)
	if len(hcmFilters) != 3 {
		t.Fatalf("expected 3 http_filters, got %d", len(hcmFilters))
	}
	extProcFilter := asMap(t, asMap(t, hcmFilters[0], "filter0")["typed_config"], "ext_proc typed_config")
	if got := extProcFilter["@type"]; got != "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor" {
		t.Fatalf("ext_proc filter @type = %v, want ...v3.ExternalProcessor (not ExtProc)", got)
	}
	if got := asMap(t, extProcFilter["grpc_service"], "grpc_service")["timeout"]; got != "45s" {
		t.Fatalf("grpc_service.timeout = %v, want 45s (> escalation hold)", got)
	}
	if got := extProcFilter["message_timeout"]; got != "45s" {
		t.Fatalf("message_timeout = %v, want 45s (> escalation hold)", got)
	}
	if got := extProcFilter["failure_mode_allow"]; got != false {
		t.Fatalf("failure_mode_allow = %v, want false (fail closed)", got)
	}
	if got := asMap(t, asMap(t, extProcFilter["grpc_service"], "grpc_service")["envoy_grpc"], "envoy_grpc")["cluster_name"]; got != "decision-point" {
		t.Fatalf("grpc_service.envoy_grpc.cluster_name = %v, want decision-point", got)
	}
	dfpFilter := asMap(t, asMap(t, hcmFilters[1], "filter1")["typed_config"], "dfp typed_config")
	filterCache := asMap(t, asMap(t, dfpFilter, "dfp filter typed_config")["dns_cache_config"], "dns_cache_config")
	// The dns_cache_config name MUST match the cluster's (same-name instances
	// are shared; a mismatch fails silently on a healthy config).
	if filterCache["name"] != clusterCache["name"] {
		t.Fatalf("filter dns_cache name %v != cluster dns_cache name %v", filterCache["name"], clusterCache["name"])
	}
	if filterCache["dns_lookup_family"] != "V4_ONLY" {
		t.Fatalf("filter dns_lookup_family = %v, want V4_ONLY", filterCache["dns_lookup_family"])
	}
	if got := asMap(t, asMap(t, hcmFilters[2], "filter2")["typed_config"], "router typed_config")["@type"]; got != "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router" {
		t.Fatalf("last http filter = %v, want the terminal router", got)
	}

	// Egress routes: the CONNECT matcher targets tls_inspect_cluster (the SNI
	// re-check hop) — NOT dynamic_forward_proxy_cluster — while the plain-HTTP
	// catch-all stays on dynamic_forward_proxy_cluster.
	routeConfig := asMap(t, filters["route_config"], "route_config")
	egressVhosts, _ := routeConfig["virtual_hosts"].([]any)
	if len(egressVhosts) != 1 {
		t.Fatalf("egress route_config must define exactly 1 virtual host, got %d", len(egressVhosts))
	}
	egressRoutes, _ := asMap(t, egressVhosts[0], "virtual host")["routes"].([]any)
	if len(egressRoutes) != 2 {
		t.Fatalf("egress route_config must define exactly 2 routes (connect_matcher + catch-all), got %d", len(egressRoutes))
	}
	connectRoute := asMap(t, asMap(t, egressRoutes[0], "connect route")["match"], "connect route match")
	if connectRoute["connect_matcher"] == nil {
		t.Fatal("first egress route must match connect_matcher (HTTPS CONNECT tunnels)")
	}
	connectTarget := asMap(t, asMap(t, egressRoutes[0], "connect route")["route"], "connect route")
	if got := connectTarget["cluster"]; got == "dynamic_forward_proxy_cluster" {
		t.Fatal("CONNECT route must NOT target dynamic_forward_proxy_cluster: the tunnel must hop through tls_inspect for the SNI re-check")
	} else if got != "tls_inspect_cluster" {
		t.Fatalf("CONNECT route cluster = %v, want tls_inspect_cluster", got)
	}
	httpRoute := asMap(t, asMap(t, egressRoutes[1], "http route")["match"], "http route match")
	if httpRoute["prefix"] != "/" {
		t.Fatalf("second egress route prefix = %v, want /", httpRoute["prefix"])
	}
	if got := asMap(t, asMap(t, egressRoutes[1], "http route")["route"], "http route")["cluster"]; got != "dynamic_forward_proxy_cluster" {
		t.Fatalf("plain-HTTP route cluster = %v, want dynamic_forward_proxy_cluster", got)
	}

	// tls_inspect internal listener: the tls_inspector listener filter and a
	// single transport_protocol: "tls" chain whose tcp_proxy re-presents the
	// sniffed SNI as the next-hop CONNECT :authority. Fail-closed: no
	// default_filter_chain — non-TLS payloads match no chain and close, and a
	// missing SNI expands %REQUESTED_SERVER_NAME% to "-" (denied downstream as
	// EGRESS_HOST_INVALID).
	tlsInspect := byListenerName["tls_inspect"]
	if tlsInspect == nil {
		t.Fatal("missing tls_inspect internal listener")
	}
	if _, ok := tlsInspect["internal_listener"].(map[string]any); !ok {
		t.Fatalf("tls_inspect must declare internal_listener: {} (got %#v)", tlsInspect["internal_listener"])
	}
	if _, ok := tlsInspect["default_filter_chain"]; ok {
		t.Fatal("tls_inspect must not define default_filter_chain (fail-closed: non-TLS payloads must match no chain and close)")
	}
	tlsListenerFilters, _ := tlsInspect["listener_filters"].([]any)
	if len(tlsListenerFilters) != 1 || asMap(t, tlsListenerFilters[0], "listener filter")["name"] != "envoy.filters.listener.tls_inspector" {
		t.Fatalf("tls_inspect must carry exactly the envoy.filters.listener.tls_inspector listener filter, got %#v", tlsListenerFilters)
	}
	tlsChains, _ := tlsInspect["filter_chains"].([]any)
	if len(tlsChains) != 1 {
		t.Fatalf("tls_inspect must have exactly one filter chain (fail-closed: non-TLS payloads close), got %d", len(tlsChains))
	}
	tlsChain := asMap(t, tlsChains[0], "tls_inspect filter_chain")
	if got := asMap(t, tlsChain["filter_chain_match"], "filter_chain_match")["transport_protocol"]; got != "tls" {
		t.Fatalf("tls_inspect filter_chain_match.transport_protocol = %v, want \"tls\" (non-TLS payloads must not reach an upstream)", got)
	}
	tlsNetworkFilters, _ := tlsChain["filters"].([]any)
	if len(tlsNetworkFilters) != 1 || asMap(t, tlsNetworkFilters[0], "network filter")["name"] != "envoy.filters.network.tcp_proxy" {
		t.Fatalf("tls_inspect chain must contain exactly one tcp_proxy network filter, got %#v", tlsNetworkFilters)
	}
	tcpProxy := asMap(t, asMap(t, tlsNetworkFilters[0], "tcp_proxy filter")["typed_config"], "tcp_proxy typed_config")
	if tcpProxy["cluster"] != "sni_ext_proc_cluster" {
		t.Fatalf("tls_inspect tcp_proxy cluster = %v, want sni_ext_proc_cluster", tcpProxy["cluster"])
	}
	if got := asMap(t, tcpProxy["tunneling_config"], "tunneling_config")["hostname"]; got != "%REQUESTED_SERVER_NAME%:443" {
		t.Fatalf("tls_inspect tcp_proxy tunneling_config.hostname = %v, want %%REQUESTED_SERVER_NAME%%:443", got)
	}

	// sni_ext_proc internal listener: the same policy chain as the outer
	// listener (ext_proc first, 45s timeouts, fail-closed), re-run against the
	// real sniffed SNI, with the CONNECT route on dynamic_forward_proxy_cluster.
	sniListener := byListenerName["sni_ext_proc"]
	if sniListener == nil {
		t.Fatal("missing sni_ext_proc internal listener")
	}
	if _, ok := sniListener["internal_listener"].(map[string]any); !ok {
		t.Fatalf("sni_ext_proc must declare internal_listener: {} (got %#v)", sniListener["internal_listener"])
	}
	sniChains, _ := sniListener["filter_chains"].([]any)
	if len(sniChains) != 1 {
		t.Fatalf("sni_ext_proc must have exactly one filter chain, got %d", len(sniChains))
	}
	sniFilters, _ := asMap(t, sniChains[0], "filter_chain")["filters"].([]any)
	if len(sniFilters) != 1 || asMap(t, sniFilters[0], "network filter")["name"] != "envoy.filters.network.http_connection_manager" {
		t.Fatalf("sni_ext_proc chain must contain exactly the http_connection_manager network filter, got %#v", sniFilters)
	}
	sniHCM := asMap(t, asMap(t, sniFilters[0], "hcm filter")["typed_config"], "sni_ext_proc hcm typed_config")
	sniUpgrades, _ := sniHCM["upgrade_configs"].([]any)
	if len(sniUpgrades) != 1 || asMap(t, sniUpgrades[0], "upgrade_config")["upgrade_type"] != "CONNECT" {
		t.Fatalf("sni_ext_proc HCM upgrade_configs must enable CONNECT exactly once, got %#v", sniUpgrades)
	}
	sniHTTPFilters, _ := sniHCM["http_filters"].([]any)
	if len(sniHTTPFilters) != 3 {
		t.Fatalf("sni_ext_proc must have 3 http_filters (ext_proc, dynamic_forward_proxy, router), got %d", len(sniHTTPFilters))
	}
	for i, wantName := range []string{
		"envoy.filters.http.ext_proc",
		"envoy.filters.http.dynamic_forward_proxy",
		"envoy.filters.http.router",
	} {
		if got := asMap(t, sniHTTPFilters[i], "sni http filter")["name"]; got != wantName {
			t.Fatalf("sni_ext_proc http_filters[%d] = %v, want %v (order is load-bearing: policy gates DNS, router terminal)", i, got, wantName)
		}
	}
	sniExtProc := asMap(t, asMap(t, sniHTTPFilters[0], "sni ext_proc filter")["typed_config"], "sni ext_proc typed_config")
	if got := asMap(t, sniExtProc["grpc_service"], "sni grpc_service")["timeout"]; got != "45s" {
		t.Fatalf("sni_ext_proc grpc_service.timeout = %v, want 45s (> escalation hold)", got)
	}
	if got := sniExtProc["message_timeout"]; got != "45s" {
		t.Fatalf("sni_ext_proc message_timeout = %v, want 45s (> escalation hold)", got)
	}
	if got := sniExtProc["failure_mode_allow"]; got != false {
		t.Fatalf("sni_ext_proc failure_mode_allow = %v, want false (fail closed)", got)
	}
	if got := asMap(t, asMap(t, sniExtProc["grpc_service"], "sni grpc_service")["envoy_grpc"], "sni envoy_grpc")["cluster_name"]; got != "decision-point" {
		t.Fatalf("sni_ext_proc grpc_service.envoy_grpc.cluster_name = %v, want decision-point", got)
	}
	sniDFPCache := asMap(t, asMap(t, asMap(t, sniHTTPFilters[1], "sni dfp filter")["typed_config"], "sni dfp typed_config")["dns_cache_config"], "sni dns_cache_config")
	if sniDFPCache["name"] != clusterCache["name"] || sniDFPCache["dns_lookup_family"] != "V4_ONLY" {
		t.Fatalf("sni_ext_proc dns_cache_config = %#v, must match the cluster cache (%v/V4_ONLY)", sniDFPCache, clusterCache["name"])
	}
	sniVhosts, _ := asMap(t, sniHCM["route_config"], "sni route_config")["virtual_hosts"].([]any)
	if len(sniVhosts) != 1 {
		t.Fatalf("sni_ext_proc route_config must define exactly 1 virtual host, got %d", len(sniVhosts))
	}
	sniRoutes, _ := asMap(t, sniVhosts[0], "sni virtual host")["routes"].([]any)
	if len(sniRoutes) != 1 {
		t.Fatalf("sni_ext_proc route_config must define exactly 1 route (connect_matcher), got %d", len(sniRoutes))
	}
	if asMap(t, asMap(t, sniRoutes[0], "sni route")["match"], "sni route match")["connect_matcher"] == nil {
		t.Fatal("sni_ext_proc route must match connect_matcher (the tunneled CONNECT presents :authority = <real SNI>:443)")
	}
	if got := asMap(t, asMap(t, sniRoutes[0], "sni route")["route"], "sni route")["cluster"]; got != "dynamic_forward_proxy_cluster" {
		t.Fatalf("sni_ext_proc CONNECT route cluster = %v, want dynamic_forward_proxy_cluster", got)
	}

	// The vendored bootstrap is static: it carries no host policy (no
	// allowlist data baked into the proxy config).
	if strings.Contains(envoyBootstrapYAML, "pypi.org") || strings.Contains(envoyBootstrapYAML, "registry.npmjs.org") {
		t.Fatal("vendored bootstrap must not carry host policy")
	}
}

// envoyBootstrapHCMTypeConfig parses an Envoy bootstrap payload and returns
// the HttpConnectionManager typed_config map (the filter_chains[0] HCM).
func envoyBootstrapHCMTypeConfig(t *testing.T, bootstrap map[string]any) map[string]any {
	t.Helper()
	statics := asMap(t, bootstrap["static_resources"], "static_resources")
	listeners, _ := statics["listeners"].([]any)
	// Select the "egress" listener by name: the dynamic bootstrap carries the
	// tls_inspect and sni_ext_proc internal listeners next to it (the SNI
	// re-check hop), while this helper only cares about the outer listener.
	var chosen any
	found := 0
	for _, l := range listeners {
		if asMap(t, l, "listener")["name"] == "egress" {
			chosen = l
			found++
		}
	}
	if found != 1 {
		t.Fatalf("expected exactly 1 \"egress\" listener, got %d", found)
	}
	chains, _ := asMap(t, chosen, "listener")["filter_chains"].([]any)
	if len(chains) != 1 {
		t.Fatalf("expected exactly 1 filter_chain, got %d", len(chains))
	}
	filters, _ := asMap(t, chains[0], "filter_chain")["filters"].([]any)
	if len(filters) != 1 {
		t.Fatalf("expected exactly 1 network filter, got %d", len(filters))
	}
	first := asMap(t, filters[0], "network filter")
	if got := first["name"]; got != "envoy.filters.network.http_connection_manager" {
		t.Fatalf("first network filter name = %v, want envoy.filters.network.http_connection_manager", got)
	}
	return asMap(t, first["typed_config"], "hcm typed_config")
}

// envoyAccessLogFields extracts and validates the stdout JSON access_log
// entry from an HCM typed_config map, returning its json_format field map.
// envoyBootstrapListenerHCMTypeConfig is envoyBootstrapHCMTypeConfig for an
// arbitrary named listener: it returns the HttpConnectionManager
// typed_config map of that listener's filter_chains[0].
func envoyBootstrapListenerHCMTypeConfig(t *testing.T, bootstrap map[string]any, listenerName string) map[string]any {
	t.Helper()
	statics := asMap(t, bootstrap["static_resources"], "static_resources")
	listeners, _ := statics["listeners"].([]any)
	var chosen any
	found := 0
	for _, l := range listeners {
		if asMap(t, l, "listener")["name"] == listenerName {
			chosen = l
			found++
		}
	}
	if found != 1 {
		t.Fatalf("expected exactly 1 %q listener, got %d", listenerName, found)
	}
	chains, _ := asMap(t, chosen, "listener")["filter_chains"].([]any)
	if len(chains) != 1 {
		t.Fatalf("expected exactly 1 filter_chain, got %d", len(chains))
	}
	filters, _ := asMap(t, chains[0], "filter_chain")["filters"].([]any)
	if len(filters) != 1 {
		t.Fatalf("expected exactly 1 network filter, got %d", len(filters))
	}
	first := asMap(t, filters[0], "network filter")
	if got := first["name"]; got != "envoy.filters.network.http_connection_manager" {
		t.Fatalf("first network filter name = %v, want envoy.filters.network.http_connection_manager", got)
	}
	return asMap(t, first["typed_config"], "hcm typed_config")
}

func envoyAccessLogFields(t *testing.T, typedConfig map[string]any) map[string]any {
	t.Helper()
	entries, ok := typedConfig["access_log"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("expected exactly 1 access_log entry, got %#v", typedConfig["access_log"])
	}
	entry := asMap(t, entries[0], "access_log entry")
	if entry["name"] != "envoy.access_loggers.stdout" {
		t.Fatalf("access_log name = %v, want envoy.access_loggers.stdout", entry["name"])
	}
	typed := asMap(t, entry["typed_config"], "access_log typed_config")
	if got := typed["@type"]; got != "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog" {
		t.Fatalf("access_log @type = %v, want ...stream.v3.StdoutAccessLog", got)
	}
	logFormat := asMap(t, typed["log_format"], "log_format")
	return asMap(t, logFormat["json_format"], "json_format")
}

// wantEnvoyAccessLogFields is the expected json_format field set: the
// per-request audit fields in both modes, plus the decision-point
// caller-identity metadata field in dynamic mode only.
func wantEnvoyAccessLogFields(withEgress bool) map[string]string {
	want := map[string]string{
		"method":         "%REQ(:METHOD)%",
		"authority":      "%REQ(:AUTHORITY)%",
		"response_code":  "%RESPONSE_CODE%",
		"response_flags": "%RESPONSE_FLAGS%",
		"bytes_received": "%BYTES_RECEIVED%",
		"bytes_sent":     "%BYTES_SENT%",
		"duration":       "%DURATION%",
		"upstream_host":  "%UPSTREAM_HOST%",
	}
	if withEgress {
		want["egress"] = "%DYNAMIC_METADATA(egress)%"
	}
	return want
}

// TestDynamicEnvoyAccessLogInjection pins the render-time access_log
// injection on the vendored dynamic-mode bootstrap (EGR-00 item 3):
//
//   - the rendered envoy.yaml equals the vendored payload plus EXACTLY the
//     stdout JSON access_log additions on BOTH HttpConnectionManagers — the
//     outer egress listener and the sni_ext_proc SNI re-check hop (removing
//     the injected keys makes the rendered config structurally identical to
//     the vendored one — no new clusters, listener ports, or other changes),
//   - the access_log entry is the stdout logger with the json_format audit
//     fields, including the dynamic-only %DYNAMIC_METADATA(egress)% field,
//   - the vendored testdata file on disk stays verbatim (parity-protected;
//     docs/SECURITY.md Pitfall #6).
func TestDynamicEnvoyAccessLogInjection(t *testing.T) {
	bundle, _, _ := envoyRenderBundle(t)
	rendered := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["envoy.yaml"]

	var renderedFull map[string]any
	if err := yaml.Unmarshal([]byte(rendered), &renderedFull); err != nil {
		t.Fatalf("rendered dynamic envoy bootstrap does not parse as YAML: %v", err)
	}
	for _, name := range []string{"egress", "sni_ext_proc"} {
		hcm := envoyBootstrapListenerHCMTypeConfig(t, renderedFull, name)
		fields := envoyAccessLogFields(t, hcm)
		for key, want := range wantEnvoyAccessLogFields(true) {
			if got, ok := fields[key]; !ok || got != want {
				t.Errorf("dynamic %s access_log json_format[%q] = %v, want %q", name, key, got, want)
			}
		}
		if len(fields) != len(wantEnvoyAccessLogFields(true)) {
			t.Errorf("dynamic %s access_log json_format has %d fields, want exactly %d (%#v)", name, len(fields), len(wantEnvoyAccessLogFields(true)), fields)
		}
	}

	// Rendered config = vendored payload + exactly the access_log additions:
	// strip both injected keys (shared references into renderedFull) and the
	// structures must match the vendored payload exactly.
	for _, name := range []string{"egress", "sni_ext_proc"} {
		delete(envoyBootstrapListenerHCMTypeConfig(t, renderedFull, name), "access_log")
	}
	var vendored map[string]any
	if err := yaml.Unmarshal([]byte(envoyBootstrapYAML), &vendored); err != nil {
		t.Fatalf("vendored envoy bootstrap does not parse as YAML: %v", err)
	}
	if !reflect.DeepEqual(renderedFull, vendored) {
		t.Fatal("rendered dynamic envoy bootstrap differs from the vendored payload plus the access_log addition")
	}

	// The vendored file on disk must remain verbatim (the access_log lives in
	// the render-time injection, not in the parity-protected testdata copy).
	onDisk, err := os.ReadFile("testdata/envoy-bootstrap.yaml")
	if err != nil {
		t.Fatalf("read vendored envoy-bootstrap.yaml: %v", err)
	}
	if string(onDisk) != envoyBootstrapYAML {
		t.Fatal("vendored testdata/envoy-bootstrap.yaml on disk must stay verbatim (parity with the in-repo pkg/egresswire module, vendored from upstream agentrunner-envoyegress)")
	}
}

// TestEnvoyBootstrapParityWithInRepoTemplate pins the render-side
// pkg/render/testdata/envoy-bootstrap.yaml copy against the in-repo
// pkg/egresswire module template it was vendored from (issue #334: the
// egresswire module is now vendored in this repo, so the two payload copies
// must not drift apart). The render copy carries no trailing newline (the
// historical vendored shape; the render-time re-marshal in
// injectEnvoyAccessLog makes that difference invisible in the rendered
// manifests), so the comparison normalizes trailing newlines.
func TestEnvoyBootstrapParityWithInRepoTemplate(t *testing.T) {
	templateOnDisk, err := os.ReadFile("../egresswire/templates/envoy-bootstrap.yaml")
	if err != nil {
		t.Fatalf("read in-repo egresswire envoy-bootstrap template: %v", err)
	}
	if string(templateOnDisk) != egresswire.DynamicBootstrapTemplate() {
		t.Fatal("in-repo pkg/egresswire/templates/envoy-bootstrap.yaml on disk differs from the module's egresswire.DynamicBootstrapTemplate() payload")
	}
	if strings.TrimRight(string(templateOnDisk), "\n") != strings.TrimRight(envoyBootstrapYAML, "\n") {
		t.Fatal("pkg/render/testdata/envoy-bootstrap.yaml has drifted from the in-repo pkg/egresswire/templates/envoy-bootstrap.yaml (modulo trailing newline): re-sync the render copy from the module template")
	}
}

// TestInjectEnvoyAccessLogFailsClosed pins the fail-closed posture of
// injectEnvoyAccessLog: if the vendored bootstrap is ever re-synced such that
// the first network filter is not the HttpConnectionManager, the HCM already
// carries an access_log, or an instrumented listener is missing, the
// injection must error instead of attaching to the wrong filter, silently
// overwriting the existing sink, or skipping an unaudited SNI hop.
func TestInjectEnvoyAccessLogFailsClosed(t *testing.T) {
	var base map[string]any
	if err := yaml.Unmarshal([]byte(envoyBootstrapYAML), &base); err != nil {
		t.Fatalf("vendored envoy bootstrap does not parse as YAML: %v", err)
	}
	statics := asMap(t, base["static_resources"], "static_resources")
	listeners := statics["listeners"].([]any)
	// The egress listener is the outer socket listener (listeners[0]); the SNI
	// re-check hop's internal listeners follow it.
	chains := asMap(t, listeners[0], "listener")["filter_chains"].([]any)
	filters := asMap(t, chains[0], "filter_chain")["filters"].([]any)
	hcmFilter := asMap(t, filters[0], "network filter")

	// A re-vendored bootstrap whose first network filter is not the HCM:
	// the injection must fail loudly, not attach to the wrong filter.
	renamed := hcmFilter["name"].(string) + "-reordered"
	mutated := map[string]any{"static_resources": map[string]any{
		"listeners": []any{map[string]any{
			"name": "egress",
			"filter_chains": []any{map[string]any{
				"filters": []any{map[string]any{
					"name":         renamed,
					"typed_config": hcmFilter["typed_config"],
				}},
			}},
		}},
	}}
	renamedPayload, err := yaml.Marshal(mutated)
	if err != nil {
		t.Fatalf("marshal renamed-filter payload: %v", err)
	}
	if _, err := injectEnvoyAccessLog(string(renamedPayload)); err == nil || !strings.Contains(err.Error(), "envoy.filters.network.http_connection_manager") {
		t.Fatalf("injection into a non-HCM first filter must fail loudly, got err=%v", err)
	}

	// A re-vendored bootstrap whose HCM already declares an access_log:
	// the injection must refuse to overwrite the existing sink.
	hcmFilter["typed_config"].(map[string]any)["access_log"] = []any{
		map[string]any{"name": "envoy.access_loggers.file"},
	}
	withLog, err := yaml.Marshal(base)
	if err != nil {
		t.Fatalf("marshal pre-existing-access_log payload: %v", err)
	}
	if _, err := injectEnvoyAccessLog(string(withLog)); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("injection over a pre-existing HCM access_log must fail closed, got err=%v", err)
	}

	// A re-vendored bootstrap missing the sni_ext_proc internal listener:
	// the injection must fail loudly rather than leave the SNI re-check hop
	// unaudited in the stdout access log.
	withoutSNI := map[string]any{"static_resources": map[string]any{
		"listeners": []any{
			map[string]any{
				"name": "egress",
				"filter_chains": []any{map[string]any{
					"filters": []any{map[string]any{
						"name":         "envoy.filters.network.http_connection_manager",
						"typed_config": map[string]any{},
					}},
				}},
			},
			map[string]any{
				"name":              "tls_inspect",
				"internal_listener": map[string]any{},
			},
		},
	}}
	withoutSNIPayload, err := yaml.Marshal(withoutSNI)
	if err != nil {
		t.Fatalf("marshal missing-sni_ext_proc payload: %v", err)
	}
	if _, err := injectEnvoyAccessLog(string(withoutSNIPayload)); err == nil || !strings.Contains(err.Error(), "missing sni_ext_proc listener") {
		t.Fatalf("injection with a missing sni_ext_proc listener must fail loudly, got err=%v", err)
	}
}

// TestStaticEnvoyAccessLog pins the stdout JSON access_log entry on the
// generated static-mode bootstrap (EGR-00 item 3): the same audit fields as
// dynamic mode minus the %DYNAMIC_METADATA(egress)% field (the
// decision-point never runs in static mode), stdout only (no decision-point
// cluster — dynamic_forward_proxy_cluster plus the EGR-11 in-process
// tls-inspect cluster only), and no filesystem sink.
func TestStaticEnvoyAccessLog(t *testing.T) {
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	bootstrap := staticEgressBootstrap(t, bundle)
	if strings.Contains(bootstrap, "%DYNAMIC_METADATA(egress)%") {
		t.Fatal("static-mode bootstrap must not carry the %DYNAMIC_METADATA(egress)% field: the decision-point never runs in static mode")
	}

	var full map[string]any
	if err := yaml.Unmarshal([]byte(bootstrap), &full); err != nil {
		t.Fatalf("static envoy bootstrap does not parse as YAML: %v", err)
	}
	hcm := envoyBootstrapHCMTypeConfig(t, full)
	fields := envoyAccessLogFields(t, hcm)
	for key, want := range wantEnvoyAccessLogFields(false) {
		if got, ok := fields[key]; !ok || got != want {
			t.Errorf("static access_log json_format[%q] = %v, want %q", key, got, want)
		}
	}
	if len(fields) != len(wantEnvoyAccessLogFields(false)) {
		t.Errorf("static access_log json_format has %d fields, want exactly %d (%#v)", len(fields), len(wantEnvoyAccessLogFields(false)), fields)
	}

	// Stdout-only posture: no decision-point cluster in static_resources —
	// the static bootstrap carries dynamic_forward_proxy_cluster plus the
	// EGR-11 tls-inspect internal-address cluster (in-process, no network
	// endpoint) and nothing else.
	clusters, _ := asMap(t, full["static_resources"], "static_resources")["clusters"].([]any)
	if len(clusters) != 2 || asMap(t, clusters[0], "cluster")["name"] != "dynamic_forward_proxy_cluster" || asMap(t, clusters[1], "cluster")["name"] != "tls-inspect" {
		t.Fatalf("static bootstrap clusters = %#v, want dynamic_forward_proxy_cluster + tls-inspect only", clusters)
	}
}

func TestEnvoyServerOptionsParity(t *testing.T) {
	var options map[string]any
	if err := yaml.Unmarshal([]byte(wantServerOptionsPayload(t)), &options); err != nil {
		t.Fatalf("decision-point server options do not parse: %v", err)
	}
	// ServerOptions replaces defaults wholesale, so every field must be
	// spelled out. extproc_port stays pinned to the settled 8443 even though
	// upstream dropped it and the default UDS transport ignores it: the TCP
	// opt-out (extProcUnixSocket: false) still needs the SDK TCP port pinned
	// to the bootstrap's 127.0.0.1:8443 endpoint.
	want := map[string]float64{
		"extproc_port":                      8443,
		"metrics_http_port":                 9090,
		"max_concurrent_streams":            1000,
		"unready_propagation_delay_seconds": 5,
		"termination_grace_period_seconds":  10,
	}
	for key, wantVal := range want {
		got, ok := options[key]
		if !ok {
			t.Fatalf("server options missing %s", key)
		}
		if got != wantVal {
			t.Fatalf("server option %s = %v, want %v", key, got, wantVal)
		}
	}
}

func TestEnvoyImageDefaults(t *testing.T) {
	// Envoy must be pinned to the smoke-tested v1.40 line; the decision-point
	// default must be a real published tag (not the upstream 0.0.0 reference
	// placeholder). Both are overridable via Options/controller flags/chart.
	if DefaultEnvoyImage != "envoyproxy/envoy:v1.40-latest" {
		t.Fatalf("DefaultEnvoyImage = %q, want envoyproxy/envoy:v1.40-latest", DefaultEnvoyImage)
	}
	if !strings.HasPrefix(DefaultDecisionPointImage, "ghcr.io/wrossmorrow/agentrunner-egress-decision-point:") {
		t.Fatalf("DefaultDecisionPointImage = %q, want a ghcr.io/wrossmorrow/agentrunner-egress-decision-point tag", DefaultDecisionPointImage)
	}
	if strings.HasSuffix(DefaultDecisionPointImage, ":0.0.0") {
		t.Fatalf("DefaultDecisionPointImage = %q is the upstream reference placeholder, not a published tag", DefaultDecisionPointImage)
	}
}

func TestChartEnvoyImageMatchesDefault(t *testing.T) {
	// Guard against chart drift: the Helm chart passes --envoy-image
	// explicitly, so a stale pin there would shadow DefaultEnvoyImage and
	// chart-deployed controllers would render a different Envoy tag than
	// the smoke-tested binary default. An empty value is allowed (it keeps
	// the binary default), but a non-empty pin must match.
	data, err := os.ReadFile("../../charts/agentrunner-controller/values.yaml")
	if err != nil {
		t.Fatalf("read chart values.yaml: %v", err)
	}
	var values struct {
		Controller struct {
			EnvoyImage string `json:"envoyImage"`
		} `json:"controller"`
	}
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatalf("parse chart values.yaml: %v", err)
	}
	pin := values.Controller.EnvoyImage
	if pin != "" && pin != DefaultEnvoyImage {
		t.Fatalf("chart controller.envoyImage = %q, want empty (defer to binary default) or %q", pin, DefaultEnvoyImage)
	}
}

func TestRenderEnvoyBackendShape(t *testing.T) {
	bundle, _, _ := envoyRenderBundle(t)

	// Object set: the two envoy ConfigMaps are emitted in apply order after
	// the agent ConfigMap.
	objects := bundle.Objects()
	if len(objects) != 10 {
		t.Fatalf("expected 10 objects, got %d", len(objects))
	}
	type objRef struct{ kind, name string }
	var refs []objRef
	for _, obj := range objects {
		kind, _ := obj["kind"].(string)
		name := obj["metadata"].(K8sObject)["name"].(string)
		refs = append(refs, objRef{kind, name})
	}
	want := []objRef{
		{"ConfigMap", "go-reviewer-agent-config"},
		{"ConfigMap", "go-reviewer-envoy-bootstrap"},
		{"ConfigMap", "go-reviewer-decision-point-server-options"},
		{"ServiceAccount", "go-reviewer-decision-point"},
		{"Role", "go-reviewer-agentrunner-envoyegress-decision-point"},
		{"RoleBinding", "go-reviewer-agentrunner-envoyegress-decision-point"},
		{"NetworkPolicy", "go-reviewer-egress"},
		{"Role", "agentic-go-review-arc-manager"},
		{"RoleBinding", "agentic-go-review-arc-manager"},
		{"AutoscalingRunnerSet", "agentic-go-review"},
	}
	for i, w := range want {
		if refs[i] != w {
			t.Fatalf("object %d = %+v, want %+v", i, refs[i], w)
		}
	}

	// The rendered dynamic bootstrap is the vendored payload plus exactly the
	// injected stdout access_log addition (TestDynamicEnvoyAccessLogInjection
	// pins that equality and that the vendored file stays verbatim on disk).
	bootstrapData := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	if bootstrapData["envoy.yaml"] == "" {
		t.Fatal("envoy-bootstrap ConfigMap carries no envoy.yaml payload")
	}
	optionsData := bundle.DecisionPointServerOptionsConfigMap["data"].(map[string]string)
	if optionsData["options.yaml"] != wantServerOptionsPayload(t) {
		t.Fatal("server-options ConfigMap does not carry the egresswire TCP payload verbatim")
	}

	podSpec := envoyPodSpec(t, bundle)

	// Sidecar pair: decision-point first, envoy second, both native sidecars.
	inits := podSpec["initContainers"].([]K8sObject)
	if len(inits) != 4 {
		t.Fatalf("expected 4 initContainers, got %d", len(inits))
	}
	if inits[0]["name"] != "decision-point" || inits[1]["name"] != "envoy" {
		t.Fatalf("sidecar pair order = %v, %v, want decision-point, envoy", inits[0]["name"], inits[1]["name"])
	}
	for _, name := range []string{"decision-point", "envoy", "github-auth", "agent"} {
		ic := sidecarByName(t, podSpec, name)
		if name == "decision-point" || name == "envoy" {
			if ic["restartPolicy"] != "Always" {
				t.Fatalf("%s missing restartPolicy: Always (native sidecar)", name)
			}
		}
	}
	for _, ic := range inits {
		if ic["name"] == "egress-proxy" {
			t.Fatal("egress-proxy sidecar must never render (Squid was removed; EGR-00)")
		}
	}

	// decision-point: args (merged static allowlist + contract flags + the
	// default UDS flag), identity env from the downward API, httpGet
	// /healthz startupProbe (the default UDS transport binds the socket
	// before /healthz).
	dp := sidecarByName(t, podSpec, "decision-point")
	if dp["image"] != DefaultDecisionPointImage {
		t.Fatalf("decision-point image = %v, want %v", dp["image"], DefaultDecisionPointImage)
	}
	args := dp["args"].([]string)
	wantArgs := []string{
		"--allow=api.github.com",
		"--allow=github.com",
		"--allow=objects.githubusercontent.com",
		"--allow=proxy.golang.org",
		"--allow=sum.golang.org",
		"--health-addr=:8080",
		"--server-options=/etc/envoyegress/options.yaml",
		"--proctor-address=" + DefaultEgressProctorAddress,
		// v0.2.0 authenticated decision-point -> proctor dial (required pair):
		// CA pin + audience-scoped projected token.
		"--proctor-ca=" + egresswire.DecisionPointProctorCAMountPath + "/ca.crt",
		"--proctor-token=" + egresswire.DecisionPointProctorTokenDir + "/token",
		// Default transport: the pod-private Unix domain socket (EGR-07b).
		"--extproc-unix-socket=" + decisionPointExtProcUDSPath,
	}
	if len(args) != len(wantArgs) {
		t.Fatalf("decision-point args = %#v, want %#v", args, wantArgs)
	}
	for i, w := range wantArgs {
		if args[i] != w {
			t.Fatalf("decision-point args[%d] = %q, want %q", i, args[i], w)
		}
	}
	dpEnv := map[string]K8sObject{}
	for _, e := range dp["env"].([]K8sObject) {
		dpEnv[e["name"].(string)] = e
	}
	for name, fieldPath := range map[string]string{
		"EGRESS_NAMESPACE":       "metadata.namespace",
		"EGRESS_SERVICE_ACCOUNT": "spec.serviceAccountName",
		"EGRESS_INSTANCE_ID":     "metadata.name",
	} {
		env := dpEnv[name]
		if env == nil {
			t.Fatalf("decision-point missing %s env", name)
		}
		if got := env["valueFrom"].(K8sObject)["fieldRef"].(K8sObject)["fieldPath"]; got != fieldPath {
			t.Fatalf("%s fieldPath = %v, want %s", name, got, fieldPath)
		}
	}
	startup := dp["startupProbe"].(K8sObject)
	if startup["tcpSocket"] != nil {
		t.Fatalf("default UDS-mode startupProbe must not be tcpSocket (no TCP ext_proc listener), got %#v", startup)
	}
	if got := asMap(t, startup["httpGet"], "startup httpGet")["path"]; got != "/healthz" {
		t.Fatalf("decision-point startupProbe target = %v, want httpGet /healthz", got)
	}
	if readiness := dp["readinessProbe"].(K8sObject); asMap(t, readiness["httpGet"], "readiness httpGet")["path"] != "/healthz" {
		t.Fatalf("unexpected decision-point readinessProbe: %#v", readiness)
	}
	dpSec := dp["securityContext"].(K8sObject)
	if dpSec["runAsNonRoot"] != true || dpSec["readOnlyRootFilesystem"] != true || dpSec["allowPrivilegeEscalation"] != false {
		t.Fatalf("decision-point securityContext not hardened: %#v", dpSec)
	}
	if dpSec["runAsUser"] != egresswire.DecisionPointSidecarUID || dpSec["runAsGroup"] != egresswire.DecisionPointSidecarUID {
		t.Fatalf("decision-point securityContext uid/gid = %#v/%#v, want %d/%d", dpSec["runAsUser"], dpSec["runAsGroup"], egresswire.DecisionPointSidecarUID, egresswire.DecisionPointSidecarUID)
	}
	if dropped, _ := dpSec["capabilities"].(K8sObject)["drop"].([]string); len(dropped) != 1 || dropped[0] != "ALL" {
		t.Fatalf("decision-point capabilities.drop = %#v, want [ALL]", dpSec["capabilities"])
	}

	// envoy: explicit command + bootstrap config, loopback exec probes,
	// pinned non-root uid/gid 101.
	envoy := sidecarByName(t, podSpec, "envoy")
	if envoy["image"] != DefaultEnvoyImage {
		t.Fatalf("envoy image = %v, want %v", envoy["image"], DefaultEnvoyImage)
	}
	if cmd, _ := envoy["command"].([]string); len(cmd) != 1 || cmd[0] != "envoy" {
		t.Fatalf("envoy command = %#v, want [envoy]", envoy["command"])
	}
	if args, _ := envoy["args"].([]string); len(args) != 2 || args[0] != "-c" || args[1] != "/etc/envoy/bootstrap.yaml" {
		t.Fatalf("envoy args = %#v, want [-c /etc/envoy/bootstrap.yaml]", envoy["args"])
	}
	for _, probeName := range []string{"startupProbe", "readinessProbe"} {
		probe := envoy[probeName].(K8sObject)
		cmd, _ := asMap(t, probe["exec"], probeName+" exec")["command"].([]string)
		if len(cmd) != 3 || cmd[0] != "/usr/bin/bash" || cmd[1] != "-c" || cmd[2] != "exec 3<>/dev/tcp/127.0.0.1/10000" {
			t.Fatalf("envoy %s must be a loopback exec probe, got %#v", probeName, probe)
		}
		if probe["tcpSocket"] != nil || probe["httpGet"] != nil {
			t.Fatalf("envoy %s must not be a tcpSocket/httpGet probe (envoy binds loopback only): %#v", probeName, probe)
		}
	}
	envoySec := envoy["securityContext"].(K8sObject)
	if envoySec["runAsUser"] != egresswire.EnvoySidecarUID || envoySec["runAsGroup"] != egresswire.EnvoySidecarUID {
		t.Fatalf("envoy must pin uid/gid %d (GKE Autopilot rejects root containers), got %#v", egresswire.EnvoySidecarUID, envoySec)
	}
	if envoySec["runAsNonRoot"] != true || envoySec["readOnlyRootFilesystem"] != true || envoySec["allowPrivilegeEscalation"] != false {
		t.Fatalf("envoy securityContext not hardened: %#v", envoySec)
	}

	// Volumes: server-options, envoy-bootstrap (key remap), the projected
	// kube-api-token trio, and the v0.2.0 proctor-dial pair (proctor-ca
	// ConfigMap + proctor-token projected volume). The projected token and
	// proctor-credential volumes are mounted ONLY in decision-point; no
	// container mounts a removed-egress config volume.
	vols := map[string]K8sObject{}
	for _, v := range podSpec["volumes"].([]K8sObject) {
		vols[v["name"].(string)] = v
	}
	if _, ok := vols["egress-config"]; ok {
		t.Fatal("egress-config volume must never render (Squid was removed; EGR-00)")
	}
	if cm := vols["server-options"]["configMap"].(K8sObject); cm["name"] != "go-reviewer-decision-point-server-options" {
		t.Fatalf("server-options volume = %#v", vols["server-options"])
	}
	bootstrapVol := vols["envoy-bootstrap"]["configMap"].(K8sObject)
	if bootstrapVol["name"] != "go-reviewer-envoy-bootstrap" {
		t.Fatalf("envoy-bootstrap volume = %#v", vols["envoy-bootstrap"])
	}
	items, _ := bootstrapVol["items"].([]K8sObject)
	if len(items) != 1 || items[0]["key"] != "envoy.yaml" || items[0]["path"] != "bootstrap.yaml" {
		t.Fatalf("envoy-bootstrap volume items = %#v, want envoy.yaml->bootstrap.yaml", items)
	}
	sources, _ := vols["kube-api-token"]["projected"].(K8sObject)["sources"].([]K8sObject)
	if len(sources) != 3 {
		t.Fatalf("kube-api-token projected sources = %#v, want 3 (token + ca.crt + namespace)", sources)
	}
	if tok := sources[0]["serviceAccountToken"].(K8sObject); tok["path"] != "token" || tok["expirationSeconds"] != 3600 {
		t.Fatalf("kube-api-token serviceAccountToken source = %#v", sources[0])
	}
	if caCM := sources[1]["configMap"].(K8sObject); caCM["name"] != "kube-root-ca.crt" {
		t.Fatalf("kube-api-token ca.crt source = %#v", sources[1])
	}
	if da := sources[2]["downwardAPI"].(K8sObject); asMap(t, da["items"].([]K8sObject)[0], "downwardAPI item")["path"] != "namespace" {
		t.Fatalf("kube-api-token downwardAPI source = %#v", sources[2])
	}
	// v0.2.0 proctor-dial volumes: proctor-ca ConfigMap (ca.crt -> ca.crt)
	// and the audience-scoped proctor-token projected volume.
	proctorCA := vols["proctor-ca"]["configMap"].(K8sObject)
	if proctorCA["name"] != DefaultEgressProctorCAConfigMap {
		t.Fatalf("proctor-ca volume = %#v, want configMap %q", vols["proctor-ca"], DefaultEgressProctorCAConfigMap)
	}
	caItems, _ := proctorCA["items"].([]K8sObject)
	if len(caItems) != 1 || caItems[0]["key"] != "ca.crt" || caItems[0]["path"] != "ca.crt" {
		t.Fatalf("proctor-ca volume items = %#v, want ca.crt->ca.crt", caItems)
	}
	proctorSources, _ := vols["proctor-token"]["projected"].(K8sObject)["sources"].([]K8sObject)
	if len(proctorSources) != 1 {
		t.Fatalf("proctor-token projected sources = %#v, want exactly 1 serviceAccountToken source", proctorSources)
	}
	proctorTok := proctorSources[0]["serviceAccountToken"].(K8sObject)
	if proctorTok["audience"] != DefaultEgressProctorTokenAudience || proctorTok["expirationSeconds"] != 3600 || proctorTok["path"] != "token" {
		t.Fatalf("proctor-token serviceAccountToken source = %#v, want audience %q / 3600s / path token", proctorSources[0], DefaultEgressProctorTokenAudience)
	}
	// The kube-api-token trio stays untouched: default API audience (no
	// audience field), grant-watch purposes only.
	if apiTok := sources[0]["serviceAccountToken"].(K8sObject); apiTok["audience"] != nil {
		t.Fatalf("kube-api-token serviceAccountToken must keep the default API audience, got %#v", apiTok)
	}
	const saMountPath = "/var/run/secrets/kubernetes.io/serviceaccount"
	for _, ic := range inits {
		count := 0
		proctorCount := 0
		for _, vm := range ic["volumeMounts"].([]K8sObject) {
			if vm["mountPath"] == saMountPath {
				count++
			}
			switch vm["name"] {
			case "proctor-ca", "proctor-token":
				proctorCount++
			}
		}
		if ic["name"] == "decision-point" && count != 1 {
			t.Fatalf("decision-point must mount kube-api-token at %s, got %#v", saMountPath, ic["volumeMounts"])
		}
		if ic["name"] != "decision-point" && count != 0 {
			t.Fatalf("%s must not mount the projected SA token at %s", ic["name"], saMountPath)
		}
		// Token separation: the proctor CA pin and audience token are
		// decision-point-only (never envoy, agent, or runner).
		if ic["name"] == "decision-point" && proctorCount != 2 {
			t.Fatalf("decision-point must mount both proctor-ca and proctor-token, got %#v", ic["volumeMounts"])
		}
		if ic["name"] != "decision-point" && proctorCount != 0 {
			t.Fatalf("%s must not mount the proctor-ca/proctor-token volumes, got %#v", ic["name"], ic["volumeMounts"])
		}
	}
	// Same separation for the runner container.
	runnerC := podSpec["containers"].([]K8sObject)[0]
	for _, vm := range runnerC["volumeMounts"].([]K8sObject) {
		if vm["name"] == "proctor-ca" || vm["name"] == "proctor-token" || vm["mountPath"] == egresswire.DecisionPointProctorTokenDir {
			t.Fatalf("runner container must not mount the proctor credentials, got %#v", runnerC["volumeMounts"])
		}
	}

	// Agent container proxy env: Envoy port 10000 in both casings, extended
	// NO_PROXY, and JAVA_TOOL_OPTIONS on the Envoy port 10000.
	agent := sidecarByName(t, podSpec, "agent")
	agentEnv := map[string]string{}
	for _, e := range agent["env"].([]K8sObject) {
		if v, ok := e["value"].(string); ok {
			agentEnv[e["name"].(string)] = v
		}
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if agentEnv[key] != "http://127.0.0.1:10000" {
			t.Fatalf("%s = %q, want http://127.0.0.1:10000", key, agentEnv[key])
		}
	}
	wantNoProxy := "localhost,127.0.0.1,::1,agent-gateway.internal"
	if agentEnv["NO_PROXY"] != wantNoProxy || agentEnv["no_proxy"] != wantNoProxy {
		t.Fatalf("expected NO_PROXY/no_proxy=%q, got %q / %q", wantNoProxy, agentEnv["NO_PROXY"], agentEnv["no_proxy"])
	}
	if !strings.Contains(agentEnv["JAVA_TOOL_OPTIONS"], "proxyPort=10000") || strings.Contains(agentEnv["JAVA_TOOL_OPTIONS"], "3128") {
		t.Fatalf("JAVA_TOOL_OPTIONS must use the Envoy port, got %q", agentEnv["JAVA_TOOL_OPTIONS"])
	}
}

// TestDecisionPointProctorTLSOptions pins the v0.2.0 authenticated
// decision-point -> proctor dial (issue #295): the --proctor-ca/--proctor-token
// args flow through Options overrides for the CA ConfigMap name and the
// projected token audience, and the volumes honor the overrides.
func TestDecisionPointProctorTLSOptions(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{
		EgressProctorCAConfigMap:   "custom-proctor-ca",
		EgressProctorTokenAudience: "custom-proctor-audience",
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	podSpec := envoyPodSpec(t, bundle)
	dp := sidecarByName(t, podSpec, "decision-point")
	args := dp["args"].([]string)
	// The CA path is fixed (mount path contract with the binary); the volume
	// behind it honors the override.
	wantArgs := []string{
		"--proctor-ca=" + egresswire.DecisionPointProctorCAMountPath + "/ca.crt",
		"--proctor-token=" + egresswire.DecisionPointProctorTokenDir + "/token",
	}
	for _, want := range wantArgs {
		found := false
		for _, a := range args {
			if a == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("decision-point args missing %q, got %#v", want, args)
		}
	}

	vols := map[string]K8sObject{}
	for _, v := range podSpec["volumes"].([]K8sObject) {
		vols[v["name"].(string)] = v
	}
	if cm := vols["proctor-ca"]["configMap"].(K8sObject); cm["name"] != "custom-proctor-ca" {
		t.Fatalf("proctor-ca volume = %#v, want configMap custom-proctor-ca", vols["proctor-ca"])
	}
	sources, _ := vols["proctor-token"]["projected"].(K8sObject)["sources"].([]K8sObject)
	if len(sources) != 1 {
		t.Fatalf("proctor-token projected sources = %#v, want exactly 1 source", sources)
	}
	if tok := sources[0]["serviceAccountToken"].(K8sObject); tok["audience"] != "custom-proctor-audience" {
		t.Fatalf("proctor-token audience = %#v, want custom-proctor-audience", tok)
	}

	// The mount paths on the decision-point container are the settled
	// upstream contract paths (nested CA mount + token dir).
	mounts := map[string]K8sObject{}
	for _, vm := range dp["volumeMounts"].([]K8sObject) {
		mounts[vm["name"].(string)] = vm
	}
	if m := mounts["proctor-ca"]; m["mountPath"] != egresswire.DecisionPointProctorCAMountPath || m["readOnly"] != true {
		t.Fatalf("proctor-ca mount = %#v, want readOnly %s", m, egresswire.DecisionPointProctorCAMountPath)
	}
	if m := mounts["proctor-token"]; m["mountPath"] != egresswire.DecisionPointProctorTokenDir || m["readOnly"] != true {
		t.Fatalf("proctor-token mount = %#v, want readOnly %s", m, egresswire.DecisionPointProctorTokenDir)
	}
}

// TestDynamicProctorTLSChannelNetworkPolicyUnchanged pins the "no
// NetworkPolicy change" contract of the v0.2.0 authenticated proctor dial
// (issue #295): the decision-point -> proctor TLS dial rides the existing
// namespace-scoped proctor :8443 rule, and the projected audience token is
// issued by the kubelet (no Kubernetes API egress), so the render must not
// add or widen any egress rule for the proctor-ca/proctor-token volumes —
// a future edit that "helpfully" opens new ports/destinations for them fails
// here.
func TestDynamicProctorTLSChannelNetworkPolicyUnchanged(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{KubernetesAPIEgressCIDRs: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	egress := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	// Exactly one namespace-scoped rule targets the proctor namespace
	// (namespaceSelector + podSelector) — the rule the v0.2.0 TLS dial
	// rides. No second, wider rule exists for the TLS dial or the
	// projected token (a future edit that "helpfully" widens anything
	// fails here).
	var proctorRules int
	for _, rule := range egress {
		to, _ := rule["to"].([]K8sObject)
		if len(to) != 1 {
			continue
		}
		sel, _ := to[0]["namespaceSelector"].(K8sObject)
		if labels, _ := sel["matchLabels"].(map[string]string); labels["kubernetes.io/metadata.name"] != "agentrunner-egress" {
			continue
		}
		proctorRules++
		ports, _ := rule["ports"].([]K8sObject)
		if len(ports) != 1 || ports[0]["port"] != 8443 || ports[0]["protocol"] != "TCP" {
			t.Fatalf("proctor rule must carry exactly the TCP 8443 port, got %#v", rule["ports"])
		}
		if _, ok := to[0]["podSelector"].(K8sObject); !ok {
			t.Fatalf("proctor rule must carry a podSelector (EGR-06), got %#v", to[0])
		}
	}
	if proctorRules != 1 {
		t.Fatalf("expected exactly 1 proctor-namespace-scoped egress rule, got %d", proctorRules)
	}
	// The Kubernetes-API egress rule stays a single CIDR-scoped 443 rule:
	// the projected proctor token needs no API egress (kubelet-issued).
	var apiRules int
	for _, rule := range egress {
		for _, p := range rule["ports"].([]K8sObject) {
			if p["port"] != 443 {
				continue
			}
			ipBlock, _ := rule["to"].([]K8sObject)[0]["ipBlock"].(K8sObject)
			if cidr, _ := ipBlock["cidr"].(string); cidr == "192.0.2.0/24" {
				apiRules++
			}
		}
	}
	if apiRules != 1 {
		t.Fatalf("expected exactly 1 CIDR-scoped Kubernetes-API 443 egress rule, got %d", apiRules)
	}
}

// TestChartEgressProctorTLSValues guards the chart side of the v0.2.0
// authenticated proctor dial (issue #295): values.schema.json accepts the
// new keys, values.yaml defaults them to empty (defer to the controller
// binary defaults, matching the egressProctorAddress style), and
// templates/deployment.yaml forwards them as controller flags.
func TestChartEgressProctorTLSValues(t *testing.T) {
	schemaData, err := os.ReadFile("../../charts/agentrunner-controller/values.schema.json")
	if err != nil {
		t.Fatalf("read values.schema.json: %v", err)
	}
	var schema struct {
		Properties struct {
			Controller struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"controller"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schemaData, &schema); err != nil {
		t.Fatalf("parse values.schema.json: %v", err)
	}
	for _, key := range []string{"egressProctorCAConfigMap", "egressProctorTokenAudience"} {
		if _, ok := schema.Properties.Controller.Properties[key]; !ok {
			t.Errorf("values.schema.json controller.properties is missing %q", key)
		}
	}

	valuesData, err := os.ReadFile("../../charts/agentrunner-controller/values.yaml")
	if err != nil {
		t.Fatalf("read chart values.yaml: %v", err)
	}
	var values struct {
		Controller struct {
			EgressProctorCAConfigMap   string `json:"egressProctorCAConfigMap"`
			EgressProctorTokenAudience string `json:"egressProctorTokenAudience"`
		} `json:"controller"`
	}
	if err := yaml.Unmarshal(valuesData, &values); err != nil {
		t.Fatalf("parse chart values.yaml: %v", err)
	}
	if values.Controller.EgressProctorCAConfigMap != "" || values.Controller.EgressProctorTokenAudience != "" {
		t.Errorf("chart defaults must keep the binary defaults (empty strings), got %q / %q",
			values.Controller.EgressProctorCAConfigMap, values.Controller.EgressProctorTokenAudience)
	}

	tmplData, err := os.ReadFile("../../charts/agentrunner-controller/templates/deployment.yaml")
	if err != nil {
		t.Fatalf("read deployment.yaml: %v", err)
	}
	for _, want := range []string{
		"--egress-proctor-ca-configmap={{ .Values.controller.egressProctorCAConfigMap }}",
		"--egress-proctor-token-audience={{ .Values.controller.egressProctorTokenAudience }}",
	} {
		if !strings.Contains(string(tmplData), want) {
			t.Errorf("deployment.yaml does not render %q", want)
		}
	}
}

// netPolicyTCPPorts returns the TCP ports allowed by the second egress rule
// (the endpoint-ports rule) of the rendered NetworkPolicy.
func netPolicyTCPPorts(bundle *Bundle) []int {
	egressRules := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	var ports []int
	for _, p := range egressRules[1]["ports"].([]K8sObject) {
		if p["protocol"] == "TCP" {
			ports = append(ports, p["port"].(int))
		}
	}
	return ports
}

func containsInt(vals []int, v int) bool {
	for _, x := range vals {
		if x == v {
			return true
		}
	}
	return false
}

// netPolicyHasScopedPort reports whether any egress rule of the rendered
// NetworkPolicy carries the TCP port scoped to the namespace
// kubernetes.io/metadata.name=ns via namespaceSelector (EGR-06 in-cluster
// endpoint and proctor rules).
func netPolicyHasScopedPort(t *testing.T, bundle *Bundle, ns string, port int) bool {
	t.Helper()
	for _, rule := range bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject) {
		to, _ := rule["to"].([]K8sObject)
		if len(to) != 1 {
			continue
		}
		sel, ok := to[0]["namespaceSelector"].(K8sObject)
		if !ok {
			continue
		}
		labels, _ := sel["matchLabels"].(map[string]string)
		if labels["kubernetes.io/metadata.name"] != ns {
			continue
		}
		ports, _ := rule["ports"].([]K8sObject)
		if len(ports) == 1 && ports[0]["port"] == port && ports[0]["protocol"] == "TCP" {
			return true
		}
	}
	return false
}

// netPolicyProctorRule returns the namespaceSelector+podSelector-scoped
// proctor egress rule (EGR-06) and whether it exists. The DNS rule also
// combines namespaceSelector + podSelector, so this skips kube-system;
// in-cluster endpoint rules carry a namespaceSelector but no podSelector.
func netPolicyProctorRule(t *testing.T, bundle *Bundle) (K8sObject, bool) {
	t.Helper()
	for _, rule := range envoyNetPolicyRules(t, bundle) {
		to, _ := rule["to"].([]K8sObject)
		for _, entry := range to {
			sel, ok := entry["namespaceSelector"].(K8sObject)
			if !ok {
				continue
			}
			pod, ok := entry["podSelector"].(K8sObject)
			if !ok {
				continue
			}
			nsLabels, _ := sel["matchLabels"].(map[string]string)
			if nsLabels["kubernetes.io/metadata.name"] == "kube-system" {
				continue
			}
			podLabels, _ := pod["matchLabels"].(map[string]string)
			if podLabels["app.kubernetes.io/name"] == "agentrunner-envoyegress" {
				return rule, true
			}
		}
	}
	return nil, false
}

// TestEnvoyNetworkPolicyAllowsProctorPort guards the review finding that the
// decision-point sidecar reports to the central proctor (default port 8443)
// from the agent pod: with only 443 endpoints, a dynamic-mode NetworkPolicy
// built from endpointPorts alone would block decision-point -> proctor.
func TestEnvoyNetworkPolicyAllowsProctorPort(t *testing.T) {
	newDep := func() (*v1alpha1.AgenticRunnerDeployment, *v1alpha1.AgenticRunnerToolchain) {
		dep, tc := sampleInputs()
		// Only a 443 endpoint: no 8443 gateway port, no sessionSink, no MCPs.
		dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.internal/v1"
		return dep, tc
	}

	dep, tc := newDep()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	// EGR-06: the proctor port no longer rides the internet-wide ports rule
	// (the default proctor address is a cluster DNS name, so the
	// namespaceSelector+podSelector-scoped proctor rule is its only egress
	// path — in both strict and non-strict modes).
	if ports := netPolicyTCPPorts(bundle); containsInt(ports, 8443) {
		t.Fatalf("proctor port must not ride the global ports rule (EGR-06): %v", ports)
	}
	rule, found := netPolicyProctorRule(t, bundle)
	if !found {
		t.Fatal("envoy-backend NetworkPolicy missing the scoped proctor rule")
	}
	proctorPorts := rule["ports"].([]K8sObject)
	if len(proctorPorts) != 1 || proctorPorts[0]["port"] != 8443 || proctorPorts[0]["protocol"] != "TCP" {
		t.Fatalf("scoped proctor rule missing default proctor port 8443: %#v", proctorPorts)
	}
	sel := asMap(t, rule["to"].([]K8sObject)[0]["namespaceSelector"], "namespaceSelector")
	if labels, _ := sel["matchLabels"].(map[string]string); labels["kubernetes.io/metadata.name"] != "agentrunner-egress" {
		t.Fatalf("proctor namespaceSelector = %#v, want agentrunner-egress", sel)
	}
	pod := asMap(t, rule["to"].([]K8sObject)[0]["podSelector"], "podSelector")
	if labels, _ := pod["matchLabels"].(map[string]string); labels["app.kubernetes.io/name"] != "agentrunner-envoyegress" || labels["app.kubernetes.io/component"] != "proctor" {
		t.Fatalf("proctor podSelector = %#v, want upstream agentrunner-envoyegress proctor labels (EGR-06)", pod)
	}

	// Static renders are unchanged: no proctor port added.
	staticDep, staticTC := newDep()
	staticBundle, err := Render(staticDep, staticTC, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if ports := netPolicyTCPPorts(staticBundle); containsInt(ports, 8443) {
		t.Fatalf("static-mode NetworkPolicy unexpectedly includes proctor port 8443: %v", ports)
	}
}

// TestEnvoyNetworkPolicyCustomProctorPort covers a non-default
// EgressProctorAddress: its port must appear in the namespaceSelector-scoped
// proctor rule (EGR-06: never in the global ports rule for cluster addresses),
// and must appear only once when it collides with an endpoint port.
func TestEnvoyNetworkPolicyCustomProctorPort(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{EgressProctorAddress: "proctor.agentrunner-egress.svc.cluster.local:9443"})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if ports := netPolicyTCPPorts(bundle); containsInt(ports, 9443) {
		t.Fatalf("cluster proctor port must not ride the global ports rule (EGR-06): %v", ports)
	}
	rule, found := netPolicyProctorRule(t, bundle)
	if !found {
		t.Fatal("envoy-backend NetworkPolicy missing the scoped proctor rule")
	}
	proctorPorts := rule["ports"].([]K8sObject)
	if len(proctorPorts) != 1 || proctorPorts[0]["port"] != 9443 {
		t.Fatalf("scoped proctor rule missing custom proctor port 9443: %#v", proctorPorts)
	}

	// Dedup: the sample gateway endpoint already uses 8443 (external, so it
	// stays in the global rule); the scoped proctor rule adds the proctor's
	// own 8443 without duplicating the global entry.
	dep, tc = sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err = Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	occurrences := 0
	for _, p := range netPolicyTCPPorts(bundle) {
		if p == 8443 {
			occurrences++
		}
	}
	if occurrences != 1 {
		t.Fatalf("expected exactly one 8443 entry in the global ports rule, got %d", occurrences)
	}
	if rule, found := netPolicyProctorRule(t, bundle); !found || !portListContains(rule["ports"].([]K8sObject), 8443) {
		t.Fatal("scoped proctor rule must carry the default proctor port 8443")
	}
}

// TestEnvoyBackendRejectsCustomEgressProxyPort guards the review finding that
// a non-default --egress-proxy-port renders an internally contradictory pod:
// both the vendored dynamic-mode bootstrap and the generated static-mode
// bootstrap hard-code the loopback listener at 127.0.0.1:10000, so Render
// must fail instead of emitting mismatched env/probes — in every mode.
func TestEnvoyBackendRejectsCustomEgressProxyPort(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	_, err := Render(dep, tc, Options{EgressProxyPort: 12345})
	if err == nil {
		t.Fatal("expected dynamic mode to reject a custom egressProxyPort")
	} else if !strings.Contains(err.Error(), "10000") || !strings.Contains(err.Error(), "12345") {
		t.Fatalf("error should name both ports, got: %v", err)
	}

	// The default port renders fine, and static mode rejects overrides too.
	if _, err := Render(dep, tc, Options{EgressProxyPort: DefaultEgressProxyPort}); err != nil {
		t.Fatalf("default egressProxyPort should render: %v", err)
	}
	staticDep, staticTC := sampleInputs()
	if _, err := Render(staticDep, staticTC, Options{EgressProxyPort: 12345}); err == nil {
		t.Fatal("static mode must reject a custom egressProxyPort too")
	}
}

// TestEnvoyExtProcUnixSocketUDS pins the default pod-private Unix-socket
// ext_proc transport (upstream agentrunner-envoyegress #80/#82; UDS is the
// dynamic-mode default since issue #296): with spec.agent.egress.extProcUnixSocket
// unset (or explicit true) the decision-point gains --extproc-unix-socket,
// loses the grpc-extproc containerPort, and its startupProbe becomes an
// httpGet /healthz gate (the binary binds the UDS before /healthz); the
// shared emptyDir is mounted writable in decision-point and read-only in
// envoy only; and the rendered bootstrap's decision-point cluster targets a
// pipe endpoint — the verbatim vendored payload, no swap (h2c + STATIC kept).
func TestEnvoyExtProcUnixSocketUDS(t *testing.T) {
	yes := true
	for _, tc := range []struct {
		name  string
		field *bool
	}{
		{"unset", nil},
		{"explicit-true", &yes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envoyExtProcUnixSocketUDSShape(t, tc.field)
		})
	}
}

func envoyExtProcUnixSocketUDSShape(t *testing.T, field *bool) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic, ExtProcUnixSocket: field}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("dynamic + extProcUnixSocket=%v Render failed: %v", field, err)
	}

	podSpec := envoyPodSpec(t, bundle)

	// decision-point: UDS flag, no grpc-extproc port, httpGet startupProbe.
	dp := sidecarByName(t, podSpec, "decision-point")
	args := dp["args"].([]string)
	wantFlag := "--extproc-unix-socket=/var/run/decision-point/extproc.sock"
	found := false
	for _, a := range args {
		if a == wantFlag {
			found = true
		}
	}
	if !found {
		t.Fatalf("decision-point args missing %q, got %#v", wantFlag, args)
	}
	for _, p := range dp["ports"].([]K8sObject) {
		if p["name"] == "grpc-extproc" {
			t.Fatal("UDS mode must not declare the grpc-extproc containerPort")
		}
	}
	startup := dp["startupProbe"].(K8sObject)
	if startup["tcpSocket"] != nil {
		t.Fatalf("UDS mode startupProbe must not be a tcpSocket probe, got %#v", startup)
	}
	if got := asMap(t, startup["httpGet"], "UDS startupProbe httpGet")["path"]; got != "/healthz" {
		t.Fatalf("UDS mode startupProbe must be httpGet /healthz, got %#v", startup)
	}

	// The shared emptyDir volume exists and is mounted exactly twice:
	// decision-point writable, envoy read-only — and never in the
	// runner/agent/github-auth containers.
	vols := map[string]K8sObject{}
	for _, v := range podSpec["volumes"].([]K8sObject) {
		vols[v["name"].(string)] = v
	}
	if _, ok := vols["decision-point-extproc"]; !ok {
		t.Fatal("UDS mode must render the decision-point-extproc emptyDir volume")
	}
	if _, ok := vols["decision-point-extproc"]["emptyDir"]; !ok {
		t.Fatalf("decision-point-extproc volume must be an emptyDir, got %#v", vols["decision-point-extproc"])
	}
	mountsByContainer := map[string][]K8sObject{}
	for _, key := range []string{"initContainers", "containers"} {
		for _, c := range podSpec[key].([]K8sObject) {
			mountsByContainer[c["name"].(string)] = c["volumeMounts"].([]K8sObject)
		}
	}
	for name, mounts := range mountsByContainer {
		switch name {
		case "decision-point":
			if !mountSetHas(mounts, "decision-point-extproc", "/var/run/decision-point", false) {
				t.Fatalf("decision-point must mount decision-point-extproc at /var/run/decision-point writable, got %#v", mounts)
			}
		case "envoy":
			if !mountSetHas(mounts, "decision-point-extproc", "/var/run/decision-point", true) {
				t.Fatalf("envoy must mount decision-point-extproc at /var/run/decision-point read-only, got %#v", mounts)
			}
		default:
			for _, vm := range mounts {
				if vm["name"] == "decision-point-extproc" {
					t.Fatalf("%s must never mount the ext_proc socket volume", name)
				}
			}
		}
	}

	// Bootstrap: the decision-point ext_proc cluster targets the pipe, and no
	// 127.0.0.1:8443 socket_address endpoint survives for it (h2c
	// typed_extension_protocol_options are kept).
	var bootstrap map[string]any
	bootstrapData := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	if err := yaml.Unmarshal([]byte(bootstrapData["envoy.yaml"]), &bootstrap); err != nil {
		t.Fatalf("rendered UDS bootstrap does not parse as YAML: %v", err)
	}
	statics := asMap(t, bootstrap["static_resources"], "static_resources")
	var dpCluster map[string]any
	for _, raw := range statics["clusters"].([]any) {
		c := asMap(t, raw, "cluster")
		if c["name"] == "decision-point" {
			dpCluster = c
		}
	}
	if dpCluster == nil {
		t.Fatal("UDS bootstrap missing decision-point ext_proc cluster")
	}
	if dpCluster["type"] != "STATIC" {
		t.Fatalf("UDS ext_proc cluster must stay STATIC, got %v", dpCluster["type"])
	}
	protoOpts := asMap(t, dpCluster["typed_extension_protocol_options"], "decision-point.typed_extension_protocol_options")
	if protoOpts["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"] == nil {
		t.Fatal("UDS ext_proc cluster must keep h2c typed_extension_protocol_options")
	}
	endpoints, _ := asMap(t, dpCluster["load_assignment"], "load_assignment")["endpoints"].([]any)
	if len(endpoints) != 1 {
		t.Fatalf("expected 1 ext_proc endpoint group, got %d", len(endpoints))
	}
	lbEndpoint := asMap(t, asMap(t, endpoints[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
	address := asMap(t, asMap(t, lbEndpoint["endpoint"], "endpoint")["address"], "address")
	if address["socket_address"] != nil {
		t.Fatalf("UDS mode must not keep a socket_address ext_proc endpoint, got %#v", address)
	}
	if got := asMap(t, address["pipe"], "address.pipe")["path"]; got != "/var/run/decision-point/extproc.sock" {
		t.Fatalf("UDS ext_proc pipe path = %v, want /var/run/decision-point/extproc.sock", got)
	}
}

// mountSetHas reports whether mounts contains the volume name at mountPath
// with the given readOnly flag (missing key = writable).
func mountSetHas(mounts []K8sObject, name, mountPath string, readOnly bool) bool {
	for _, vm := range mounts {
		if vm["name"] != name {
			continue
		}
		if vm["mountPath"] != mountPath {
			continue
		}
		ro, _ := vm["readOnly"].(bool)
		return ro == readOnly
	}
	return false
}

// TestEnvoyExtProcUnixSocketTCPOptOut pins the explicit loopback TCP
// opt-out (spec.agent.egress.extProcUnixSocket: false): the legacy shape is
// fully restored — no --extproc-unix-socket flag, the grpc-extproc
// containerPort is back, the startupProbe is a tcpSocket gate on it, no
// socket volume renders, and the bootstrap's decision-point ext_proc cluster
// carries the swapped 127.0.0.1:8443 socket_address endpoint (the mirror of
// the default UDS shape).
func TestEnvoyExtProcUnixSocketTCPOptOut(t *testing.T) {
	dep, tc := sampleInputs()
	no := false
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic, ExtProcUnixSocket: &no}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("dynamic + extProcUnixSocket: false Render failed: %v", err)
	}
	podSpec := envoyPodSpec(t, bundle)

	// decision-point: no UDS flag, grpc-extproc port, tcpSocket startupProbe.
	dp := sidecarByName(t, podSpec, "decision-point")
	for _, a := range dp["args"].([]string) {
		if strings.HasPrefix(a, "--extproc-unix-socket") {
			t.Fatalf("TCP opt-out must not pass --extproc-unix-socket, got %q", a)
		}
	}
	foundPort := false
	for _, p := range dp["ports"].([]K8sObject) {
		if p["name"] == "grpc-extproc" && p["containerPort"] == envoyExtProcPort {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatal("TCP opt-out must declare the grpc-extproc containerPort")
	}
	startup := dp["startupProbe"].(K8sObject)
	if startup["httpGet"] != nil {
		t.Fatalf("TCP opt-out startupProbe must not be httpGet (gRPC listener binds after /healthz), got %#v", startup)
	}
	if got := asMap(t, startup["tcpSocket"], "TCP startupProbe tcpSocket")["port"]; got != "grpc-extproc" {
		t.Fatalf("TCP opt-out startupProbe target = %v, want grpc-extproc", got)
	}

	// No socket volume anywhere in the pod.
	for _, v := range podSpec["volumes"].([]K8sObject) {
		if v["name"] == "decision-point-extproc" {
			t.Fatal("TCP opt-out must not carry the decision-point-extproc volume")
		}
	}

	// Bootstrap: the decision-point ext_proc cluster targets the swapped
	// loopback TCP endpoint (h2c + STATIC kept), no pipe endpoint left.
	var bootstrap map[string]any
	bootstrapData := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	if err := yaml.Unmarshal([]byte(bootstrapData["envoy.yaml"]), &bootstrap); err != nil {
		t.Fatalf("rendered TCP-opt-out bootstrap does not parse as YAML: %v", err)
	}
	statics := asMap(t, bootstrap["static_resources"], "static_resources")
	var dpCluster map[string]any
	for _, raw := range statics["clusters"].([]any) {
		c := asMap(t, raw, "cluster")
		if c["name"] == "decision-point" {
			dpCluster = c
		}
	}
	if dpCluster == nil {
		t.Fatal("TCP opt-out bootstrap missing decision-point ext_proc cluster")
	}
	if dpCluster["type"] != "STATIC" {
		t.Fatalf("TCP opt-out ext_proc cluster must stay STATIC, got %v", dpCluster["type"])
	}
	protoOpts := asMap(t, dpCluster["typed_extension_protocol_options"], "decision-point.typed_extension_protocol_options")
	if protoOpts["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"] == nil {
		t.Fatal("TCP opt-out ext_proc cluster must keep h2c typed_extension_protocol_options")
	}
	endpoints, _ := asMap(t, dpCluster["load_assignment"], "load_assignment")["endpoints"].([]any)
	if len(endpoints) != 1 {
		t.Fatalf("expected 1 ext_proc endpoint group, got %d", len(endpoints))
	}
	lbEndpoint := asMap(t, asMap(t, endpoints[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
	address := asMap(t, asMap(t, lbEndpoint["endpoint"], "endpoint")["address"], "address")
	if address["pipe"] != nil {
		t.Fatalf("TCP opt-out must not keep a pipe ext_proc endpoint, got %#v", address)
	}
	sock := asMap(t, address["socket_address"], "socket_address")
	if sock["address"] != "127.0.0.1" || sock["port_value"] != float64(8443) {
		t.Fatalf("TCP opt-out ext_proc endpoint = %v, want 127.0.0.1:8443", sock)
	}
}

// TestSwitchExtProcEndpointToSocketFailClosed pins the render-time TCP
// opt-out swap (switchExtProcEndpointToSocket): it fails closed on any
// bootstrap shape it does not recognize (missing cluster, wrong endpoint
// kind, changed pipe path) instead of silently rendering a TCP cluster
// pointing at nothing, and the happy path re-parses to exactly the
// 127.0.0.1:8443 socket_address with no pipe path left.
func TestSwitchExtProcEndpointToSocketFailClosed(t *testing.T) {
	out, err := switchExtProcEndpointToSocket(envoyBootstrapYAML)
	if err != nil {
		t.Fatalf("swap on the verbatim vendored bootstrap must succeed: %v", err)
	}
	if !strings.Contains(out, "127.0.0.1") || !strings.Contains(out, "port_value: 8443") {
		t.Fatalf("swapped bootstrap lost the 127.0.0.1:8443 ext_proc endpoint")
	}
	if strings.Contains(out, decisionPointExtProcUDSPath) {
		t.Fatal("swapped bootstrap still carries the ext_proc pipe path")
	}

	mutate := func(t *testing.T, fn func(map[string]any)) string {
		t.Helper()
		var boot map[string]any
		if err := yaml.Unmarshal([]byte(envoyBootstrapYAML), &boot); err != nil {
			t.Fatalf("vendored bootstrap does not parse: %v", err)
		}
		clusters, _ := asMap(t, boot["static_resources"], "static_resources")["clusters"].([]any)
		for _, raw := range clusters {
			c := asMap(t, raw, "cluster")
			if c["name"] == "decision-point" {
				fn(c)
			}
		}
		out, err := yaml.Marshal(boot)
		if err != nil {
			t.Fatalf("marshal mutated bootstrap: %v", err)
		}
		return string(out)
	}

	t.Run("missing-cluster", func(t *testing.T) {
		if _, err := switchExtProcEndpointToSocket(strings.ReplaceAll(envoyBootstrapYAML, "name: decision-point", "name: renamed-decision-point")); err == nil {
			t.Fatal("swap must fail closed when the decision-point cluster is missing")
		}
	})
	t.Run("changed-pipe-path", func(t *testing.T) {
		bad := mutate(t, func(c map[string]any) {
			groups, _ := asMap(t, c["load_assignment"], "load_assignment")["endpoints"].([]any)
			lb := asMap(t, asMap(t, groups[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
			asMap(t, asMap(t, asMap(t, lb["endpoint"], "endpoint")["address"], "address")["pipe"], "address.pipe")["path"] = "/var/run/other.sock"
		})
		if _, err := switchExtProcEndpointToSocket(bad); err == nil || !strings.Contains(err.Error(), "pipe") {
			t.Fatalf("swap must fail closed on a changed pipe path, got err=%v", err)
		}
	})
	t.Run("wrong-endpoint-kind", func(t *testing.T) {
		bad := mutate(t, func(c map[string]any) {
			groups, _ := asMap(t, c["load_assignment"], "load_assignment")["endpoints"].([]any)
			lb := asMap(t, asMap(t, groups[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
			asMap(t, asMap(t, lb["endpoint"], "endpoint")["address"], "address")["pipe"] = map[string]any{"path": 42}
		})
		if _, err := switchExtProcEndpointToSocket(bad); err == nil {
			t.Fatal("swap must fail closed on a non-literal pipe path")
		}
	})
	t.Run("socket-already-swapped", func(t *testing.T) {
		// Feeding the already-swapped shape (a socket_address instead of the
		// expected pipe) must fail closed rather than pass through.
		bad := mutate(t, func(c map[string]any) {
			groups, _ := asMap(t, c["load_assignment"], "load_assignment")["endpoints"].([]any)
			lb := asMap(t, asMap(t, groups[0], "lb_endpoints group")["lb_endpoints"].([]any)[0], "lb_endpoint")
			asMap(t, asMap(t, lb["endpoint"], "endpoint")["address"], "address")["socket_address"] = map[string]any{"address": "127.0.0.1", "port_value": 8443}
			delete(asMap(t, asMap(t, lb["endpoint"], "endpoint")["address"], "address"), "pipe")
		})
		if _, err := switchExtProcEndpointToSocket(bad); err == nil {
			t.Fatal("swap must fail closed when the pipe endpoint is missing")
		}
	})
}

// TestExtProcUnixSocketRequiresDynamicMode guards the field's dynamic-mode
// restriction: static renders have no decision-point sidecar, so any
// explicit extProcUnixSocket value (true or false) must be rejected by
// Render (same style as the custom-egressProxyPort rejection), while unset
// stays valid in both modes.
func TestExtProcUnixSocketRequiresDynamicMode(t *testing.T) {
	yes := true
	no := false
	for _, tc := range []struct {
		name  string
		field *bool
	}{
		{"true", &yes},
		{"false", &no},
	} {
		staticDep, staticTC := sampleInputs()
		staticDep.Spec.Agent.Egress = &v1alpha1.EgressSpec{ExtProcUnixSocket: tc.field}
		if _, err := Render(staticDep, staticTC, Options{}); err == nil {
			t.Fatalf("static mode must reject extProcUnixSocket: %v", *tc.field)
		} else if !strings.Contains(err.Error(), "extProcUnixSocket") || !strings.Contains(err.Error(), "dynamic") {
			t.Fatalf("rejection should name the field and the required mode, got: %v", err)
		}

		// Explicit static + a value is rejected too (EgressMode() resolves it).
		staticExplicit, staticTC2 := sampleInputs()
		staticExplicit.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeStatic, ExtProcUnixSocket: tc.field}
		if _, err := Render(staticExplicit, staticTC2, Options{}); err == nil {
			t.Fatalf("explicit static mode must reject extProcUnixSocket: %v", *tc.field)
		}
	}

	// Unset and dynamic renders stay valid.
	for _, egress := range []*v1alpha1.EgressSpec{
		{},
		{Mode: v1alpha1.EgressModeStatic},
		{Mode: v1alpha1.EgressModeDynamic},
		{Mode: v1alpha1.EgressModeDynamic, ExtProcUnixSocket: &yes},
		{Mode: v1alpha1.EgressModeDynamic, ExtProcUnixSocket: &no},
	} {
		d, tc2 := sampleInputs()
		d.Spec.Agent.Egress = egress
		if _, err := Render(d, tc2, Options{}); err != nil {
			t.Fatalf("egress %+v must render: %v", egress, err)
		}
	}
}

func TestRenderEnvoyBackendImageOverrides(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{
		DefaultEnvoyImage:         "registry.example.com/envoy:custom",
		DefaultDecisionPointImage: "registry.example.com/decision-point:custom",
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	podSpec := envoyPodSpec(t, bundle)
	if got := sidecarByName(t, podSpec, "envoy")["image"]; got != "registry.example.com/envoy:custom" {
		t.Fatalf("envoy image override not applied: %v", got)
	}
	if got := sidecarByName(t, podSpec, "decision-point")["image"]; got != "registry.example.com/decision-point:custom" {
		t.Fatalf("decision-point image override not applied: %v", got)
	}
}

// --- Per-namespace decision-point RBAC, SA wiring, and scoped NetworkPolicy (issue #209) ---

// envoyNetPolicyRules returns the rendered envoy-backend NetworkPolicy egress
// rules.
func envoyNetPolicyRules(t *testing.T, bundle *Bundle) []K8sObject {
	t.Helper()
	rules, ok := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	if !ok {
		t.Fatal("NetworkPolicy missing egress rules")
	}
	return rules
}

// TestEnvoyDecisionPointRBAC covers the golden shape of the decision-point
// RBAC trio: namespaced per-deployment ServiceAccount
// "go-reviewer-decision-point", read-only Role with exactly get/list/watch on
// egressgrants.agentrunner.wrossmorrow.org (never the proctor's cluster CRUD),
// RoleBinding binding them, and apply order (SA before RoleBinding before the
// runner set). The static path emits none.
func TestEnvoyDecisionPointRBAC(t *testing.T) {
	bundle, _, _ := envoyRenderBundle(t)

	sa := bundle.DecisionPointServiceAccount
	if sa == nil || sa["kind"] != "ServiceAccount" {
		t.Fatalf("expected envoy-backend decision-point ServiceAccount, got %#v", sa)
	}
	saMeta := asMap(t, sa["metadata"], "SA metadata")
	if saMeta["name"] != "go-reviewer-decision-point" || saMeta["namespace"] != "actions-runners" {
		t.Fatalf("SA metadata = %#v, want go-reviewer-decision-point in actions-runners", saMeta)
	}

	role := bundle.DecisionPointRole
	if role == nil || role["kind"] != "Role" {
		t.Fatalf("expected envoy-backend decision-point Role, got %#v", role)
	}
	roleMeta := asMap(t, role["metadata"], "Role metadata")
	if roleMeta["name"] != "go-reviewer-agentrunner-envoyegress-decision-point" || roleMeta["namespace"] != "actions-runners" {
		t.Fatalf("Role metadata = %#v", roleMeta)
	}
	rules := role["rules"].([]K8sObject)
	if len(rules) != 1 {
		t.Fatalf("expected exactly 1 Role rule, got %#v", rules)
	}
	if groups, _ := rules[0]["apiGroups"].([]string); len(groups) != 1 || groups[0] != "agentrunner.wrossmorrow.org" {
		t.Fatalf("Role apiGroups = %#v, want [agentrunner.wrossmorrow.org]", rules[0]["apiGroups"])
	}
	if res, _ := rules[0]["resources"].([]string); len(res) != 1 || res[0] != "egressgrants" {
		t.Fatalf("Role resources = %#v, want [egressgrants]", rules[0]["resources"])
	}
	if verbs, _ := rules[0]["verbs"].([]string); len(verbs) != 3 ||
		verbs[0] != "get" || verbs[1] != "list" || verbs[2] != "watch" {
		t.Fatalf("Role verbs = %#v, want exactly [get list watch] (read-only, never cluster CRUD)", rules[0]["verbs"])
	}

	binding := bundle.DecisionPointRoleBinding
	if binding == nil || binding["kind"] != "RoleBinding" {
		t.Fatalf("expected envoy-backend decision-point RoleBinding, got %#v", binding)
	}
	roleRef := asMap(t, binding["roleRef"], "RoleBinding roleRef")
	if roleRef["kind"] != "Role" || roleRef["name"] != "go-reviewer-agentrunner-envoyegress-decision-point" {
		t.Fatalf("RoleBinding roleRef = %#v", roleRef)
	}
	subjects := binding["subjects"].([]K8sObject)
	if len(subjects) != 1 {
		t.Fatalf("expected 1 subject, got %#v", subjects)
	}
	if subjects[0]["kind"] != "ServiceAccount" || subjects[0]["name"] != "go-reviewer-decision-point" || subjects[0]["namespace"] != "actions-runners" {
		t.Fatalf("RoleBinding subject = %#v, want the namespaced per-deployment decision-point SA", subjects[0])
	}

	// Apply order: SA/Role/RoleBinding land before NetworkPolicy and the
	// runner set (the pod references the SA).
	var order []string
	for _, obj := range bundle.Objects() {
		kind, _ := obj["kind"].(string)
		order = append(order, kind)
	}
	saIdx, bindingIdx, netPolIdx, rsIdx := -1, -1, -1, -1
	for i, k := range order {
		switch k {
		case "ServiceAccount":
			saIdx = i
		case "RoleBinding":
			if _, ok := bundle.Objects()[i]["metadata"].(K8sObject)["name"]; ok {
				name := bundle.Objects()[i]["metadata"].(K8sObject)["name"]
				if name == "go-reviewer-agentrunner-envoyegress-decision-point" {
					bindingIdx = i
				}
			}
		case "NetworkPolicy":
			netPolIdx = i
		case "AutoscalingRunnerSet":
			rsIdx = i
		}
	}
	if saIdx < 0 || bindingIdx <= saIdx || netPolIdx < bindingIdx || rsIdx < netPolIdx {
		t.Fatalf("unexpected apply order %v (SA=%d, binding=%d, netpol=%d, rs=%d)", order, saIdx, bindingIdx, netPolIdx, rsIdx)
	}

	// The static path emits none of the trio.
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{
		KubernetesAPIEgressCIDRs: []string{"10.0.0.0/8"},
		EgressStrictPrivateBlock: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}
	if staticBundle.DecisionPointServiceAccount != nil || staticBundle.DecisionPointRole != nil || staticBundle.DecisionPointRoleBinding != nil {
		t.Fatal("static mode must not emit the decision-point RBAC trio")
	}
}

// TestEnvoyPodServiceAccountAndAutomount covers the pod wiring: dynamic-mode
// pods run as the per-deployment decision-point SA with automount disabled
// (the projected kube-api-token trio supplies credentials), while an explicit
// spec.runner.serviceAccountName takes precedence. Static pods set no SA by
// default (no Kubernetes API consumer at all) but still disable automount.
func TestEnvoyPodServiceAccountAndAutomount(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	podSpec := envoyPodSpec(t, bundle)
	if got := podSpec["serviceAccountName"]; got != "go-reviewer-decision-point" {
		t.Fatalf("envoy pod serviceAccountName = %v, want %q", got, "go-reviewer-decision-point")
	}
	if got := podSpec["automountServiceAccountToken"]; got != false {
		t.Fatalf("envoy pod automountServiceAccountToken = %#v, want false", got)
	}
	if got := podSpec["enableServiceLinks"]; got != false {
		t.Fatalf("envoy pod enableServiceLinks = %#v, want false", got)
	}

	// Explicit runner SA wins on the pod (grant scope follows
	// EGRESS_SERVICE_ACCOUNT = actual pod SA either way).
	dep, tc = sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	dep.Spec.Runner.ServiceAccountName = "custom-runner-sa"
	bundle, err = Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	podSpec = envoyPodSpec(t, bundle)
	if got := podSpec["serviceAccountName"]; got != "custom-runner-sa" {
		t.Fatalf("explicit runner SA must take precedence, got %v", got)
	}
	if got := podSpec["automountServiceAccountToken"]; got != false {
		t.Fatalf("envoy pod automountServiceAccountToken = %#v, want false", got)
	}
	if got := podSpec["enableServiceLinks"]; got != false {
		t.Fatalf("envoy pod enableServiceLinks = %#v, want false", got)
	}
	// The trio is still emitted so the documented default SA exists.
	if bundle.DecisionPointServiceAccount == nil {
		t.Fatal("decision-point SA must still render when an explicit runner SA is set")
	}
	// The explicit pod SA must be a RoleBinding subject too: the projected
	// kube-api-token binds it, so without the subject the decision-point has
	// no egressgrants get/list/watch and fails closed (no grants resolve).
	if bundle.DecisionPointRoleBinding == nil {
		t.Fatal("decision-point RoleBinding must still render when an explicit runner SA is set")
	}
	subjects := bundle.DecisionPointRoleBinding["subjects"].([]K8sObject)
	if len(subjects) != 2 {
		t.Fatalf("expected 2 subjects (default + explicit SA), got %#v", subjects)
	}
	seen := map[string]bool{}
	for _, s := range subjects {
		if s["kind"] != "ServiceAccount" || s["namespace"] != "actions-runners" {
			t.Fatalf("unexpected RoleBinding subject: %#v", s)
		}
		seen[s["name"].(string)] = true
	}
	if !seen["go-reviewer-decision-point"] || !seen["custom-runner-sa"] {
		t.Fatalf("RoleBinding subjects = %v, want both %q and the explicit runner SA", subjects, "go-reviewer-decision-point")
	}

	// Static pods: no SA wiring, automount still disabled.
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}
	staticPodSpec := staticBundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
	if _, ok := staticPodSpec["serviceAccountName"]; ok {
		t.Fatal("static pod must not set serviceAccountName by default")
	}
	if got := staticPodSpec["automountServiceAccountToken"]; got != false {
		t.Fatalf("static pod automountServiceAccountToken = %#v, want false", got)
	}
	if got := staticPodSpec["enableServiceLinks"]; got != false {
		t.Fatalf("static pod enableServiceLinks = %#v, want false", got)
	}
}

// TestEnvoyTwoDeploymentsNoNameCollision covers issue #222: two envoy-backend
// AgenticRunnerDeployments in the SAME namespace must not collide on any
// object name — in particular the four decision-point resources (server-options
// ConfigMap, SA, Role, RoleBinding) carry the deployment-name prefix, so both
// bundles get distinct identities.
func TestEnvoyTwoDeploymentsNoNameCollision(t *testing.T) {
	render := func(t *testing.T, name, scaleSetName string) *Bundle {
		t.Helper()
		dep, tc := sampleInputs()
		dep.Metadata.Name = name
		dep.Spec.Runner.RunnerScaleSetName = scaleSetName
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render(%s) failed: %v", name, err)
		}
		return bundle
	}
	a := render(t, "go-reviewer", "agentic-go-review")
	b := render(t, "rust-reviewer", "agentic-rust-review")

	name := func(obj K8sObject) string {
		return obj["metadata"].(K8sObject)["name"].(string)
	}

	// The four decision-point resource names differ between deployments.
	pairs := []struct {
		label string
		x, y  string
	}{
		{"server-options ConfigMap", name(a.DecisionPointServerOptionsConfigMap), name(b.DecisionPointServerOptionsConfigMap)},
		{"ServiceAccount", name(a.DecisionPointServiceAccount), name(b.DecisionPointServiceAccount)},
		{"Role", name(a.DecisionPointRole), name(b.DecisionPointRole)},
		{"RoleBinding", name(a.DecisionPointRoleBinding), name(b.DecisionPointRoleBinding)},
	}
	for _, p := range pairs {
		if p.x == "" || p.y == "" || p.x == p.y {
			t.Fatalf("%s name collides (or is empty) across deployments: %q / %q", p.label, p.x, p.y)
		}
	}
	// RoleBinding roleRef must track its (per-deployment) Role name.
	for _, bundle := range []*Bundle{a, b} {
		if got := bundle.DecisionPointRoleBinding["roleRef"].(K8sObject)["name"]; got != name(bundle.DecisionPointRole) {
			t.Fatalf("RoleBinding roleRef = %v, want the Role name %q", got, name(bundle.DecisionPointRole))
		}
	}

	// No object name collides across the two bundles at all.
	type objRef struct{ kind, name string }
	seen := map[objRef]bool{}
	for _, bundle := range []*Bundle{a, b} {
		for _, obj := range bundle.Objects() {
			kind, _ := obj["kind"].(string)
			ref := objRef{kind, name(obj)}
			if seen[ref] {
				t.Fatalf("object-name collision across two envoy-backend deployments in namespace %q: %+v", "actions-runners", ref)
			}
			seen[ref] = true
		}
	}
}

// TestEgressProctorNamespace covers parsing of the proctor namespace from the
// proctor address (namespaceSelector scoping is overridable via the
// proctor-address option).
func TestEgressProctorNamespace(t *testing.T) {
	cases := map[string]string{
		DefaultEgressProctorAddress:                         "agentrunner-egress",
		"proctor.agentrunner-egress.svc.cluster.local:9443": "agentrunner-egress",
		"proctor.other-ns.svc.cluster.local:8443":           "other-ns",
		"proctor.example.com:9443":                          "",
		"10.0.0.1:8443":                                     "",
		"":                                                  "",
	}
	for addr, want := range cases {
		if got := egressProctorNamespace(addr); got != want {
			t.Fatalf("egressProctorNamespace(%q) = %q, want %q", addr, got, want)
		}
	}
}

// TestEnvoyNetworkPolicyKubernetesAPIEgress covers the grant-watch rule
// variants: unconfigured non-strict renders nothing new (today's behavior),
// configured CIDRs render a scoped TCP 443 rule, and unconfigured + strict
// renders the fail-closed unroutable placeholder 192.0.2.1/32.
func TestEnvoyNetworkPolicyKubernetesAPIEgress(t *testing.T) {
	render := func(t *testing.T, opts Options) *Bundle {
		t.Helper()
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
		bundle, err := Render(dep, tc, opts)
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		return bundle
	}
	// apiCIDRRule returns the egress rule scoped to Kubernetes-API CIDRs
	// (ports=[TCP 443], no namespaceSelector), if present.
	hasNamespaceSelector := func(rule K8sObject) bool {
		for _, to := range rule["to"].([]K8sObject) {
			if to["namespaceSelector"] != nil {
				return true
			}
		}
		return false
	}
	apiCIDRRule := func(t *testing.T, bundle *Bundle) (K8sObject, bool) {
		t.Helper()
		for _, rule := range envoyNetPolicyRules(t, bundle) {
			to, _ := rule["to"].([]K8sObject)
			if len(to) == 0 || hasNamespaceSelector(rule) {
				continue
			}
			ports, _ := rule["ports"].([]K8sObject)
			if len(ports) == 1 && ports[0]["port"] == 443 {
				return rule, true
			}
		}
		return nil, false
	}
	cidrsOf := func(t *testing.T, rule K8sObject) []string {
		t.Helper()
		var cidrs []string
		for _, to := range rule["to"].([]K8sObject) {
			cidrs = append(cidrs, asMap(t, to["ipBlock"], "ipBlock")["cidr"].(string))
		}
		return cidrs
	}

	// Explicit opt-out (unset would be strict, EGR-05b default-on): no
	// API-CIDR rule at all.
	if _, found := apiCIDRRule(t, render(t, Options{EgressStrictPrivateBlock: boolPtr(false)})); found {
		t.Fatal("explicitly non-strict render must not emit a Kubernetes-API CIDR rule")
	}

	// Configured CIDRs: one scoped TCP 443 rule with each CIDR.
	rule, found := apiCIDRRule(t, render(t, Options{KubernetesAPIEgressCIDRs: []string{"10.0.0.0/16", "192.168.7.0/24"}}))
	if !found {
		t.Fatal("configured CIDRs must render a Kubernetes-API egress rule")
	}
	if got := cidrsOf(t, rule); len(got) != 2 || got[0] != "10.0.0.0/16" || got[1] != "192.168.7.0/24" {
		t.Fatalf("API CIDR rule to = %#v, want [10.0.0.0/16 192.168.7.0/24]", got)
	}

	// Negative check: unconfigured + strict renders the fail-closed
	// placeholder 192.0.2.1/32 so grants cannot resolve.
	rule, found = apiCIDRRule(t, render(t, Options{EgressStrictPrivateBlock: boolPtr(true)}))
	if !found {
		t.Fatal("strict render with unconfigured CIDRs must emit the fail-closed placeholder rule")
	}
	if got := cidrsOf(t, rule); len(got) != 1 || got[0] != "192.0.2.1/32" {
		t.Fatalf("strict placeholder rule to = %#v, want [192.0.2.1/32]", got)
	}

	// Configured + strict: real CIDRs, no placeholder.
	rule, found = apiCIDRRule(t, render(t, Options{
		KubernetesAPIEgressCIDRs: []string{"10.0.0.0/16"},
		EgressStrictPrivateBlock: boolPtr(true),
	}))
	if !found {
		t.Fatal("strict render with configured CIDRs must emit the API egress rule")
	}
	if got := cidrsOf(t, rule); len(got) != 1 || got[0] != "10.0.0.0/16" {
		t.Fatalf("strict configured rule to = %#v, want [10.0.0.0/16]", got)
	}

	// Static renders never emit grant-watch rules, even with the options set.
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{
		KubernetesAPIEgressCIDRs: []string{"10.0.0.0/8"},
		EgressStrictPrivateBlock: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}
	if rules := staticBundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject); len(rules) != 2 {
		t.Fatalf("static NetworkPolicy must keep exactly the DNS + ports rules, got %d", len(rules))
	}
}

// TestEnvoyNetworkPolicyProctorNamespace covers the namespaceSelector-scoped
// proctor egress rule (default and overridden proctor namespace/port), and
// that non-cluster proctor addresses skip the selector rule.
func TestEnvoyNetworkPolicyProctorNamespace(t *testing.T) {
	proctorRule := func(t *testing.T, bundle *Bundle) (K8sObject, bool) {
		return netPolicyProctorRule(t, bundle)
	}

	bundle := func(t *testing.T, opts Options) *Bundle {
		t.Helper()
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
		b, err := Render(dep, tc, opts)
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		return b
	}

	// Default proctor: TCP 8443 to kubernetes.io/metadata.name=agentrunner-egress.
	rule, found := proctorRule(t, bundle(t, Options{}))
	if !found {
		t.Fatal("envoy render must emit a namespaceSelector-scoped proctor rule")
	}
	sel := asMap(t, rule["to"].([]K8sObject)[0]["namespaceSelector"], "namespaceSelector")
	labels, _ := sel["matchLabels"].(map[string]string)
	if labels["kubernetes.io/metadata.name"] != "agentrunner-egress" {
		t.Fatalf("proctor namespaceSelector = %#v, want kubernetes.io/metadata.name=agentrunner-egress", sel)
	}
	ports := rule["ports"].([]K8sObject)
	if len(ports) != 1 || ports[0]["port"] != 8443 || ports[0]["protocol"] != "TCP" {
		t.Fatalf("proctor rule ports = %#v, want TCP 8443", ports)
	}
	// EGR-06: the proctor rule also carries a podSelector (labels verified
	// against the upstream agentrunner-envoyegress proctor-deployment.yaml)
	// so egress lands only on proctor pods, not every pod in the namespace.
	pod := asMap(t, rule["to"].([]K8sObject)[0]["podSelector"], "podSelector")
	if labels, _ := pod["matchLabels"].(map[string]string); labels["app.kubernetes.io/name"] != "agentrunner-envoyegress" || labels["app.kubernetes.io/component"] != "proctor" {
		t.Fatalf("proctor podSelector = %#v, want upstream agentrunner-envoyegress proctor labels", pod)
	}

	// Namespace/port overridable via the proctor-address option.
	rule, found = proctorRule(t, bundle(t, Options{EgressProctorAddress: "proctor.custom-ns.svc.cluster.local:9443"}))
	if !found {
		t.Fatal("custom proctor address must still emit the namespaceSelector rule")
	}
	sel = asMap(t, rule["to"].([]K8sObject)[0]["namespaceSelector"], "namespaceSelector")
	if got := sel["matchLabels"].(map[string]string)["kubernetes.io/metadata.name"]; got != "custom-ns" {
		t.Fatalf("proctor namespaceSelector = %#v, want custom-ns", sel)
	}
	if p := rule["ports"].([]K8sObject)[0]["port"]; p != 9443 {
		t.Fatalf("proctor rule port = %v, want 9443", p)
	}

	// Non-cluster DNS proctor address: no selector rule (cannot scope).
	if _, found := proctorRule(t, bundle(t, Options{EgressProctorAddress: "proctor.example.com:9443"})); found {
		t.Fatal("non-cluster proctor address must not emit a namespaceSelector rule")
	}

	// EGR-06: the proctor address is a cluster DNS name, so even in
	// non-strict mode the proctor port must NOT ride the generic internet
	// ports rule — the namespaceSelector+podSelector proctor rule is its
	// only egress path in both modes. The sample gateway endpoint already
	// uses 8443, so a distinct custom proctor port isolates the assertion.
	custom := Options{EgressProctorAddress: "proctor.agentrunner-egress.svc.cluster.local:9443"}
	if portListContains(envoyNetPolicyRules(t, bundle(t, custom))[1]["ports"].([]K8sObject), 9443) {
		t.Fatal("cluster proctor port must not ride the generic ports rule (EGR-06)")
	}

	// Strict: the proctor port must NOT ride the generic internet ports
	// rule (scoped to 0.0.0.0/0 minus RFC1918); the namespaceSelector
	// proctor rule is its only egress path.
	strict := bundle(t, Options{EgressStrictPrivateBlock: boolPtr(true), EgressProctorAddress: custom.EgressProctorAddress})
	if portListContains(envoyNetPolicyRules(t, strict)[1]["ports"].([]K8sObject), 9443) {
		t.Fatal("strict generic ports rule must not carry the proctor port")
	}
	if _, found := proctorRule(t, strict); !found {
		t.Fatal("strict render must still emit the namespaceSelector proctor rule")
	}

	// Strict + non-cluster proctor address fails closed: no generic 9443
	// either (it cannot be scoped to a namespace).
	strictNonCluster := bundle(t, Options{
		EgressStrictPrivateBlock: boolPtr(true),
		EgressProctorAddress:     "proctor.example.com:9443",
	})
	if portListContains(envoyNetPolicyRules(t, strictNonCluster)[1]["ports"].([]K8sObject), 9443) {
		t.Fatal("strict render with non-cluster proctor must not open the proctor port on the generic rule")
	}

	// Static renders never emit a proctor rule (no decision-point reports).
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}
	if rules := staticBundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject); len(rules) != 2 {
		t.Fatalf("static NetworkPolicy must keep exactly the DNS + ports rules, got %d", len(rules))
	}
}

// TestEnvoyNetworkPolicyStrictPrivateBlock covers the deny-by-absence
// scoping of the internet 443/endpoint-port rule: every render (strict or
// not) excludes the cloud-metadata CIDRs (EGR-04), and strict mode
// (default-on, EGR-05b) additionally excludes RFC1918/link-local/CGNAT
// (DNS stays scoped to cluster DNS per EGR-02).
func TestEnvoyNetworkPolicyStrictPrivateBlock(t *testing.T) {
	render := func(t *testing.T, opts Options) *Bundle {
		t.Helper()
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
		bundle, err := Render(dep, tc, opts)
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		return bundle
	}

	// Explicit opt-out (EgressStrictPrivateBlock=false): the ports rule is
	// scoped to 0.0.0.0/0 but carries only the metadata exclusions (EGR-04).
	rules := envoyNetPolicyRules(t, render(t, Options{EgressStrictPrivateBlock: boolPtr(false)}))
	if rules[0]["to"] == nil {
		t.Fatalf("DNS rule must be scoped to cluster DNS (EGR-02), got nil to")
	}
	to, _ := rules[1]["to"].([]K8sObject)
	if len(to) != 1 {
		t.Fatalf("non-strict ports rule to = %#v, want one ipBlock", to)
	}
	block := asMap(t, to[0]["ipBlock"], "non-strict ipBlock")
	if block["cidr"] != "0.0.0.0/0" {
		t.Fatalf("non-strict ipBlock cidr = %v, want 0.0.0.0/0", block["cidr"])
	}
	except, _ := block["except"].([]string)
	if len(except) != len(metadataBlockCIDRs) {
		t.Fatalf("non-strict except = %#v, want %#v", except, metadataBlockCIDRs)
	}
	for i, w := range metadataBlockCIDRs {
		if except[i] != w {
			t.Fatalf("non-strict except[%d] = %q, want %q", i, except[i], w)
		}
	}
	for _, imds := range []string{"169.254.169.254/32", "169.254.170.2/32", "169.254.170.23/32"} {
		if !containsString(except, imds) {
			t.Fatalf("non-strict except must include %s: %#v", imds, except)
		}
	}
	for _, nonStrictBlock := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"} {
		if containsString(except, nonStrictBlock) {
			t.Fatalf("non-strict except must not block %s: %#v", nonStrictBlock, except)
		}
	}

	// Strict on (the default, EGR-05b): the ports rule excludes metadata +
	// RFC1918 even with Options{}-only renders; DNS stays scoped to cluster
	// DNS (EGR-02 scoping is independent of strict mode).
	rules = envoyNetPolicyRules(t, render(t, Options{}))
	if rules[0]["to"] == nil {
		t.Fatalf("strict DNS rule must still be scoped to cluster DNS (EGR-02), got nil to")
	}
	to, _ = rules[1]["to"].([]K8sObject)
	if len(to) != 1 {
		t.Fatalf("strict ports rule to = %#v, want one ipBlock", to)
	}
	block = asMap(t, to[0]["ipBlock"], "strict ipBlock")
	if block["cidr"] != "0.0.0.0/0" {
		t.Fatalf("strict ipBlock cidr = %v, want 0.0.0.0/0", block["cidr"])
	}
	except, _ = block["except"].([]string)
	want := append(append([]string{}, metadataBlockCIDRs...), "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")
	if len(except) != len(want) {
		t.Fatalf("strict except = %#v, want %#v", except, want)
	}
	for i, w := range want {
		if except[i] != w {
			t.Fatalf("strict except[%d] = %q, want %q", i, except[i], w)
		}
	}
	if !containsString(except, "169.254.169.254/32") {
		t.Fatalf("strict except must include the cloud metadata IP: %#v", except)
	}
	for _, cgnatLinkLocal := range []string{"169.254.0.0/16", "100.64.0.0/10"} {
		if !containsString(except, cgnatLinkLocal) {
			t.Fatalf("strict except must include %s (EGR-05a): %#v", cgnatLinkLocal, except)
		}
	}

	// Static renders get the same envoy-shaped strict scoping (EGR-00: the
	// envoy-shaped policy applies to all renders), minus the dynamic-only
	// grant-watch rules.
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{EgressStrictPrivateBlock: boolPtr(true)})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}
	staticRules := staticBundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
	if len(staticRules) != 2 {
		t.Fatalf("static strict NetworkPolicy must keep exactly the DNS + ports rules, got %d", len(staticRules))
	}
	if staticRules[0]["to"] == nil {
		t.Fatal("strict DNS rule must still be scoped to cluster DNS (EGR-02), got nil to")
	}
	if to := staticRules[1]["to"]; to == nil {
		t.Fatal("strict static ports rule must be scoped like the envoy-shaped rule")
	}
	staticTo, _ := staticRules[1]["to"].([]K8sObject)
	staticBlock := asMap(t, staticTo[0]["ipBlock"], "strict static ipBlock")
	staticExcept, _ := staticBlock["except"].([]string)
	for _, cgnatLinkLocal := range []string{"169.254.0.0/16", "100.64.0.0/10"} {
		if !containsString(staticExcept, cgnatLinkLocal) {
			t.Fatalf("strict static except must include %s (EGR-05a): %#v", cgnatLinkLocal, staticExcept)
		}
	}
}

// TestNetworkPolicyEgressPrivateAllowCIDRs covers the EGR-05b escape hatch:
// EgressPrivateAllowCIDRs carves allowed CIDRs out of the strict deny list
// via CIDR splitting. Full coverage drops the strict entry entirely, partial
// overlap replaces it with the sibling CIDRs, the metadata /32s survive even
// an over-broad allow, and the whole option is a no-op in non-strict mode.
func TestNetworkPolicyEgressPrivateAllowCIDRs(t *testing.T) {
	portsExcept := func(t *testing.T, opts Options) []string {
		t.Helper()
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
		bundle, err := Render(dep, tc, opts)
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		rules := envoyNetPolicyRules(t, bundle)
		to, _ := rules[1]["to"].([]K8sObject)
		if len(to) != 1 {
			t.Fatalf("ports rule to = %#v, want one ipBlock", to)
		}
		block := asMap(t, to[0]["ipBlock"], "ipBlock")
		if block["cidr"] != "0.0.0.0/0" {
			t.Fatalf("ipBlock cidr = %v, want 0.0.0.0/0", block["cidr"])
		}
		except, _ := block["except"].([]string)
		return except
	}

	t.Run("full carve-out drops the whole strict CIDR", func(t *testing.T) {
		except := portsExcept(t, Options{EgressPrivateAllowCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12"}})
		for _, dropped := range []string{"10.0.0.0/8", "172.16.0.0/12"} {
			if containsString(except, dropped) {
				t.Fatalf("fully allowed %s must be dropped from except: %#v", dropped, except)
			}
		}
		// Unrelated strict entries survive.
		for _, kept := range []string{"192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"} {
			if !containsString(except, kept) {
				t.Fatalf("except must keep %s: %#v", kept, except)
			}
		}
		for _, imds := range metadataBlockCIDRs {
			if !containsString(except, imds) {
				t.Fatalf("except must keep metadata CIDR %s: %#v", imds, except)
			}
		}
	})

	t.Run("partial carve-out splits the strict CIDR", func(t *testing.T) {
		except := portsExcept(t, Options{EgressPrivateAllowCIDRs: []string{"10.1.0.0/16"}})
		if containsString(except, "10.0.0.0/8") {
			t.Fatalf("10.0.0.0/8 must be replaced by its carved siblings: %#v", except)
		}
		// Collect the sibling CIDRs that replaced 10.0.0.0/8 and verify they
		// cover 10.0.0.0/8 minus 10.1.0.0/16 exactly.
		var siblings []*net.IPNet
		for _, e := range except {
			if !strings.HasPrefix(e, "10.") || e == "169.254.169.254/32" {
				continue
			}
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				t.Fatalf("carve-out produced an invalid CIDR %q: %v", e, err)
			}
			siblings = append(siblings, n)
		}
		if len(siblings) < 2 {
			t.Fatalf("partial allow must split 10.0.0.0/8 into sibling CIDRs, got %#v", except)
		}
		covered := func(ip string) bool {
			addr := net.ParseIP(ip)
			for _, n := range siblings {
				if n.Contains(addr) {
					return true
				}
			}
			return false
		}
		for _, outside := range []string{"10.0.0.1", "10.2.3.4", "10.128.0.1", "10.255.255.255"} {
			if !covered(outside) {
				t.Fatalf("carve-out siblings must still except %s (10.0.0.0/8 minus 10.1.0.0/16): %#v", outside, except)
			}
		}
		for _, inside := range []string{"10.1.0.0", "10.1.255.255", "10.1.5.5"} {
			if covered(inside) {
				t.Fatalf("allowed %s must not stay excepted: %#v", inside, except)
			}
		}
	})

	t.Run("allow covering the block base only carves the allowed range", func(t *testing.T) {
		// Regression guard: an allow whose prefix is longer than the strict
		// block but which contains its base address (10.0.0.0/16 inside
		// 10.0.0.0/8) must carve out only the /16, never drop the whole /8.
		except := portsExcept(t, Options{EgressPrivateAllowCIDRs: []string{"10.0.0.0/16"}})
		if containsString(except, "10.0.0.0/8") {
			t.Fatalf("partial allow must not drop the whole strict CIDR 10.0.0.0/8: %#v", except)
		}
		var siblings []*net.IPNet
		for _, e := range except {
			if !strings.HasPrefix(e, "10.") || e == "169.254.169.254/32" {
				continue
			}
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				t.Fatalf("carve-out produced an invalid CIDR %q: %v", e, err)
			}
			siblings = append(siblings, n)
		}
		if len(siblings) < 2 {
			t.Fatalf("allow 10.0.0.0/16 must split 10.0.0.0/8 into sibling CIDRs, got %#v", except)
		}
		covered := func(ip string) bool {
			addr := net.ParseIP(ip)
			for _, n := range siblings {
				if n.Contains(addr) {
					return true
				}
			}
			return false
		}
		// The remainder of the /8 must stay excepted.
		for _, outside := range []string{"10.1.0.1", "10.2.3.4", "10.128.0.1", "10.255.255.255"} {
			if !covered(outside) {
				t.Fatalf("carve-out siblings must still except %s (10.0.0.0/8 minus 10.0.0.0/16): %#v", outside, except)
			}
		}
		// Only the allowed /16 is re-opened.
		for _, inside := range []string{"10.0.0.0", "10.0.0.10", "10.0.128.1", "10.0.255.255"} {
			if covered(inside) {
				t.Fatalf("allowed %s must not stay excepted: %#v", inside, except)
			}
		}
	})

	t.Run("metadata /32s survive an over-broad allow", func(t *testing.T) {
		except := portsExcept(t, Options{EgressPrivateAllowCIDRs: []string{"169.254.0.0/16"}})
		for _, imds := range []string{"169.254.169.254/32", "169.254.170.2/32", "169.254.170.23/32"} {
			if !containsString(except, imds) {
				t.Fatalf("IMDS endpoint %s must stay blocked even under an over-broad allow: %#v", imds, except)
			}
		}
	})

	t.Run("no-op in non-strict mode", func(t *testing.T) {
		except := portsExcept(t, Options{
			EgressStrictPrivateBlock: boolPtr(false),
			EgressPrivateAllowCIDRs:  []string{"10.0.0.0/8"},
		})
		if len(except) != len(metadataBlockCIDRs) {
			t.Fatalf("non-strict except = %#v, want exactly the metadata CIDRs %#v", except, metadataBlockCIDRs)
		}
		for i, w := range metadataBlockCIDRs {
			if except[i] != w {
				t.Fatalf("non-strict except[%d] = %q, want %q", i, except[i], w)
			}
		}
	})

	t.Run("invalid allow CIDRs are ignored", func(t *testing.T) {
		except := portsExcept(t, Options{EgressPrivateAllowCIDRs: []string{"not-a-cidr", ""}})
		for _, c := range strictPrivateBlockCIDRs {
			if !containsString(except, c) {
				t.Fatalf("invalid allows must not drop %s from except: %#v", c, except)
			}
		}
	})

	t.Run("IPv4-mapped IPv6 allow CIDRs are ignored, not carved", func(t *testing.T) {
		// ::ffff:10.0.0.0/104 parses and passes the To4() family check, but
		// its 16-byte mask with Ones()>32 breaks the bisection in
		// subtractOne (index out of range). Non-pure-IPv4 allows must be
		// ignored per the documented fail-closed contract.
		except := portsExcept(t, Options{
			EgressPrivateAllowCIDRs: []string{"::ffff:10.0.0.0/104", "2001:db8::/32"},
		})
		for _, c := range strictPrivateBlockCIDRs {
			if !containsString(except, c) {
				t.Fatalf("IPv4-mapped/IPv6 allows must not drop %s from except: %#v", c, except)
			}
		}
	})
}

func containsString(vals []string, v string) bool {
	for _, x := range vals {
		if x == v {
			return true
		}
	}
	return false
}

// TestNetworkPolicyScopedDNSEgress covers the EGR-02 scoping of the UDP/TCP
// 53 egress rule: cluster DNS (kube-system kube-dns pods via
// namespaceSelector + podSelector, plus the GKE NodeLocal DNSCache
// 169.254.20.10/32 link-local address) only — never 0.0.0.0/0 — in both
// egress modes and both strict-mode settings, with
// EgressDNSAllowCIDRs (--egress-dns-allow-cidrs) as the operator escape
// hatch for custom upstream resolvers.
func TestNetworkPolicyScopedDNSEgress(t *testing.T) {
	dnsRuleOf := func(t *testing.T, bundle *Bundle) K8sObject {
		t.Helper()
		rules, ok := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
		if !ok || len(rules) == 0 {
			t.Fatal("NetworkPolicy missing egress rules")
		}
		for _, r := range rules {
			ports, _ := r["ports"].([]K8sObject)
			if len(ports) == 2 && ports[0]["port"] == 53 {
				return r
			}
		}
		t.Fatal("NetworkPolicy missing the DNS (port 53) rule")
		return nil
	}
	dnsCIDRs := func(t *testing.T, rule K8sObject) []string {
		t.Helper()
		to, ok := rule["to"].([]K8sObject)
		if !ok {
			t.Fatalf("DNS rule must carry a to: list (EGR-02), got %#v", rule["to"])
		}
		var cidrs []string
		for _, entry := range to {
			if entry["ipBlock"] != nil {
				cidrs = append(cidrs, asMap(t, entry["ipBlock"], "ipBlock")["cidr"].(string))
			}
		}
		return cidrs
	}

	renderBundle := func(t *testing.T, opts Options) *Bundle {
		t.Helper()
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
		bundle, err := Render(dep, tc, opts)
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		return bundle
	}

	// Golden shape (dynamic + strict, the strictest combination): the DNS
	// rule allows exactly the kube-dns pods and 169.254.20.10/32 — nothing
	// on 0.0.0.0/0.
	for _, opts := range []Options{{}, {EgressStrictPrivateBlock: boolPtr(true)}} {
		bundle := renderBundle(t, opts)
		rule := dnsRuleOf(t, bundle)
		ports := rule["ports"].([]K8sObject)
		if len(ports) != 2 || ports[0]["protocol"] != "UDP" || ports[1]["protocol"] != "TCP" {
			t.Fatalf("DNS rule ports = %#v, want UDP 53 + TCP 53", ports)
		}
		if ports[0]["port"] != 53 || ports[1]["port"] != 53 {
			t.Fatalf("DNS rule ports = %#v, want both on 53", ports)
		}
		to := rule["to"].([]K8sObject)
		if len(to) != 2 {
			t.Fatalf("DNS rule to = %#v, want exactly the kube-dns selector + NodeLocal CIDR", to)
		}
		sel := asMap(t, to[0]["namespaceSelector"], "namespaceSelector")
		if got := matchLabel(t, sel["matchLabels"], "DNS namespaceSelector", "kubernetes.io/metadata.name"); got != "kube-system" {
			t.Fatalf("DNS namespaceSelector = %#v, want kube-system", sel)
		}
		sel = asMap(t, to[0]["podSelector"], "podSelector")
		if got := matchLabel(t, sel["matchLabels"], "DNS podSelector", "k8s-app"); got != "kube-dns" {
			t.Fatalf("DNS podSelector = %#v, want k8s-app=kube-dns", sel)
		}
		if got := to[1]["ipBlock"].(K8sObject)["cidr"]; got != "169.254.20.10/32" {
			t.Fatalf("DNS NodeLocal ipBlock = %v, want 169.254.20.10/32", got)
		}
		for _, cidr := range dnsCIDRs(t, rule) {
			if cidr == "0.0.0.0/0" || cidr == "::/0" {
				t.Fatalf("DNS rule must never allow %s: %#v", cidr, rule["to"])
			}
		}
	}

	// Custom upstream resolver CIDRs append to the scoped rule.
	rule := dnsRuleOf(t, renderBundle(t, Options{EgressDNSAllowCIDRs: []string{"10.99.0.0/16"}}))
	if got := dnsCIDRs(t, rule); len(got) != 2 || got[0] != "169.254.20.10/32" || got[1] != "10.99.0.0/16" {
		t.Fatalf("DNS rule cidrs = %#v, want [169.254.20.10/32 10.99.0.0/16]", got)
	}

	// Static renders get the same scoped DNS rule (EGR-02 applies to every
	// render), with the flag plumbed the same way.
	staticDep, staticTC := sampleInputs()
	staticBundle, err := Render(staticDep, staticTC, Options{EgressDNSAllowCIDRs: []string{" 10.99.0.0/16 "}})
	if err != nil {
		t.Fatalf("static Render failed: %v", err)
	}
	if got := dnsCIDRs(t, dnsRuleOf(t, staticBundle)); len(got) != 2 || got[1] != "10.99.0.0/16" {
		t.Fatalf("static DNS rule cidrs = %#v, want trimmed custom CIDR appended", got)
	}

	// Malformed custom CIDRs fail at render time (same convention as the
	// Kubernetes-API CIDRs).
	if _, err := Render(staticDep, staticTC, Options{EgressDNSAllowCIDRs: []string{"not-a-cidr"}}); err == nil {
		t.Fatal("invalid egress-dns-allow-cidr must fail at render time")
	}
}

// TestNetworkPolicyEgresswirePosture is the issue #307 posture review: the
// render consumes egresswire's DNS/internet rules with the repo's opt-outs
// (NoNodeLocalDNS, NoPort80), so the rendered NetworkPolicy must keep the
// pre-swap posture — no implicit TCP 80 on any egress rule (the 0.0.0.0/0
// internet rule is 443/endpoint-ports only) and no node-local-dns pod peer
// in the DNS rule — while still carrying the load-bearing 443 and
// 169.254.20.10/32 allowances. The :80-endpoint scenario this posture guards
// (external http:// endpoint on implicit/explicit :80) is pinned by
// TestRenderRejectsExternalPlainHTTP80Endpoint / TestStaticEnvoyPlainHTTPImplicitPort
// (issue #310): such endpoints hard-fail ungated instead of rendering a
// route the netpol blackholes.
func TestNetworkPolicyEgresswirePosture(t *testing.T) {
	for _, mode := range []string{"", v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		dep, tc := sampleInputs()
		if mode != "" {
			dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
		}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render(mode=%q): %v", mode, err)
		}
		rules := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
		var sawInternet443, sawDNSNodeLocal bool
		for i, rule := range rules {
			for _, p := range rule["ports"].([]K8sObject) {
				proto, _ := p["protocol"].(string)
				if p["port"] == 80 && (proto == "TCP" || proto == "") {
					t.Fatalf("mode %q rule %d allows TCP 80 (issue #307 NoPort80 opt-out regressed): %#v", mode, i, rule["ports"])
				}
				if p["port"] == 443 {
					sawInternet443 = true
				}
				if p["port"] == 53 {
					for _, entry := range rule["to"].([]K8sObject) {
						ipBlock, _ := entry["ipBlock"].(K8sObject)
						if ipBlock != nil && ipBlock["cidr"] == "169.254.20.10/32" {
							sawDNSNodeLocal = true
						}
					}
				}
			}
			for _, entry := range rule["to"].([]K8sObject) {
				pod, ok := entry["podSelector"].(K8sObject)
				if !ok {
					continue
				}
				if matchLabel(t, pod["matchLabels"], fmt.Sprintf("mode %q rule %d", mode, i), "k8s-app") == "node-local-dns" {
					t.Fatalf("mode %q rule %d has a node-local-dns pod peer (issue #307 NoNodeLocalDNS opt-out regressed): %#v", mode, i, rule["to"])
				}
			}
		}
		if !sawInternet443 {
			t.Fatalf("mode %q NetworkPolicy lost the 443 internet allowance", mode)
		}
		if !sawDNSNodeLocal {
			t.Fatalf("mode %q DNS rule lost the 169.254.20.10/32 NodeLocal DNSCache CIDR", mode)
		}
	}
}

func portListContains(ports []K8sObject, port int) bool {
	for _, p := range ports {
		if p["port"] == port {
			return true
		}
	}
	return false
}

// TestKubernetesAPIEgressCIDRValidation covers render-time rejection of
// malformed Kubernetes-API egress CIDRs, so an invalid
// --kubernetes-api-egress-cidrs value fails at render time instead of at
// kubectl apply time. Empty/whitespace entries are skipped as before.
func TestKubernetesAPIEgressCIDRValidation(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	for _, bad := range []string{"not-a-cidr", "10.0.0.0/33", "10.0.0"} {
		if _, err := Render(dep, tc, Options{KubernetesAPIEgressCIDRs: []string{"10.0.0.0/16", bad}}); err == nil {
			t.Fatalf("Render accepted invalid CIDR %q", bad)
		}
	}
	if _, err := Render(dep, tc, Options{KubernetesAPIEgressCIDRs: []string{"10.0.0.0/16", "  ", "192.168.7.0/24"}}); err != nil {
		t.Fatalf("Render rejected valid CIDRs (with a blank entry): %v", err)
	}
	// Static renders share the option surface and validate too.
	staticDep, staticTC := sampleInputs()
	if _, err := Render(staticDep, staticTC, Options{KubernetesAPIEgressCIDRs: []string{"bogus"}}); err == nil {
		t.Fatal("static Render accepted an invalid Kubernetes-API egress CIDR")
	}
}

// TestEgressDocsDenialConvention guards the operator/agent-facing documentation
// of the envoy backend against drift from the ratified upstream contract
// (wrossmorrow/agentrunner-envoyegress docs/ARCHITECTURE.md, "Egress denial
// convention (ratified)"): docs/ARCHITECTURE.md must cite every denial reason
// code and every x-agentrunner-egress-* header name exactly, document the
// /egress-request comment flow with its 168h TTL cap, and reference the
// vendored testdata configs plus the upstream sync SHA.
func TestEgressDocsDenialConvention(t *testing.T) {
	data, err := os.ReadFile("../../docs/ARCHITECTURE.md")
	if err != nil {
		t.Fatalf("read docs/ARCHITECTURE.md: %v", err)
	}
	doc := string(data)

	for _, code := range []string{
		"EGRESS_HOST_NOT_ALLOWED",
		"EGRESS_HOST_INVALID",
		"EGRESS_REQUEST_INVALID",
		"EGRESS_GRANT_REQUIRED",
		"EGRESS_GRANT_EXPIRED",
		"EGRESS_GRANT_SCOPE_MISMATCH",
		"EGRESS_GRANT_MALFORMED",
		"EGRESS_GRANT_SOURCE_ERROR",
	} {
		if !strings.Contains(doc, code) {
			t.Errorf("docs/ARCHITECTURE.md is missing denial reason code %s", code)
		}
	}
	for _, header := range []string{
		"x-agentrunner-egress-reason",
		"x-agentrunner-egress-host",
		"x-agentrunner-egress-escalation",
		"x-agentrunner-egress-guidance",
	} {
		if !strings.Contains(doc, header) {
			t.Errorf("docs/ARCHITECTURE.md is missing denial header %s", header)
		}
	}
	for _, want := range []string{
		"/egress-request <host> <ttl> <reason>",
		"168h",
		"CONNECT",
		"discard the 403 response body",
		"pkg/render/testdata/",
		"deploy/envoy/proctor-bootstrap.yaml",
		"deploy/decision-point.yaml",
		"agentrunner-egress",
		"65c64d53376abc153d0da4104723d079d73e1808",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/ARCHITECTURE.md is missing %q", want)
		}
	}

	// The vendored configs the doc references must exist (they are the
	// go:embed render inputs), and the doc must name the parity tests that
	// guard them. The decision-point server-options payload is no longer
	// vendored (issue #307: the render source is egresswire itself).
	if _, err := os.Stat("testdata/envoy-bootstrap.yaml"); err != nil {
		t.Errorf("vendored config %s referenced by docs/ARCHITECTURE.md is missing: %v", "testdata/envoy-bootstrap.yaml", err)
	}
	for _, test := range []string{"TestEnvoyBootstrapParity", "TestEnvoyServerOptionsParity"} {
		if !strings.Contains(doc, test) {
			t.Errorf("docs/ARCHITECTURE.md does not mention parity test %s", test)
		}
	}
}

// TestEgressDocsOnboardingChecklist guards the envoy-backend onboarding
// checklist: docs/ONBOARDING.md §6a must name the controller flags the
// operators actually set, the per-deployment opt-in field, the doctor
// verification, and the GKE Autopilot control-plane discovery command.
func TestEgressDocsOnboardingChecklist(t *testing.T) {
	data, err := os.ReadFile("../../docs/ONBOARDING.md")
	if err != nil {
		t.Fatalf("read docs/ONBOARDING.md: %v", err)
	}
	doc := string(data)

	for _, want := range []string{
		"spec.agent.egress.mode: dynamic",
		"--decision-point-image",
		"--envoy-image",
		"--egress-proctor-address",
		"--kubernetes-api-egress-cidrs",
		"--egress-strict-private-block",
		"agentrunner-doctor",
		"k8s.egress_grant_crd",
		"k8s.egress_proctor_address",
		"k8s.kubernetes_api_egress_cidrs",
		"gcloud container clusters describe",
		"privateEndpointConfig.gcpPrivateEndpoint",
		"deploy/README.md",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/ONBOARDING.md is missing %q", want)
		}
	}

	// The doctor flags the checklist tells operators to run must exist on the
	// agentrunner-doctor flag surface (guards against the runbook drifting from
	// the binary's --help output).
	doctorSrc, err := os.ReadFile("../../cmd/agentrunner-doctor/main.go")
	if err != nil {
		t.Fatalf("read cmd/agentrunner-doctor/main.go: %v", err)
	}
	for _, flag := range []string{"egress-proctor-address", "kubernetes-api-egress-cidrs"} {
		if !strings.Contains(string(doctorSrc), `"`+flag+`"`) {
			t.Errorf("agentrunner-doctor does not register --%s (ONBOARDING.md tells operators to run it)", flag)
		}
	}
}

// TestStaticEnvoyTLSInspectChain pins the EGR-11 static-mode domain-fronting
// chain: allowed CONNECT tunnels are routed into the in-process tls-inspect
// internal listener (via an envoy_internal_address cluster, enabled by the
// envoy.bootstrap.internal_listener bootstrap extension), where the
// tls_inspector listener filter + filter_chain_match (transport_protocol
// "tls" + server_names: the merged allowlist) require the tunnel's TLS
// ClientHello SNI to be an allowlisted host. Matching tunnels egress via
// sni_dynamic_forward_proxy (port_value: 443, shared egress-dns-cache) +
// tcp_proxy on dynamic_forward_proxy_cluster. The plain-HTTP allow route and
// every 403 deny route keep the ratified EGRESS_HOST_NOT_ALLOWED convention.
func TestStaticEnvoyTLSInspectChain(t *testing.T) {
	dep, tc := sampleInputs()
	// A wildcard allowlist entry must reach server_names verbatim (Envoy
	// matches "*.example.com" against any subdomain's SNI), and an external
	// http:// endpoint keeps the plain-HTTP allow route on the
	// dynamic_forward_proxy_cluster. The explicit :8080 port keeps this
	// render within the ratified 443-only posture (an implicit :80 endpoint
	// hard-fails ungated per issue #310).
	dep.Spec.Agent.EgressAllowlist = append(dep.Spec.Agent.EgressAllowlist, "*.wildcard.example")
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{Endpoint: "http://sink.example.com:8080/ingest"}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	bootstrap := staticEgressBootstrap(t, bundle)

	// Rendered-text invariants: bootstrap extension, internal listener, tls
	// inspection, SNI allowlist, and the sni_dynamic_forward_proxy egress hop.
	for _, want := range []string{
		"bootstrap_extensions:",
		"name: envoy.bootstrap.internal_listener",
		"\"@type\": type.googleapis.com/envoy.extensions.bootstrap.internal_listener.v3.InternalListener",
		"envoy_internal_address:",
		"server_listener_name: tls-inspect",
		"- name: tls-inspect\n      internal_listener: {}",
		"name: envoy.filters.listener.tls_inspector",
		"\"@type\": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector",
		"transport_protocol: \"tls\"",
		"server_names: ['*.wildcard.example', 'agent-gateway.internal', 'api.github.com', 'github.com', 'objects.githubusercontent.com', 'proxy.golang.org', 'sink.example.com', 'sum.golang.org']",
		"envoy.filters.network.sni_dynamic_forward_proxy",
		"\"@type\": type.googleapis.com/envoy.extensions.filters.network.sni_dynamic_forward_proxy.v3.FilterConfig",
		"stat_prefix: egress-sni-tunnel",
	} {
		if !strings.Contains(bootstrap, want) {
			t.Fatalf("static bootstrap missing %q:\n%s", want, bootstrap)
		}
	}
	// The sni_dynamic_forward_proxy hop dials :443 through the shared
	// dns_cache_config invariant (same cache name/family as the cluster).
	if n := strings.Count(bootstrap, "port_value: 443\n"); n != 1 {
		t.Fatalf("static bootstrap has %d \"port_value: 443\" lines, want exactly 1 (sni_dynamic_forward_proxy)\n%s", n, bootstrap)
	}
	if n := strings.Count(bootstrap, "name: egress-dns-cache"); n != 3 {
		t.Fatalf("static bootstrap references egress-dns-cache %d times, want 3 (dfp filter + cluster + sni_dynamic_forward_proxy)\n%s", n, bootstrap)
	}

	// Structural checks on the parsed bootstrap.
	var full map[string]any
	if err := yaml.Unmarshal([]byte(bootstrap), &full); err != nil {
		t.Fatalf("static bootstrap must parse as YAML: %v", err)
	}
	statics := asMap(t, full["static_resources"], "static_resources")

	// The tls-inspect cluster is an internal-address cluster pointing at the
	// internal listener (tunnel bytes never leave the Envoy process).
	clusters, _ := statics["clusters"].([]any)
	var tlsInspectCluster map[string]any
	for _, c := range clusters {
		if asMap(t, c, "cluster")["name"] == "tls-inspect" {
			tlsInspectCluster = asMap(t, c, "cluster")
		}
	}
	if tlsInspectCluster == nil {
		t.Fatal("static bootstrap missing tls-inspect cluster")
	}
	lbEndpoints, _ := asMap(t, asMap(t, tlsInspectCluster["load_assignment"], "load_assignment")["endpoints"].([]any)[0], "lb_endpoint")["lb_endpoints"].([]any)
	endpoint := asMap(t, asMap(t, lbEndpoints[0], "lb_endpoint")["endpoint"], "endpoint")["address"]
	internalAddr := asMap(t, asMap(t, endpoint, "address")["envoy_internal_address"], "envoy_internal_address")
	if internalAddr["server_listener_name"] != "tls-inspect" {
		t.Fatalf("tls-inspect cluster endpoint = %#v, want envoy_internal_address server_listener_name tls-inspect", endpoint)
	}

	// The tls-inspect internal listener: tls_inspector listener filter and one
	// filter chain gated on TLS + allowlisted SNI, egressing via
	// sni_dynamic_forward_proxy + tcp_proxy on dynamic_forward_proxy_cluster.
	listeners, _ := statics["listeners"].([]any)
	var tlsInspect map[string]any
	for _, l := range listeners {
		if asMap(t, l, "listener")["name"] == "tls-inspect" {
			tlsInspect = asMap(t, l, "listener")
		}
	}
	if tlsInspect == nil {
		t.Fatal("static bootstrap missing tls-inspect internal listener")
	}
	if _, ok := tlsInspect["internal_listener"].(map[string]any); !ok {
		t.Fatalf("tls-inspect listener must declare internal_listener: {} (got %#v)", tlsInspect["internal_listener"])
	}
	if _, ok := tlsInspect["address"]; ok {
		t.Fatal("internal listener must not declare a socket address (no network bind)")
	}
	listenerFilters, _ := tlsInspect["listener_filters"].([]any)
	if len(listenerFilters) != 1 || asMap(t, listenerFilters[0], "listener filter")["name"] != "envoy.filters.listener.tls_inspector" {
		t.Fatalf("tls-inspect listener_filters = %#v, want exactly the tls_inspector listener filter", tlsInspect["listener_filters"])
	}
	chains, _ := tlsInspect["filter_chains"].([]any)
	if len(chains) != 1 {
		t.Fatalf("tls-inspect filter_chains = %#v, want exactly 1 (SNI-gated) chain", chains)
	}
	chain := asMap(t, chains[0], "filter_chain")
	match := asMap(t, chain["filter_chain_match"], "filter_chain_match")
	if match["transport_protocol"] != "tls" {
		t.Fatalf("filter_chain_match.transport_protocol = %v, want \"tls\" (non-TLS tunnels must match nothing)", match["transport_protocol"])
	}
	snNames, _ := match["server_names"].([]any)
	if len(snNames) != 8 || snNames[0] != "*.wildcard.example" {
		t.Fatalf("filter_chain_match.server_names = %#v, want the merged allowlist (wildcard entry included)", match["server_names"])
	}
	filters, _ := chain["filters"].([]any)
	if len(filters) != 2 {
		t.Fatalf("tls-inspect chain filters = %#v, want sni_dynamic_forward_proxy + tcp_proxy", filters)
	}
	sniFilter := asMap(t, filters[0], "network filter")
	if sniFilter["name"] != "envoy.filters.network.sni_dynamic_forward_proxy" {
		t.Fatalf("first tls-inspect network filter = %v, want envoy.filters.network.sni_dynamic_forward_proxy", sniFilter["name"])
	}
	sniCfg := asMap(t, sniFilter["typed_config"], "sni_dynamic_forward_proxy typed_config")
	if sniCfg["port_value"] != float64(443) {
		t.Fatalf("sni_dynamic_forward_proxy port_value = %v, want 443", sniCfg["port_value"])
	}
	sniCache := asMap(t, sniCfg["dns_cache_config"], "dns_cache_config")
	if sniCache["name"] != "egress-dns-cache" || sniCache["dns_lookup_family"] != "V4_ONLY" {
		t.Fatalf("sni_dynamic_forward_proxy dns_cache_config = %#v, want the shared egress-dns-cache (V4_ONLY)", sniCache)
	}
	tcpFilter := asMap(t, filters[1], "network filter")
	if tcpFilter["name"] != "envoy.filters.network.tcp_proxy" {
		t.Fatalf("second tls-inspect network filter = %v, want envoy.filters.network.tcp_proxy", tcpFilter["name"])
	}
	tcpCfg := asMap(t, tcpFilter["typed_config"], "tcp_proxy typed_config")
	if tcpCfg["cluster"] != "dynamic_forward_proxy_cluster" {
		t.Fatalf("tls-inspect tcp_proxy cluster = %v, want dynamic_forward_proxy_cluster", tcpCfg["cluster"])
	}

	// CONNECT allow routes target the tls-inspect internal listener instead of
	// dialing the upstream directly; the plain-HTTP allow route still uses the
	// dynamic_forward_proxy_cluster; and the ratified 403 deny convention
	// (direct_response + EGRESS_HOST_NOT_ALLOWED) is preserved everywhere.
	for _, want := range []string{
		"cluster: tls-inspect\n                            upgrade_configs:",
		"allow-sink.example.com-plain-http\n                          match:\n                            prefix: \"/\"\n",
	} {
		if !strings.Contains(bootstrap, want) {
			t.Fatalf("static bootstrap missing %q:\n%s", want, bootstrap)
		}
	}
	if n := strings.Count(bootstrap, "cluster: dynamic_forward_proxy_cluster"); n != 2 {
		t.Fatalf("static bootstrap references dynamic_forward_proxy_cluster %d times (plain-HTTP route + tls-inspect tcp_proxy), want 2\n%s", n, bootstrap)
	}
	for _, want := range []string{
		"direct_response:",
		"inline_string: \"403 egress host not allowed: EGRESS_HOST_NOT_ALLOWED\"",
		"value: EGRESS_HOST_NOT_ALLOWED",
		"allow-api.github.com-connect-deny\n",
		"deny-all-connect\n",
	} {
		if !strings.Contains(bootstrap, want) {
			t.Fatalf("static bootstrap missing ratified 403 deny convention %q:\n%s", want, bootstrap)
		}
	}
}

// TestStaticEnvoyPinnedPortRemapWarning pins the EGR-11 render-time WARNING
// note for endpoint-pinned non-443 HTTPS ports: the CONNECT route grants the
// pinned port (EGR-10a), but the tls-inspect chain's sni_dynamic_forward_proxy
// (fixed port_value: 443) ignores it on the data path, so the generated
// bootstrap must carry a per-host WARNING comment above the affected host's
// CONNECT route. Hosts without a pinned non-443 HTTPS port get no note, and
// a host pinning a non-443 port renders exactly one note.
func TestStaticEnvoyPinnedPortRemapWarning(t *testing.T) {
	// sampleInputs pins https://agent-gateway.internal:8443 as the gateway
	// endpoint, so its CONNECT route must carry the warning note.
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	bootstrap := staticEgressBootstrap(t, bundle)
	for _, want := range []string{
		"# WARNING (EGR-11): endpoint URLs pin non-443 HTTPS port(s) for this host",
		"# (agent-gateway.internal:8443). The CONNECT route below grants those ports",
		"# revisit this route once sni_dynamic_forward_proxy can express a dynamic",
	} {
		if !strings.Contains(bootstrap, want) {
			t.Fatalf("static bootstrap missing pinned-port warning note %q:\n%s", want, bootstrap)
		}
	}
	// Exactly one note (only the gateway pins a non-443 HTTPS port), it sits
	// above the affected host's CONNECT route, and unaffected hosts render
	// none.
	if n := strings.Count(bootstrap, "# WARNING (EGR-11):"); n != 1 {
		t.Fatalf("static bootstrap has %d pinned-port warning notes, want 1 (only agent-gateway.internal pins :8443)\n%s", n, bootstrap)
	}
	wantBlock := "                        # WARNING (EGR-11): endpoint URLs pin non-443 HTTPS port(s) for this host\n" +
		"                        # (agent-gateway.internal:8443). The CONNECT route below grants those ports (EGR-10a), but the\n"
	idx := strings.Index(bootstrap, wantBlock)
	if idx < 0 {
		t.Fatalf("pinned-port warning note not indented above the CONNECT route:\n%s", bootstrap)
	}
	if after := bootstrap[idx:]; !strings.Contains(after, "allow-agent-gateway.internal-connect\n") {
		t.Fatalf("warning note must sit above the agent-gateway.internal CONNECT route:\n%s", after[:2000])
	}
	for _, host := range []string{"github.com", "api.github.com", "proxy.golang.org", "sum.golang.org"} {
		seg := "allow-" + host + "-connect\n"
		i := strings.Index(bootstrap, seg)
		if i < 0 {
			t.Fatalf("static bootstrap missing CONNECT route %q", seg)
		}
		// The 400 chars above each unaffected route must not contain a note.
		start := i - 400
		if start < 0 {
			start = 0
		}
		if strings.Contains(bootstrap[start:i], "# WARNING (EGR-11):") {
			t.Fatalf("unaffected host %s must not carry a pinned-port warning note", host)
		}
	}

	// A deployment with no pinned non-443 HTTPS endpoint ports renders no
	// warning note at all.
	dep2, tc2 := sampleInputs()
	dep2.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.internal/v1"
	bundle2, err := Render(dep2, tc2, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if bootstrap2 := staticEgressBootstrap(t, bundle2); strings.Contains(bootstrap2, "# WARNING (EGR-11):") {
		t.Fatalf("deployment without pinned non-443 HTTPS ports must render no warning note:\n%s", bootstrap2)
	}
}

func TestStaticEnvoyBootstrapParsesAsYAML(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{
		{Name: "external", AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{URL: "https://mcp.external.com:9443/mcp"}},
	}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	bootstrap := staticEgressBootstrap(t, bundle)
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(bootstrap), &parsed); err != nil {
		t.Fatalf("generated static envoy bootstrap must parse as YAML: %v\n%s", err, bootstrap)
	}
}

func TestExtractRepoName(t *testing.T) {
	tests := []struct {
		name      string
		configURL string
		want      string
	}{
		{"canonical repo URL", "https://github.com/my-org/my-repo", "my-org/my-repo"},
		{"repo URL with .git suffix", "https://github.com/my-org/my-repo.git", "my-org/my-repo"},
		{"repo URL with .git suffix and trailing slash", "https://github.com/my-org/my-repo.git/", "my-org/my-repo"},
		{"repo URL with trailing slash", "https://github.com/my-org/my-repo/", "my-org/my-repo"},
		{"only one .git suffix is stripped", "https://github.com/my-org/my-repo.git.git", "my-org/my-repo.git"},
		{"similar suffix is not stripped", "https://github.com/my-org/my-repo.git.local", "my-org/my-repo.git.local"},
		{"bare repo name with .git suffix is not a repo path", "https://github.com/my-repo.git", ""},
		{"org-level URL yields empty", "https://github.com/my-org", ""},
		{"org-level URL with trailing slash yields empty", "https://github.com/my-org/", ""},
		{"three-segment path yields empty", "https://github.com/my-org/my-repo/extra", ""},
		{"empty URL yields empty", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractRepoName(tc.configURL); got != tc.want {
				t.Fatalf("extractRepoName(%q) = %q, want %q", tc.configURL, got, tc.want)
			}
		})
	}
}

func TestWorkloadContainerSecurityContext(t *testing.T) {
	for _, mode := range []string{"static", "dynamic"} {
		t.Run(mode, func(t *testing.T) {
			dep, tc := sampleInputs()
			if mode == "dynamic" {
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
			}
			bundle, err := Render(dep, tc, Options{})
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
			containers := podSpec["containers"].([]K8sObject)
			if len(containers) != 1 || containers[0]["name"] != "runner" {
				t.Fatalf("expected single runner container, got %#v", containers)
			}

			cases := []struct {
				container K8sObject
				name      string
				uid       int
			}{
				{sidecarByName(t, podSpec, "agent"), "agent", agentSidecarUID},
				{sidecarByName(t, podSpec, "github-auth"), "github-auth", agentSidecarUID},
				{containers[0], "runner", runnerContainerUID},
			}
			for _, c := range cases {
				sec, ok := c.container["securityContext"].(K8sObject)
				if !ok {
					t.Fatalf("%s container renders no securityContext (EGR-09): %#v", c.name, c.container)
				}
				if sec["allowPrivilegeEscalation"] != false {
					t.Fatalf("%s: allowPrivilegeEscalation must be false, got %#v", c.name, sec["allowPrivilegeEscalation"])
				}
				if sec["runAsNonRoot"] != true {
					t.Fatalf("%s: runAsNonRoot must be true, got %#v", c.name, sec["runAsNonRoot"])
				}
				if uid, isNum := sec["runAsUser"].(int); !isNum || uid != c.uid {
					t.Fatalf("%s: runAsUser must be numeric %d (symbolic USER is rejected by kubelet under runAsNonRoot), got %#v", c.name, c.uid, sec["runAsUser"])
				}
				if sec["runAsGroup"] != c.uid {
					t.Fatalf("%s: runAsGroup must be %d, got %#v", c.name, c.uid, sec["runAsGroup"])
				}
				if dropped, _ := sec["capabilities"].(K8sObject)["drop"].([]string); len(dropped) != 1 || dropped[0] != "ALL" {
					t.Fatalf("%s: capabilities.drop = %#v, want [ALL] (EGR-09)", c.name, sec["capabilities"])
				}
				if scType, _ := sec["seccompProfile"].(K8sObject)["type"]; scType != "RuntimeDefault" {
					t.Fatalf("%s: seccompProfile.type = %#v, want RuntimeDefault", c.name, sec["seccompProfile"])
				}
				if _, has := sec["readOnlyRootFilesystem"]; has {
					t.Fatalf("%s must NOT set readOnlyRootFilesystem (agent/runner write /tmp and $HOME or _diag; docs/SECURITY.md Pitfall #3)", c.name)
				}
			}

			// UID consistency: agent + github-auth share the toolchain/minter
			// user's numeric UID (1000); runner pins the stock ARC image user
			// (`runner`, UID 1001 = SharedFSGroup), matching the runner
			// (UID 1001) note in actions/workflow-helper/save_dirty_workdir.py.
			if agentSidecarUID != 1000 {
				t.Fatalf("agentSidecarUID = %d, want 1000 (toolchain `node` user)", agentSidecarUID)
			}
			if runnerContainerUID != SharedFSGroup {
				t.Fatalf("runnerContainerUID = %d, want %d (ARC `runner` user == SharedFSGroup)", runnerContainerUID, SharedFSGroup)
			}
		})
	}
}

func TestRenderRunAuthSecretRef(t *testing.T) {
	podSpecOf := func(b *Bundle) K8sObject {
		return b.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
	}
	findContainer := func(pod K8sObject, listKey, name string) (K8sObject, bool) {
		for _, c := range pod[listKey].([]K8sObject) {
			if c["name"] == name {
				return c, true
			}
		}
		return nil, false
	}

	t.Run("unset renders no run-token wiring", func(t *testing.T) {
		dep, tc := sampleInputs()
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		pod := podSpecOf(bundle)
		for _, v := range pod["volumes"].([]K8sObject) {
			if v["name"] == "run-token" {
				t.Fatal("unexpected run-token volume when runAuthSecretRef is unset")
			}
		}
		agent, _ := findContainer(pod, "initContainers", "agent")
		for _, e := range agent["env"].([]K8sObject) {
			if e["name"] == "AGENTRUNNER_RUN_TOKEN_FILE" {
				t.Fatal("unexpected AGENTRUNNER_RUN_TOKEN_FILE env when runAuthSecretRef is unset")
			}
		}
		runner, _ := findContainer(pod, "containers", "runner")
		if _, ok := runner["env"]; ok {
			t.Fatalf("runner container must have no env when runAuthSecretRef is unset: %#v", runner["env"])
		}
	})

	t.Run("secret ref wires agent and runner containers", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.RunAuthSecretRef = &v1alpha1.SecretRef{Name: "run-token-secret", Key: "bearer"}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		pod := podSpecOf(bundle)

		var runTokenVol *K8sObject
		for i, v := range pod["volumes"].([]K8sObject) {
			if v["name"] == "run-token" {
				runTokenVol = &pod["volumes"].([]K8sObject)[i]
			}
		}
		if runTokenVol == nil {
			t.Fatal("missing run-token volume")
		}
		if sec := (*runTokenVol)["secret"].(K8sObject); sec["secretName"] != "run-token-secret" {
			t.Fatalf("unexpected run-token volume secret: %#v", sec)
		}

		agent, _ := findContainer(pod, "initContainers", "agent")
		var agentEnvVal string
		found := false
		for _, e := range agent["env"].([]K8sObject) {
			if e["name"] == "AGENTRUNNER_RUN_TOKEN_FILE" {
				agentEnvVal, found = e["value"].(string), true
			}
		}
		if !found || agentEnvVal != "/etc/agentrunner/run-token/bearer" {
			t.Fatalf("agent AGENTRUNNER_RUN_TOKEN_FILE = (%q, %v)", agentEnvVal, found)
		}
		var agentMountOK bool
		for _, m := range agent["volumeMounts"].([]K8sObject) {
			if m["name"] == "run-token" && m["mountPath"] == "/etc/agentrunner/run-token" && m["readOnly"] == true {
				agentMountOK = true
			}
		}
		if !agentMountOK {
			t.Fatalf("agent missing read-only run-token mount: %#v", agent["volumeMounts"])
		}

		runner, _ := findContainer(pod, "containers", "runner")
		runnerEnv, ok := runner["env"].([]K8sObject)
		if !ok || len(runnerEnv) != 1 || runnerEnv[0]["name"] != "AGENTRUNNER_RUN_TOKEN_FILE" || runnerEnv[0]["value"] != "/etc/agentrunner/run-token/bearer" {
			t.Fatalf("unexpected runner env: %#v", runner["env"])
		}
		var runnerMountOK bool
		for _, m := range runner["volumeMounts"].([]K8sObject) {
			if m["name"] == "run-token" && m["mountPath"] == "/etc/agentrunner/run-token" && m["readOnly"] == true {
				runnerMountOK = true
			}
		}
		if !runnerMountOK {
			t.Fatalf("runner missing read-only run-token mount: %#v", runner["volumeMounts"])
		}
	})

	t.Run("key defaults to token", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.RunAuthSecretRef = &v1alpha1.SecretRef{Name: "run-token-secret"}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		pod := podSpecOf(bundle)
		agent, _ := findContainer(pod, "initContainers", "agent")
		for _, e := range agent["env"].([]K8sObject) {
			if e["name"] == "AGENTRUNNER_RUN_TOKEN_FILE" && e["value"] != "/etc/agentrunner/run-token/token" {
				t.Fatalf("AGENTRUNNER_RUN_TOKEN_FILE = %q, want default key 'token' path", e["value"])
			}
		}
	})
}

// TestBuildARCRBACUsesExportedRuleSource pins the issue #428 contract: the
// arc-manager Role's rules — including the secrets [create delete get list
// patch update] verbs upstream ARC v2 genuinely needs to manage per-runner
// token Secrets — come verbatim from the exported single source of truth
// (ARCManagerRoleRules), which is also the contract the chart-installed RBAC
// delegator ClusterRole must satisfy. If these drift apart, the controller's
// apply of the Role (now routed through the impersonated delegator) fails the
// Kubernetes privilege-escalation check with
// `attempting to grant RBAC permissions not currently held: secrets [get list]`.
func TestBuildARCRBACUsesExportedRuleSource(t *testing.T) {
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if bundle.ARCControllerRole == nil {
		t.Fatal("bundle missing the arc-manager Role")
	}
	raw, err := yaml.Marshal(bundle.ARCControllerRole["rules"])
	if err != nil {
		t.Fatalf("marshal rendered arc-manager Role rules: %v", err)
	}
	var rendered []PolicyRule
	if err := yaml.Unmarshal(raw, &rendered); err != nil {
		t.Fatalf("unmarshal rendered arc-manager Role rules: %v", err)
	}
	if !reflect.DeepEqual(rendered, ARCManagerRoleRules()) {
		t.Fatalf("rendered arc-manager Role rules differ from ARCManagerRoleRules():\n rendered: %+v\n source:   %+v", rendered, ARCManagerRoleRules())
	}

	// The secrets verbs specifically: the full upstream ARC v2 set.
	var secrets []PolicyRule
	for _, r := range rendered {
		if len(r.Resources) == 1 && r.Resources[0] == "secrets" {
			secrets = append(secrets, r)
		}
	}
	if len(secrets) != 1 {
		t.Fatalf("rendered arc-manager Role has %d secrets rules, want exactly 1: %+v", len(secrets), rendered)
	}
	wantVerbs := []string{"create", "delete", "get", "list", "patch", "update"}
	if !reflect.DeepEqual(secrets[0].Verbs, wantVerbs) {
		t.Fatalf("arc-manager Role secrets verbs = %v, want %v (upstream ARC v2 manager_role contract)",
			secrets[0].Verbs, wantVerbs)
	}
	if len(secrets[0].APIGroups) != 1 || secrets[0].APIGroups[0] != "" {
		t.Fatalf("arc-manager Role secrets rule apiGroups = %v, want [\"\"]", secrets[0].APIGroups)
	}
}
