package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

func TestExampleAgentsMDMentionsGolangciLint(t *testing.T) {
	_, tc := exampleObjects()
	if tc == nil {
		t.Fatal("exampleObjects returned nil toolchain")
	}
	if !strings.Contains(tc.Spec.AgentsMD, "golangci-lint") {
		t.Errorf("example AgentsMD missing golangci-lint: %q", tc.Spec.AgentsMD)
	}
}

func TestExampleToolchainYAMLMentionsGolangciLint(t *testing.T) {
	raw, err := os.ReadFile("../../examples/toolchain-go.yaml")
	if err != nil {
		t.Fatalf("reading example toolchain yaml: %v", err)
	}
	if !strings.Contains(string(raw), "golangci-lint") {
		t.Errorf("examples/toolchain-go.yaml missing golangci-lint:\n%s", raw)
	}
}

func TestExampleToolchainYAMLMentionsHelm(t *testing.T) {
	raw, err := os.ReadFile("../../examples/toolchain-go.yaml")
	if err != nil {
		t.Fatalf("reading example toolchain yaml: %v", err)
	}
	if !strings.Contains(string(raw), "helm") {
		t.Errorf("examples/toolchain-go.yaml missing helm:\n%s", raw)
	}
}

type matrixEntry struct {
	Name      string   `json:"name"`
	Minor     string   `json:"minor"`
	SmokeCmd  string   `json:"smoke_cmd"`
	BuildArgs []string `json:"build_args"`
}

func TestGolangMatrixSmokeCmdsVerifyGolangciLint(t *testing.T) {
	raw, err := os.ReadFile("../../images/toolchains/matrix.json")
	if err != nil {
		t.Fatalf("reading matrix.json: %v", err)
	}
	var entries []matrixEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("matrix.json is not valid JSON: %v", err)
	}
	count := 0
	for _, e := range entries {
		if e.Name != "golang" {
			continue
		}
		count++
		if !strings.Contains(e.SmokeCmd, "golangci-lint --version") {
			t.Errorf("golang (%s) smoke_cmd missing golangci-lint --version: %q", e.Minor, e.SmokeCmd)
		}
	}
	if count == 0 {
		t.Fatal("matrix.json has no golang entries")
	}
}

func TestGolangMatrixSmokeCmdsVerifyHelm(t *testing.T) {
	raw, err := os.ReadFile("../../images/toolchains/matrix.json")
	if err != nil {
		t.Fatalf("reading matrix.json: %v", err)
	}
	var entries []matrixEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("matrix.json is not valid JSON: %v", err)
	}
	count := 0
	for _, e := range entries {
		if e.Name != "golang" {
			continue
		}
		count++
		if !strings.Contains(e.SmokeCmd, "helm version") {
			t.Errorf("golang (%s) smoke_cmd missing helm version check: %q", e.Minor, e.SmokeCmd)
		}
	}
	if count == 0 {
		t.Fatal("matrix.json has no golang entries")
	}
}

func loadMatrixEntries(t *testing.T) []matrixEntry {
	t.Helper()
	raw, err := os.ReadFile("../../images/toolchains/matrix.json")
	if err != nil {
		t.Fatalf("reading matrix.json: %v", err)
	}
	var entries []matrixEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("matrix.json is not valid JSON: %v", err)
	}
	return entries
}

func TestGolangMatrixSmokeCmdsVerifyGocacheprog(t *testing.T) {
	count := 0
	for _, e := range loadMatrixEntries(t) {
		if e.Name != "golang" {
			continue
		}
		count++
		if !strings.Contains(e.SmokeCmd, "test -x /usr/local/bin/gocacheprog") {
			t.Errorf("golang (%s) smoke_cmd missing gocacheprog check: %q", e.Minor, e.SmokeCmd)
		}
	}
	if count == 0 {
		t.Fatal("matrix.json has no golang entries")
	}
}

func TestRustMatrixSmokeCmdsVerifySccache(t *testing.T) {
	count := 0
	for _, e := range loadMatrixEntries(t) {
		if e.Name != "rust" {
			continue
		}
		count++
		if !strings.Contains(e.SmokeCmd, "/usr/local/bin/sccache --version") {
			t.Errorf("rust (%s) smoke_cmd missing sccache check: %q", e.Minor, e.SmokeCmd)
		}
	}
	if count == 0 {
		t.Fatal("matrix.json has no rust entries")
	}
}

func TestJavaMatrixSmokeCmdsVerifyGradleInitScript(t *testing.T) {
	// The smoke check must actually load the init script (not just assert its
	// existence) so a syntactically broken or non-loading script fails CI, and
	// must fail if the init script silently skipped the remote cache config
	// (the fail-open try/catch would otherwise hide broken APIs behind exit 0).
	const loadCheck = "AGENTRUNNER_GRADLE_CACHE_URL=http://127.0.0.1:9/ gradle help -I /opt/agentrunner/gradle-init/cache.init.gradle"
	const skipCheck = "! grep -q 'agentrunner: gradle remote build cache' /tmp/gradle-init.err"
	count := 0
	for _, e := range loadMatrixEntries(t) {
		if e.Name != "java" {
			continue
		}
		count++
		if !strings.Contains(e.SmokeCmd, loadCheck) {
			t.Errorf("java (%s) smoke_cmd missing gradle init script load check %q: %q", e.Minor, loadCheck, e.SmokeCmd)
		}
		if !strings.Contains(e.SmokeCmd, skipCheck) {
			t.Errorf("java (%s) smoke_cmd missing gradle init script skip-marker assertion %q: %q", e.Minor, skipCheck, e.SmokeCmd)
		}
	}
	if count == 0 {
		t.Fatal("matrix.json has no java entries")
	}
}

func TestDockerfileGradleVersionJava21Compatible(t *testing.T) {
	// The baked Gradle must run on the java-21 toolchain stage: Gradle only
	// supports Java 21 from 8.5+ (8.14 recommended), so guard against
	// regressing to an older 8.x pin that cannot compile under Java 21.
	raw, err := os.ReadFile("../../images/toolchains/Dockerfile")
	if err != nil {
		t.Fatalf("reading Dockerfile: %v", err)
	}
	m := regexp.MustCompile(`(?m)^ARG GRADLE_VERSION=(\d+)\.(\d+)`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("Dockerfile has no ARG GRADLE_VERSION=<major>.<minor> pin")
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		t.Fatalf("parsing Gradle version %q: %v / %v", m[0], err1, err2)
	}
	if major < 8 || (major == 8 && minor < 5) {
		t.Errorf("GRADLE_VERSION %s.%s is not Java-21-compatible (need >= 8.5; 8.14 recommended)", m[1], m[2])
	}
}

func TestDockerfileGradleInitScriptFailOpen(t *testing.T) {
	// Regression guard for the baked Gradle cache init script: the
	// beforeSettings callback runs during settings evaluation, after the
	// script-level try/catch has returned, so it must carry its own catch; and
	// the remote cache must be configured with the documented
	// settings.buildCache { remote(HttpBuildCache) { ... } } DSL shape.
	raw, err := os.ReadFile("../../images/toolchains/Dockerfile")
	if err != nil {
		t.Fatalf("reading Dockerfile: %v", err)
	}
	const (
		startMarker = "<<'AGENTRUNNER_GRADLE_INIT_SCRIPT_EOF'\n"
		endMarker   = "\nAGENTRUNNER_GRADLE_INIT_SCRIPT_EOF"
	)
	start := strings.Index(string(raw), startMarker)
	if start < 0 {
		t.Fatal("Dockerfile has no AGENTRUNNER_GRADLE_INIT_SCRIPT_EOF script body")
	}
	rest := string(raw)[start+len(startMarker):]
	end := strings.Index(rest, endMarker)
	if end < 0 {
		t.Fatal("Dockerfile has no AGENTRUNNER_GRADLE_INIT_SCRIPT_EOF script end marker")
	}
	script := rest[:end]

	if !strings.Contains(script, "gradle.beforeSettings { settings ->") {
		t.Errorf("gradle init script missing beforeSettings registration:\n%s", script)
	}
	if !strings.Contains(script, "gradle.startParameter.buildCacheEnabled = true") {
		t.Errorf("gradle init script missing buildCacheEnabled activation (StartParameter has no buildCache property):\n%s", script)
	}
	if strings.Contains(script, "buildCache = true") {
		t.Errorf("gradle init script uses the nonexistent StartParameter.buildCache property:\n%s", script)
	}
	if !strings.Contains(script, "settings.buildCache {") {
		t.Errorf("gradle init script missing settings.buildCache { } block:\n%s", script)
	}
	if !strings.Contains(script, "remote(org.gradle.caching.http.HttpBuildCache)") {
		t.Errorf("gradle init script missing remote(org.gradle.caching.http.HttpBuildCache) configuration:\n%s", script)
	}
	if strings.Contains(script, "org.gradle.caching.configuration.HttpBuildCache") {
		t.Errorf("gradle init script references the nonexistent class org.gradle.caching.configuration.HttpBuildCache (real class is org.gradle.caching.http.HttpBuildCache):\n%s", script)
	}
	if strings.Contains(script, "buildCache.remote") {
		t.Errorf("gradle init script still uses the broken settings.buildCache.remote form:\n%s", script)
	}
	// The beforeSettings callback body must be wrapped in its own
	// try/catch, since it executes outside the script-level catch's scope.
	cb := regexp.MustCompile(`(?s)gradle\.beforeSettings \{ settings ->\s*\n\s*try \{.*\n\s*\} catch \(Throwable t\)`)
	if !cb.MatchString(script) {
		t.Errorf("gradle init script beforeSettings callback lacks its own try/catch:\n%s", script)
	}
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcp.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing temp file: %v", err)
	}
	return path
}

func validMCPManifest(name, url string) string {
	return fmt.Sprintf(`apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerMCPServer
metadata:
  name: %s
spec:
  url: %s
  egressAllowlist:
    - %s
`, name, url, strings.TrimSpace(strings.Split(url, "/")[2]))
}

func TestMultiStringFlag(t *testing.T) {
	var f multiStringFlag
	if err := f.Set("a.yaml, b.yaml"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := f.Set(""); err != nil {
		t.Fatalf("Set empty: %v", err)
	}
	if err := f.Set("c.yaml"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	want := []string{"a.yaml", "b.yaml", "c.yaml"}
	if len(f) != len(want) {
		t.Fatalf("got %v, want %v", f, want)
	}
	for i, w := range want {
		if f[i] != w {
			t.Fatalf("got %v, want %v", f, want)
		}
	}
}

func TestEgressDNSAllowCIDRsFlagFeedsNetworkPolicy(t *testing.T) {
	// The --egress-dns-allow-cidrs flag must parse comma-separated CIDRs
	// (matching the sibling --kubernetes-api-egress-cidrs flag) and feed
	// render.Options.EgressDNSAllowCIDRs so offline renders can include
	// custom upstream DNS resolvers.
	var f multiStringFlag
	if err := f.Set("10.99.0.0/16, 192.0.2.0/24"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if len(f) != 2 || f[0] != "10.99.0.0/16" || f[1] != "192.0.2.0/24" {
		t.Fatalf("flag parsed %v, want [10.99.0.0/16 192.0.2.0/24]", f)
	}

	dep, tc := exampleObjects()
	bundle, err := render.Render(dep, tc, render.Options{EgressDNSAllowCIDRs: f})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	raw, err := json.Marshal(bundle.NetworkPolicy)
	if err != nil {
		t.Fatalf("marshal NetworkPolicy: %v", err)
	}
	for _, cidr := range []string{"10.99.0.0/16", "192.0.2.0/24"} {
		if !strings.Contains(string(raw), cidr) {
			t.Errorf("NetworkPolicy missing custom DNS CIDR %q:\n%s", cidr, raw)
		}
	}
}

func TestLoadMCPServersValid(t *testing.T) {
	path := writeTempFile(t, validMCPManifest("jira", "https://jira.internal/mcp"))
	servers, err := loadMCPServers([]string{path})
	if err != nil {
		t.Fatalf("loadMCPServers: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(servers))
	}
	if servers[0].Metadata.Name != "jira" {
		t.Fatalf("unexpected name %q", servers[0].Metadata.Name)
	}
	if servers[0].Spec.URL != "https://jira.internal/mcp" {
		t.Fatalf("unexpected url %q", servers[0].Spec.URL)
	}
}

func TestLoadMCPServersErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")
		if _, err := loadMCPServers([]string{missing}); err == nil {
			t.Fatal("expected error for missing file")
		} else if !strings.Contains(err.Error(), missing) {
			t.Fatalf("error should contain the path %q, got %v", missing, err)
		}
	})
	t.Run("invalid YAML", func(t *testing.T) {
		path := writeTempFile(t, "apiVersion: [unclosed\n  kind: AgenticRunnerMCPServer\n")
		err := func() error { _, err := loadMCPServers([]string{path}); return err }()
		if err == nil {
			t.Fatal("expected error for invalid YAML")
		}
		if !strings.Contains(err.Error(), path) {
			t.Fatalf("error should contain the path %q, got %v", path, err)
		}
	})
	t.Run("unexpected kind", func(t *testing.T) {
		path := writeTempFile(t, `apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerToolchain
metadata:
  name: go-1.26
spec:
  image: ghcr.io/example/toolchain
`)
		err := func() error { _, err := loadMCPServers([]string{path}); return err }()
		if err == nil {
			t.Fatal("expected error for unexpected kind")
		}
		if !strings.Contains(err.Error(), "AgenticRunnerToolchain") {
			t.Fatalf("error should name the unexpected kind, got %v", err)
		}
	})
	t.Run("multi-document file", func(t *testing.T) {
		path := writeTempFile(t, validMCPManifest("jira", "https://jira.internal/mcp")+"\n---\n"+validMCPManifest("other", "https://other.internal/mcp"))
		err := func() error { _, err := loadMCPServers([]string{path}); return err }()
		if err == nil {
			t.Fatal("expected error for multi-document file")
		}
		if !strings.Contains(err.Error(), "multiple YAML documents") {
			t.Fatalf("error should reject the multi-document file, got %v", err)
		}
		if !strings.Contains(err.Error(), path) {
			t.Fatalf("error should contain the path %q, got %v", path, err)
		}
	})
	t.Run("invalid spec", func(t *testing.T) {
		path := writeTempFile(t, `apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerMCPServer
metadata:
  name: broken
spec:
  url: https://jira.internal/mcp
  command: mcp-server
`)
		err := func() error { _, err := loadMCPServers([]string{path}); return err }()
		if err == nil {
			t.Fatal("expected error for spec with both url and command")
		}
		if !strings.Contains(err.Error(), "both") && !strings.Contains(err.Error(), "exactly one") {
			t.Fatalf("error should describe the spec problem, got %v", err)
		}
	})
	t.Run("duplicate names", func(t *testing.T) {
		pathA := writeTempFile(t, validMCPManifest("jira", "https://jira.internal/mcp"))
		pathB := writeTempFile(t, validMCPManifest("jira", "https://jira.internal/mcp"))
		err := func() error { _, err := loadMCPServers([]string{pathA, pathB}); return err }()
		if err == nil {
			t.Fatal("expected error for duplicate MCP manifest")
		}
		if !strings.Contains(err.Error(), "jira") {
			t.Fatalf("error should name the duplicate server, got %v", err)
		}
	})
}

func TestLoadMCPServersBlockScalarSeparatorIsNotADocBreak(t *testing.T) {
	// A line that is exactly "---" inside a block scalar is content, not a
	// document separator: such a manifest must load successfully.
	path := writeTempFile(t, `apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerMCPServer
metadata:
  name: jira
spec:
  url: https://jira.internal/mcp
  egressAllowlist:
    - jira.internal
  agentsMd: |
    ---
    a literal separator line stays inside the block scalar
`)
	servers, err := loadMCPServers([]string{path})
	if err != nil {
		t.Fatalf("loadMCPServers: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(servers))
	}
	if servers[0].Spec.AgentsMD != "---\na literal separator line stays inside the block scalar\n" {
		t.Fatalf("unexpected agentsMd %q", servers[0].Spec.AgentsMD)
	}
}

func TestLoadMCPServersTrailingEndMarkerIsSingleDocument(t *testing.T) {
	// A trailing "..." document-end marker on a single document is valid.
	path := writeTempFile(t, validMCPManifest("jira", "https://jira.internal/mcp")+"\n...\n")
	servers, err := loadMCPServers([]string{path})
	if err != nil {
		t.Fatalf("loadMCPServers: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(servers))
	}
}

func TestPrintSummary(t *testing.T) {
	dep, tc := exampleObjects()
	mcpPath := writeTempFile(t, validMCPManifest("jira", "https://jira.internal/mcp"))
	servers, err := loadMCPServers([]string{mcpPath})
	if err != nil {
		t.Fatalf("loadMCPServers: %v", err)
	}
	dep.Spec.Agent.MCPServerRefs = []v1alpha1.LocalRef{{Name: "jira"}}

	bundle, err := render.Render(dep, tc, render.Options{MCPServers: servers})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	var buf bytes.Buffer
	if err := printSummary(&buf, bundle); err != nil {
		t.Fatalf("printSummary: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"ConfigMap/go-reviewer-agent-config",
		"ConfigMap/go-reviewer-envoy-bootstrap",
		"NetworkPolicy/go-reviewer-egress",
		"Role/agentic-go-review-arc-manager",
		"RoleBinding/agentic-go-review-arc-manager",
		"AutoscalingRunnerSet/agentic-go-review",
		"MCP servers: jira",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
}

func TestPrintSummaryOmitsMCPLineWhenNone(t *testing.T) {
	dep, tc := exampleObjects()
	bundle, err := render.Render(dep, tc, render.Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	var buf bytes.Buffer
	if err := printSummary(&buf, bundle); err != nil {
		t.Fatalf("printSummary: %v", err)
	}
	if strings.Contains(buf.String(), "MCP servers:") {
		t.Fatalf("summary should omit MCP servers line when none resolved:\n%s", buf.String())
	}
}
