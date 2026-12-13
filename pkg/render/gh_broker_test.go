package render

// EGR-15b (issue #352): broker-opt-in render tests. The load-bearing
// guarantee is that broker-off renders stay byte-identical (the existing
// golden/shape tests pin that shape; TestGHBrokerOffByteIdentical pins it
// for the opt-in plumbing itself: an unset field, an explicit false, and a
// false Options flag must all render exactly like the pre-EGR-15b default).

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

// renderAgentByName returns the named init container from a rendered bundle.
func renderAgentByName(t *testing.T, bundle *Bundle, name string) K8sObject {
	t.Helper()
	inits := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
	for _, ic := range inits {
		if ic["name"] == name {
			return ic
		}
	}
	t.Fatalf("init container %q not found in rendered bundle", name)
	return nil
}

func containerEnvByName(c K8sObject) map[string]string {
	env := map[string]string{}
	if list, ok := c["env"].([]K8sObject); ok {
		for _, e := range list {
			if v, ok := e["value"].(string); ok {
				env[e["name"].(string)] = v
			}
		}
	}
	return env
}

func containerHasMount(c K8sObject, mountName string) bool {
	if list, ok := c["volumeMounts"].([]K8sObject); ok {
		for _, m := range list {
			if m["name"] == mountName {
				return true
			}
		}
	}
	return false
}

func TestGHBrokerOffByteIdentical(t *testing.T) {
	dep, tc := sampleInputs()

	defaultRender, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("default render: %v", err)
	}

	// Explicit spec.agent.githubBroker: false must render identically.
	depFalse, _ := sampleInputs()
	depFalse.Spec.Agent.GitHubBroker = boolPtr(false)
	falseRender, err := Render(depFalse, tc, Options{})
	if err != nil {
		t.Fatalf("explicit-false render: %v", err)
	}

	// Explicit Options.GitHubBroker: false mirrors the flag default.
	flagOffRender, err := Render(dep, tc, Options{GitHubBroker: false})
	if err != nil {
		t.Fatalf("flag-off render: %v", err)
	}

	if !equalK8sObject(defaultRender.AutoscalingRunnerSet, falseRender.AutoscalingRunnerSet) {
		t.Fatal("spec.agent.githubBroker: false changed the AutoscalingRunnerSet render")
	}
	if !equalK8sObject(defaultRender.AutoscalingRunnerSet, flagOffRender.AutoscalingRunnerSet) {
		t.Fatal("Options.GitHubBroker=false changed the AutoscalingRunnerSet render")
	}

	// And the default shape must remain the legacy token-mount shape.
	agent := renderAgentByName(t, defaultRender, "agent")
	if !containerHasMount(agent, "gh-token") {
		t.Fatal("broker-off agent container lost its gh-token mount")
	}
	if _, ok := containerEnvByName(agent)["AGENTRUNNER_GH_BROKER_URL"]; ok {
		t.Fatal("broker-off agent container gained AGENTRUNNER_GH_BROKER_URL")
	}
	ghAuth := renderAgentByName(t, defaultRender, "github-auth")
	if _, ok := containerEnvByName(ghAuth)["GH_BROKER_MODE"]; ok {
		t.Fatal("broker-off github-auth sidecar gained GH_BROKER_MODE")
	}
}

func TestGHBrokerOnShape(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("broker-on render: %v", err)
	}

	agent := renderAgentByName(t, bundle, "agent")
	if containerHasMount(agent, "gh-token") {
		t.Fatal("broker-on agent container must not mount gh-token")
	}
	agentEnv := containerEnvByName(agent)
	if got := agentEnv["AGENTRUNNER_GH_BROKER_URL"]; got != "http://127.0.0.1:8585" {
		t.Fatalf("agent AGENTRUNNER_GH_BROKER_URL = %q, want http://127.0.0.1:%d", got, DefaultGHBrokerPort)
	}

	ghAuth := renderAgentByName(t, bundle, "github-auth")
	ghAuthEnv := containerEnvByName(ghAuth)
	if got := ghAuthEnv["GH_BROKER_MODE"]; got != "read-only" {
		t.Fatalf("github-auth GH_BROKER_MODE = %q, want read-only for read-only agent mode", got)
	}
	if got := ghAuthEnv["GITHUB_REPO_NAME"]; got != "my-org/my-repo" {
		t.Fatalf("github-auth GITHUB_REPO_NAME = %q, want my-org/my-repo", got)
	}
	// The github-auth sidecar keeps its /tokens mount + readiness probe: the
	// token never leaves github-auth in broker mode.
	if !containerHasMount(ghAuth, "gh-token") {
		t.Fatal("github-auth sidecar lost its /tokens mount")
	}

	// The gh-token volume itself still exists (github-auth mints into it);
	// only the agent container's mount is dropped.
	volumes := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["volumes"].([]K8sObject)
	found := false
	for _, v := range volumes {
		if v["name"] == "gh-token" {
			found = true
		}
	}
	if !found {
		t.Fatal("gh-token volume disappeared entirely; github-auth needs it to mint tokens")
	}
}

func TestGHBrokerOnWriteMode(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)
	dep.Spec.Agent.Mode = v1alpha1.AgentModeWriteBranch

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("broker-on write-branch render: %v", err)
	}
	ghAuthEnv := containerEnvByName(renderAgentByName(t, bundle, "github-auth"))
	if got := ghAuthEnv["GH_BROKER_MODE"]; got != "write" {
		t.Fatalf("GH_BROKER_MODE = %q, want write for write-branch agent mode", got)
	}
}

func TestGHBrokerMirrorFlag(t *testing.T) {
	dep, tc := sampleInputs()
	// Options-level mirror flag opts the deployment in without the CRD field.
	bundle, err := Render(dep, tc, Options{GitHubBroker: true})
	if err != nil {
		t.Fatalf("mirror-flag render: %v", err)
	}
	agent := renderAgentByName(t, bundle, "agent")
	if containerHasMount(agent, "gh-token") {
		t.Fatal("mirror-flag broker-on agent container must not mount gh-token")
	}
	if got := containerEnvByName(agent)["AGENTRUNNER_GH_BROKER_URL"]; got == "" {
		t.Fatal("mirror-flag broker-on agent container lacks AGENTRUNNER_GH_BROKER_URL")
	}
}

func TestGHBrokerRequiresRepoLevelURL(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)
	dep.Spec.Runner.GitHubConfigURL = "https://github.com/my-org" // org-level: cannot pin

	_, err := Render(dep, tc, Options{})
	if err == nil || !strings.Contains(err.Error(), "githubConfigUrl") {
		t.Fatalf("expected repo-level githubConfigUrl requirement error, got: %v", err)
	}
}

// equalK8sObject is a deep-equality helper for rendered bundles (the
// rendering produces map[string]any/[]any subtrees).
func equalK8sObject(a, b K8sObject) bool {
	aj, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bj, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return string(aj) == string(bj)
}

func TestGHBrokerModeOverrideReleaseOnReadOnly(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)
	// Agent mode stays read-only (sampleInputs default); the explicit mode
	// override must still select the release broker (draft-release endpoints).
	dep.Spec.Agent.GitHubBrokerMode = v1alpha1.GHBrokerModeRelease

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("githubBrokerMode: release render: %v", err)
	}
	ghAuthEnv := containerEnvByName(renderAgentByName(t, bundle, "github-auth"))
	if got := ghAuthEnv["GH_BROKER_MODE"]; got != "release" {
		t.Fatalf("GH_BROKER_MODE = %q, want release (explicit spec.agent.githubBrokerMode wins)", got)
	}
}

func TestGHBrokerModeOverrideReleaseDraftPassthrough(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)
	// Agent mode stays read-only (sampleInputs default); the explicit mode
	// override must select the least-privilege release-draft broker
	// (draft-release endpoints, no pushes/PRs) verbatim.
	dep.Spec.Agent.GitHubBrokerMode = v1alpha1.GHBrokerModeReleaseDraft

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("githubBrokerMode: release-draft render: %v", err)
	}
	ghAuthEnv := containerEnvByName(renderAgentByName(t, bundle, "github-auth"))
	if got := ghAuthEnv["GH_BROKER_MODE"]; got != "release-draft" {
		t.Fatalf("GH_BROKER_MODE = %q, want release-draft (explicit spec.agent.githubBrokerMode wins)", got)
	}
}

func TestGHBrokerModeOverrideReadOnlyOnWriteBranch(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)
	dep.Spec.Agent.Mode = v1alpha1.AgentModeWriteBranch
	dep.Spec.Agent.GitHubBrokerMode = v1alpha1.GHBrokerModeReadOnly

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("explicit read-only override render: %v", err)
	}
	ghAuthEnv := containerEnvByName(renderAgentByName(t, bundle, "github-auth"))
	if got := ghAuthEnv["GH_BROKER_MODE"]; got != "read-only" {
		t.Fatalf("GH_BROKER_MODE = %q, want read-only (explicit spec.agent.githubBrokerMode wins over the write-branch derivation)", got)
	}
}

func TestGHBrokerModeRejectsUnsupportedValue(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubBroker = boolPtr(true)
	dep.Spec.Agent.GitHubBrokerMode = "release-notes" // not in ParseMode's vocabulary

	_, err := Render(dep, tc, Options{})
	if err == nil || !strings.Contains(err.Error(), "spec.agent.githubBrokerMode") {
		t.Fatalf("expected unsupported githubBrokerMode rejection naming the field, got: %v", err)
	}
}
