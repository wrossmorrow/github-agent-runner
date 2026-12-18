package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

// githubAppRef (issue #417): a referenced AgenticRunnerGitHubApp resolves
// exactly like the inline githubApp* fields it replaces. These tests pin
// render parity, ConfigMapKeyRef resolution, ref validation, and the
// intent-vs-mode compatibility contract.

func sampleGitHubAppCR(name string) *v1alpha1.AgenticRunnerGitHubApp {
	return &v1alpha1.AgenticRunnerGitHubApp{
		Metadata: v1alpha1.ObjectMeta{Name: name},
		Spec: v1alpha1.AgenticRunnerGitHubAppSpec{
			Intent:         v1alpha1.GitHubAppIntentReview,
			AppID:          "12345",
			InstallationID: "67890",
			PrivateKeySecretRef: &v1alpha1.SecretRef{
				Name: "review-bot-key",
			},
		},
	}
}

func marshalT(t *testing.T, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(out)
}

// TestRenderGitHubAppRefParityWithInline pins the byte-identical guarantee:
// a deployment referencing an AgenticRunnerGitHubApp that mirrors the inline
// githubApp* fields (secret ref, literal App/Installation IDs) must render a
// bit-identical AutoscalingRunnerSet to the inline-field deployment.
func TestRenderGitHubAppRefParityWithInline(t *testing.T) {
	inlineDep, tc := sampleInputs()
	inlineBundle, err := Render(inlineDep, tc, Options{})
	if err != nil {
		t.Fatalf("inline Render failed: %v", err)
	}

	refDep, _ := sampleInputs()
	refDep.Spec.Agent.GitHubAppSecretRef = nil
	refDep.Spec.Agent.GitHubAppConfigMapRef = nil
	refDep.Spec.Agent.GitHubAppID = ""
	refDep.Spec.Agent.GitHubInstallID = ""
	refDep.Spec.Agent.GitHubAppRef = &v1alpha1.LocalRef{Name: "review-bot"}

	refBundle, err := Render(refDep, tc, Options{GitHubApp: sampleGitHubAppCR("review-bot")})
	if err != nil {
		t.Fatalf("githubAppRef Render failed: %v", err)
	}

	if got, want := marshalT(t, refBundle.AutoscalingRunnerSet), marshalT(t, inlineBundle.AutoscalingRunnerSet); got != want {
		t.Fatalf("githubAppRef render diverged from the inline-field golden (byte-identical guarantee):\n got: %s\nwant: %s", got, want)
	}
}

// TestRenderGitHubAppRefConfigMapResolution covers ConfigMapKeyRef
// resolution for appId/installationId: the CR's refs render the same
// configMapKeyRef valueFrom shape (optional: true) the inline
// githubAppConfigMapRef renders, and a ref without an explicit key falls
// back to the inline-convention key.
func TestRenderGitHubAppRefConfigMapResolution(t *testing.T) {
	findEnv := func(t *testing.T, b *Bundle, name string) K8sObject {
		t.Helper()
		inits := b.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
		for _, ic := range inits {
			if ic["name"] != "github-auth" {
				continue
			}
			for _, e := range ic["env"].([]K8sObject) {
				if e["name"] == name {
					return e
				}
			}
		}
		t.Fatalf("missing env %q on github-auth", name)
		return nil
	}

	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubAppSecretRef = nil
	dep.Spec.Agent.GitHubAppID = ""
	dep.Spec.Agent.GitHubInstallID = ""
	dep.Spec.Agent.GitHubAppRef = &v1alpha1.LocalRef{Name: "review-bot"}

	app := sampleGitHubAppCR("review-bot")
	app.Spec.AppID = ""
	app.Spec.AppIDRef = &v1alpha1.ConfigMapKeyRef{ConfigMapName: "gh-app-ids", Key: "app-id"}
	app.Spec.InstallationID = ""
	app.Spec.InstallationIDRef = &v1alpha1.ConfigMapKeyRef{ConfigMapName: "gh-app-ids", Key: "installation-id"}

	b, err := Render(dep, tc, Options{GitHubApp: app})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	appIDRef := findEnv(t, b, "GITHUB_APP_ID")["valueFrom"].(K8sObject)["configMapKeyRef"].(K8sObject)
	if appIDRef["name"] != "gh-app-ids" || appIDRef["key"] != "app-id" || appIDRef["optional"] != true {
		t.Fatalf("unexpected GITHUB_APP_ID configMapKeyRef: %#v", appIDRef)
	}
	installRef := findEnv(t, b, "GITHUB_APP_INSTALLATION_ID")["valueFrom"].(K8sObject)["configMapKeyRef"].(K8sObject)
	if installRef["name"] != "gh-app-ids" || installRef["key"] != "installation-id" || installRef["optional"] != true {
		t.Fatalf("unexpected GITHUB_APP_INSTALLATION_ID configMapKeyRef: %#v", installRef)
	}

	// A ref without an explicit key falls back to the inline-convention key.
	app.Spec.AppIDRef = &v1alpha1.ConfigMapKeyRef{ConfigMapName: "gh-app-ids"}
	app.Spec.InstallationIDRef = &v1alpha1.ConfigMapKeyRef{ConfigMapName: "gh-app-ids"}
	b, err = Render(dep, tc, Options{GitHubApp: app})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if key := findEnv(t, b, "GITHUB_APP_ID")["valueFrom"].(K8sObject)["configMapKeyRef"].(K8sObject)["key"]; key != "github_app_id" {
		t.Fatalf("expected default key github_app_id, got %v", key)
	}
	if key := findEnv(t, b, "GITHUB_APP_INSTALLATION_ID")["valueFrom"].(K8sObject)["configMapKeyRef"].(K8sObject)["key"]; key != "github_app_installation_id" {
		t.Fatalf("expected default key github_app_installation_id, got %v", key)
	}
}

// TestRenderGitHubAppRefCustomPrivateKeyKey covers the CR private-key Secret
// ref with an explicit non-default key.
func TestRenderGitHubAppRefCustomPrivateKeyKey(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.GitHubAppSecretRef = nil
	dep.Spec.Agent.GitHubAppID = ""
	dep.Spec.Agent.GitHubInstallID = ""
	dep.Spec.Agent.GitHubAppRef = &v1alpha1.LocalRef{Name: "review-bot"}

	app := sampleGitHubAppCR("review-bot")
	app.Spec.PrivateKeySecretRef.Key = "custom.pem"

	b, err := Render(dep, tc, Options{GitHubApp: app})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	inits := b.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
	for _, ic := range inits {
		if ic["name"] != "github-auth" {
			continue
		}
		for _, e := range ic["env"].([]K8sObject) {
			if e["name"] == "GITHUB_APP_PRIVATE_KEY_PATH" && e["value"] != "/run/secrets/gh-app/custom.pem" {
				t.Fatalf("unexpected GITHUB_APP_PRIVATE_KEY_PATH: %#v", e)
			}
		}
	}
}

// TestRenderGitHubAppRefResolutionErrors covers the missing-CR, mismatched-
// ref, and invalid-CR failures (Render never renders partially).
func TestRenderGitHubAppRefResolutionErrors(t *testing.T) {
	newRefDep := func() (*v1alpha1.AgenticRunnerDeployment, *v1alpha1.AgenticRunnerToolchain) {
		dep, tc := sampleInputs()
		dep.Spec.Agent.GitHubAppSecretRef = nil
		dep.Spec.Agent.GitHubAppID = ""
		dep.Spec.Agent.GitHubInstallID = ""
		dep.Spec.Agent.GitHubAppRef = &v1alpha1.LocalRef{Name: "review-bot"}
		return dep, tc
	}

	t.Run("missing CR", func(t *testing.T) {
		dep, tc := newRefDep()
		if _, err := Render(dep, tc, Options{}); err == nil {
			t.Fatal("expected error when githubAppRef is set but no CR was provided")
		} else if want := `references githubApp "review-bot"`; !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err, want)
		}
	})

	t.Run("mismatched ref", func(t *testing.T) {
		dep, tc := newRefDep()
		_, err := Render(dep, tc, Options{GitHubApp: sampleGitHubAppCR("other-bot")})
		if err == nil || !strings.Contains(err.Error(), `references githubApp "review-bot", got "other-bot"`) {
			t.Fatalf("expected mismatched-ref error, got %v", err)
		}
	})

	t.Run("invalid CR", func(t *testing.T) {
		dep, tc := newRefDep()
		app := sampleGitHubAppCR("review-bot")
		app.Spec.Intent = "bogus"
		app.Spec.AppID = ""
		app.Spec.PrivateKeySecretRef = nil
		_, err := Render(dep, tc, Options{GitHubApp: app})
		if err == nil || !strings.Contains(err.Error(), `invalid githubApp "review-bot"`) {
			t.Fatalf("expected invalid-CR error, got %v", err)
		}
	})
}

// TestRenderGitHubAppIntentMode covers the intent-vs-mode compatibility
// contract enforced at render time (issue #417).
func TestRenderGitHubAppIntentMode(t *testing.T) {
	cases := []struct {
		name    string
		mode    string
		intent  string
		wantErr bool
	}{
		{"read-only + review ok", v1alpha1.AgentModeReadOnly, v1alpha1.GitHubAppIntentReview, false},
		{"read-only + controller ok", v1alpha1.AgentModeReadOnly, v1alpha1.GitHubAppIntentController, false},
		{"read-only + author rejected", v1alpha1.AgentModeReadOnly, v1alpha1.GitHubAppIntentAuthor, true},
		{"read-only + merge rejected", v1alpha1.AgentModeReadOnly, v1alpha1.GitHubAppIntentMerge, true},
		{"suggest + author ok", v1alpha1.AgentModeSuggest, v1alpha1.GitHubAppIntentAuthor, false},
		{"write-branch + author ok", v1alpha1.AgentModeWriteBranch, v1alpha1.GitHubAppIntentAuthor, false},
		{"write-branch + merge ok", v1alpha1.AgentModeWriteBranch, v1alpha1.GitHubAppIntentMerge, false},
		{"write-branch + review rejected", v1alpha1.AgentModeWriteBranch, v1alpha1.GitHubAppIntentReview, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dep, toolchain := sampleInputs()
			dep.Spec.Agent.GitHubAppSecretRef = nil
			dep.Spec.Agent.GitHubAppID = ""
			dep.Spec.Agent.GitHubInstallID = ""
			dep.Spec.Agent.Mode = tc.mode
			dep.Spec.Agent.GitHubAppRef = &v1alpha1.LocalRef{Name: "review-bot"}

			app := sampleGitHubAppCR("review-bot")
			app.Spec.Intent = tc.intent

			_, err := Render(dep, toolchain, Options{GitHubApp: app})
			if tc.wantErr && err == nil {
				t.Fatalf("expected intent-vs-mode rejection for mode %q + intent %q", tc.mode, tc.intent)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for mode %q + intent %q: %v", tc.mode, tc.intent, err)
			}
		})
	}
}

// TestRenderInlineGitHubAppUnchanged pins that deployments without
// githubAppRef keep rendering from the inline githubApp* fields (the CR is
// only consulted when the ref is set, even if opts.GitHubApp is populated).
func TestRenderInlineGitHubAppUnchanged(t *testing.T) {
	dep, tc := sampleInputs() // inline fields: review-bot-key secret, IDs 12345/67890
	bundle, err := Render(dep, tc, Options{GitHubApp: sampleGitHubAppCR("some-other-app")})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	inits := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)["initContainers"].([]K8sObject)
	found := false
	for _, ic := range inits {
		if ic["name"] != "github-auth" {
			continue
		}
		for _, e := range ic["env"].([]K8sObject) {
			if e["name"] == "GITHUB_APP_ID" && e["value"] == "12345" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("expected inline GITHUB_APP_ID=12345 to render unchanged when no githubAppRef is set")
	}
}
