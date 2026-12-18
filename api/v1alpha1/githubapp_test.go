/*
Copyright 2025

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func validGitHubApp() *AgenticRunnerGitHubApp {
	return &AgenticRunnerGitHubApp{
		TypeMeta: TypeMeta{APIVersion: Group + "/" + Version, Kind: "AgenticRunnerGitHubApp"},
		Metadata: ObjectMeta{Name: "team-reviewer-app", Namespace: "actions-runners"},
		Spec: AgenticRunnerGitHubAppSpec{
			Intent:              GitHubAppIntentReview,
			AppID:               "123456",
			InstallationID:      "78910",
			PrivateKeySecretRef: &SecretRef{Name: "team-reviewer-app-pem"},
		},
	}
}

func TestGitHubAppValidate(t *testing.T) {
	if err := validGitHubApp().Validate(); err != nil {
		t.Fatalf("expected valid GitHub App, got %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*AgenticRunnerGitHubApp)
		wantErr string
	}{
		{
			name:    "missing name",
			mutate:  func(a *AgenticRunnerGitHubApp) { a.Metadata.Name = "" },
			wantErr: "metadata.name",
		},
		{
			name:    "missing intent",
			mutate:  func(a *AgenticRunnerGitHubApp) { a.Spec.Intent = "" },
			wantErr: "spec.intent",
		},
		{
			name:    "unknown intent",
			mutate:  func(a *AgenticRunnerGitHubApp) { a.Spec.Intent = "admin" },
			wantErr: `unsupported spec.intent "admin"`,
		},
		{
			name:    "missing appId and appIdRef",
			mutate:  func(a *AgenticRunnerGitHubApp) { a.Spec.AppID = "" },
			wantErr: "spec.appId or spec.appIdRef is required",
		},
		{
			name: "appId and appIdRef mutually exclusive",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.AppIDRef = &ConfigMapKeyRef{ConfigMapName: "app-ids", Key: "app-id"}
			},
			wantErr: "spec.appId and spec.appIdRef are mutually exclusive",
		},
		{
			name:    "missing installationId and installationIdRef",
			mutate:  func(a *AgenticRunnerGitHubApp) { a.Spec.InstallationID = "" },
			wantErr: "spec.installationId or spec.installationIdRef is required",
		},
		{
			name: "installationId and installationIdRef mutually exclusive",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.InstallationIDRef = &ConfigMapKeyRef{ConfigMapName: "app-ids", Key: "installation-id"}
			},
			wantErr: "spec.installationId and spec.installationIdRef are mutually exclusive",
		},
		{
			name: "appIdRef without configMapName",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.AppID = ""
				a.Spec.AppIDRef = &ConfigMapKeyRef{}
			},
			wantErr: "spec.appIdRef.configMapName is required",
		},
		{
			name: "missing privateKeySecretRef",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.PrivateKeySecretRef = nil
			},
			wantErr: "spec.privateKeySecretRef is required",
		},
		{
			name: "empty privateKeySecretRef name",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.PrivateKeySecretRef.Name = "  "
			},
			wantErr: "spec.privateKeySecretRef.name is required",
		},
		{
			name: "url with userinfo",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.URLs = &GitHubAppURLsSpec{Settings: "https://user:pass@github.com/settings/apps/team-reviewer"}
			},
			wantErr: "userinfo is not allowed",
		},
		{
			name: "url with non-http scheme",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.URLs = &GitHubAppURLsSpec{Installation: "ftp://github.com/installations"}
			},
			wantErr: "must be a valid http(s) URL",
		},
		{
			name: "url without host",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.URLs = &GitHubAppURLsSpec{Installation: "https://"}
			},
			wantErr: "must be a valid http(s) URL",
		},
		{
			name: "verify interval below minimum",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.Verify = &GitHubAppVerifySpec{Enabled: true, Interval: "1m"}
			},
			wantErr: "at least 5m0s",
		},
		{
			name: "verify interval unparseable",
			mutate: func(a *AgenticRunnerGitHubApp) {
				a.Spec.Verify = &GitHubAppVerifySpec{Interval: "whenever"}
			},
			wantErr: "spec.verify.interval",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := validGitHubApp()
			tc.mutate(app)
			err := app.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestGitHubAppValidateAcceptsAlternates(t *testing.T) {
	// ConfigMap refs instead of literals, explicit PEM key, valid URLs,
	// verify block with the default interval, and client ID only.
	app := validGitHubApp()
	app.Spec.AppID = ""
	app.Spec.AppIDRef = &ConfigMapKeyRef{ConfigMapName: "app-ids", Key: "app-id"}
	app.Spec.InstallationID = ""
	app.Spec.InstallationIDRef = &ConfigMapKeyRef{ConfigMapName: "app-ids", Key: "installation-id"}
	app.Spec.ClientID = "Iv1.abc123"
	app.Spec.PrivateKeySecretRef = &SecretRef{Name: "team-reviewer-app-pem", Key: "app.pem"}
	app.Spec.URLs = &GitHubAppURLsSpec{
		Settings:     "https://github.com/settings/apps/team-reviewer",
		Installation: "https://github.com/apps/team-reviewer/installations/new",
	}
	app.Spec.Verify = &GitHubAppVerifySpec{Enabled: true}
	if err := app.Validate(); err != nil {
		t.Fatalf("expected valid GitHub App with ref alternates, got %v", err)
	}

	// Explicit interval at the minimum is accepted; unset interval defaults
	// to "24h" and is accepted too (covered above).
	app.Spec.Verify = &GitHubAppVerifySpec{Enabled: true, Interval: "5m"}
	if err := app.Validate(); err != nil {
		t.Fatalf("expected valid verify interval 5m, got %v", err)
	}
	app.Spec.Verify.Interval = "24h"
	if err := app.Validate(); err != nil {
		t.Fatalf("expected valid verify interval 24h, got %v", err)
	}

	// Blank URLs are allowed (both are optional).
	app.Spec.URLs = &GitHubAppURLsSpec{}
	if err := app.Validate(); err != nil {
		t.Fatalf("expected valid GitHub App with blank urls, got %v", err)
	}
}

func TestDeploymentGitHubAppRefMutualExclusion(t *testing.T) {
	// githubAppRef alone is valid.
	ok := validDeployment()
	ok.Spec.Agent.GitHubAppRef = &LocalRef{Name: "team-reviewer-app"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("expected valid deployment with githubAppRef, got %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*AgenticRunnerDeployment)
		wantErr string
	}{
		{
			name: "githubAppRef with githubAppSecretRef",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.GitHubAppSecretRef = &SecretRef{Name: "inline-app"}
			},
			wantErr: "mutually exclusive with spec.agent.githubAppSecretRef",
		},
		{
			name: "githubAppRef with githubAppConfigMapRef",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.GitHubAppConfigMapRef = &ConfigMapKeyRef{ConfigMapName: "inline-app"}
			},
			wantErr: "mutually exclusive with spec.agent.githubAppConfigMapRef",
		},
		{
			name: "githubAppRef with githubAppId",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.GitHubAppID = "123456"
			},
			wantErr: "mutually exclusive with spec.agent.githubAppId",
		},
		{
			name: "githubAppRef with githubAppInstallationId",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.GitHubInstallID = "78910"
			},
			wantErr: "mutually exclusive with spec.agent.githubAppInstallationId",
		},
		{
			name: "empty githubAppRef name",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.GitHubAppRef = &LocalRef{}
			},
			wantErr: "githubAppRef.name",
		},
		{
			name: "invalid githubAppRef name",
			mutate: func(d *AgenticRunnerDeployment) {
				d.Spec.Agent.GitHubAppRef = &LocalRef{Name: "Not_AValid-Name"}
			},
			wantErr: "githubAppRef.name",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := validDeployment()
			d.Spec.Agent.GitHubAppRef = &LocalRef{Name: "team-reviewer-app"}
			tc.mutate(d)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestGitHubAppEvaluateAppPermissions(t *testing.T) {
	cases := []struct {
		name        string
		intent      string
		perms       map[string]string
		wantExcess  []string
		wantMissing []string
	}{
		// review: read-tier only.
		{
			name:   "review clean",
			intent: GitHubAppIntentReview,
			perms:  map[string]string{"metadata": "read", "contents": "read", "pull_requests": "read"},
		},
		{
			name:       "review excess-only (contents:write)",
			intent:     GitHubAppIntentReview,
			perms:      map[string]string{"contents": "write", "pull_requests": "read"},
			wantExcess: []string{"contents:write"},
		},
		{
			name:       "review excess workflows:write",
			intent:     GitHubAppIntentReview,
			perms:      map[string]string{"contents": "read", "workflows": "write"},
			wantExcess: []string{"workflows:write"},
		},
		// pull_requests:write is the one allowed write-tier grant for review
		// (posting PR reviews requires it); every other write grant stays excess.
		{
			name:   "review clean with pull_requests:write (posting reviews)",
			intent: GitHubAppIntentReview,
			perms:  map[string]string{"contents": "read", "pull_requests": "write", "metadata": "read"},
		},
		{
			name:       "review excess workflows:write despite pull_requests:write",
			intent:     GitHubAppIntentReview,
			perms:      map[string]string{"contents": "read", "pull_requests": "write", "workflows": "write"},
			wantExcess: []string{"workflows:write"},
		},
		{
			name:       "review excess contents:write despite pull_requests:write",
			intent:     GitHubAppIntentReview,
			perms:      map[string]string{"contents": "write", "pull_requests": "write"},
			wantExcess: []string{"contents:write"},
		},

		// author: contents:write + pull_requests:write, no workflows:write.
		{
			name:   "author clean",
			intent: GitHubAppIntentAuthor,
			perms:  map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"},
		},
		{
			name:       "author excess-only (workflows:write)",
			intent:     GitHubAppIntentAuthor,
			perms:      map[string]string{"contents": "write", "pull_requests": "write", "workflows": "write"},
			wantExcess: []string{"workflows:write"},
		},
		{
			name:        "author missing-only (pull_requests read)",
			intent:      GitHubAppIntentAuthor,
			perms:       map[string]string{"contents": "write", "pull_requests": "read"},
			wantMissing: []string{"pull_requests:write"},
		},

		// release: contents:write, no workflows:write.
		{
			name:   "release clean",
			intent: GitHubAppIntentRelease,
			perms:  map[string]string{"metadata": "read", "contents": "write"},
		},
		{
			name:       "release excess-only (workflows:write)",
			intent:     GitHubAppIntentRelease,
			perms:      map[string]string{"contents": "write", "workflows": "write"},
			wantExcess: []string{"workflows:write"},
		},
		{
			name:        "release missing-only (contents read)",
			intent:      GitHubAppIntentRelease,
			perms:       map[string]string{"contents": "read"},
			wantMissing: []string{"contents:write"},
		},

		// merge: contents:write + pull_requests:write + issues:write + actions:read.
		{
			name:   "merge clean",
			intent: GitHubAppIntentMerge,
			perms: map[string]string{
				"metadata":      "read",
				"contents":      "write",
				"pull_requests": "write",
				"issues":        "write",
				"actions":       "read",
			},
		},
		{
			name:       "merge excess-only (workflows:write)",
			intent:     GitHubAppIntentMerge,
			perms:      map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "actions": "read", "workflows": "write"},
			wantExcess: []string{"workflows:write"},
		},
		{
			name:        "merge missing-only (issues and actions missing)",
			intent:      GitHubAppIntentMerge,
			perms:       map[string]string{"contents": "write", "pull_requests": "write"},
			wantMissing: []string{"actions:read", "issues:write"},
		},

		// controller: ARC scale-set basics (actions:read + administration:read),
		// read-tier only.
		{
			name:   "controller clean",
			intent: GitHubAppIntentController,
			perms:  map[string]string{"metadata": "read", "actions": "read", "administration": "read"},
		},
		{
			name:       "controller excess-only (administration:write)",
			intent:     GitHubAppIntentController,
			perms:      map[string]string{"actions": "read", "administration": "write"},
			wantExcess: []string{"administration:write"},
		},
		{
			name:        "controller missing-only (actions missing)",
			intent:      GitHubAppIntentController,
			perms:       map[string]string{"administration": "read"},
			wantMissing: []string{"actions:read"},
		},

		// Cross-intent guards.
		{
			name:        "unrecognized tier is excess",
			intent:      GitHubAppIntentAuthor,
			perms:       map[string]string{"contents": "admin", "pull_requests": "write"},
			wantExcess:  []string{"contents:admin"},
			wantMissing: []string{"contents:write"},
		},
		{
			name:   "empty perms reports every required permission as missing",
			intent: GitHubAppIntentMerge,
			perms:  map[string]string{},
			wantMissing: []string{
				"actions:read",
				"contents:write",
				"issues:write",
				"pull_requests:write",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			excess, missing, err := EvaluateAppPermissions(tc.intent, tc.perms)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !equalStrings(excess, tc.wantExcess) {
				t.Errorf("excess = %v, want %v", excess, tc.wantExcess)
			}
			if !equalStrings(missing, tc.wantMissing) {
				t.Errorf("missing = %v, want %v", missing, tc.wantMissing)
			}
		})
	}
}

func TestGitHubAppEvaluateAppPermissionsUnknownIntent(t *testing.T) {
	excess, missing, err := EvaluateAppPermissions("destroy-everything", map[string]string{"contents": "write"})
	if err == nil {
		t.Fatalf("expected error for unknown intent, got excess=%v missing=%v", excess, missing)
	}
	if !strings.Contains(err.Error(), "unknown GitHub App intent") {
		t.Fatalf("unexpected error message: %v", err)
	}
	if excess != nil || missing != nil {
		t.Errorf("expected nil slices on error, got excess=%v missing=%v", excess, missing)
	}
}

func equalStrings(got, want []string) bool {
	if len(got) == 0 && len(want) == 0 {
		return true
	}
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestGitHubAppCRDSchemaParity pins the AgenticRunnerGitHubApp CRD in both
// copies (config/crd/** and charts/**/crds/**, which must ship byte-identical
// in the same change): status subresource, printer columns (Intent, Phase,
// AppID, Slug, LastVerified), the intent enum, the required
// privateKeySecretRef, the appId/installationId ref-vs-literal CEL rules, and
// the spec.agent.githubAppRef schema + mutual-exclusion CEL rule in the
// deployments CRD.
func TestGitHubAppCRDSchemaParity(t *testing.T) {
	const (
		githubAppConfigPath = "../../config/crd/agenticrunnergithubapps.yaml"
		githubAppChartPath  = "../../charts/agentrunner-controller/crds/agenticrunnergithubapps.yaml"
		deployConfigPath    = "../../config/crd/agenticrunnerdeployments.yaml"
		deployChartPath     = "../../charts/agentrunner-controller/crds/agenticrunnerdeployments.yaml"
	)
	pairs := [][2]string{
		{githubAppConfigPath, githubAppChartPath},
		{deployConfigPath, deployChartPath},
	}
	files := map[string][]byte{}
	for _, pair := range pairs {
		for _, path := range pair {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			files[path] = data
		}
		if !bytes.Equal(files[pair[0]], files[pair[1]]) {
			t.Errorf("%s and %s must be byte-identical", pair[0], pair[1])
		}
	}

	// AgenticRunnerGitHubApp CRD structure.
	var githubApp map[string]any
	if err := yaml.Unmarshal(files[githubAppConfigPath], &githubApp); err != nil {
		t.Fatalf("unmarshal %s: %v", githubAppConfigPath, err)
	}
	for _, path := range []string{githubAppConfigPath, githubAppChartPath} {
		t.Run("githubapp/"+path, func(t *testing.T) {
			version := githubApp["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
			if version["subresources"] == nil || dig(version, "subresources", "status") == nil {
				t.Errorf("%s: status subresource must be enabled", path)
			}
			cols, _ := version["additionalPrinterColumns"].([]any)
			names := map[string]bool{}
			for _, c := range cols {
				cm, _ := c.(map[string]any)
				n, _ := cm["name"].(string)
				names[n] = true
			}
			for _, want := range []string{"Intent", "Phase", "AppID", "Slug", "LastVerified"} {
				if !names[want] {
					t.Errorf("%s: missing additionalPrinterColumn %q (got %v)", path, want, names)
				}
			}
			wantRules := map[string]string{
				"has(self.appId) || has(self.appIdRef)":                      "required",
				"!(has(self.appId) && has(self.appIdRef))":                   "mutually exclusive",
				"has(self.installationId) || has(self.installationIdRef)":    "required",
				"!(has(self.installationId) && has(self.installationIdRef))": "mutually exclusive",
			}
			rules, _ := dig(version, "schema", "openAPIV3Schema", "properties", "spec", "x-kubernetes-validations").([]any)
			have := map[string]string{}
			for _, r := range rules {
				rm, _ := r.(map[string]any)
				rule, _ := rm["rule"].(string)
				msg, _ := rm["message"].(string)
				have[rule] = msg
			}
			for rule, wantInMsg := range wantRules {
				msg, ok := have[rule]
				if !ok {
					t.Errorf("%s: missing CEL rule %q", path, rule)
					continue
				}
				if !strings.Contains(msg, wantInMsg) {
					t.Errorf("%s: CEL rule %q message = %q, want it to mention %q", path, rule, msg, wantInMsg)
				}
			}
			spec := dig(version, "schema", "openAPIV3Schema", "properties", "spec")
			specMap, _ := spec.(map[string]any)
			req, _ := specMap["required"].([]any)
			reqSet := map[string]bool{}
			for _, r := range req {
				s, _ := r.(string)
				reqSet[s] = true
			}
			if !reqSet["intent"] || !reqSet["privateKeySecretRef"] {
				t.Errorf("%s: spec.required = %v, want intent and privateKeySecretRef", path, req)
			}
			enum := dig(specMap, "properties", "intent", "enum")
			if got, ok := enum.([]any); !ok || len(got) != 5 {
				t.Errorf("%s: intent enum = %v, want the five intent values", path, enum)
			} else {
				for i, want := range []any{GitHubAppIntentReview, GitHubAppIntentAuthor, GitHubAppIntentRelease, GitHubAppIntentMerge, GitHubAppIntentController} {
					if got[i] != want {
						t.Errorf("%s: intent enum = %v, want [%s ...]", path, got, strings.Join([]string{GitHubAppIntentReview, GitHubAppIntentAuthor, GitHubAppIntentRelease, GitHubAppIntentMerge, GitHubAppIntentController}, " "))
						break
					}
				}
			}
			pk := dig(specMap, "properties", "privateKeySecretRef")
			if dig(pk, "required") == nil {
				t.Errorf("%s: privateKeySecretRef must require name", path)
			}
			if def := dig(specMap, "properties", "verify", "properties", "interval", "default"); def != "24h" {
				t.Errorf("%s: verify.interval default = %v, want \"24h\"", path, def)
			}
			phase := dig(version, "schema", "openAPIV3Schema", "properties", "status", "properties", "phase")
			if dig(phase) == nil {
				t.Errorf("%s: status.phase schema missing", path)
			}
		})
	}

	// Deployments CRD: spec.agent.githubAppRef schema + mutual-exclusion CEL.
	for _, path := range []string{deployConfigPath, deployChartPath} {
		t.Run("deployments/"+path, func(t *testing.T) {
			var deploy map[string]any
			if err := yaml.Unmarshal(files[path], &deploy); err != nil {
				t.Fatalf("unmarshal %s: %v", path, err)
			}
			version := deploy["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
			agent := dig(version, "schema", "openAPIV3Schema", "properties", "spec", "properties", "agent")
			if dig(agent, "properties", "githubAppRef", "properties", "name") == nil {
				t.Fatalf("%s: spec.agent.githubAppRef schema missing", path)
			}
			if req := dig(agent, "properties", "githubAppRef", "required"); len(req.([]any)) != 1 || req.([]any)[0] != "name" {
				t.Errorf("%s: githubAppRef required = %v, want [name]", path, req)
			}
			rules, _ := agent.(map[string]any)["x-kubernetes-validations"].([]any)
			want := "!(has(self.githubAppRef) && (has(self.githubAppSecretRef) || has(self.githubAppConfigMapRef) || has(self.githubAppId) || has(self.githubAppInstallationId)))"
			for _, v := range rules {
				rule, _ := v.(map[string]any)
				if rule["rule"] == want {
					if msg, _ := rule["message"].(string); !strings.Contains(msg, "mutually exclusive") {
						t.Errorf("%s: mutual-exclusion rule message = %v, want it to mention mutual exclusion", path, rule["message"])
					}
					return
				}
			}
			t.Errorf("%s: missing githubAppRef mutual-exclusion rule %q (got %v)", path, want, rules)
		})
	}
}
