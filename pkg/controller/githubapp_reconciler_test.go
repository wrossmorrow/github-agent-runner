package controller

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

func newUnstructuredGitHubApp(ns, name, intent, appID, installID, secretName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": v1alpha1.Group + "/" + v1alpha1.Version,
			"kind":       "AgenticRunnerGitHubApp",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"intent":         intent,
				"appId":          appID,
				"installationId": installID,
				"privateKeySecretRef": map[string]any{
					"name": secretName,
				},
			},
		},
	}
}

func setGitHubAppRef(dep *unstructured.Unstructured, name string) {
	_ = unstructured.SetNestedMap(dep.Object, map[string]any{"name": name}, "spec", "agent", "githubAppRef")
}

// githubAuthEnv returns the github-auth sidecar's env list from a rendered
// AutoscalingRunnerSet, as a name -> entry map.
func githubAuthEnv(t *testing.T, cl client.Client, ns, scaleSetName string) map[string]any {
	t.Helper()
	ars := &unstructured.Unstructured{}
	ars.SetGroupVersionKind(schema.GroupVersionKind{Group: "actions.github.com", Version: "v1alpha1", Kind: "AutoscalingRunnerSet"})
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: scaleSetName}, ars); err != nil {
		t.Fatalf("get AutoscalingRunnerSet: %v", err)
	}
	inits, _, _ := unstructured.NestedSlice(ars.Object, "spec", "template", "spec", "initContainers")
	for _, ic := range inits {
		m, _ := ic.(map[string]any)
		if m == nil || m["name"] != "github-auth" {
			continue
		}
		envs, _, _ := unstructured.NestedSlice(m, "env")
		out := map[string]any{}
		for _, e := range envs {
			em, _ := e.(map[string]any)
			if em == nil {
				continue
			}
			if name, _ := em["name"].(string); name != "" {
				out[name] = em
			}
		}
		return out
	}
	t.Fatal("no github-auth sidecar in AutoscalingRunnerSet")
	return nil
}

func TestReconcileGitHubAppRef(t *testing.T) {
	statusTarget := &unstructured.Unstructured{}
	statusTarget.SetGroupVersionKind(DeploymentGVK)

	t.Run("missing CR sets GitHubAppNotFound condition", func(t *testing.T) {
		dep := newUnstructuredDeployment("actions-runners", "go-reviewer", "go-1.26")
		setGitHubAppRef(dep, "review-bot")
		tc := newUnstructuredToolchain("go-1.26", "agentrunner-golang:latest")

		cl := fake.NewClientBuilder().WithObjects(dep, tc).WithStatusSubresource(statusTarget).Build()
		r := &DeploymentReconciler{Client: cl}
		if _, err := r.Reconcile(context.Background(), ctrl.Request{
			NamespacedName: types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"},
		}); err != nil {
			t.Fatalf("expected nil error on missing github app, got %v", err)
		}
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(DeploymentGVK)
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"}, got); err != nil {
			t.Fatal(err)
		}
		conds, _, _ := unstructured.NestedSlice(got.Object, "status", "conditions")
		if len(conds) != 1 || conds[0].(map[string]any)["reason"] != "GitHubAppNotFound" {
			t.Fatalf("expected GitHubAppNotFound condition, got %#v", got.Object["status"])
		}
	})

	t.Run("invalid CR sets InvalidGitHubApp condition", func(t *testing.T) {
		dep := newUnstructuredDeployment("actions-runners", "go-reviewer", "go-1.26")
		setGitHubAppRef(dep, "review-bot")
		tc := newUnstructuredToolchain("go-1.26", "agentrunner-golang:latest")
		app := newUnstructuredGitHubApp("actions-runners", "review-bot", "bogus-intent", "12345", "67890", "review-bot-key")

		cl := fake.NewClientBuilder().WithObjects(dep, tc, app).WithStatusSubresource(statusTarget).Build()
		r := &DeploymentReconciler{Client: cl}
		if _, err := r.Reconcile(context.Background(), ctrl.Request{
			NamespacedName: types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"},
		}); err != nil {
			t.Fatalf("expected nil error on invalid github app, got %v", err)
		}
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(DeploymentGVK)
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"}, got); err != nil {
			t.Fatal(err)
		}
		conds, _, _ := unstructured.NestedSlice(got.Object, "status", "conditions")
		if len(conds) != 1 || conds[0].(map[string]any)["reason"] != "InvalidGitHubApp" {
			t.Fatalf("expected InvalidGitHubApp condition, got %#v", got.Object["status"])
		}
	})

	t.Run("referenced CR renders and CR change re-reconciles", func(t *testing.T) {
		dep := newUnstructuredDeployment("actions-runners", "go-reviewer", "go-1.26")
		setGitHubAppRef(dep, "review-bot")
		tc := newUnstructuredToolchain("go-1.26", "agentrunner-golang:latest")
		app := newUnstructuredGitHubApp("actions-runners", "review-bot", "review", "11111", "67890", "review-bot-key")

		cl := fake.NewClientBuilder().WithObjects(dep, tc, app).WithStatusSubresource(statusTarget).Build()
		r := &DeploymentReconciler{Client: cl}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"}}

		if _, err := r.Reconcile(context.Background(), req); err != nil {
			t.Fatalf("Reconcile failed: %v", err)
		}
		env := githubAuthEnv(t, cl, "actions-runners", "agentic-go-review")
		appID, _ := env["GITHUB_APP_ID"].(map[string]any)["value"].(string)
		if appID != "11111" {
			t.Fatalf("expected GITHUB_APP_ID=11111 from CR, got %q", appID)
		}
		if v, _ := env["GITHUB_APP_PRIVATE_KEY_PATH"].(map[string]any)["value"].(string); v != "/run/secrets/gh-app/private-key.pem" {
			t.Fatalf("unexpected GITHUB_APP_PRIVATE_KEY_PATH: %q", v)
		}

		// The CR changes (App ID swap): the watch fan-out maps the update to
		// the referencing deployment, and the re-reconcile re-renders.
		app.Object["spec"].(map[string]any)["appId"] = "22222"
		if err := cl.Update(context.Background(), app); err != nil {
			t.Fatal(err)
		}
		reqs := r.deploymentsForGitHubApp(context.Background(), client.Object(app))
		if len(reqs) != 1 || reqs[0].Namespace != "actions-runners" || reqs[0].Name != "go-reviewer" {
			t.Fatalf("expected 1 fan-out request in actions-runners, got %+v", reqs)
		}
		if _, err := r.Reconcile(context.Background(), reqs[0]); err != nil {
			t.Fatalf("re-Reconcile after CR change failed: %v", err)
		}
		env = githubAuthEnv(t, cl, "actions-runners", "agentic-go-review")
		if appID, _ := env["GITHUB_APP_ID"].(map[string]any)["value"].(string); appID != "22222" {
			t.Fatalf("expected re-reconciled GITHUB_APP_ID=22222, got %q", appID)
		}
	})
}

func TestDeploymentsForGitHubAppFanOut(t *testing.T) {
	d1 := newUnstructuredDeployment("ns1", "rev-go-1", "go-1.23")
	setGitHubAppRef(d1, "review-bot")
	d2 := newUnstructuredDeployment("ns2", "rev-go-2", "go-1.23")
	setGitHubAppRef(d2, "review-bot")
	d3 := newUnstructuredDeployment("ns1", "rev-py", "python-3.12")
	setGitHubAppRef(d3, "other-bot")
	app := newUnstructuredGitHubApp("ns1", "review-bot", "review", "12345", "67890", "review-bot-key")

	cl := fake.NewClientBuilder().WithObjects(d1, d2, d3, app).Build()
	r := &DeploymentReconciler{Client: cl}

	reqs := r.deploymentsForGitHubApp(context.Background(), client.Object(app))
	if len(reqs) != 1 || reqs[0].Namespace != "ns1" || reqs[0].Name != "rev-go-1" {
		t.Fatalf("expected 1 namespace-scoped fan-out request (ns1/rev-go-1), got %+v", reqs)
	}
}
