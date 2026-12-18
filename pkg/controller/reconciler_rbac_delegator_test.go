package controller

import (
	"context"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// Issue #428: when an RBAC delegator client is configured (--rbac-impersonate-as),
// the bundle's arc-manager Role/RoleBinding must be applied through it and
// everything else (including the dynamic-egress decision-point Role/RoleBinding)
// through the main client — the controller's own ServiceAccount
// cannot grant the arc-manager Role's secrets verbs (issue #417 invariant).
func TestReconcileRoutesRBACObjectsThroughDelegatorClient(t *testing.T) {
	dep := newUnstructuredDeployment("actions-runners", "go-reviewer", "go-1.23")
	tc := newUnstructuredToolchain("go-1.23", "agentrunner-golang:latest")
	arcDep := newFakeARCDeployment("0.16.0")

	statusTarget := &unstructured.Unstructured{}
	statusTarget.SetGroupVersionKind(DeploymentGVK)

	main := fake.NewClientBuilder().WithObjects(dep, tc, arcDep).WithStatusSubresource(statusTarget).Build()
	delegator := fake.NewClientBuilder().Build()

	r := &DeploymentReconciler{
		Client:               main,
		RBACClient:           delegator,
		AutoDetectARCVersion: true,
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"},
	}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	ctx := context.Background()
	for _, name := range []string{"agentic-go-review-arc-manager"} {
		for _, kind := range []string{"Role", "RoleBinding"} {
			gvk := schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: kind}
			got := &unstructured.Unstructured{}
			got.SetGroupVersionKind(gvk)
			if err := delegator.Get(ctx, types.NamespacedName{Namespace: "actions-runners", Name: name}, got); err != nil {
				t.Fatalf("expected %s/%s on the RBAC delegator client: %v", kind, name, err)
			}
			mainGot := &unstructured.Unstructured{}
			mainGot.SetGroupVersionKind(gvk)
			err := main.Get(ctx, types.NamespacedName{Namespace: "actions-runners", Name: name}, mainGot)
			if err == nil {
				t.Fatalf("%s/%s must not be applied as the controller's own ServiceAccount (RBAC "+
					"privilege-escalation check would reject it: secrets [get list])", kind, name)
			}
		}
	}

	// Everything else stays on the main client.
	cm := &unstructured.Unstructured{}
	cm.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"})
	if err := main.Get(ctx, types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer-agent-config"}, cm); err != nil {
		t.Fatalf("expected agent ConfigMap on the main client: %v", err)
	}
	ars := &unstructured.Unstructured{}
	ars.SetGroupVersionKind(schema.GroupVersionKind{Group: "actions.github.com", Version: "v1alpha1", Kind: "AutoscalingRunnerSet"})
	if err := main.Get(ctx, types.NamespacedName{Namespace: "actions-runners", Name: "agentic-go-review"}, ars); err != nil {
		t.Fatalf("expected AutoscalingRunnerSet on the main client: %v", err)
	}
}

// TestReconcileKeepsDecisionPointRBACOffDelegatorClient covers dynamic egress
// mode: the bundle carries a SECOND Role/RoleBinding pair
// (`<dep>-agentrunner-envoyegress-decision-point`) granting egressgrants
// get/list/watch, which the delegator ClusterRole does NOT hold. Routing it
// through the delegator would trip Kubernetes' privilege-escalation check
// ("attempting to grant RBAC permissions not currently held: egressgrants
// [get list watch]"), so it must stay on the main client while the
// arc-manager Role/RoleBinding goes through the delegator.
func TestReconcileKeepsDecisionPointRBACOffDelegatorClient(t *testing.T) {
	dep := newUnstructuredDeployment("actions-runners", "go-reviewer", "go-1.23")
	setNested := func(obj map[string]any, path ...string) {
		cur := obj
		for _, p := range path[:len(path)-1] {
			next, _ := cur[p].(map[string]any)
			if next == nil {
				next = map[string]any{}
				cur[p] = next
			}
			cur = next
		}
		cur[path[len(path)-1]] = "dynamic"
	}
	setNested(dep.Object, "spec", "agent", "egress", "mode")
	tc := newUnstructuredToolchain("go-1.23", "agentrunner-golang:latest")
	arcDep := newFakeARCDeployment("0.16.0")

	statusTarget := &unstructured.Unstructured{}
	statusTarget.SetGroupVersionKind(DeploymentGVK)

	main := fake.NewClientBuilder().WithObjects(dep, tc, arcDep).WithStatusSubresource(statusTarget).Build()
	delegator := fake.NewClientBuilder().Build()

	r := &DeploymentReconciler{
		Client:               main,
		RBACClient:           delegator,
		AutoDetectARCVersion: true,
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: "actions-runners", Name: "go-reviewer"},
	}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	ctx := context.Background()
	get := func(c client.Client, kind, name string) error {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: kind})
		return c.Get(ctx, types.NamespacedName{Namespace: "actions-runners", Name: name}, obj)
	}

	// Decision-point Role/RoleBinding: main client only, never the delegator.
	for _, kind := range []string{"Role", "RoleBinding"} {
		name := "go-reviewer-agentrunner-envoyegress-decision-point"
		if err := get(main, kind, name); err != nil {
			t.Fatalf("expected decision-point %s/%s on the main client: %v", kind, name, err)
		}
		if err := get(delegator, kind, name); err == nil {
			t.Fatalf("decision-point %s must NOT be applied as the RBAC delegator: it grants "+
				"egressgrants get/list/watch, which the delegator ClusterRole does not hold "+
				"(Kubernetes privilege-escalation check would reject it)", kind)
		}
	}

	// The arc-manager Role/RoleBinding still goes through the delegator.
	for _, kind := range []string{"Role", "RoleBinding"} {
		name := "agentic-go-review-arc-manager"
		if err := get(delegator, kind, name); err != nil {
			t.Fatalf("expected %s/%s on the RBAC delegator client: %v", kind, name, err)
		}
		if err := get(main, kind, name); err == nil {
			t.Fatalf("%s/%s must not be applied as the controller's own ServiceAccount", kind, name)
		}
	}
}

// TestApplyObjectWithoutDelegatorClient keeps the single-identity behavior:
// with no --rbac-impersonate-as configured, every object (including the
// arc-manager Role) is applied as the controller's own ServiceAccount
// (unchanged pre-fix behavior).
func TestApplyObjectWithoutDelegatorClient(t *testing.T) {
	cl := fake.NewClientBuilder().Build()
	r := &DeploymentReconciler{Client: cl}

	role := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata": map[string]any{
			"name":      "agentic-go-review-arc-manager",
			"namespace": "actions-runners",
		},
	}}
	if err := r.applyObject(context.Background(), role); err != nil {
		t.Fatalf("applyObject: %v", err)
	}
	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"})
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: "actions-runners", Name: "agentic-go-review-arc-manager"}, got); err != nil {
		t.Fatalf("expected Role on the single client: %v", err)
	}
	if c := r.applyClientFor(role); !isSameClient(c, cl) {
		t.Fatal("applyClientFor must return the main client when no delegator is configured")
	}
}

// TestApplyClientForSelectsDelegatorOnlyForArcManagerRBAC pins the routing:
// only the arc-manager Role/RoleBinding (name suffix `-arc-manager`) goes
// through the impersonated delegator client. The dynamic-egress
// decision-point Role/RoleBinding grants egressgrants get/list/watch, which
// the delegator does not hold, so it — and every other object — stays on the
// main client.
func TestApplyClientForSelectsDelegatorOnlyForArcManagerRBAC(t *testing.T) {
	main := &stubClient{id: "main"}
	delegator := &stubClient{id: "delegator"}
	r := &DeploymentReconciler{Client: main, RBACClient: delegator}

	cases := []struct {
		kind   string
		name   string
		wantID string
	}{
		{"Role", "agentic-go-review-arc-manager", "delegator"},
		{"RoleBinding", "agentic-go-review-arc-manager", "delegator"},
		// Decision-point RBAC (dynamic egress mode) must stay on the main
		// client: the delegator ClusterRole holds only the arc-manager rule
		// set, not egressgrants get/list/watch.
		{"Role", "go-reviewer-agentrunner-envoyegress-decision-point", "main"},
		{"RoleBinding", "go-reviewer-agentrunner-envoyegress-decision-point", "main"},
		// A Role whose name does not end in the arc-manager suffix stays on
		// the main client too.
		{"Role", "some-other-role", "main"},
		{"ConfigMap", "go-reviewer-agent-config", "main"},
		{"NetworkPolicy", "go-reviewer-egress", "main"},
		{"AutoscalingRunnerSet", "agentic-go-review", "main"},
	}
	for _, tc := range cases {
		u := &unstructured.Unstructured{Object: map[string]any{"kind": tc.kind, "metadata": map[string]any{"name": tc.name}}}
		if got := r.applyClientFor(u); clientID(got) != tc.wantID {
			t.Fatalf("applyClientFor(%s %q) = %q, want %q", tc.kind, tc.name, clientID(got), tc.wantID)
		}
	}

	// No delegator configured: everything stays on the main client.
	solo := &DeploymentReconciler{Client: main}
	for _, kind := range []string{"Role", "RoleBinding", "ConfigMap"} {
		u := &unstructured.Unstructured{Object: map[string]any{
			"kind":     kind,
			"metadata": map[string]any{"name": "agentic-go-review-arc-manager"},
		}}
		if got := solo.applyClientFor(u); clientID(got) != "main" {
			t.Fatalf("applyClientFor(%q) without delegator = %q, want \"main\"", kind, clientID(got))
		}
	}
}

// stubClient is a marker client: applyObject only ever calls Get/Create/Update,
// and these tests only inspect the routing decision.
type stubClient struct {
	client.Client
	id string
}

func clientID(c client.Client) string {
	if s, ok := c.(*stubClient); ok {
		return s.id
	}
	return "real"
}

func isSameClient(a, b client.Client) bool {
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}
