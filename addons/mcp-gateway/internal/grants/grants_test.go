package grants

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

var testNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func testGrantObj(t *testing.T, namespace, name string, mutate func(obj map[string]any)) *unstructured.Unstructured {
	t.Helper()
	approvedAt := testNow.Add(-1 * time.Hour).Format(time.RFC3339)
	obj := map[string]any{
		"apiVersion": "agentrunner.wrossmorrow.org/v1alpha1",
		"kind":       "ToolGrant",
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
		},
		"spec": map[string]any{
			"ttl":         "4h",
			"requestedBy": "system:serviceaccount:" + namespace + ":arc-runner",
			"reason":      "test grant request",
			"tools":       []any{"config-validator__validate"},
			"state":       "approved",
			"approvedBy":  "alice",
			"approvedAt":  approvedAt,
		},
	}
	if mutate != nil {
		mutate(obj)
	}
	u := &unstructured.Unstructured{Object: obj}
	u.SetCreationTimestamp(metav1.NewTime(testNow.Add(-2 * time.Hour)))
	return u
}

func specOf(t *testing.T, obj *unstructured.Unstructured) map[string]any {
	t.Helper()
	spec, ok, err := unstructured.NestedMap(obj.Object, "spec")
	if err != nil || !ok {
		t.Fatalf("object has no spec map: %v", err)
	}
	return spec
}

// staticCache is a grantCache stub: a fixed object list plus sync state.
type staticCache struct {
	synced bool
	objs   []any
}

func (c staticCache) HasSynced() bool { return c.synced }
func (c staticCache) List() []any     { return c.objs }

func TestConvertGrantFailClosed(t *testing.T) {
	t.Run("valid approved grant converts", func(t *testing.T) {
		g, err := ConvertGrant(testGrantObj(t, "runners", "g1", nil))
		if err != nil {
			t.Fatalf("ConvertGrant: %v", err)
		}
		if g.Namespace != "runners" || len(g.Tools) != 1 || g.ApprovedBy != "alice" {
			t.Fatalf("converted grant = %+v", g)
		}
		// Expiry anchors on approvedAt + TTL.
		if want := testNow.Add(-1 * time.Hour).Add(4 * time.Hour); !g.ExpiresAt.Equal(want) {
			t.Errorf("ExpiresAt = %v, want %v", g.ExpiresAt, want)
		}
	})

	cases := []struct {
		name   string
		mutate func(obj map[string]any)
	}{
		{"state pending", func(o map[string]any) { specMap(o)["state"] = "pending" }},
		{"state denied", func(o map[string]any) { specMap(o)["state"] = "denied" }},
		{"state absent", func(o map[string]any) { delete(specMap(o), "state") }},
		{"approvedBy missing", func(o map[string]any) { delete(specMap(o), "approvedBy") }},
		{"approvedBy blank", func(o map[string]any) { specMap(o)["approvedBy"] = "  " }},
		{"approvedAt missing", func(o map[string]any) { delete(specMap(o), "approvedAt") }},
		{"approvedAt unparseable", func(o map[string]any) { specMap(o)["approvedAt"] = "yesterday" }},
		{"approvedAt far future", func(o map[string]any) {
			specMap(o)["approvedAt"] = time.Now().Add(48 * time.Hour).Format(time.RFC3339)
		}},
		{"ttl missing", func(o map[string]any) { delete(specMap(o), "ttl") }},
		{"ttl not a duration", func(o map[string]any) { specMap(o)["ttl"] = "soon" }},
		{"ttl non-positive", func(o map[string]any) { specMap(o)["ttl"] = "0s" }},
		{"ttl over cap", func(o map[string]any) { specMap(o)["ttl"] = "169h" }},
		{"tools missing", func(o map[string]any) { delete(specMap(o), "tools") }},
		{"tools empty", func(o map[string]any) { specMap(o)["tools"] = []any{} }},
		{"tools blank entry", func(o map[string]any) { specMap(o)["tools"] = []any{""} }},
		{"namespace missing", func(o map[string]any) { delete(o["metadata"].(map[string]any), "namespace") }},
	}
	for _, tc := range cases {
		t.Run(tc.name+" denies", func(t *testing.T) {
			obj := testGrantObj(t, "runners", "g2", tc.mutate)
			if _, err := ConvertGrant(obj); err == nil {
				t.Fatalf("ConvertGrant must fail closed for %s", tc.name)
			}
		})
	}

	if _, err := ConvertGrant(nil); err == nil {
		t.Error("nil object must fail closed")
	}
}

// specMap returns the object's spec map for in-place test mutation
// (unstructured.NestedMap returns a copy, so mutations through it would
// be lost).
func specMap(o map[string]any) map[string]any {
	spec, _ := o["spec"].(map[string]any)
	return spec
}

func TestSourceMatching(t *testing.T) {
	approved := testGrantObj(t, "runners", "approved", nil)
	expired := testGrantObj(t, "runners", "expired", func(o map[string]any) {
		specMap(o)["approvedAt"] = testNow.Add(-5 * time.Hour).Format(time.RFC3339)
		specMap(o)["ttl"] = "4h" // expiry = approvedAt+4h < now
	})
	// Exactly at expiry (now == approvedAt + ttl) must deny.
	boundary := testGrantObj(t, "runners", "boundary", func(o map[string]any) {
		specMap(o)["approvedAt"] = testNow.Add(-4 * time.Hour).Format(time.RFC3339)
		specMap(o)["ttl"] = "4h"
	})
	denied := testGrantObj(t, "runners", "denied", func(o map[string]any) {
		spec := specMap(o)
		delete(spec, "approvedBy")
		delete(spec, "approvedAt")
		spec["state"] = "denied"
	})
	pending := testGrantObj(t, "runners", "pending", func(o map[string]any) {
		spec := specMap(o)
		delete(spec, "approvedBy")
		delete(spec, "approvedAt")
		spec["state"] = "pending"
	})
	wrongNS := testGrantObj(t, "other", "wrong-ns", nil)
	wrongSA := testGrantObj(t, "runners", "wrong-sa", func(o map[string]any) {
		specMap(o)["scope"] = map[string]any{"serviceAccount": "someone-else"}
	})
	scopedSA := testGrantObj(t, "runners", "scoped-sa", func(o map[string]any) {
		specMap(o)["scope"] = map[string]any{"serviceAccount": "arc-runner"}
	})
	globbed := testGrantObj(t, "runners", "glob", func(o map[string]any) {
		specMap(o)["tools"] = []any{"config-validator__*"}
	})
	malformed := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "agentrunner.wrossmorrow.org/v1alpha1",
		"kind":       "ToolGrant",
		"metadata":   map[string]any{"name": "garbage", "namespace": "runners"},
		"spec":       map[string]any{}, // no ttl: malformed, skipped
	}}

	src := NewSource(staticCache{synced: true, objs: []any{
		approved, expired, boundary, denied, pending, wrongNS, wrongSA, scopedSA, globbed, malformed,
	}}, nil)

	const tool = "config-validator__validate"
	t.Run("approved in-TTL grants match; others do not", func(t *testing.T) {
		got, err := src.Matching("runners", "arc-runner", tool, testNow)
		if err != nil {
			t.Fatal(err)
		}
		// Covers: "approved" (exact tool), "scoped-sa" (scoped to the
		// caller), and "globbed" (its wildcard matches the exact name).
		// Expired, boundary, denied, pending, wrongNS, and wrongSA grants
		// must never match.
		if len(got) != 3 {
			t.Fatalf("matches = %d (%+v), want 3", len(got), got)
		}
		for _, g := range got {
			if !g.Covers("runners", "arc-runner", tool, testNow) {
				t.Errorf("matched grant does not actually cover the caller: %+v", g)
			}
		}
	})

	t.Run("expired grants deny", func(t *testing.T) {
		got, _ := src.Matching("runners", "arc-runner", tool, testNow)
		for _, g := range got {
			if !g.ExpiresAt.After(testNow) {
				t.Errorf("expired grant matched: %+v (expires %v)", g, g.ExpiresAt)
			}
		}
	})

	t.Run("boundary now == expiry denies", func(t *testing.T) {
		g, err := ConvertGrant(boundary)
		if err != nil {
			t.Fatal(err)
		}
		if g.Covers("runners", "arc-runner", tool, g.ExpiresAt) {
			t.Error("grant must not cover at exactly its expiry (now < approvedAt+ttl required)")
		}
		if !g.Covers("runners", "arc-runner", tool, g.ExpiresAt.Add(-time.Nanosecond)) {
			t.Error("grant must cover strictly before expiry")
		}
	})

	t.Run("grants never cross namespaces", func(t *testing.T) {
		// A caller in a namespace with no ToolGrants must not match a
		// grant that lives in another namespace.
		got, _ := src.Matching("elsewhere", "arc-runner", tool, testNow)
		if len(got) != 0 {
			t.Errorf("cross-namespace match: %+v", got)
		}
		// And the wrongNS grant (which lives in "other") is invisible to
		// the "runners" caller.
		for _, g := range got {
			if g.Namespace != "elsewhere" {
				t.Errorf("foreign grant leaked: %+v", g)
			}
		}
	})

	t.Run("wrong serviceAccount scope denies", func(t *testing.T) {
		got, _ := src.Matching("runners", "mallory", tool, testNow)
		for _, g := range got {
			if g.ServiceAccount == "someone-else" {
				t.Errorf("wrong-SA-scoped grant matched: %+v", g)
			}
		}
	})

	t.Run("glob patterns match", func(t *testing.T) {
		got, _ := src.Matching("runners", "arc-runner", "config-validator__anything", testNow)
		found := false
		for _, g := range got {
			if len(g.Tools) == 1 && g.Tools[0] == "config-validator__*" {
				found = true
			}
		}
		if !found {
			t.Error("glob grant did not match a suffixed tool name")
		}
	})

	t.Run("unsynced cache fails closed", func(t *testing.T) {
		unsynced := NewSource(staticCache{synced: false, objs: []any{approved}}, nil)
		got, err := unsynced.Matching("runners", "arc-runner", tool, testNow)
		if err == nil {
			t.Fatal("unsynced cache must error (fail closed)")
		}
		if len(got) != 0 {
			t.Errorf("unsynced cache returned grants: %v", got)
		}
	})

	t.Run("deleted CR denies (not in cache)", func(t *testing.T) {
		// A CR-deleted grant simply leaves the cache; Matching must not
		// resurrect it. The seeded cache here never contains a deleted
		// grant, so a second Source over an empty cache denies.
		empty := NewSource(staticCache{synced: true}, nil)
		got, err := empty.Matching("runners", "arc-runner", tool, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Errorf("deleted grant still matched: %v", got)
		}
	})
}

func newFakeDyn(t *testing.T, objs ...*unstructured.Unstructured) *dynamicfake.FakeDynamicClient {
	t.Helper()
	converted := make([]runtime.Object, len(objs))
	for i, o := range objs {
		converted[i] = o.DeepCopy()
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{toolGrantGVR: "ToolGrantList"},
		converted...,
	)
}

func TestEnsurePending(t *testing.T) {
	dyn := newFakeDyn(t)
	esc := NewEscalator(dyn, time.Hour, nil)
	req := PendingRequest{
		Namespace:      "runners",
		ServiceAccount: "arc-runner",
		Pod:            "agent-pod-1",
		Tool:           "config-validator__validate",
	}

	t.Run("first deny creates a pending CR with provenance", func(t *testing.T) {
		ref, created, err := esc.EnsurePending(context.Background(), req)
		if err != nil {
			t.Fatalf("EnsurePending: %v", err)
		}
		if !created {
			t.Fatal("first EnsurePending must create")
		}
		got, err := dyn.Resource(toolGrantGVR).Namespace("runners").Get(context.Background(), nameOfRef(t, ref), metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get created CR: %v", err)
		}
		spec := specOf(t, got)
		if spec["requestedBy"] != "system:serviceaccount:runners:arc-runner (pod agent-pod-1)" {
			t.Errorf("requestedBy = %v", spec["requestedBy"])
		}
		if reason, _ := spec["reason"].(string); strings.TrimSpace(reason) == "" {
			t.Error("reason is empty; provenance is mandatory")
		}
		tools, _, _ := unstructured.NestedStringSlice(got.Object, "spec", "tools")
		if len(tools) != 1 || tools[0] != req.Tool {
			t.Errorf("tools = %v, want [%s]", tools, req.Tool)
		}
		sa, _, _ := unstructured.NestedString(got.Object, "spec", "scope", "serviceAccount")
		if sa != "arc-runner" {
			t.Errorf("scope.serviceAccount = %q", sa)
		}
		// CR must sit in the pending state (state absent or "pending").
		state, _, _ := unstructured.NestedString(got.Object, "spec", "state")
		if state != "" && state != "pending" {
			t.Errorf("state = %q, want pending", state)
		}
	})

	t.Run("second identical deny reuses the pending CR", func(t *testing.T) {
		ref, created, err := esc.EnsurePending(context.Background(), req)
		if err != nil {
			t.Fatalf("EnsurePending: %v", err)
		}
		if created {
			t.Fatal("second EnsurePending for the same tuple must reuse, not create")
		}
		list, err := dyn.Resource(toolGrantGVR).Namespace("runners").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 1 {
			t.Fatalf("fan-out: %d CRs exist, want 1", len(list.Items))
		}
		if ref != "runners/"+list.Items[0].GetName() {
			t.Errorf("ref = %q, want the existing CR", ref)
		}
	})

	t.Run("different tool creates a separate CR", func(t *testing.T) {
		other := req
		other.Tool = "config-validator__destroy"
		ref, created, err := esc.EnsurePending(context.Background(), other)
		if err != nil {
			t.Fatalf("EnsurePending: %v", err)
		}
		if !created {
			t.Fatal("a different tool must not reuse another tool's CR")
		}
		if ref == "" {
			t.Fatal("empty ref")
		}
	})

	// The reopen/terminal cases pin the Escalator clock to testNow so the
	// lapse decision is deterministic regardless of wall time.
	fixedNow := func(dyn2 *dynamicfake.FakeDynamicClient) *Escalator {
		esc2 := NewEscalator(dyn2, time.Hour, nil)
		esc2.now = func() time.Time { return testNow }
		return esc2
	}

	t.Run("lapsed approved CR at the deterministic name is reopened", func(t *testing.T) {
		// A request→approve→expire cycle must not wedge the tuple: the
		// lapsed approved CR (terminal, un-approvable again) is deleted and
		// a fresh pending CR is committed under the same name.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		lapsed := testGrantObj(t, "runners", "lapsed", func(o map[string]any) {
			specMap(o)["approvedAt"] = testNow.Add(-5 * time.Hour).Format(time.RFC3339)
			specMap(o)["ttl"] = "4h" // expiry = approvedAt+4h < testNow
		})
		lapsed.SetName(existingName)
		dyn2 := newFakeDyn(t, lapsed)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err != nil {
			t.Fatalf("EnsurePending: %v", err)
		}
		if !created {
			t.Fatal("a lapsed approved CR must be reopened with a fresh pending CR")
		}
		if ref != "runners/"+existingName {
			t.Errorf("ref = %q, want the reopened CR at the deterministic name", ref)
		}
		got, err := dyn2.Resource(toolGrantGVR).Namespace("runners").Get(context.Background(), existingName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get reopened CR: %v", err)
		}
		state, _, _ := unstructured.NestedString(got.Object, "spec", "state")
		if state != "" && state != "pending" {
			t.Errorf("reopened CR state = %q, want pending", state)
		}
	})

	t.Run("denied CR at the deterministic name is terminal: never reused or recreated", func(t *testing.T) {
		// Denial is terminal: the request fails closed instead of reporting
		// the denied CR as a pending approval target (which could never be
		// approved) or delete-and-recreating the denial.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		denied := testGrantObj(t, "runners", "denied", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "denied"
		})
		denied.SetName(existingName)
		dyn2 := newFakeDyn(t, denied)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("a denied CR must fail the request closed, never be reused as pending")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref", created, ref)
		}
		list, err := dyn2.Resource(toolGrantGVR).Namespace("runners").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 1 || list.Items[0].GetName() != existingName {
			t.Fatalf("denied CR must not be deleted or fanned out: %+v", list.Items)
		}
		state, _, _ := unstructured.NestedString(list.Items[0].Object, "spec", "state")
		if state != "denied" {
			t.Errorf("state = %q, want denied (denials are terminal)", state)
		}
	})

	t.Run("in-TTL approved CR at the deterministic name is never reported as pending", func(t *testing.T) {
		// An active approved grant is terminal: it must not be deleted and
		// must not be handed back as the pending approval target.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		approved := testGrantObj(t, "runners", "approved-one", nil) // approvedAt -1h, ttl 4h: in TTL at testNow
		approved.SetName(existingName)
		dyn2 := newFakeDyn(t, approved)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("an approved CR must never be handed back as the pending approval target")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref", created, ref)
		}
		// The active grant must survive untouched.
		if _, err := dyn2.Resource(toolGrantGVR).Namespace("runners").Get(context.Background(), existingName, metav1.GetOptions{}); err != nil {
			t.Fatalf("active approved CR must not be deleted: %v", err)
		}
	})

	t.Run("reopen delete conflict fails closed", func(t *testing.T) {
		// A concurrent mutation makes the lapse decision stale: never
		// destroy the changed state; fail the request instead of
		// reporting a terminal CR as pending.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		lapsed := testGrantObj(t, "runners", "lapsed", func(o map[string]any) {
			specMap(o)["approvedAt"] = testNow.Add(-5 * time.Hour).Format(time.RFC3339)
			specMap(o)["ttl"] = "4h"
		})
		lapsed.SetName(existingName)
		dyn2 := newFakeDyn(t, lapsed)
		dyn2.PrependReactor("delete", "toolgrants", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(toolGrantGVR.GroupResource(), existingName, errors.New("concurrent mutation"))
		})
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("a conflicting reopen must fail closed")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref", created, ref)
		}
	})

	t.Run("create race with a concurrent pending CR reuses the winner", func(t *testing.T) {
		// Deterministic-name race: a concurrent identical request wins the
		// create first; the pending winner is reused, not re-created.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		dyn2 := newFakeDyn(t)
		winner := pendingCR(req, "arc-runner", []string{req.Tool}, time.Hour)
		dyn2.PrependReactor("create", "toolgrants", func(k8stesting.Action) (bool, runtime.Object, error) {
			if err := dyn2.Tracker().Create(toolGrantGVR, winner, "runners"); err != nil {
				return true, nil, err
			}
			return false, nil, nil // let the outer Create collide with the winner
		})
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err != nil {
			t.Fatalf("EnsurePending: %v", err)
		}
		if created {
			t.Fatal("the racing winner must be reused, not reported as created")
		}
		if ref != "runners/"+existingName {
			t.Errorf("ref = %q, want the winner's ref", ref)
		}
	})

	t.Run("create race with a terminal CR never hands it back as pending", func(t *testing.T) {
		// An operator's denial lands in the create race window: the
		// AlreadyExists branch must not hand the terminal CR back as the
		// approvable request.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		dyn2 := newFakeDyn(t)
		terminal := testGrantObj(t, "runners", "terminal", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "denied"
		})
		terminal.SetName(existingName)
		dyn2.PrependReactor("create", "toolgrants", func(k8stesting.Action) (bool, runtime.Object, error) {
			if err := dyn2.Tracker().Create(toolGrantGVR, terminal, "runners"); err != nil {
				return true, nil, err
			}
			return false, nil, nil
		})
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("a terminal CR that wins the race must never be reported as pending")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref", created, ref)
		}
	})

	t.Run("operator-denied CR under another name blocks re-escalation", func(t *testing.T) {
		// Cross-door denied scan (mirrors egress-proctor's
		// findDeniedCovering): a terminal denial under ANY name — here an
		// operator-written denied CR with a wildcard entry covering the
		// tool — must block a fresh pending CR (and a fresh approver
		// notification), even though the denial sits outside the
		// deterministic-name slot.
		denied := testGrantObj(t, "runners", "operator-denial", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "denied"
			spec["tools"] = []any{"config-validator__*"}
		})
		dyn2 := newFakeDyn(t, denied)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("a covering denial under another name must fail the request closed")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref", created, ref)
		}
		if !strings.Contains(err.Error(), "runners/operator-denial") {
			t.Errorf("error must name the covering denial, got %q", err)
		}
		list, err := dyn2.Resource(toolGrantGVR).Namespace("runners").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 1 || list.Items[0].GetName() != "operator-denial" {
			t.Fatalf("denied CR must not be fanned out or deleted: %+v", list.Items)
		}
	})

	t.Run("covering denial also blocks reuse of an identical pending CR", func(t *testing.T) {
		// The denied scan must run BEFORE the pending reuse loop: if an
		// operator recorded a covering denial under any other name while an
		// identical pending CR for this tuple already exists, the pending
		// CR must not be handed back as the approval target — approving it
		// would authorize precisely the denied tuple, silently voiding the
		// terminal denial.
		denied := testGrantObj(t, "runners", "operator-denial", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "denied"
			spec["tools"] = []any{"config-validator__*"}
		})
		pending := testGrantObj(t, "runners", "pre-denial-pending", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "pending"
			spec["scope"] = map[string]any{"serviceAccount": "arc-runner"}
		})
		dyn2 := newFakeDyn(t, denied, pending)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("a covering denial must block pending-CR reuse too, not just fresh creates")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref (denial is terminal)", created, ref)
		}
		if !strings.Contains(err.Error(), "runners/operator-denial") {
			t.Errorf("error must name the covering denial, got %q", err)
		}
		// Both CRs must survive untouched: the denial stays terminal, and
		// the pre-denial pending CR is not deleted or repurposed.
		list, err := dyn2.Resource(toolGrantGVR).Namespace("runners").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 2 {
			t.Fatalf("both CRs must survive untouched: %+v", list.Items)
		}
	})

	t.Run("denied CRs outside the slot that do not cover the request do not block", func(t *testing.T) {
		// Only denials whose scope AND tool globs cover the caller block
		// re-escalation: a denial scoped to another ServiceAccount, or
		// with globs that miss the tool, must not wedge this tuple.
		nonMatching := []struct {
			name   string
			mutate func(o map[string]any)
		}{
			{"other serviceAccount", func(o map[string]any) {
				spec := specMap(o)
				delete(spec, "approvedBy")
				delete(spec, "approvedAt")
				spec["state"] = "denied"
				spec["scope"] = map[string]any{"serviceAccount": "someone-else"}
				spec["tools"] = []any{"config-validator__validate"}
			}},
			{"non-covering globs", func(o map[string]any) {
				spec := specMap(o)
				delete(spec, "approvedBy")
				delete(spec, "approvedAt")
				spec["state"] = "denied"
				spec["tools"] = []any{"other__*"}
			}},
		}
		for _, tc := range nonMatching {
			t.Run(tc.name, func(t *testing.T) {
				denied := testGrantObj(t, "runners", "unrelated-denial", tc.mutate)
				dyn2 := newFakeDyn(t, denied)
				ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
				if err != nil {
					t.Fatalf("non-covering denial must not block re-escalation: %v", err)
				}
				if !created || ref == "" {
					t.Fatalf("created=%v ref=%q, want a fresh pending CR", created, ref)
				}
			})
		}
	})

	t.Run("edited pending CR in the deterministic slot is not an approval target", func(t *testing.T) {
		// spec.tools on a pending CR is mutable: if the CR in the
		// deterministic slot was edited so its approval would never
		// authorize this call, it must not be handed back as the pending
		// approval target (the caller would wait on a misleading ref).
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		edited := testGrantObj(t, "runners", "edited", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "pending"
			spec["tools"] = []any{"some-other__tool"}
		})
		edited.SetName(existingName)
		dyn2 := newFakeDyn(t, edited)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err == nil {
			t.Fatal("an edited pending CR must not be returned as the approval target")
		}
		if created || ref != "" {
			t.Errorf("created=%v ref=%q, want no create and no ref", created, ref)
		}
		// The edited CR must survive untouched (delete it to re-request).
		got, err := dyn2.Resource(toolGrantGVR).Namespace("runners").Get(context.Background(), existingName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("edited pending CR must not be deleted: %v", err)
		}
		if !isPending(got) {
			t.Error("edited pending CR state changed; it must survive untouched")
		}
	})

	t.Run("pending CR in the deterministic slot whose globs still cover the tool is reused", func(t *testing.T) {
		// A pending CR edited to a wildcard that still covers the
		// requested tool remains a valid approval target: its approval
		// would authorize this call.
		existingName := pendingCRName(req.Tool, "runners", "arc-runner")
		widened := testGrantObj(t, "runners", "widened", func(o map[string]any) {
			spec := specMap(o)
			delete(spec, "approvedBy")
			delete(spec, "approvedAt")
			spec["state"] = "pending"
			spec["tools"] = []any{"config-validator__*"}
		})
		widened.SetName(existingName)
		dyn2 := newFakeDyn(t, widened)
		ref, created, err := fixedNow(dyn2).EnsurePending(context.Background(), req)
		if err != nil {
			t.Fatalf("a covering pending CR must be reusable: %v", err)
		}
		if created || ref != "runners/"+existingName {
			t.Fatalf("created=%v ref=%q, want reuse of the covering pending CR", created, ref)
		}
	})

	t.Run("missing namespace or tool fails closed", func(t *testing.T) {
		if _, _, err := esc.EnsurePending(context.Background(), PendingRequest{Tool: "x"}); err == nil {
			t.Error("missing namespace must error")
		}
		if _, _, err := esc.EnsurePending(context.Background(), PendingRequest{Namespace: "runners"}); err == nil {
			t.Error("missing tool must error")
		}
	})
}

func nameOfRef(t *testing.T, ref string) string {
	t.Helper()
	ns, name, ok := splitRef(ref)
	if !ok || ns != "runners" {
		t.Fatalf("ref %q is not a runners/... reference", ref)
	}
	return name
}

func splitRef(ref string) (string, string, bool) {
	for i := 0; i < len(ref); i++ {
		if ref[i] == '/' {
			return ref[:i], ref[i+1:], true
		}
	}
	return "", "", false
}

// stubMatcher is a configurable grantMatcher for Gate tests.
type stubMatcher struct {
	mu      sync.Mutex
	grants  []ToolGrant
	err     error
	callsIn int
}

func (m *stubMatcher) Matching(namespace, serviceAccount, tool string, now time.Time) ([]ToolGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callsIn++
	if m.err != nil {
		return nil, m.err
	}
	return m.grants, nil
}

// stubRecorder is a pendingRecorder for Gate tests.
type stubRecorder struct {
	mu      sync.Mutex
	ref     string
	created bool
	reqs    []PendingRequest
}

func (r *stubRecorder) EnsurePending(_ context.Context, req PendingRequest) (string, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
	if r.ref == "" {
		r.ref = "runners/toolgrant-abc123"
		r.created = len(r.reqs) == 1
	}
	return r.ref, r.created, nil
}

func TestGateAllowAndDeny(t *testing.T) {
	grant := ToolGrant{
		Namespace: "runners",
		Tools:     []string{"config-validator__validate"},
		ExpiresAt: testNow.Add(time.Hour),
	}

	t.Run("approved in-TTL grant allows without escalation", func(t *testing.T) {
		m := &stubMatcher{grants: []ToolGrant{grant}}
		rec := &stubRecorder{}
		g := NewGate(m, rec, 0, nil)
		g.now = func() time.Time { return testNow }
		d := g.Check(context.Background(), "runners", "arc-runner", "pod-1", "config-validator__validate")
		if !d.Allowed {
			t.Fatalf("decision = %+v, want allowed", d)
		}
		if len(rec.reqs) != 0 {
			t.Errorf("allowed call must not escalate: %+v", rec.reqs)
		}
	})

	t.Run("no grant denies and records the pending CR", func(t *testing.T) {
		m := &stubMatcher{}
		rec := &stubRecorder{}
		g := NewGate(m, rec, 0, nil)
		g.now = func() time.Time { return testNow }
		d := g.Check(context.Background(), "runners", "arc-runner", "pod-1", "config-validator__validate")
		if d.Allowed {
			t.Fatal("ungranted call must deny")
		}
		if d.GrantRef != "runners/toolgrant-abc123" {
			t.Errorf("denial must name the pending CR, got %+v", d)
		}
		if len(rec.reqs) != 1 || rec.reqs[0].Pod != "pod-1" {
			t.Errorf("escalation request = %+v, want provenance carried", rec.reqs)
		}
	})

	t.Run("cache error fails closed", func(t *testing.T) {
		m := &stubMatcher{err: context.DeadlineExceeded}
		rec := &stubRecorder{}
		g := NewGate(m, rec, 0, nil)
		g.now = func() time.Time { return testNow }
		d := g.Check(context.Background(), "runners", "arc-runner", "pod-1", "config-validator__validate")
		if d.Allowed {
			t.Fatal("cache error must deny (fail closed)")
		}
	})

	t.Run("escalation failure still denies", func(t *testing.T) {
		m := &stubMatcher{}
		g := NewGate(m, failingRecorder{}, 0, nil)
		g.now = func() time.Time { return testNow }
		d := g.Check(context.Background(), "runners", "arc-runner", "pod-1", "config-validator__validate")
		if d.Allowed || d.GrantRef != "" {
			t.Fatalf("decision = %+v, want bare denial", d)
		}
		// The wire reason must not leak internal client-go error details
		// (they go to the server log only).
		if strings.Contains(d.Reason, "DeadlineExceeded") || strings.Contains(d.Reason, "context deadline exceeded") {
			t.Errorf("denial reason leaks internal error details: %q", d.Reason)
		}
	})
}

type failingRecorder struct{}

func (failingRecorder) EnsurePending(context.Context, PendingRequest) (string, bool, error) {
	return "", false, context.DeadlineExceeded
}

func TestGateApprovalWait(t *testing.T) {
	t.Run("approval mid-wait lets the call proceed", func(t *testing.T) {
		m := &stubMatcher{}
		rec := &stubRecorder{}
		g := NewGate(m, rec, 5*time.Second, nil)
		g.pollInterval = 5 * time.Millisecond
		g.now = func() time.Time { return testNow }

		grant := ToolGrant{
			Namespace: "runners",
			Tools:     []string{"config-validator__validate"},
			ExpiresAt: testNow.Add(time.Hour),
		}
		// A fake controller flips the CR to approved 25ms into the wait.
		go func() {
			time.Sleep(25 * time.Millisecond)
			m.mu.Lock()
			m.grants = []ToolGrant{grant}
			m.mu.Unlock()
		}()

		d := g.Check(context.Background(), "runners", "arc-runner", "pod-1", "config-validator__validate")
		if !d.Allowed {
			t.Fatalf("mid-wait approval must let the call proceed, got %+v", d)
		}
		if len(rec.reqs) != 1 {
			t.Errorf("pending CR should have been recorded once: %+v", rec.reqs)
		}
	})

	t.Run("timeout returns a structured denial naming the CR", func(t *testing.T) {
		m := &stubMatcher{}
		rec := &stubRecorder{}
		g := NewGate(m, rec, 40*time.Millisecond, nil)
		g.pollInterval = 5 * time.Millisecond

		start := time.Now()
		d := g.Check(context.Background(), "runners", "arc-runner", "pod-1", "config-validator__validate")
		elapsed := time.Since(start)
		if d.Allowed {
			t.Fatal("unapproved wait must deny")
		}
		if d.GrantRef != "runners/toolgrant-abc123" {
			t.Errorf("denial must name the pending CR, got %+v", d)
		}
		if d.Reason == "" {
			t.Error("denial reason is empty")
		}
		if elapsed < 30*time.Millisecond {
			t.Errorf("wait returned after %v, expected ~40ms of waiting", elapsed)
		}
		if elapsed > 2*time.Second {
			t.Errorf("wait overran: %v", elapsed)
		}
	})

	t.Run("cancelled context ends the wait", func(t *testing.T) {
		m := &stubMatcher{}
		rec := &stubRecorder{}
		g := NewGate(m, rec, 10*time.Second, nil)
		g.pollInterval = 5 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		d := g.Check(ctx, "runners", "arc-runner", "pod-1", "config-validator__validate")
		if d.Allowed {
			t.Fatal("cancelled wait must deny")
		}
		if d.GrantRef != "runners/toolgrant-abc123" {
			t.Errorf("denial must name the pending CR, got %+v", d)
		}
	})
}

func TestPendingCRNameDeterministic(t *testing.T) {
	a := pendingCRName("hub__approve_merge", "runners", "arc-runner")
	b := pendingCRName("hub__approve_merge", "runners", "arc-runner")
	c := pendingCRName("hub__approve_merge", "runners", "other")
	d := pendingCRName("hub__other", "runners", "arc-runner")
	if a != b {
		t.Error("same tuple must yield the same name")
	}
	if a == c || a == d {
		t.Error("different serviceAccount or tool must yield a different name")
	}
}
