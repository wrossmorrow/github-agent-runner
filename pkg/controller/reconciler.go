// Package controller reconciles AgenticRunnerDeployment and AgenticRunnerToolchain
// resources into ARC v2 AutoscalingRunnerSet, ConfigMap, RBAC, and NetworkPolicy objects.
package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

var (
	// DeploymentGVK is the GroupVersionKind for AgenticRunnerDeployment.
	DeploymentGVK = schema.GroupVersionKind{
		Group:   v1alpha1.Group,
		Version: v1alpha1.Version,
		Kind:    "AgenticRunnerDeployment",
	}
	// ToolchainGVK is the GroupVersionKind for AgenticRunnerToolchain.
	ToolchainGVK = schema.GroupVersionKind{
		Group:   v1alpha1.Group,
		Version: v1alpha1.Version,
		Kind:    "AgenticRunnerToolchain",
	}
	// MCPServerGVK is the GroupVersionKind for AgenticRunnerMCPServer.
	MCPServerGVK = schema.GroupVersionKind{
		Group:   v1alpha1.Group,
		Version: v1alpha1.Version,
		Kind:    "AgenticRunnerMCPServer",
	}
	// BuildCacheGVK is the GroupVersionKind for AgenticRunnerBuildCache.
	BuildCacheGVK = schema.GroupVersionKind{
		Group:   v1alpha1.Group,
		Version: v1alpha1.Version,
		Kind:    "AgenticRunnerBuildCache",
	}
	// GitHubAppGVK is the GroupVersionKind for AgenticRunnerGitHubApp.
	GitHubAppGVK = schema.GroupVersionKind{
		Group:   v1alpha1.Group,
		Version: v1alpha1.Version,
		Kind:    "AgenticRunnerGitHubApp",
	}
	appsDeploymentListGVK = schema.GroupVersionKind{
		Group:   "apps",
		Version: "v1",
		Kind:    "DeploymentList",
	}
)

// DeploymentReconciler reconciles AgenticRunnerDeployment resources.
type DeploymentReconciler struct {
	Client client.Client
	// RBACClient is an optional second client authenticated as the chart-installed
	// RBAC delegator (built with rest.Config.Impersonate from --rbac-impersonate-as,
	// issue #428). It is used exclusively for the namespace-scoped Role/RoleBinding
	// objects of the ARC bundle: the controller's own ServiceAccount must never hold
	// secrets read verbs (issue #417), so Kubernetes' privilege-escalation check
	// would otherwise reject applying the arc-manager Role (which upstream ARC v2
	// requires secrets [create delete get list patch update] on). Nil keeps the
	// single-client behavior: every object goes through Client.
	RBACClient           client.Client
	RenderOptions        render.Options
	AutoDetectARCVersion bool
}

// Reconcile resolves the referenced AgenticRunnerToolchain, renders the ARC v2
// and sidecar manifests, applies them via Server-Side Apply with ownerReferences,
// and updates the AgenticRunnerDeployment status.
func (r *DeploymentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	depObj := &unstructured.Unstructured{}
	depObj.SetGroupVersionKind(DeploymentGVK)
	if err := r.Client.Get(ctx, req.NamespacedName, depObj); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	var dep v1alpha1.AgenticRunnerDeployment
	if err := decodeUnstructured(depObj, &dep); err != nil {
		return ctrl.Result{}, fmt.Errorf("decode deployment: %w", err)
	}
	if err := dep.Validate(); err != nil {
		logger.Info("invalid AgenticRunnerDeployment spec", "error", err)
		_ = r.updateStatus(ctx, depObj, "", "", "", "False", "InvalidSpec", err.Error())
		return ctrl.Result{}, nil
	}

	tcObj := &unstructured.Unstructured{}
	tcObj.SetGroupVersionKind(ToolchainGVK)
	if err := r.Client.Get(ctx, types.NamespacedName{Name: dep.Spec.ToolchainRef.Name}, tcObj); err != nil {
		if apierrors.IsNotFound(err) {
			msg := fmt.Sprintf("AgenticRunnerToolchain %q not found", dep.Spec.ToolchainRef.Name)
			logger.Info(msg)
			_ = r.updateStatus(ctx, depObj, "", "", "", "False", "ToolchainNotFound", msg)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	var tc v1alpha1.AgenticRunnerToolchain
	if err := decodeUnstructured(tcObj, &tc); err != nil {
		return ctrl.Result{}, fmt.Errorf("decode toolchain: %w", err)
	}

	mcpNamespace := dep.Metadata.Namespace
	if mcpNamespace == "" {
		mcpNamespace = req.Namespace
	}
	var mcps []*v1alpha1.AgenticRunnerMCPServer
	for _, mcpRef := range dep.Spec.Agent.MCPServerRefs {
		mcpObj := &unstructured.Unstructured{}
		mcpObj.SetGroupVersionKind(MCPServerGVK)
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: mcpNamespace, Name: mcpRef.Name}, mcpObj); err != nil {
			if apierrors.IsNotFound(err) {
				msg := fmt.Sprintf("AgenticRunnerMCPServer %q not found in namespace %q", mcpRef.Name, mcpNamespace)
				logger.Info(msg)
				_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "MCPServerNotFound", msg)
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		var srv v1alpha1.AgenticRunnerMCPServer
		if err := decodeUnstructured(mcpObj, &srv); err != nil {
			return ctrl.Result{}, fmt.Errorf("decode mcp server %q: %w", mcpRef.Name, err)
		}
		if err := srv.Validate(); err != nil {
			logger.Info("invalid AgenticRunnerMCPServer spec", "mcpServer", mcpRef.Name, "error", err)
			_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "InvalidMCPServer", err.Error())
			return ctrl.Result{}, nil
		}
		mcps = append(mcps, &srv)
	}

	opts := r.RenderOptions
	opts.MCPServers = mcps
	if dep.Spec.BuildCacheRef != nil {
		cacheNS := dep.Metadata.Namespace
		if cacheNS == "" {
			cacheNS = req.Namespace
		}
		if cacheNS == "" {
			cacheNS = "default"
		}
		cacheObj := &unstructured.Unstructured{}
		cacheObj.SetGroupVersionKind(BuildCacheGVK)
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: cacheNS, Name: dep.Spec.BuildCacheRef.Name}, cacheObj); err != nil {
			if apierrors.IsNotFound(err) {
				msg := fmt.Sprintf("AgenticRunnerBuildCache %q not found in namespace %q", dep.Spec.BuildCacheRef.Name, cacheNS)
				logger.Info(msg)
				_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "BuildCacheNotFound", msg)
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		var cache v1alpha1.AgenticRunnerBuildCache
		if err := decodeUnstructured(cacheObj, &cache); err != nil {
			return ctrl.Result{}, fmt.Errorf("decode build cache %q: %w", dep.Spec.BuildCacheRef.Name, err)
		}
		if err := cache.Validate(); err != nil {
			logger.Info("invalid AgenticRunnerBuildCache spec", "buildCache", dep.Spec.BuildCacheRef.Name, "error", err)
			_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "InvalidBuildCache", err.Error())
			return ctrl.Result{}, nil
		}
		if cache.IsManagedPVC() {
			if err := r.ensureBuildCachePVC(ctx, cacheObj, &cache, cacheNS); err != nil {
				_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "BuildCachePVCFailed", err.Error())
				return ctrl.Result{}, fmt.Errorf("ensuring build cache PVC %q: %w", cache.ResolvedClaimName(), err)
			}
		}
		opts.BuildCache = &cache
	}
	if dep.Spec.Agent.GitHubAppRef != nil {
		appNS := dep.Metadata.Namespace
		if appNS == "" {
			appNS = req.Namespace
		}
		if appNS == "" {
			appNS = "default"
		}
		appObj := &unstructured.Unstructured{}
		appObj.SetGroupVersionKind(GitHubAppGVK)
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: appNS, Name: dep.Spec.Agent.GitHubAppRef.Name}, appObj); err != nil {
			if apierrors.IsNotFound(err) {
				msg := fmt.Sprintf("AgenticRunnerGitHubApp %q not found in namespace %q", dep.Spec.Agent.GitHubAppRef.Name, appNS)
				logger.Info(msg)
				_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "GitHubAppNotFound", msg)
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		var app v1alpha1.AgenticRunnerGitHubApp
		if err := decodeUnstructured(appObj, &app); err != nil {
			return ctrl.Result{}, fmt.Errorf("decode github app %q: %w", dep.Spec.Agent.GitHubAppRef.Name, err)
		}
		if err := app.Validate(); err != nil {
			logger.Info("invalid AgenticRunnerGitHubApp spec", "gitHubApp", dep.Spec.Agent.GitHubAppRef.Name, "error", err)
			_ = r.updateStatus(ctx, depObj, tc.Spec.Image, "", dep.Spec.Runner.RunnerScaleSetName, "False", "InvalidGitHubApp", err.Error())
			return ctrl.Result{}, nil
		}
		opts.GitHubApp = &app
	}
	if opts.ARCVersion == "" && r.AutoDetectARCVersion {
		opts.ARCVersion = r.detectARCVersion(ctx, opts.ARCControllerNamespace)
	}

	bundle, err := render.Render(&dep, &tc, opts)
	if err != nil {
		_ = r.updateStatus(ctx, depObj, tc.Spec.Image, opts.ARCVersion, dep.Spec.Runner.RunnerScaleSetName, "False", "RenderFailed", err.Error())
		return ctrl.Result{}, nil
	}

	ownerRef := metav1.OwnerReference{
		APIVersion:         DeploymentGVK.GroupVersion().String(),
		Kind:               DeploymentGVK.Kind,
		Name:               depObj.GetName(),
		UID:                depObj.GetUID(),
		Controller:         boolPtr(true),
		BlockOwnerDeletion: boolPtr(true),
	}

	resolvedARC := opts.ARCVersion
	if resolvedARC == "" {
		resolvedARC = render.DefaultARCVersion
	}

	conflictMsg, err := r.checkOwnershipConflicts(ctx, bundle, ownerRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	if conflictMsg != "" {
		logger.Info("scale set ownership conflict", "conflict", conflictMsg)
		_ = r.updateStatus(ctx, depObj, tc.Spec.Image, resolvedARC, dep.Spec.Runner.RunnerScaleSetName, "False", "ScaleSetNameConflict", conflictMsg)
		return ctrl.Result{}, nil
	}

	for _, obj := range bundle.Objects() {
		u := &unstructured.Unstructured{Object: deepCopyMap(obj)}
		u.SetOwnerReferences([]metav1.OwnerReference{ownerRef})
		if err := r.applyObject(ctx, u); err != nil {
			_ = r.updateStatus(ctx, depObj, tc.Spec.Image, resolvedARC, dep.Spec.Runner.RunnerScaleSetName, "False", "ApplyFailed", err.Error())
			return ctrl.Result{}, fmt.Errorf("applying %s/%s: %w", u.GetKind(), u.GetName(), err)
		}
	}

	if err := r.updateStatus(ctx, depObj, tc.Spec.Image, resolvedARC, dep.Spec.Runner.RunnerScaleSetName, "True", "Reconciled", "Rendered and applied ARC v2 bundle"); err != nil {
		return ctrl.Result{}, err
	}

	logger.Info("reconciled AgenticRunnerDeployment", "toolchain", tc.Metadata.Name, "scaleSet", dep.Spec.Runner.RunnerScaleSetName, "arcVersion", resolvedARC)
	return ctrl.Result{}, nil
}

// SetupWithManager registers watches on AgenticRunnerDeployment (primary),
// AgenticRunnerToolchain (fan-out to referencing deployments), and
// AgenticRunnerGitHubApp (fan-out so intent changes / ref swaps
// re-reconcile every referencing deployment, issue #417).
func (r *DeploymentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	depWatch := &unstructured.Unstructured{}
	depWatch.SetGroupVersionKind(DeploymentGVK)

	tcWatch := &unstructured.Unstructured{}
	tcWatch.SetGroupVersionKind(ToolchainGVK)

	mcpWatch := &unstructured.Unstructured{}
	mcpWatch.SetGroupVersionKind(MCPServerGVK)

	cacheWatch := &unstructured.Unstructured{}
	cacheWatch.SetGroupVersionKind(BuildCacheGVK)

	appWatch := &unstructured.Unstructured{}
	appWatch.SetGroupVersionKind(GitHubAppGVK)

	return ctrl.NewControllerManagedBy(mgr).
		Named("agenticrunnerdeployment").
		For(depWatch).
		Watches(tcWatch, handler.EnqueueRequestsFromMapFunc(r.deploymentsForToolchain)).
		Watches(mcpWatch, handler.EnqueueRequestsFromMapFunc(r.deploymentsForMCPServer)).
		Watches(cacheWatch, handler.EnqueueRequestsFromMapFunc(r.deploymentsForBuildCache)).
		Watches(appWatch, handler.EnqueueRequestsFromMapFunc(r.deploymentsForGitHubApp)).
		Complete(r)
}

func (r *DeploymentReconciler) ensureBuildCachePVC(
	ctx context.Context,
	cacheObj *unstructured.Unstructured,
	cache *v1alpha1.AgenticRunnerBuildCache,
	ns string,
) error {
	pvcObj := render.BuildCachePVC(cache, ns)
	if pvcObj == nil {
		return nil
	}
	desired := &unstructured.Unstructured{Object: deepCopyMap(pvcObj)}
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(desired.GroupVersionKind())
	err := r.Client.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if err == nil {
		// PVCs have immutable storageClassName/accessModes after bind; leave existing PVCs untouched.
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return err
	}
	desired.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion:         BuildCacheGVK.GroupVersion().String(),
		Kind:               BuildCacheGVK.Kind,
		Name:               cacheObj.GetName(),
		UID:                cacheObj.GetUID(),
		Controller:         boolPtr(true),
		BlockOwnerDeletion: boolPtr(true),
	}})
	return r.Client.Create(ctx, desired)
}

func (r *DeploymentReconciler) deploymentsForBuildCache(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   DeploymentGVK.Group,
		Version: DeploymentGVK.Version,
		Kind:    "AgenticRunnerDeploymentList",
	})
	if err := r.Client.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
		log.FromContext(ctx).Error(err, "listing AgenticRunnerDeployments for build cache", "buildCache", obj.GetName())
		return nil
	}

	var reqs []reconcile.Request
	for _, item := range list.Items {
		ref, found, _ := unstructured.NestedString(item.Object, "spec", "buildCacheRef", "name")
		if found && ref == obj.GetName() {
			reqs = append(reqs, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Namespace: item.GetNamespace(),
					Name:      item.GetName(),
				},
			})
		}
	}
	return reqs
}

// deploymentsForGitHubApp fans an AgenticRunnerGitHubApp change out to every
// namespace-scoped AgenticRunnerDeployment referencing it via
// spec.agent.githubAppRef.name (issue #417), so an intent change or ref swap
// re-renders each referencing deployment.
func (r *DeploymentReconciler) deploymentsForGitHubApp(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   DeploymentGVK.Group,
		Version: DeploymentGVK.Version,
		Kind:    "AgenticRunnerDeploymentList",
	})
	if err := r.Client.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
		log.FromContext(ctx).Error(err, "listing AgenticRunnerDeployments for github app", "gitHubApp", obj.GetName())
		return nil
	}

	var reqs []reconcile.Request
	for _, item := range list.Items {
		ref, found, _ := unstructured.NestedString(item.Object, "spec", "agent", "githubAppRef", "name")
		if found && ref == obj.GetName() {
			reqs = append(reqs, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Namespace: item.GetNamespace(),
					Name:      item.GetName(),
				},
			})
		}
	}
	return reqs
}

func (r *DeploymentReconciler) deploymentsForToolchain(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   DeploymentGVK.Group,
		Version: DeploymentGVK.Version,
		Kind:    "AgenticRunnerDeploymentList",
	})
	if err := r.Client.List(ctx, list); err != nil {
		log.FromContext(ctx).Error(err, "listing AgenticRunnerDeployments for toolchain", "toolchain", obj.GetName())
		return nil
	}

	var reqs []reconcile.Request
	for _, item := range list.Items {
		ref, found, _ := unstructured.NestedString(item.Object, "spec", "toolchainRef", "name")
		if found && ref == obj.GetName() {
			reqs = append(reqs, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Namespace: item.GetNamespace(),
					Name:      item.GetName(),
				},
			})
		}
	}
	return reqs
}

func (r *DeploymentReconciler) deploymentsForMCPServer(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   DeploymentGVK.Group,
		Version: DeploymentGVK.Version,
		Kind:    "AgenticRunnerDeploymentList",
	})
	if err := r.Client.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
		log.FromContext(ctx).Error(err, "listing AgenticRunnerDeployments for MCP server", "mcpServer", obj.GetName())
		return nil
	}

	var reqs []reconcile.Request
	for _, item := range list.Items {
		refs, found, _ := unstructured.NestedSlice(item.Object, "spec", "agent", "mcpServerRefs")
		if !found {
			continue
		}
		for _, entry := range refs {
			m, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			if name, _ := m["name"].(string); name == obj.GetName() {
				reqs = append(reqs, reconcile.Request{
					NamespacedName: types.NamespacedName{
						Namespace: item.GetNamespace(),
						Name:      item.GetName(),
					},
				})
				break
			}
		}
	}
	return reqs
}

func (r *DeploymentReconciler) detectARCVersion(ctx context.Context, controllerNS string) string {
	if controllerNS == "" {
		controllerNS = render.DefaultARCControllerNamespace
	}
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(appsDeploymentListGVK)
	if err := r.Client.List(ctx, list, client.InNamespace(controllerNS)); err != nil {
		return render.DefaultARCVersion
	}
	for _, d := range list.Items {
		labels := d.GetLabels()
		if labels["app.kubernetes.io/part-of"] == "gha-rs-controller" || d.GetName() == render.DefaultARCControllerSA {
			if v := labels["app.kubernetes.io/version"]; v != "" {
				return v
			}
		}
	}
	return render.DefaultARCVersion
}

func (r *DeploymentReconciler) updateStatus(
	ctx context.Context,
	depObj *unstructured.Unstructured,
	resolvedImage, arcVersion, scaleSetName, statusVal, reason, message string,
) error {
	updated := depObj.DeepCopy()
	statusMap := map[string]any{
		"observedGeneration": depObj.GetGeneration(),
		"conditions": []any{
			map[string]any{
				"type":               "Ready",
				"status":             statusVal,
				"reason":             reason,
				"message":            message,
				"lastTransitionTime": time.Now().UTC().Format(time.RFC3339),
			},
		},
	}
	if resolvedImage != "" {
		statusMap["resolvedImage"] = resolvedImage
	}
	if arcVersion != "" {
		statusMap["arcVersion"] = arcVersion
	}
	if scaleSetName != "" {
		statusMap["scaleSetName"] = scaleSetName
	}
	updated.Object["status"] = statusMap
	return r.Client.Status().Update(ctx, updated)
}

func (r *DeploymentReconciler) checkOwnershipConflicts(ctx context.Context, bundle *render.Bundle, ownerRef metav1.OwnerReference) (string, error) {
	objs := append([]render.K8sObject{bundle.AutoscalingRunnerSet}, bundle.Objects()...)
	for _, obj := range objs {
		if obj == nil {
			continue
		}
		desired := &unstructured.Unstructured{Object: deepCopyMap(obj)}
		existing := &unstructured.Unstructured{}
		existing.SetGroupVersionKind(desired.GroupVersionKind())
		err := r.Client.Get(ctx, client.ObjectKeyFromObject(desired), existing)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if msg, conflict := ownerConflict(existing, ownerRef); conflict {
			return msg, nil
		}
	}
	return "", nil
}

func ownerConflict(existing *unstructured.Unstructured, desired metav1.OwnerReference) (string, bool) {
	for _, ref := range existing.GetOwnerReferences() {
		isController := ref.Controller != nil && *ref.Controller
		sameType := ref.APIVersion == desired.APIVersion && ref.Kind == desired.Kind
		if !isController && !sameType {
			continue
		}
		if ref.UID != desired.UID || (desired.UID == "" && ref.Name != desired.Name) {
			return fmt.Sprintf("%s/%s is already owned by %s/%s", existing.GetKind(), existing.GetName(), ref.Kind, ref.Name), true
		}
	}
	return "", false
}

// arcManagerRoleSuffix is the name suffix of the arc-manager Role/RoleBinding
// the RBAC delegator is authorized to apply (see buildARCRBAC in pkg/render:
// the Role is named `<scaleSetName>-arc-manager` and the RoleBinding shares
// the name).
const arcManagerRoleSuffix = "-arc-manager"

// applyClientFor routes the arc-manager Role/RoleBinding through the
// impersonated RBAC delegator client when one is configured (issue #428);
// everything else — and everything when --rbac-impersonate-as is unset —
// stays on the main client. Both Create and Update need the delegator: the
// escalation check fires on both. Routing is by name, not just kind: the
// dynamic-egress bundle also carries the decision-point Role/RoleBinding
// (`<dep>-agentrunner-envoyegress-decision-point`), which grants egressgrants
// get/list/watch — a rule the delegator ClusterRole does NOT hold (it holds
// exactly the arc-manager rule set), so routing it through the delegator would
// trip Kubernetes' privilege-escalation check. The controller's own
// ClusterRole does hold egressgrants get/list/watch, so the decision-point
// objects must stay on the main client.
func (r *DeploymentReconciler) applyClientFor(obj *unstructured.Unstructured) client.Client {
	if r.RBACClient != nil {
		if kind := obj.GetKind(); kind == "Role" || kind == "RoleBinding" {
			if name := obj.GetName(); strings.HasSuffix(name, arcManagerRoleSuffix) {
				return r.RBACClient
			}
		}
	}
	return r.Client
}

func (r *DeploymentReconciler) applyObject(ctx context.Context, desired *unstructured.Unstructured) error {
	c := r.applyClientFor(desired)
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(desired.GroupVersionKind())
	err := c.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if apierrors.IsNotFound(err) {
		return c.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	if refs := desired.GetOwnerReferences(); len(refs) > 0 {
		if msg, conflict := ownerConflict(existing, refs[0]); conflict {
			return fmt.Errorf("%s", msg)
		}
	}
	desired.SetResourceVersion(existing.GetResourceVersion())
	if fins := existing.GetFinalizers(); len(fins) > 0 {
		desired.SetFinalizers(fins)
	}
	return c.Update(ctx, desired)
}

func decodeUnstructured(u *unstructured.Unstructured, dst any) error {
	raw, err := json.Marshal(u.Object)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func deepCopyMap(in map[string]any) map[string]any {
	raw, _ := json.Marshal(in)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func boolPtr(b bool) *bool { return &b }
