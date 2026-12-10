package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

const minRecommendedAuthorMaxTokens = 16384

// egressGrantsCRD is the cluster-scoped CustomResourceDefinition the
// decision-point ext_proc sidecar's grant-watch informer needs. It ships with
// the agentrunner-envoyegress proctor install; without it the informer fails
// closed and dynamic egress grants never resolve.
const egressGrantsCRD = "egressgrants.egress.agentrunner.dev"

type deploymentList struct {
	Items []v1alpha1.AgenticRunnerDeployment `json:"items"`
}

type k8sNameList struct {
	Items []struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	} `json:"items"`
}

type k8sChecker struct {
	ctx        context.Context
	runner     CmdRunner
	kubeCtx    string
	arsCache   map[string]map[string]bool
	arsErr     map[string]string
	objCache   map[string]bool
	toolchainC map[string]bool
}

func newK8sChecker(ctx context.Context, runner CmdRunner, kubeCtx string) *k8sChecker {
	return &k8sChecker{
		ctx:        ctx,
		runner:     runner,
		kubeCtx:    kubeCtx,
		arsCache:   make(map[string]map[string]bool),
		arsErr:     make(map[string]string),
		objCache:   make(map[string]bool),
		toolchainC: make(map[string]bool),
	}
}

func (k *k8sChecker) kubectl(args ...string) ([]byte, []byte, error) {
	if strings.TrimSpace(k.kubeCtx) != "" {
		args = append([]string{"--context", k.kubeCtx}, args...)
	}
	return k.runner.Run(k.ctx, "kubectl", args...)
}

func (k *k8sChecker) hasAutoscalingRunnerSet(ns, name string) (bool, string) {
	names, cached := k.arsCache[ns]
	if !cached {
		if errMsg, failed := k.arsErr[ns]; failed {
			return false, errMsg
		}
		out, stderr, err := k.kubectl("get", "autoscalingrunnersets", "-n", ns, "-o", "json")
		if err != nil {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = err.Error()
			}
			k.arsErr[ns] = msg
			return false, msg
		}
		var list k8sNameList
		if err := json.Unmarshal(out, &list); err != nil {
			k.arsErr[ns] = err.Error()
			return false, err.Error()
		}
		names = make(map[string]bool, len(list.Items))
		for _, item := range list.Items {
			names[item.Metadata.Name] = true
		}
		k.arsCache[ns] = names
	}
	return names[name], ""
}

func (k *k8sChecker) namespacedExists(kind, ns, name string) bool {
	key := kind + "|" + ns + "|" + name
	if exists, ok := k.objCache[key]; ok {
		return exists
	}
	_, _, err := k.kubectl("get", kind, name, "-n", ns, "-o", "name")
	exists := err == nil
	k.objCache[key] = exists
	return exists
}

func (k *k8sChecker) toolchainExists(name string) bool {
	if exists, ok := k.toolchainC[name]; ok {
		return exists
	}
	_, _, err := k.kubectl("get", "agenticrunnertoolchain", name, "-o", "name")
	exists := err == nil
	k.toolchainC[name] = exists
	return exists
}

func checkKubernetes(ctx context.Context, runner CmdRunner, opts Options, ownerRepo string, wfInfo workflowInfo, report *Report) {
	if opts.SkipK8s {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.skipped",
			Status:   StatusSkip,
			Message:  "Kubernetes/ARC checks skipped (--skip-k8s)",
		})
		return
	}

	kc := newK8sChecker(ctx, runner, opts.KubeContext)
	args := []string{"get", "agenticrunnerdeployments"}
	if strings.TrimSpace(opts.Namespace) != "" {
		args = append(args, "-n", opts.Namespace)
	} else {
		args = append(args, "-A")
	}
	args = append(args, "-o", "json")

	stdout, stderr, err := kc.kubectl(args...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.cluster_access",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("unable to query AgenticRunnerDeployments via kubectl: %s", msg),
			Hint:     "Check kubeconfig / context permissions, or re-run with --skip-k8s for GitHub-only checks.",
		})
		return
	}

	var list deploymentList
	if err := json.Unmarshal(stdout, &list); err != nil {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.cluster_access",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("failed to parse AgenticRunnerDeployment list JSON: %v", err),
		})
		return
	}

	var matching []v1alpha1.AgenticRunnerDeployment
	for _, dep := range list.Items {
		if githubConfigMatchesRepo(dep.Spec.Runner.GitHubConfigURL, ownerRepo) {
			if strings.TrimSpace(dep.Metadata.Namespace) == "" {
				dep.Metadata.Namespace = "default"
			}
			matching = append(matching, dep)
		}
	}

	sort.Slice(matching, func(i, j int) bool {
		if matching[i].Metadata.Namespace != matching[j].Metadata.Namespace {
			return matching[i].Metadata.Namespace < matching[j].Metadata.Namespace
		}
		return matching[i].Metadata.Name < matching[j].Metadata.Name
	})

	if len(matching) == 0 {
		status := StatusWarn
		if len(wfInfo.runners) > 0 {
			status = StatusFail
		}
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.deployments_found",
			Status:   status,
			Message:  fmt.Sprintf("no AgenticRunnerDeployment targets %s", ownerRepo),
			Hint:     "Deploy AgenticRunnerDeployment resources whose spec.runner.githubConfigUrl matches the repository or its owner.",
		})
		return
	}

	var depNames []string
	byScaleSet := make(map[string]v1alpha1.AgenticRunnerDeployment, len(matching))
	for _, dep := range matching {
		depNames = append(depNames, fmt.Sprintf("%s/%s", dep.Metadata.Namespace, dep.Metadata.Name))
		byScaleSet[dep.Spec.Runner.RunnerScaleSetName] = dep
	}
	report.Add(Check{
		Category: CategoryKubernetes,
		ID:       "k8s.deployments_found",
		Status:   StatusPass,
		Message:  fmt.Sprintf("found %d AgenticRunnerDeployment(s): %s", len(matching), strings.Join(depNames, ", ")),
	})

	for _, ref := range wfInfo.runners {
		dep, ok := byScaleSet[ref.Name]
		if !ok {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.runner." + ref.Name,
				Status:   StatusFail,
				Message:  fmt.Sprintf("workflow %s references runner %q (%s), but no matching AgenticRunnerDeployment exists", ref.From, ref.Name, ref.Role),
				Hint:     fmt.Sprintf("Create an AgenticRunnerDeployment with spec.runner.runnerScaleSetName=%q targeting %s.", ref.Name, ownerRepo),
			})
			continue
		}

		mode := effectiveMode(dep.Spec.Agent.Mode)
		modeMismatch := ""
		switch ref.Role {
		case "review":
			if mode == v1alpha1.AgentModeWriteBranch {
				modeMismatch = fmt.Sprintf("workflow %s expects a non-write review runner, but %s/%s has spec.agent.mode=%q",
					ref.From, dep.Metadata.Namespace, dep.Metadata.Name, mode)
			}
		case "author":
			if mode != v1alpha1.AgentModeWriteBranch {
				modeMismatch = fmt.Sprintf("workflow %s expects an author runner (mode=%q), but %s/%s has spec.agent.mode=%q",
					ref.From, v1alpha1.AgentModeWriteBranch, dep.Metadata.Namespace, dep.Metadata.Name, mode)
			}
		}

		if modeMismatch != "" {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.runner." + ref.Name,
				Status:   StatusFail,
				Message:  modeMismatch,
				Hint:     "Use read-only/suggest mode for review runners and write-branch mode for author runners.",
			})
			continue
		}

		arsFound, arsErr := kc.hasAutoscalingRunnerSet(dep.Metadata.Namespace, dep.Spec.Runner.RunnerScaleSetName)
		if arsErr != "" {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.runner." + ref.Name,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("deployment %s/%s matches mode=%s, but AutoscalingRunnerSet check failed: %s", dep.Metadata.Namespace, dep.Metadata.Name, mode, arsErr),
				Hint:     "Verify ARC AutoscalingRunnerSet is reconciled and ready in namespace " + dep.Metadata.Namespace,
			})
			continue
		}
		if !arsFound {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.runner." + ref.Name,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("deployment %s/%s matches mode=%s, but AutoscalingRunnerSet/%s was not found in %s", dep.Metadata.Namespace, dep.Metadata.Name, mode, dep.Spec.Runner.RunnerScaleSetName, dep.Metadata.Namespace),
				Hint:     "Check agentrunner-controller logs and Deployment conditions to confirm reconciliation succeeded.",
			})
			continue
		}

		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.runner." + ref.Name,
			Status:   StatusPass,
			Message:  fmt.Sprintf("runner %q mapped to %s/%s (mode=%s, AutoscalingRunnerSet present)", ref.Name, dep.Metadata.Namespace, dep.Metadata.Name, mode),
		})
	}

	checkSeparationOfPowers(matching, report)
	checkGitHubCredentialScope(matching, report)
	checkBuildCacheWritability(kc, matching, report)
	for _, dep := range matching {
		checkDeploymentRefs(kc, dep, report)
		checkEgressNetworkPolicy(kc, dep, report)
		checkDeploymentGuardrails(dep, report)
	}
	checkEgressPolicyConfig(kc, opts, report)
	checkEnvoyEgress(kc, matching, opts, report)
}

// checkEnvoyEgress verifies dynamic-mode prerequisites for deployments with
// spec.agent.egress.mode=dynamic (or the deprecated backend: envoy alias): the
// EgressGrant CRD must exist in-cluster (it ships with the proctor install;
// the decision-point informer fails closed without it), Kubernetes API egress
// CIDRs must be configured, and the egress proctor address must be a valid
// host:port. Static-mode deployments (the default) need no in-cluster egress
// infrastructure and are skipped.
func checkEnvoyEgress(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, opts Options, report *Report) {
	var envoyDeps []v1alpha1.AgenticRunnerDeployment
	for _, dep := range deps {
		if dep.Spec.Agent.EgressMode() == v1alpha1.EgressModeDynamic {
			envoyDeps = append(envoyDeps, dep)
		}
	}
	if len(envoyDeps) == 0 {
		return
	}
	names := make([]string, len(envoyDeps))
	for i, dep := range envoyDeps {
		names[i] = dep.Metadata.Namespace + "/" + dep.Metadata.Name
	}

	if _, _, err := kc.kubectl("get", "crd", egressGrantsCRD, "-o", "name"); err != nil {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_grant_crd",
			Status:   StatusFail,
			Message:  fmt.Sprintf("dynamic egress deployment(s) (%s) require the %s CRD, which was not found in-cluster", strings.Join(names, ", "), egressGrantsCRD),
			Hint:     "Install the agentrunner-envoyegress proctor (it ships the EgressGrant CRD); the decision-point grant-watch informer fails closed without it.",
		})
	} else {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_grant_crd",
			Status:   StatusPass,
			Message:  fmt.Sprintf("%s CRD present for dynamic egress deployment(s): %s", egressGrantsCRD, strings.Join(names, ", ")),
		})
	}

	if len(opts.KubernetesAPIEgressCIDRs) == 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.kubernetes_api_egress_cidrs",
			Status:   StatusWarn,
			Message:  "--kubernetes-api-egress-cidrs is empty; the grant-watch NetworkPolicy egress renders with the fail-closed unroutable placeholder and dynamic grants will not resolve",
			Hint:     "Set --kubernetes-api-egress-cidrs (or the controller's kubernetesAPIEgressCIDRs value) to the CIDR(s) of the Kubernetes API server(s) the decision-point watches.",
		})
	}

	addr := strings.TrimSpace(opts.EgressProctorAddress)
	if addr == "" {
		addr = render.DefaultEgressProctorAddress
	}
	if !isValidHostPort(addr) {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_proctor_address",
			Status:   StatusFail,
			Message:  fmt.Sprintf("invalid envoy egress proctor address %q: expected host:port", addr),
			Hint:     "Set --egress-proctor-address (or the controller's egressProctorAddress value) to a valid host:port of the agentrunner-envoyegress proctor service.",
		})
	} else {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_proctor_address",
			Status:   StatusPass,
			Message:  fmt.Sprintf("envoy egress proctor address %s is a valid host:port", addr),
		})
	}
}

// isValidHostPort reports whether addr parses as host:port with a non-empty
// host and a TCP port in [1, 65535].
func isValidHostPort(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	return n >= 1 && n <= 65535
}

func checkSeparationOfPowers(deps []v1alpha1.AgenticRunnerDeployment, report *Report) {
	var reviewDeps []v1alpha1.AgenticRunnerDeployment
	var authorDeps []v1alpha1.AgenticRunnerDeployment
	for _, dep := range deps {
		if effectiveMode(dep.Spec.Agent.Mode) == v1alpha1.AgentModeWriteBranch {
			authorDeps = append(authorDeps, dep)
		} else {
			reviewDeps = append(reviewDeps, dep)
		}
	}

	if len(reviewDeps) == 0 || len(authorDeps) == 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.separation_of_powers",
			Status:   StatusSkip,
			Message:  fmt.Sprintf("both review and write-branch deployments needed to compare App identities (review=%d, write-branch=%d)", len(reviewDeps), len(authorDeps)),
		})
		return
	}

	var unset []string
	var collisions []string
	for _, rDep := range reviewDeps {
		rID := deploymentAppIdentity(rDep)
		if rID == "" {
			unset = append(unset, rDep.Metadata.Name)
			continue
		}
		for _, aDep := range authorDeps {
			aID := deploymentAppIdentity(aDep)
			if aID == "" {
				unset = append(unset, aDep.Metadata.Name)
				continue
			}
			if rID == aID {
				collisions = append(collisions, fmt.Sprintf("%s and %s share %s", rDep.Metadata.Name, aDep.Metadata.Name, rID))
			}
		}
	}

	if len(collisions) > 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.separation_of_powers",
			Status:   StatusFail,
			Message:  fmt.Sprintf("review and write-branch deployments share the same GitHub App identity: %s", strings.Join(collisions, "; ")),
			Hint:     "Configure distinct GitHub Apps (githubAppId / githubAppSecretRef) for review vs author runners.",
		})
		return
	}
	if len(unset) > 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.separation_of_powers",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("could not verify GitHub App separation for deployment(s) with unset identity: %s", strings.Join(unset, ", ")),
			Hint:     "Set spec.agent.githubAppId or githubAppSecretRef on each deployment so identities can be compared.",
		})
		return
	}

	report.Add(Check{
		Category: CategoryKubernetes,
		ID:       "k8s.separation_of_powers",
		Status:   StatusPass,
		Message:  "review and write-branch deployments use distinct GitHub App identities",
	})
}

// checkGitHubCredentialScope warns when an org-level spec.runner.githubConfigUrl
// (host github.com with a single path segment, i.e. no repo) is paired with
// GitHub App credentials (spec.agent.githubAppId / githubAppSecretRef /
// githubAppConfigMapRef): render omits GITHUB_REPO_NAME, so github-auth mints
// an installation-wide token granting access to every repo in the App
// installation. Recommends a repo-level githubConfigUrl or a PAT instead.
func checkGitHubCredentialScope(deps []v1alpha1.AgenticRunnerDeployment, report *Report) {
	appDeps := 0
	warned := 0
	for _, dep := range deps {
		if deploymentAppIdentity(dep) == "" {
			continue
		}
		appDeps++
		if !isOrgLevelGitHubConfigURL(dep.Spec.Runner.GitHubConfigURL) {
			continue
		}
		warned++
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.github_token_scope." + dep.Metadata.Name,
			Status:   StatusWarn,
			Message: fmt.Sprintf("deployment %s/%s pairs an org-level githubConfigUrl (%s) with GitHub App credentials: the github-auth sidecar mints an installation-wide token granting access to every repository in the installation",
				dep.Metadata.Namespace, dep.Metadata.Name, dep.Spec.Runner.GitHubConfigURL),
			Hint: "Use a repo-level githubConfigUrl (https://github.com/<org>/<repo>) so the App token is scoped to a single repo, or use a PAT via spec.runner.githubConfigSecret instead of a GitHub App.",
		})
	}
	if appDeps > 0 && warned == 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.github_token_scope",
			Status:   StatusPass,
			Message:  "all deployments with GitHub App credentials use repo-level githubConfigUrl",
		})
	}
}

// isOrgLevelGitHubConfigURL reports whether configURL points at a GitHub org
// or user rather than a specific repo: host github.com with exactly one non-empty
// path segment (an optional trailing ".git" or "/" is tolerated).
func isOrgLevelGitHubConfigURL(configURL string) bool {
	u, err := url.Parse(strings.TrimSpace(configURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Hostname(), "github.com") {
		return false
	}
	path := strings.Trim(strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git"), "/")
	if path == "" {
		return false
	}
	return !strings.Contains(path, "/")
}

func deploymentAppIdentity(dep v1alpha1.AgenticRunnerDeployment) string {
	if id := strings.TrimSpace(dep.Spec.Agent.GitHubAppID); id != "" {
		return "appId:" + id
	}
	if dep.Spec.Agent.GitHubAppSecretRef != nil && strings.TrimSpace(dep.Spec.Agent.GitHubAppSecretRef.Name) != "" {
		return "secret:" + dep.Metadata.Namespace + "/" + dep.Spec.Agent.GitHubAppSecretRef.Name
	}
	if dep.Spec.Agent.GitHubAppConfigMapRef != nil && strings.TrimSpace(dep.Spec.Agent.GitHubAppConfigMapRef.ConfigMapName) != "" {
		return "configmap:" + dep.Metadata.Namespace + "/" + dep.Spec.Agent.GitHubAppConfigMapRef.ConfigMapName
	}
	return ""
}

func checkDeploymentRefs(kc *k8sChecker, dep v1alpha1.AgenticRunnerDeployment, report *Report) {
	ns := dep.Metadata.Namespace
	var missing []string

	if name := strings.TrimSpace(dep.Spec.ToolchainRef.Name); name != "" {
		if !kc.toolchainExists(name) {
			missing = append(missing, "AgenticRunnerToolchain/"+name)
		}
	}

	secretRefs := []struct {
		label string
		name  string
	}{
		{"gateway.authSecretRef", secretName(dep.Spec.Agent.Gateway.AuthSecretRef)},
		{"githubAppSecretRef", secretName(dep.Spec.Agent.GitHubAppSecretRef)},
		{"runner.githubConfigSecret", strings.TrimSpace(dep.Spec.Runner.GitHubConfigSecret)},
		{"runAuthSecretRef", secretName(dep.Spec.Agent.RunAuthSecretRef)},
	}
	if dep.Spec.Agent.SessionSink != nil {
		secretRefs = append(secretRefs, struct {
			label string
			name  string
		}{"sessionSink.authSecretRef", secretName(dep.Spec.Agent.SessionSink.AuthSecretRef)})
	}
	for _, s := range secretRefs {
		if s.name == "" {
			continue
		}
		if !kc.namespacedExists("secret", ns, s.name) {
			missing = append(missing, fmt.Sprintf("Secret/%s (%s)", s.name, s.label))
		}
	}

	if dep.Spec.Agent.GitHubAppConfigMapRef != nil {
		if cm := strings.TrimSpace(dep.Spec.Agent.GitHubAppConfigMapRef.ConfigMapName); cm != "" {
			if !kc.namespacedExists("configmap", ns, cm) {
				missing = append(missing, "ConfigMap/"+cm+" (githubAppConfigMapRef)")
			}
		}
	}
	if dep.Spec.Agent.SystemPromptRef != nil {
		if cm := strings.TrimSpace(dep.Spec.Agent.SystemPromptRef.ConfigMapName); cm != "" {
			if !kc.namespacedExists("configmap", ns, cm) {
				missing = append(missing, "ConfigMap/"+cm+" (systemPromptRef)")
			}
		}
	}

	for _, ref := range dep.Spec.Agent.MCPServerRefs {
		name := strings.TrimSpace(ref.Name)
		if name == "" {
			continue
		}
		if !kc.namespacedExists("agenticrunnermcpserver", ns, name) {
			missing = append(missing, "AgenticRunnerMCPServer/"+name)
		}
	}

	for _, srv := range dep.Spec.Agent.MCPServers {
		name := secretName(srv.AuthSecretRef)
		if name == "" {
			continue
		}
		if !kc.namespacedExists("secret", ns, name) {
			missing = append(missing, fmt.Sprintf("Secret/%s (mcpServers[%s].authSecretRef)", name, srv.Name))
		}
	}

	if len(missing) > 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.refs." + dep.Metadata.Name,
			Status:   StatusFail,
			Message:  fmt.Sprintf("%s/%s is missing referenced object(s): %s", ns, dep.Metadata.Name, strings.Join(missing, ", ")),
			Hint:     fmt.Sprintf("Create the missing Kubernetes resources in namespace %s (or cluster-scoped toolchain).", ns),
		})
		return
	}

	report.Add(Check{
		Category: CategoryKubernetes,
		ID:       "k8s.refs." + dep.Metadata.Name,
		Status:   StatusPass,
		Message:  fmt.Sprintf("%s/%s toolchain, secrets, configmaps, and MCP refs all exist", ns, dep.Metadata.Name),
	})
}

// checkEgressNetworkPolicy verifies the per-deployment egress NetworkPolicy
// rendered by pkg/render (<deployment>-egress, built by buildNetworkPolicy)
// exists in the deployment's namespace. A missing policy would leave the
// runner pods unrestricted by it, so this is a hard failure rather than a
// warning. The lookup is fail-closed (namespacedExists): any kubectl error
// (RBAC denial, API timeout) also fails the check, so the message reports
// the policy as not found or not queryable rather than asserting absence.
func checkEgressNetworkPolicy(kc *k8sChecker, dep v1alpha1.AgenticRunnerDeployment, report *Report) {
	ns := dep.Metadata.Namespace
	name := dep.Metadata.Name + "-egress"
	if kc.namespacedExists("networkpolicy", ns, name) {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.netpol." + dep.Metadata.Name,
			Status:   StatusPass,
			Message:  fmt.Sprintf("egress NetworkPolicy %s/%s exists in namespace %s", ns, name, ns),
		})
		return
	}
	report.Add(Check{
		Category: CategoryKubernetes,
		ID:       "k8s.netpol." + dep.Metadata.Name,
		Status:   StatusFail,
		Message:  fmt.Sprintf("egress NetworkPolicy %s could not be found in namespace %s (or could not be queried); the deployment's runner pods may run with no egress restrictions from this policy", name, ns),
		Hint:     fmt.Sprintf("Apply the %s NetworkPolicy rendered by pkg/render (agentrunner-render output) for %s/%s, or let the agentrunner-controller reconcile it.", name, dep.Metadata.Namespace, dep.Metadata.Name),
	})
}

// checkEgressPolicyConfig warns about configurations where egress policy is
// silently ineffective: --egress-strict-private-block explicitly disabled
// (the RFC1918 :443 block is default-on per EGR-05b in docs/SECURITY.md, so
// a WARN here signals an operator opt-out) and CNIs known not to enforce
// NetworkPolicy (kindnet on default kind; unconfigured AWS VPC CNI has the
// same gap but is not detectable generically, so enforcement is never
// confirmed by doctor alone).
func checkEgressPolicyConfig(kc *k8sChecker, opts Options, report *Report) {
	if !opts.EgressStrictPrivateBlock {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_strict_private_block",
			Status:   StatusWarn,
			Message:  "--egress-strict-private-block is explicitly disabled (opt-out): RFC1918 private-network egress on :443 remains allowed (default-on block per EGR-05b in docs/SECURITY.md)",
			Hint:     "Re-enable --egress-strict-private-block (or the controller's egressStrictPrivateBlock value); to keep specific private networks reachable (private-VPC gateways, .internal hostnames on NO_PROXY), carve them out with --egress-private-allow-cidrs (egressPrivateAllowCIDRs) instead of disabling the whole block.",
		})
	}
	if kc.kindnetDetected() {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.netpol.enforcement",
			Status:   StatusWarn,
			Message:  "kindnet (default kind CNI) detected in kube-system: kindnet does not enforce NetworkPolicy by default, so egress policies may be accepted but ignored; doctor cannot confirm NetworkPolicy enforcement on CNIs it does not know either (e.g. an unconfigured AWS VPC CNI)",
			Hint:     "Enable NetworkPolicy enforcement in your CNI (NetworkPolicy support in kindnet/kind, or policy enforcement in the AWS VPC CNI) before relying on runner egress policies.",
		})
	}
}

// kindnetDetected reports whether the kindnet CNI DaemonSets are present in
// kube-system. This is a presence heuristic only (no CNI probing): kindnet
// ships as either the in-tree kindnetd DaemonSet or the kindnet-cni chart's
// kindnet-agent DaemonSet, neither of which enforces NetworkPolicy by
// default.
func (k *k8sChecker) kindnetDetected() bool {
	return k.namespacedExists("daemonset", "kube-system", "kindnetd") ||
		k.namespacedExists("daemonset", "kube-system", "kindnet-agent")
}

func secretName(ref *v1alpha1.SecretRef) string {
	if ref == nil {
		return ""
	}
	return strings.TrimSpace(ref.Name)
}

func checkDeploymentGuardrails(dep v1alpha1.AgenticRunnerDeployment, report *Report) {
	if effectiveMode(dep.Spec.Agent.Mode) != v1alpha1.AgentModeWriteBranch {
		return
	}

	var issues []string
	if dep.Spec.Agent.Limits.MaxTokens > 0 && dep.Spec.Agent.Limits.MaxTokens < minRecommendedAuthorMaxTokens {
		issues = append(issues, fmt.Sprintf("limits.maxTokens=%d (< %d risks reasoning-model truncation before tool calls)",
			dep.Spec.Agent.Limits.MaxTokens, minRecommendedAuthorMaxTokens))
	}
	if dep.Spec.Agent.ProtectedBranches != nil && len(*dep.Spec.Agent.ProtectedBranches) == 0 {
		issues = append(issues, "spec.agent.protectedBranches is explicitly empty")
	}

	if len(issues) > 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.guardrails." + dep.Metadata.Name,
			Status:   StatusWarn,
			Message:  fmt.Sprintf("%s/%s guardrail warning: %s", dep.Metadata.Namespace, dep.Metadata.Name, strings.Join(issues, "; ")),
			Hint:     "Ensure maxTokens >= 16384 for reasoning models and keep default protectedBranches active.",
		})
		return
	}

	report.Add(Check{
		Category: CategoryKubernetes,
		ID:       "k8s.guardrails." + dep.Metadata.Name,
		Status:   StatusPass,
		Message:  fmt.Sprintf("%s/%s write-branch guardrails look healthy", dep.Metadata.Namespace, dep.Metadata.Name),
	})
}

// checkBuildCacheWritability warns when a read-only (non-write-branch)
// deployment references an AgenticRunnerBuildCache that would be mounted
// writable: the referenced cache's spec.readOnly applies unless overridden by
// spec.buildCacheRef.readOnly, and cache backends such as hostPath or a
// ReadWriteMany PVC imply shared writes across pods. A read-only agent session
// that can write the cache could stage data into it — or poison cached
// packages consumed by other pods (including write-branch authors).
func checkBuildCacheWritability(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, report *Report) {
	for _, dep := range deps {
		if effectiveMode(dep.Spec.Agent.Mode) == v1alpha1.AgentModeWriteBranch {
			continue
		}
		ref := dep.Spec.BuildCacheRef
		if ref == nil {
			continue
		}
		name := strings.TrimSpace(ref.Name)
		if name == "" {
			continue
		}
		ns := dep.Metadata.Namespace
		out, _, err := kc.kubectl("get", "agenticrunnerbuildcache", name, "-n", ns, "-o", "json")
		if err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.build_cache." + dep.Metadata.Name,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("read-only deployment %s/%s references AgenticRunnerBuildCache %q, but it could not be inspected to verify its mount is read-only", ns, dep.Metadata.Name, name),
				Hint:     fmt.Sprintf("Ensure the AgenticRunnerBuildCache %s/%s exists and mount it read-only (spec.readOnly=true or spec.buildCacheRef.readOnly=true) so a compromised review session cannot write shared cache storage.", ns, name),
			})
			continue
		}
		var cache v1alpha1.AgenticRunnerBuildCache
		if err := json.Unmarshal(out, &cache); err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.build_cache." + dep.Metadata.Name,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("read-only deployment %s/%s references AgenticRunnerBuildCache %q, but its spec could not be parsed: %v", ns, dep.Metadata.Name, name, err),
				Hint:     "Mount the cache read-only (spec.readOnly=true or spec.buildCacheRef.readOnly=true) so a compromised review session cannot write shared cache storage.",
			})
			continue
		}
		readOnly := cache.Spec.ReadOnly
		if ref.ReadOnly != nil {
			readOnly = *ref.ReadOnly
		}
		if readOnly {
			continue
		}
		backend := "persistentVolumeClaim"
		switch {
		case cache.Spec.HostPath != nil:
			backend = "hostPath"
		case cache.Spec.PersistentVolumeClaim != nil:
			backend = "persistentVolumeClaim"
		}
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.build_cache." + dep.Metadata.Name,
			Status:   StatusWarn,
			Message: fmt.Sprintf("read-only deployment %s/%s mounts the AgenticRunnerBuildCache %q writable (backend=%s, readOnly unset): a compromised review session could stage data into, or poison cached packages consumed by, other pods sharing this cache",
				ns, dep.Metadata.Name, name, backend),
			Hint: "Set spec.buildCacheRef.readOnly=true (or spec.readOnly=true on the AgenticRunnerBuildCache), or give the deployment a deployment-private build cache.",
		})
	}
}

func effectiveMode(mode string) string {
	trimmed := strings.TrimSpace(mode)
	if trimmed == "" {
		return v1alpha1.AgentModeReadOnly
	}
	return trimmed
}

func githubConfigMatchesRepo(configURL, ownerRepo string) bool {
	u, err := url.Parse(strings.TrimSpace(configURL))
	if err != nil {
		return false
	}
	path := strings.Trim(u.Path, "/")
	path = strings.TrimSuffix(path, ".git")
	if path == "" {
		return false
	}
	parts := strings.SplitN(ownerRepo, "/", 2)
	owner := parts[0]
	return strings.EqualFold(path, ownerRepo) || strings.EqualFold(path, owner)
}
