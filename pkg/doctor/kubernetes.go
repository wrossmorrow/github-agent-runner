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
const egressGrantsCRD = "egressgrants.agentrunner.wrossmorrow.org"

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
	checkGitHubAppRefs(kc, matching, report)
	checkEgressPolicyConfig(kc, opts, report)
	checkEgressGate(kc, matching, opts, report)
	checkEgressGateExternalEndpoints(kc, matching, opts, report)
	checkEgressGateCredentialedEndpoints(kc, matching, opts, report)
	checkProjectedTokenSharedServiceAccount(kc, matching, report)
	checkEgressGateNetpol(kc, opts, report)
	checkEgressGateDNSLockdown(kc, matching, opts, report)
	checkGHBroker(kc, matching, opts, report)
	checkEnvoyEgress(kc, matching, opts, report)
}

// checkEnvoyEgress verifies dynamic-mode prerequisites for deployments with
// spec.agent.egress.mode=dynamic (or the deprecated backend: envoy alias): the
// EgressGrant CRD must exist in-cluster (it ships with the proctor install;
// the decision-point informer fails closed without it), Kubernetes API egress
// CIDRs must be configured, the egress proctor address must be a valid
// host:port, and the proctor CA ConfigMap (ca.crt) must exist in each runner
// namespace (v0.2.0 authenticated decision-point -> proctor dial; the
// decision-point fails at startup without the pair). Static-mode deployments
// (the default) need no in-cluster egress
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

	// v0.2.0 authenticated decision-point -> proctor dial: the proctor CA
	// ConfigMap (ca.crt) must exist in every runner namespace, or the
	// decision-point (which requires --proctor-ca/--proctor-token, no
	// plaintext fallback) fails at startup by design.
	caCM := strings.TrimSpace(opts.EgressProctorCAConfigMap)
	if caCM == "" {
		caCM = render.DefaultEgressProctorCAConfigMap
	}
	var missing, present []string
	checkedNS := map[string]struct{}{}
	for _, dep := range envoyDeps {
		ns := dep.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		if _, done := checkedNS[ns]; done {
			continue
		}
		checkedNS[ns] = struct{}{}
		if proctorCAConfigMapHasCA(kc, ns, caCM) {
			present = append(present, ns)
		} else {
			missing = append(missing, ns)
		}
	}
	if len(missing) > 0 {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_proctor_ca",
			Status:   StatusFail,
			Message:  fmt.Sprintf("proctor CA ConfigMap %q (key ca.crt) is missing or keyless in runner namespace(s) %s: dynamic-mode decision-points (agentrunner-envoyegress >= v0.2.0) fail at startup without --proctor-ca/--proctor-token", caCM, strings.Join(missing, ", ")),
			Hint:     fmt.Sprintf("Add the runner namespace(s) to TLS_DISTRIBUTION_NAMESPACES in the proctor's deploy/install-proctor.sh (or distribute %s via a trust-manager Bundle); a missing CA makes the decision-point fail closed at startup by design.", caCM),
		})
	} else {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_proctor_ca",
			Status:   StatusPass,
			Message:  fmt.Sprintf("proctor CA ConfigMap %q (key ca.crt) present in runner namespace(s): %s", caCM, strings.Join(present, ", ")),
		})
	}
}

// proctorCAConfigMapHasCA reports whether ConfigMap name exists in namespace
// ns and carries the ca.crt key (the proctor TLS CA bundle the
// decision-point pins for its v0.2.0 authenticated proctor dial).
func proctorCAConfigMapHasCA(kc *k8sChecker, ns, name string) bool {
	out, _, err := kc.kubectl("get", "configmap", name, "-n", ns, "-o", "json")
	if err != nil {
		return false
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(out, &cm); err != nil {
		return false
	}
	_, ok := cm.Data["ca.crt"]
	return ok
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
// githubAppConfigMapRef / githubAppRef): render omits GITHUB_REPO_NAME, so github-auth mints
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
	if dep.Spec.Agent.GitHubAppRef != nil && strings.TrimSpace(dep.Spec.Agent.GitHubAppRef.Name) != "" {
		return "appRef:" + dep.Metadata.Namespace + "/" + dep.Spec.Agent.GitHubAppRef.Name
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

// egressGatePeerNamespaceLabel is the namespace label the egress-gate
// ingress NetworkPolicy (addons/egress-gate/deploy/networkpolicy.yaml)
// requires on every runner namespace before gate tunnels from that
// namespace are admitted.
const egressGatePeerNamespaceLabel = "agentrunner.io/egress-gate-peers"

// checkEgressGate verifies the egress-gate rollout (EGR-01 1B-Gate). When the
// controller is configured with a gate address (--egress-gate-address):
//   - the gate Service (and its endpoints) must exist in the target
//     namespace, or every runner pod's egress tunnel is blackholed (FAIL);
//   - every runner namespace must carry the agentrunner.io/egress-gate-peers
//     label the gate's ingress NetworkPolicy matches on (FAIL);
//   - the rendered runner NetworkPolicy must no longer open 0.0.0.0/0 —
//     a stale render leaves the unproxied escape hatch open (FAIL).
//
// When gating is off but a gate Service is deployed, doctor warns about the
// drift in the other direction (the gate sits unused while pods still egress
// directly). Both directions are silent-blackhole risks, so neither direction
// is left unreported.
func checkEgressGate(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, opts Options, report *Report) {
	gateNS := egressGateSelectorNamespace(opts.EgressGateAddress, opts.EgressGateNamespace)
	gateSvc := egressGateServiceName(opts.EgressGateAddress)

	if strings.TrimSpace(opts.EgressGateAddress) == "" {
		if kc.namespacedExists("service", gateNS, gateSvc) {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.egress_gate.drift",
				Status:   StatusWarn,
				Message:  fmt.Sprintf("egress-gate Service %s/%s is deployed but the gate is not configured (--egress-gate-address is unset): runner egress still goes direct to 0.0.0.0/0 and the gate is unused", gateNS, gateSvc),
				Hint:     "Set --egress-gate-address (plus the gate CA/audience flags) to route runner egress through the gate, or remove the addons/egress-gate install.",
			})
		}
		return
	}

	// 1. Gate Service + endpoints.
	if !kc.namespacedExists("service", gateNS, gateSvc) {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate.service",
			Status:   StatusFail,
			Message:  fmt.Sprintf("egress-gate Service %s/%s was not found (or could not be queried) while --egress-gate-address=%s is set: every runner pod egress tunnel would be blackholed", gateNS, gateSvc, strings.TrimSpace(opts.EgressGateAddress)),
			Hint:     "Deploy addons/egress-gate per its README (Service named egress-gate in the gate namespace), or point --egress-gate-address at the deployed Service.",
		})
	} else if ready, msg := egressGateReadyEndpoints(kc, gateNS, gateSvc); msg != "" {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate.endpoints",
			Status:   StatusFail,
			Message:  msg,
			Hint:     "Confirm the egress-gate Deployment is scheduled and its pods are Ready (kubectl get pods -n " + gateNS + ").",
		})
	} else if ready {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate",
			Status:   StatusPass,
			Message:  fmt.Sprintf("egress-gate Service %s/%s exists with ready endpoints; runner namespaces are gated", gateNS, gateSvc),
		})
	}

	// 2. Runner namespaces must be labeled as gate peers.
	checkedNS := map[string]bool{}
	for _, dep := range deps {
		ns := dep.Metadata.Namespace
		if checkedNS[ns] {
			continue
		}
		checkedNS[ns] = true
		labels, err := kc.namespaceLabels(ns)
		if err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.egress_gate.namespace." + ns,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("could not read namespace %s labels to verify the %s gate-peer label: %v", ns, egressGatePeerNamespaceLabel, err),
				Hint:     "Manually verify: kubectl label namespace " + ns + " " + egressGatePeerNamespaceLabel + "=true",
			})
			continue
		}
		if labels[egressGatePeerNamespaceLabel] != "true" {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.egress_gate.namespace." + ns,
				Status:   StatusFail,
				Message:  fmt.Sprintf("runner namespace %s is missing the %s=\"true\" label required by the egress-gate ingress NetworkPolicy: gate tunnels from this namespace would be denied", ns, egressGatePeerNamespaceLabel),
				Hint:     "kubectl label namespace " + ns + " " + egressGatePeerNamespaceLabel + "=true",
			})
		}
	}

	// 3. The rendered runner NetworkPolicy must no longer open 0.0.0.0/0.
	for _, dep := range deps {
		name := dep.Metadata.Name + "-egress"
		out, _, err := kc.kubectl("get", "networkpolicy", name, "-n", dep.Metadata.Namespace, "-o", "json")
		if err != nil {
			// Missing/unreadable policies are already FAILed by
			// checkEgressNetworkPolicy; don't double-report.
			continue
		}
		if strings.Contains(string(out), "0.0.0.0/0") {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.egress_gate.netpol." + dep.Metadata.Name,
				Status:   StatusFail,
				Message:  fmt.Sprintf("egress NetworkPolicy %s/%s still contains a 0.0.0.0/0 egress rule while the egress-gate is configured: the unproxied internet escape hatch is open (stale render)", dep.Metadata.Namespace, name),
				Hint:     "Re-render with the --egress-gate-* flags (pkg/render replaces the 0.0.0.0/0 rule with the scoped gate rule) and re-apply the NetworkPolicy.",
			})
		}
	}
}

// egressGateExternalNon443CheckID is the check ID of the external non-443
// endpoint warning (issue #300, extended for implicit :80 by issue #310):
// external endpoints on explicit non-443 ports — or on the implicit :80 of
// an http:// URL — are blackholed once the gate flags flip, because
// pkg/render removes 0.0.0.0/0 from the runner NetworkPolicy and the gate
// tunnel only allows the gate's --allowed-ports (default 443, see
// addons/egress-gate/cmd/egress-gate/main.go).
const egressGateExternalNon443CheckID = "k8s.egress_gate.external_non443_endpoint"

// egressGateDefaultAllowedPort is the only upstream port the reference
// egress-gate deployment allows by default (--allowed-ports=443).
const egressGateDefaultAllowedPort = "443"

// isInClusterServiceFQDN reports whether host is shaped like a Kubernetes
// Service FQDN (<svc>.<ns>.svc or <svc>.<ns>.svc.<cluster-dns-domain>): a
// "svc" label with at least one label before it, either terminating the host
// or followed by the cluster DNS domain (cluster.local by default). In-cluster
// Services keep their own namespaceSelector NetworkPolicy rules under gating
// (EGR-06), so they are safe on any port; external domains that merely
// contain a "svc" label (e.g. svc.com, foo.svc.example.com) do not match.
func isInClusterServiceFQDN(host string) bool {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	for i := 1; i < len(labels); i++ {
		if labels[i] == "svc" {
			return i == len(labels)-1 || labels[i+1] == "cluster"
		}
	}
	return false
}

// egressGateNetpolName is the name of the gate's own NetworkPolicy as
// shipped by addons/egress-gate/deploy/networkpolicy.yaml.
const egressGateNetpolName = "egress-gate"

// egressGateAPIPlaceholderNet is the TEST-NET-1 (RFC 5737) block that
// addons/egress-gate/deploy/networkpolicy.yaml ships as the kube-apiserver
// egress placeholder (cidr 192.0.2.1/32) until the operator replaces it with
// the cluster's real control-plane endpoints. Any egress ipBlock overlapping
// this block is the unfilled placeholder: TokenReview dials to it are
// blackholed and every gated CONNECT tunnel fails authentication.
var egressGateAPIPlaceholderNet = mustParseCIDRNet("192.0.2.0/24")

func mustParseCIDRNet(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

type gateNetpolPort struct {
	Port     any    `json:"port"` // number or "All"
	Protocol string `json:"protocol"`
}

type gateNetpolIPBlock struct {
	CIDR   string   `json:"cidr"`
	Except []string `json:"except"`
}

type gateNetpolEgressRule struct {
	Ports []gateNetpolPort `json:"ports"`
	To    []struct {
		IPBlock *gateNetpolIPBlock `json:"ipBlock"`
	} `json:"to"`
}

// gateNetpol is the minimal view of the gate's own NetworkPolicy that
// checkEgressGateNetpol inspects (placeholder kube-apiserver CIDR + a rule
// that could reach the API server at all).
type gateNetpol struct {
	Spec struct {
		PolicyTypes []string               `json:"policyTypes"`
		Egress      []gateNetpolEgressRule `json:"egress"`
	} `json:"spec"`
}

// checkEgressGateNetpol inspects the gate's OWN NetworkPolicy
// (addons/egress-gate/deploy/networkpolicy.yaml) as applied in the gate
// namespace while --egress-gate-address is set. The addon ships a
// placeholder kube-apiserver egress rule (192.0.2.1/32, TEST-NET-1) with a
// TODO(operator) to fill in the real control-plane endpoints: unfilled, the
// gate's TokenReview client is blackholed and every gated CONNECT tunnel
// fails authentication — a cluster-wide egress outage rather than a doctor
// FAIL. So doctor reports:
//   - FAIL (k8s.egress_gate.netpol.api_cidr) when any egress ipBlock matches
//     the TEST-NET-1 placeholder range;
//   - FAIL (k8s.egress_gate.netpol.api_rule) when no egress rule could permit
//     TCP 443/6443 to the kube-apiserver endpoints (best-effort, see
//     gateNetpolReachesKubeAPI);
//   - WARN (k8s.egress_gate.netpol) when the policy is missing entirely or
//     declares no "Egress" policyType (the gate itself would be unconfined).
//
// Anything else (unqueryable cluster/namespace, unparseable policy) skips
// silently, mirroring checkEgressGate's tolerance of unqueryable clusters.
func checkEgressGateNetpol(kc *k8sChecker, opts Options, report *Report) {
	if strings.TrimSpace(opts.EgressGateAddress) == "" {
		return
	}
	gateNS := egressGateSelectorNamespace(opts.EgressGateAddress, opts.EgressGateNamespace)
	out, stderr, err := kc.kubectl("get", "networkpolicy", egressGateNetpolName, "-n", gateNS, "-o", "json")
	if err != nil {
		if strings.Contains(string(stderr), "NotFound") {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       "k8s.egress_gate.netpol",
				Status:   StatusWarn,
				Message:  fmt.Sprintf("egress-gate NetworkPolicy %s/%s is not deployed while --egress-gate-address=%s is set: the gate itself is unconfined (nothing polices its egress)", gateNS, egressGateNetpolName, strings.TrimSpace(opts.EgressGateAddress)),
				Hint:     "Apply addons/egress-gate/deploy/networkpolicy.yaml (after filling in its TODO(operator) placeholders), or confine the gate pods by another means.",
			})
		}
		// Other kubectl failures (unreachable cluster, RBAC): skip, like the
		// rest of checkEgressGate tolerates unqueryable clusters.
		return
	}
	var np gateNetpol
	if err := json.Unmarshal(out, &np); err != nil {
		return
	}
	placeholder, hasPlaceholder := gateNetpolPlaceholderCIDR(np)
	egressScoped := gateNetpolEgressScoped(np)
	reachesAPI := egressScoped && gateNetpolReachesKubeAPI(np)
	if hasPlaceholder {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate.netpol.api_cidr",
			Status:   StatusFail,
			Message:  fmt.Sprintf("egress-gate NetworkPolicy %s/%s still carries the documentation placeholder kube-apiserver egress rule (cidr %s, TEST-NET-1 range): the gate's TokenReview client is blackholed, so every gated CONNECT tunnel fails authentication and runner egress goes dark cluster-wide", gateNS, egressGateNetpolName, placeholder),
			Hint:     "Replace the placeholder with the cluster's kube-apiserver endpoint(s) per the TODO(operator) in addons/egress-gate/deploy/networkpolicy.yaml: kubectl get endpoints kubernetes -o wide (e.g. 10.0.0.4/32), then re-apply the NetworkPolicy.",
		})
	}
	if !egressScoped {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate.netpol",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("egress-gate NetworkPolicy %s/%s has no \"Egress\" policyType: the gate's egress is entirely unpoliced (nothing confines its outbound traffic)", gateNS, egressGateNetpolName),
			Hint:     "Restore \"Egress\" in spec.policyTypes of addons/egress-gate/deploy/networkpolicy.yaml (the addon ships policyTypes [Ingress, Egress]) and re-apply the NetworkPolicy.",
		})
		return
	}
	if !reachesAPI && !hasPlaceholder {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate.netpol.api_rule",
			Status:   StatusFail,
			Message:  fmt.Sprintf("egress-gate NetworkPolicy %s/%s has no egress rule permitting TCP 443/6443 to the kube-apiserver endpoints: the gate's TokenReview client cannot authenticate CONNECT tunnels, so every gated runner tunnel fails", gateNS, egressGateNetpolName),
			Hint:     "Add the cluster's kube-apiserver endpoint(s) to the gate's egress policy per the TODO(operator) in addons/egress-gate/deploy/networkpolicy.yaml: kubectl get endpoints kubernetes -o wide, then re-apply the NetworkPolicy. Note: this check only inspects ipBlock destinations; if your policy instead permits the API server via a selector-based egress rule (e.g. a namespaceSelector on port 6443), verify that rule manually.",
		})
	}
	if !hasPlaceholder && reachesAPI {
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.egress_gate.netpol",
			Status:   StatusPass,
			Message:  fmt.Sprintf("egress-gate NetworkPolicy %s/%s confines the gate and permits egress to the kube-apiserver endpoints (no placeholder CIDR)", gateNS, egressGateNetpolName),
		})
	}
}

// gateNetpolEgressScoped reports whether the policy declares "Egress" in its
// policyTypes. Without it the policy does not police egress at all: every
// egress rule is inert and outbound traffic from the gate pods is unconfined.
func gateNetpolEgressScoped(np gateNetpol) bool {
	for _, pt := range np.Spec.PolicyTypes {
		if strings.EqualFold(strings.TrimSpace(pt), "Egress") {
			return true
		}
	}
	return false
}

// gateNetpolPlaceholderCIDR returns the first egress ipBlock CIDR that falls
// in the TEST-NET-1 documentation placeholder range (192.0.2.0/24).
func gateNetpolPlaceholderCIDR(np gateNetpol) (string, bool) {
	for _, rule := range np.Spec.Egress {
		for _, to := range rule.To {
			if to.IPBlock == nil {
				continue
			}
			if gateCIDRIsPlaceholder(to.IPBlock.CIDR) {
				return to.IPBlock.CIDR, true
			}
		}
	}
	return "", false
}

// gateNetpolReachesKubeAPI is a best-effort check for any egress rule that
// could reach kube-apiserver: a rule covering TCP 443/6443 (or all ports)
// with an ipBlock target that sits outside the rule's own private-CIDR
// except list and outside the TEST-NET-1 placeholder block. ipBlocks with an
// except list are the "public internet minus private ranges" rule (kube-dns
// excluded) — kube-apiserver endpoints live in the private space those lists
// exclude, so they never reach the API. Selector-based destinations
// (namespaceSelector/podSelector without an ipBlock) are not counted here;
// the api_rule FAIL Hint states this ipBlock-only limitation. The caller
// must only call this when gateNetpolEgressScoped reports true.
func gateNetpolReachesKubeAPI(np gateNetpol) bool {
	for _, rule := range np.Spec.Egress {
		if !gatePortsCoverKubeAPI(rule.Ports) {
			continue
		}
		for _, to := range rule.To {
			if to.IPBlock == nil {
				continue
			}
			if len(to.IPBlock.Except) > 0 {
				continue
			}
			if _, _, err := net.ParseCIDR(strings.TrimSpace(to.IPBlock.CIDR)); err != nil {
				continue
			}
			if gateCIDRIsPlaceholder(to.IPBlock.CIDR) {
				continue
			}
			return true
		}
	}
	return false
}

// classifyExternalNon443Endpoint inspects an endpoint URL for the
// k8s.egress_gate.external_non443_endpoint check and returns the effective
// port with ok=true when the URL carries an external host on a port the
// gate's default --allowed-ports (443) does not cover: an explicit non-443
// port, or the implicit :80 of an http:// URL with no explicit port
// (issue #310 — implicit-80 endpoints are blackholed under gating exactly
// like explicit non-443 ones). The implicit bool reports the implicit-:80
// spelling so the WARN message can call it out. URLs that fail to parse,
// carry no host, ride the implicit :443 (https:// with no explicit port),
// or point at an in-cluster Service FQDN are skipped. DNS resolution is
// deliberately best-effort only: hostnames doctor cannot resolve are
// treated as external (never as in-cluster), which is one reason the
// finding is a WARN, never a FAIL.
func classifyExternalNon443Endpoint(raw string) (port string, implicit bool, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, false
	}
	host := u.Hostname()
	if host == "" {
		return "", false, false
	}
	port = u.Port()
	if port == "" {
		// An http:// URL with no explicit port rides the implicit :80; an
		// implicit https port is :443, which the gate allows by default.
		if u.Scheme != "http" {
			return "", false, false
		}
		port = "80"
		implicit = true
	}
	if port == egressGateDefaultAllowedPort {
		return "", false, false
	}
	if isInClusterServiceFQDN(host) {
		return "", false, false
	}
	return port, implicit, true
}

// checkEgressGateExternalEndpoints warns when a configured deployment
// endpoint is external (not an in-cluster Service FQDN) and rides a port the
// gate's default --allowed-ports does not cover — an explicit non-443 port,
// or the implicit :80 of an http:// URL (issue #310) — while
// --egress-gate-address is set (issue #300): pkg/render removes 0.0.0.0/0
// from the runner pod NetworkPolicy and every upstream tunnel rides the
// gate, which by default only allows port 443 — so the endpoint is
// blackholed the moment the gate flags flip (the silent breakage mode called
// out in docs/ONBOARDING.md §6b; the ungated equivalent already hard-fails
// at render time per issue #310). In-cluster endpoints are safe on any port
// (they keep their namespaceSelector rules per EGR-06). The check is WARN,
// never FAIL: the in-cluster/external classification is a Service-FQDN shape
// heuristic, DNS resolution from doctor's host is best-effort/noisy, and an
// operator can legitimately widen the gate's --allowed-ports.
func checkEgressGateExternalEndpoints(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, opts Options, report *Report) {
	if strings.TrimSpace(opts.EgressGateAddress) == "" {
		return
	}
	for _, dep := range deps {
		type endpoint struct{ label, raw string }
		endpoints := []endpoint{{label: "spec.agent.gateway.endpoint", raw: dep.Spec.Agent.Gateway.Endpoint}}
		if dep.Spec.Agent.SessionSink != nil {
			endpoints = append(endpoints, endpoint{label: "spec.agent.sessionSink.endpoint", raw: dep.Spec.Agent.SessionSink.Endpoint})
		}
		for i, mcp := range dep.Spec.Agent.MCPServers {
			if strings.TrimSpace(mcp.URL) == "" {
				continue
			}
			endpoints = append(endpoints, endpoint{label: fmt.Sprintf("spec.agent.mcpServers[%d].url", i), raw: mcp.URL})
		}
		if kc != nil && dep.Spec.BuildCacheRef != nil && strings.TrimSpace(dep.Spec.BuildCacheRef.Name) != "" {
			name := strings.TrimSpace(dep.Spec.BuildCacheRef.Name)
			if out, _, err := kc.kubectl("get", "agenticrunnerbuildcache", name, "-n", dep.Metadata.Namespace, "-o", "json"); err == nil {
				var cache v1alpha1.AgenticRunnerBuildCache
				if json.Unmarshal(out, &cache) == nil && cache.Spec.Remote != nil && cache.Spec.Remote.HTTP != nil && strings.TrimSpace(cache.Spec.Remote.HTTP.Endpoint) != "" {
					endpoints = append(endpoints, endpoint{
						label: fmt.Sprintf("buildCacheRef[%s].remote.http (%s).endpoint", name, remoteHTTPProtocolLabel(cache.Spec.Remote.HTTP)),
						raw:   cache.Spec.Remote.HTTP.Endpoint,
					})
				}
			}
		}
		for _, ep := range endpoints {
			port, implicit, ok := classifyExternalNon443Endpoint(ep.raw)
			if !ok {
				continue
			}
			portDesc := fmt.Sprintf("explicit port %s", port)
			if implicit {
				portDesc = "the implicit :80 of an http:// URL with no explicit port (issue #310)"
			}
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       egressGateExternalNon443CheckID,
				Status:   StatusWarn,
				Message: fmt.Sprintf("deployment %s/%s endpoint %s=%q is external (not an in-cluster Service FQDN) on %s: with --egress-gate-address set, the runner NetworkPolicy no longer opens 0.0.0.0/0 and the gate tunnel allows only its --allowed-ports (default %s), so this endpoint would be unreachable under gating",
					dep.Metadata.Namespace, dep.Metadata.Name, ep.label, render.RedactEndpoint(ep.raw), portDesc, egressGateDefaultAllowedPort),
				Hint: fmt.Sprintf("Move the endpoint in-cluster (in-cluster Services keep their own NetworkPolicy rules), move it to https://, add port %s to the egress-gate's --allowed-ports, or keep the deployment in static, ungated mode until then.", port),
			})
		}
	}
}

// egressGateCredentialedExternalCheckID is the check ID of the EGR-14a
// external credentialed endpoint failure (issue #329): an endpoint carrying
// an authSecretRef whose address has no egress path once the egress-gate is
// configured. The render hard-fails such deployments (the guard in
// pkg/render rejects them), so this check is a FAIL, not a WARN: nothing the
// deployment renders can reach the endpoint, and the fix is a spec change.
const egressGateCredentialedExternalCheckID = "k8s.egress_gate.credentialed_external_endpoint"

// checkEgressGateCredentialedEndpoints flags credentialed endpoints (EGR-14a
// authSecretRef on spec.agent.gateway, spec.agent.sessionSink, inline
// spec.agent.mcpServers, or a referenced AgenticRunnerMCPServer) whose address
// has no egress path while --egress-gate-address is set (issue #329). Under
// gating pkg/render replaces the 0.0.0.0/0 NetworkPolicy rule with the
// gate-only rule, and the credential proxy dials its upstreams directly from
// envoy — so only loopback addresses and cluster service DNS names (EGR-06
// namespaceSelector rules) can reach a credentialed endpoint. The gate cannot
// be the path instead: it carries only raw CONNECT tunnels (405 for any other
// method), a CONNECT tunnel cannot carry the per-request Authorization header
// the credential_injector adds, and Envoy has no absolute-form/forward-proxy
// upstream shape to tunnel the :10001 hop through the gate. The render
// hard-fails these deployments; this check gives doctor operators the same
// documented signal. The reachability predicate is shared with the render
// guard (render.CredentialProxyGatedReachable) so the two can never drift.
// Endpoints with unparseable/empty URLs are skipped: the controller render
// already fails loudly on those, and duplicating that validation here would
// only add noise. AgenticRunnerMCPServerRefs are resolved best-effort via
// kubectl; an unqueryable/missing ref is skipped (checkDeploymentRefs already
// reports missing refs). A ref whose name matches an inline mcpServers entry
// is skipped for parity with render's last-write-wins resolution: render
// resolves refs first and then upserts inline servers over same-named refs,
// so the inline spec (with its own authSecretRef, checked here directly)
// wins and the shadowed ref's URL never rides the render — flagging it would
// be a false positive.
func checkEgressGateCredentialedEndpoints(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, opts Options, report *Report) {
	if strings.TrimSpace(opts.EgressGateAddress) == "" {
		return
	}
	for _, dep := range deps {
		ns := dep.Metadata.Namespace
		type credEndpoint struct{ label, endpoint string }
		var endpoints []credEndpoint
		if dep.Spec.Agent.Gateway.AuthSecretRef != nil || dep.Spec.Agent.Gateway.ProjectedToken != nil {
			endpoints = append(endpoints, credEndpoint{"spec.agent.gateway.endpoint", dep.Spec.Agent.Gateway.Endpoint})
		}
		if ss := dep.Spec.Agent.SessionSink; ss != nil && (ss.AuthSecretRef != nil || ss.ProjectedToken != nil) {
			endpoints = append(endpoints, credEndpoint{"spec.agent.sessionSink.endpoint", ss.Endpoint})
		}
		inlineNames := make(map[string]struct{}, len(dep.Spec.Agent.MCPServers))
		for i, mcp := range dep.Spec.Agent.MCPServers {
			if name := strings.TrimSpace(mcp.Name); name != "" {
				inlineNames[name] = struct{}{}
			}
			if mcp.AuthSecretRef != nil || mcp.ProjectedToken != nil {
				endpoints = append(endpoints, credEndpoint{fmt.Sprintf("spec.agent.mcpServers[%d].url", i), mcp.URL})
			}
		}
		for _, ref := range dep.Spec.Agent.MCPServerRefs {
			name := strings.TrimSpace(ref.Name)
			if name == "" {
				continue
			}
			if _, shadowed := inlineNames[name]; shadowed {
				// Same-named inline MCP server wins in render's
				// last-write-wins upsert; the inline entry above was
				// already checked with its own authSecretRef.
				continue
			}
			out, _, err := kc.kubectl("get", "agenticrunnermcpserver", name, "-n", ns, "-o", "json")
			if err != nil {
				continue
			}
			var mcp v1alpha1.AgenticRunnerMCPServer
			if json.Unmarshal(out, &mcp) != nil {
				continue
			}
			if mcp.Spec.AuthSecretRef == nil && mcp.Spec.ProjectedToken == nil {
				continue
			}
			endpoints = append(endpoints, credEndpoint{fmt.Sprintf("mcpServerRefs[%s].url", name), mcp.Spec.URL})
		}
		if ref := dep.Spec.BuildCacheRef; ref != nil && strings.TrimSpace(ref.Name) != "" {
			name := strings.TrimSpace(ref.Name)
			if out, _, err := kc.kubectl("get", "agenticrunnerbuildcache", name, "-n", ns, "-o", "json"); err == nil {
				var cache v1alpha1.AgenticRunnerBuildCache
				if json.Unmarshal(out, &cache) == nil && cache.Spec.Remote != nil && cache.Spec.Remote.HTTP != nil && cache.Spec.Remote.HTTP.AuthSecretRef != nil {
					readOnly := cache.Spec.ReadOnly
					if ref.ReadOnly != nil {
						readOnly = *ref.ReadOnly
					}
					if !readOnly {
						endpoints = append(endpoints, credEndpoint{fmt.Sprintf("buildCacheRef[%s].remote.http (%s).endpoint", name, remoteHTTPProtocolLabel(cache.Spec.Remote.HTTP)), cache.Spec.Remote.HTTP.Endpoint})
					}
				}
			}
		}
		for _, ep := range endpoints {
			u, err := url.Parse(strings.TrimSpace(ep.endpoint))
			if err != nil || u.Hostname() == "" {
				continue
			}
			if render.CredentialProxyGatedReachable(u.Hostname()) {
				continue
			}
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       egressGateCredentialedExternalCheckID,
				Status:   StatusFail,
				// The endpoint is interpolated REDACTED (render.
				// RedactEndpoint): doctor runs against live state where a
				// credentialed endpoint can carry userinfo/query-embedded
				// secrets that render deliberately refuses to print — doctor
				// output is pasted into issues, so it must never leak them.
				Message: fmt.Sprintf("deployment %s/%s credentialed endpoint %s=%q is external (not a loopback address or in-cluster Service FQDN): with --egress-gate-address set, pkg/render hard-fails this deployment's render — the EGR-14a credential proxy dials its upstream directly from envoy, gating replaces the 0.0.0.0/0 NetworkPolicy rule with the gate-only rule, and the gate cannot carry the request instead because it tunnels only raw CONNECT bytes, which cannot carry the per-request Authorization header Envoy injects (issue #329)",
					dep.Metadata.Namespace, dep.Metadata.Name, ep.label, render.RedactEndpoint(ep.endpoint)),
				Hint: "Move the endpoint to a cluster service DNS name (or loopback) so the EGR-06 namespaceSelector NetworkPolicy rule covers its dial, or keep the deployment ungated; tokenless endpoints (no authSecretRef/projectedToken) are unaffected.",
			})
		}
	}
}

// remoteHTTPProtocolLabel names the protocol a remote build cache speaks for
// doctor diagnostics (issue #443): "" defaults to "bazel-remote", matching
// the API's effective default so messages read unambiguously (e.g.
// "remote.http (webdav)").
func remoteHTTPProtocolLabel(rh *v1alpha1.RemoteHTTPBuildCacheSpec) string {
	if proto := strings.TrimSpace(rh.Protocol); proto != "" {
		return proto
	}
	return "bazel-remote"
}

// projectedTokenSharedSAWarningCheckID is the check ID of the WARN for
// deployments whose projectedToken endpoints (issue #381) ride the pod's
// shared or default ServiceAccount: projected tokens identify the SA, so
// every deployment sharing `default` is indistinguishable to the upstream
// and per-deployment identity/ACL collapses.
const projectedTokenSharedSAWarningCheckID = "k8s.projected_token.shared_service_account"

// checkProjectedTokenSharedServiceAccount warns (issue #381) when a
// deployment uses projectedToken auth (gateway, sessionSink, inline
// mcpServers, or a referenced AgenticRunnerMCPServer) while
// spec.runner.serviceAccountName is empty or "default": kubelet projected
// tokens identify the pod's ServiceAccount, so deployments sharing the
// default SA are indistinguishable to audience-verifying upstreams and
// per-deployment identity/ACL (audit, rate limits, allowlists) collapses to
// one shared principal. In dynamic egress mode an empty serviceAccountName
// is exempt: the pod runs as the per-deployment decision-point SA
// (<name>-decision-point), which is already a distinct identity. Refs
// shadowed by a same-named inline mcpServers entry are skipped for parity
// with render's last-write-wins resolution: the inline spec wins and the
// shadowed ref's projectedToken never rides the render, so flagging it
// would be a false positive.
func checkProjectedTokenSharedServiceAccount(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, report *Report) {
	for _, dep := range deps {
		usesProjectedToken := dep.Spec.Agent.Gateway.ProjectedToken != nil
		if ss := dep.Spec.Agent.SessionSink; ss != nil && ss.ProjectedToken != nil {
			usesProjectedToken = true
		}
		for _, mcp := range dep.Spec.Agent.MCPServers {
			if mcp.ProjectedToken != nil {
				usesProjectedToken = true
			}
		}
		if !usesProjectedToken {
			// Inline servers shadow same-named refs at render (last-write-wins
			// upsert), so skip refs shadowed by a same-named inline server.
			inlineNames := make(map[string]struct{}, len(dep.Spec.Agent.MCPServers))
			for _, mcp := range dep.Spec.Agent.MCPServers {
				if name := strings.TrimSpace(mcp.Name); name != "" {
					inlineNames[name] = struct{}{}
				}
			}
			// Referenced MCP servers may carry projectedToken too; resolve
			// them best-effort (unqueryable refs are skipped —
			// checkDeploymentRefs already reports missing refs).
			for _, ref := range dep.Spec.Agent.MCPServerRefs {
				name := strings.TrimSpace(ref.Name)
				if name == "" {
					continue
				}
				if _, shadowed := inlineNames[name]; shadowed {
					continue
				}
				out, _, err := kc.kubectl("get", "agenticrunnermcpserver", name, "-n", dep.Metadata.Namespace, "-o", "json")
				if err != nil {
					continue
				}
				var mcp v1alpha1.AgenticRunnerMCPServer
				if json.Unmarshal(out, &mcp) != nil {
					continue
				}
				if mcp.Spec.ProjectedToken != nil {
					usesProjectedToken = true
					break
				}
			}
		}
		if !usesProjectedToken {
			continue
		}
		sa := strings.TrimSpace(dep.Spec.Runner.ServiceAccountName)
		if sa == "" && dep.Spec.Agent.EgressMode() == v1alpha1.EgressModeDynamic {
			// Dynamic mode: the pod runs as the per-deployment decision-point
			// ServiceAccount (pkg/render's decisionPointServiceAccountName
			// naming contract: <name>-decision-point), so the projected token
			// carries a distinct per-deployment identity — not the shared
			// default SA — and the shared-SA caveat does not apply.
			sa = dep.Metadata.Name + "-decision-point"
		}
		if sa != "" && sa != "default" {
			continue
		}
		reported := sa
		if reported == "" {
			reported = "(unset)"
		}
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       projectedTokenSharedSAWarningCheckID,
			Status:   StatusWarn,
			Message: fmt.Sprintf("deployment %s/%s uses projectedToken auth with ServiceAccount %s: kubelet projected tokens identify the ServiceAccount, so every deployment sharing it is indistinguishable to the upstream and per-deployment identity/ACL collapses",
				dep.Metadata.Namespace, dep.Metadata.Name, reported),
			Hint: "Set spec.runner.serviceAccountName to a dedicated ServiceAccount per deployment so projected tokens carry a distinct identity for upstream ACLs, audit, and rate limits.",
		})
	}
}

// gatePortsCoverKubeAPI reports whether an egress rule's port list permits
// TCP 443 or 6443 (an absent port list or the "All" port permits every port).
func gatePortsCoverKubeAPI(ports []gateNetpolPort) bool {
	if len(ports) == 0 {
		return true
	}
	for _, p := range ports {
		if s, ok := p.Port.(string); ok {
			if s == "All" {
				return true
			}
			continue
		}
		n, ok := gatePortNumber(p.Port)
		if !ok {
			continue
		}
		if proto := strings.ToLower(strings.TrimSpace(p.Protocol)); proto != "" && proto != "tcp" {
			continue
		}
		if n == 443 || n == 6443 {
			return true
		}
	}
	return false
}

func gatePortNumber(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		if t != float64(int(t)) {
			return 0, false
		}
		return int(t), true
	case int:
		return t, true
	}
	return 0, false
}

// gateCIDRIsPlaceholder reports whether an egress ipBlock CIDR is the
// unfilled TEST-NET-1 placeholder: the block truly overlaps the
// 192.0.2.0/24 placeholder range — either its network address falls inside
// it (e.g. the shipped 192.0.2.1/32) or it encloses the range (e.g.
// 192.0.0.0/16, which blackholes the placeholder exactly like the
// placeholder itself). The default route 0.0.0.0/0 is carved out: it is
// the broad-but-valid "public internet" rule (minus except lists), not a
// placeholder, and keeping it non-placeholder preserves the
// gateNetpolReachesKubeAPI heuristic's meaning.
func gateCIDRIsPlaceholder(cidr string) bool {
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	if ones, _ := n.Mask.Size(); ones == 0 && n.IP.Equal(net.IPv4zero) {
		return false
	}
	return egressGateAPIPlaceholderNet.Contains(n.IP) || n.Contains(egressGateAPIPlaceholderNet.IP)
}

// checkEgressGateDNSLockdown verifies the EGR-03 pod DNS lockdown on gated
// clusters (next to checkEgressPolicyConfig / checkEgressGate): with
// --egress-gate-address set, every matching deployment's live
// AutoscalingRunnerSet must carry the dnsPolicy/dnsConfig rendered by
// pkg/render's EgressGateDNSLockdown (dnsPolicy "None" + cluster-scoped
// search domains + explicit nameservers pinned to the cluster DNS IPs, since
// kubelet gives dnsPolicy None pods an empty base DNS config with no node
// resolver fallback). The check requires a non-empty dnsConfig.nameservers
// (plus the ndots:5 option) so the attested "lockdown" leaves the pod with
// working cluster DNS, and — when --egress-gate-dns-servers mirrors the
// controller flag — verifies those exact servers are pinned. A stale render
// (e.g. still on the default dnsPolicy: Cluster, or a dnsConfig without
// nameservers) WARNs per deployment. Silent when gating is off: ungated
// renders keep the default DNS posture byte-identically by design, and a
// missing/unreadable AutoscalingRunnerSet is already reported by the
// runner-presence checks.
func checkEgressGateDNSLockdown(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, opts Options, report *Report) {
	if strings.TrimSpace(opts.EgressGateAddress) == "" {
		return
	}
	type arsList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						DNSPolicy string `json:"dnsPolicy"`
						DNSConfig struct {
							Nameservers []string `json:"nameservers"`
							Searches    []string `json:"searches"`
							Options     []struct {
								Name  string `json:"name"`
								Value string `json:"value"`
							} `json:"options"`
						} `json:"dnsConfig"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"items"`
	}
	cache := map[string]*arsList{}
	for _, dep := range deps {
		ns := dep.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		items, ok := cache[ns]
		if !ok {
			out, stderr, err := kc.kubectl("get", "autoscalingrunnersets", "-n", ns, "-o", "json")
			if err != nil {
				msg := strings.TrimSpace(string(stderr))
				if msg == "" {
					msg = err.Error()
				}
				report.Add(Check{
					Category: CategoryKubernetes,
					ID:       "k8s.egress_gate.dns_lockdown." + dep.Metadata.Name,
					Status:   StatusWarn,
					Message:  fmt.Sprintf("could not inspect AutoscalingRunnerSets in namespace %s to verify the EGR-03 DNS lockdown on %s: %s", ns, dep.Spec.Runner.RunnerScaleSetName, msg),
					Hint:     "Manually verify: kubectl get autoscalingrunnersets " + dep.Spec.Runner.RunnerScaleSetName + " -n " + ns + " -o jsonpath='{.spec.template.spec.dnsPolicy}' (want None with dnsConfig.nameservers + cluster-scoped dnsConfig.searches).",
				})
				cache[ns] = nil
				continue
			}
			var parsed arsList
			if err := json.Unmarshal(out, &parsed); err != nil {
				report.Add(Check{
					Category: CategoryKubernetes,
					ID:       "k8s.egress_gate.dns_lockdown." + dep.Metadata.Name,
					Status:   StatusWarn,
					Message:  fmt.Sprintf("could not parse the AutoscalingRunnerSet list in namespace %s while verifying the EGR-03 DNS lockdown: %v", ns, err),
					Hint:     "Manually verify: kubectl get autoscalingrunnersets " + dep.Spec.Runner.RunnerScaleSetName + " -n " + ns + " -o jsonpath='{.spec.template.spec.dnsPolicy}' (want None).",
				})
				cache[ns] = nil
				continue
			}
			cache[ns] = &parsed
			items = cache[ns]
		}
		if items == nil {
			continue
		}
		var found bool
		for i := range items.Items {
			if items.Items[i].Metadata.Name != dep.Spec.Runner.RunnerScaleSetName {
				continue
			}
			found = true
			spec := items.Items[i].Spec.Template.Spec
			wantPolicy, wantConfig := render.EgressGateDNSLockdown(ns, opts.EgressGateDNSServers)
			var missing []string
			if spec.DNSPolicy != wantPolicy {
				missing = append(missing, fmt.Sprintf("dnsPolicy=%q (want %q)", spec.DNSPolicy, wantPolicy))
			}
			have := map[string]bool{}
			for _, s := range spec.DNSConfig.Searches {
				have[s] = true
			}
			for _, want := range wantConfig["searches"].([]any) {
				if !have[want.(string)] {
					missing = append(missing, fmt.Sprintf("dnsConfig.searches missing %q", want))
				}
			}
			// EGR-03 nameservers: dnsPolicy None gives the pod an empty base
			// DNS config (no node-resolver fallback), so a dnsConfig without
			// nameservers means NO working DNS in the pod — fail it even when
			// the doctor mirror flag is unset. When the mirror flag lists the
			// cluster DNS IPs, require those exact servers.
			haveServers := map[string]bool{}
			for _, s := range spec.DNSConfig.Nameservers {
				haveServers[s] = true
			}
			if len(spec.DNSConfig.Nameservers) == 0 {
				missing = append(missing, "dnsConfig.nameservers empty (dnsPolicy None has no node-resolver fallback: the pod would have no DNS at all)")
			} else if len(opts.EgressGateDNSServers) > 0 {
				for _, want := range opts.EgressGateDNSServers {
					if !haveServers[want] {
						missing = append(missing, fmt.Sprintf("dnsConfig.nameservers missing %q", want))
					}
				}
			}
			// The ndots:5 option pins the search-list behavior the render
			// prescribes; a dnsConfig that lost it expands relative names
			// differently than the render attests.
			var haveNdots bool
			for _, o := range spec.DNSConfig.Options {
				if o.Name == "ndots" && o.Value == "5" {
					haveNdots = true
				}
			}
			if !haveNdots {
				missing = append(missing, "dnsConfig.options missing ndots=5")
			}
			if len(missing) > 0 {
				report.Add(Check{
					Category: CategoryKubernetes,
					ID:       "k8s.egress_gate.dns_lockdown." + dep.Metadata.Name,
					Status:   StatusWarn,
					Message:  fmt.Sprintf("AutoscalingRunnerSet %s/%s lacks the EGR-03 DNS lockdown while the egress-gate is configured (%s; stale render): the pod does not carry the render-prescribed dnsPolicy None + pinned cluster DNS dnsConfig", ns, dep.Spec.Runner.RunnerScaleSetName, strings.Join(missing, ", ")),
					Hint:     "Re-render with the --egress-gate-* flags (pkg/render emits dnsPolicy: None + dnsConfig.nameservers/searches via EgressGateDNSLockdown; pass the cluster DNS IPs via --egress-gate-dns-servers) and let the controller reconcile the AutoscalingRunnerSet.",
				})
			} else {
				report.Add(Check{
					Category: CategoryKubernetes,
					ID:       "k8s.egress_gate.dns_lockdown." + dep.Metadata.Name,
					Status:   StatusPass,
					Message:  fmt.Sprintf("AutoscalingRunnerSet %s/%s carries the EGR-03 DNS lockdown (dnsPolicy None, pinned dnsConfig.nameservers, cluster-scoped dnsConfig.searches, ndots 5)", ns, dep.Spec.Runner.RunnerScaleSetName),
				})
			}
			break
		}
		if !found {
			// ARS absence is already FAIL/WARNed by the runner-presence checks.
			continue
		}
	}
}

// checkGHBroker verifies the EGR-15b broker rewiring (issue #352) on
// broker-opted deployments: the live AutoscalingRunnerSet pod template must
// carry the broker-on render shape — the `agent` container must NOT mount
// gh-token (the minted token stays behind in github-auth) and must expose
// AGENTRUNNER_GH_BROKER_URL, and the `github-auth` sidecar must carry
// GH_BROKER_MODE (the broker-capable image wiring) plus the repo-pinned
// GITHUB_REPO_NAME the broker allowlists, and the live GH_BROKER_MODE must
// match the deployment's expected mode (explicit spec.agent.githubBrokerMode,
// else the render's agent-mode derivation: write for write-branch, else
// read-only) — a mismatch means a stale render from before the mode override
// landed. A deployment is broker-opted when
// it carries spec.agent.githubBroker: true or the --gh-broker mirror flag is
// set. Broker-off deployments are never inspected (their render keeps the
// legacy gh-token mount byte-identically). Silent (no checks emitted) when
// no deployment is broker-opted.
func checkGHBroker(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, opts Options, report *Report) {
	type containerSpec struct {
		Name         string `json:"name"`
		Image        string `json:"image"`
		VolumeMounts []struct {
			Name string `json:"name"`
		} `json:"volumeMounts"`
		Env []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"env"`
	}
	type arsSpec struct {
		Spec struct {
			Template struct {
				Spec struct {
					InitContainers []containerSpec `json:"initContainers"`
					Containers     []containerSpec `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}

	for _, dep := range deps {
		if !dep.Spec.Agent.GitHubBrokerEnabled() && !opts.GitHubBroker {
			continue
		}
		checkID := "k8s.gh_broker." + dep.Metadata.Name
		ns := dep.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		// The broker pins its REST/git allowlist to one repository
		// (GITHUB_REPO_NAME); an org-level githubConfigUrl cannot be pinned.
		// Repo-level means the URL path is exactly <owner>/<repo>.
		cfgURL := strings.TrimSpace(dep.Spec.Runner.GitHubConfigURL)
		u, uerr := url.Parse(cfgURL)
		urlParts := []string{}
		if uerr == nil {
			urlParts = strings.Split(strings.Trim(u.Path, "/"), "/")
		}
		if uerr != nil || len(urlParts) != 2 || urlParts[0] == "" || urlParts[1] == "" {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("deployment %s/%s opts into the GitHub broker but spec.runner.githubConfigUrl is not repo-level (owner/repo): gh-broker cannot pin its allowlist", dep.Metadata.Namespace, dep.Metadata.Name),
				Hint:     "Point spec.runner.githubConfigUrl at the repository (https://github.com/<owner>/<repo>) and re-render: gh-broker denies every endpoint that does not target the pinned repo.",
			})
			continue
		}
		out, stderr, err := kc.kubectl("get", "autoscalingrunnersets", dep.Spec.Runner.RunnerScaleSetName, "-n", ns, "-o", "json")
		if err != nil {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = err.Error()
			}
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("could not inspect AutoscalingRunnerSet %s/%s to verify the EGR-15b broker rewiring: %s", ns, dep.Spec.Runner.RunnerScaleSetName, msg),
				Hint:     "Manually verify: kubectl get autoscalingrunnersets " + dep.Spec.Runner.RunnerScaleSetName + " -n " + ns + " -o json (agent container: no gh-token volumeMount, AGENTRUNNER_GH_BROKER_URL set; github-auth: GH_BROKER_MODE set).",
			})
			continue
		}
		var ars arsSpec
		if err := json.Unmarshal(out, &ars); err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("could not parse the AutoscalingRunnerSet %s/%s while verifying the EGR-15b broker rewiring: %v", ns, dep.Spec.Runner.RunnerScaleSetName, err),
				Hint:     "Manually verify: kubectl get autoscalingrunnersets " + dep.Spec.Runner.RunnerScaleSetName + " -n " + ns + " -o json.",
			})
			continue
		}

		var agent, ghAuth *containerSpec
		for i := range ars.Spec.Template.Spec.InitContainers {
			c := &ars.Spec.Template.Spec.InitContainers[i]
			switch c.Name {
			case "agent":
				agent = c
			case "github-auth":
				ghAuth = c
			}
		}
		for i := range ars.Spec.Template.Spec.Containers {
			if c := &ars.Spec.Template.Spec.Containers[i]; c.Name == "github-auth" {
				ghAuth = c
			}
		}
		if agent == nil || ghAuth == nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("AutoscalingRunnerSet %s/%s does not carry the expected agent/github-auth sidecars; cannot verify the EGR-15b broker rewiring", ns, dep.Spec.Runner.RunnerScaleSetName),
				Hint:     "Manually verify the pod template carries the agent and github-auth sidecars with the broker-on render shape.",
			})
			continue
		}

		var missing []string
		for _, m := range agent.VolumeMounts {
			if m.Name == "gh-token" {
				missing = append(missing, "agent container still mounts the gh-token volume (the minted token would leak back into the agent container)")
				break
			}
		}
		haveBrokerURL := false
		for _, e := range agent.Env {
			if e.Name == "AGENTRUNNER_GH_BROKER_URL" && strings.TrimSpace(e.Value) != "" {
				haveBrokerURL = true
				break
			}
		}
		if !haveBrokerURL {
			missing = append(missing, "agent container lacks AGENTRUNNER_GH_BROKER_URL (gh-shim/agentrunnerd would fall back to a token-less gh)")
		}
		haveMode, haveRepo := false, false
		foundMode := ""
		for _, e := range ghAuth.Env {
			switch e.Name {
			case "GH_BROKER_MODE":
				haveMode = strings.TrimSpace(e.Value) != ""
				foundMode = strings.TrimSpace(e.Value)
			case "GITHUB_REPO_NAME":
				haveRepo = strings.TrimSpace(e.Value) != ""
			}
		}
		if !haveMode {
			missing = append(missing, "github-auth container lacks GH_BROKER_MODE (the deployed github-auth image is not wired for the broker: use a broker-capable image from the maintainer images-core build)")
		}
		if !haveRepo {
			missing = append(missing, "github-auth container lacks GITHUB_REPO_NAME (the broker cannot pin its repo allowlist)")
		}

		// The live mode must match the deployment's expected broker mode:
		// explicit spec.agent.githubBrokerMode wins, else the render derives
		// it from the agent mode (write for write-branch, read-only otherwise;
		// pkg/render's ghBrokerModeFor).
		if haveMode {
			expectedMode := strings.TrimSpace(dep.Spec.Agent.GitHubBrokerMode)
			if expectedMode == "" {
				if dep.Spec.Agent.Mode == v1alpha1.AgentModeWriteBranch {
					expectedMode = v1alpha1.GHBrokerModeWrite
				} else {
					expectedMode = v1alpha1.GHBrokerModeReadOnly
				}
			}
			if foundMode != expectedMode {
				missing = append(missing, fmt.Sprintf("github-auth GH_BROKER_MODE is stale: found %q, expected %q (spec.agent.githubBrokerMode %q or the agent-mode derivation)",
					foundMode, expectedMode, dep.Spec.Agent.GitHubBrokerMode))
			}
		}

		if len(missing) > 0 {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("AutoscalingRunnerSet %s/%s opts into the GitHub broker but its render is stale (%s)", ns, dep.Spec.Runner.RunnerScaleSetName, strings.Join(missing, "; ")),
				Hint:     "Re-render with the broker flags (--gh-broker or spec.agent.githubBroker: true) and let the controller reconcile the AutoscalingRunnerSet.",
			})
			continue
		}
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       checkID,
			Status:   StatusPass,
			Message:  fmt.Sprintf("AutoscalingRunnerSet %s/%s carries the EGR-15b broker rewiring (agent: no gh-token mount + AGENTRUNNER_GH_BROKER_URL; github-auth: GH_BROKER_MODE + GITHUB_REPO_NAME)", ns, dep.Spec.Runner.RunnerScaleSetName),
		})
	}
}

// egressGateReadyEndpoints inspects the gate Service's Endpoints object and
// returns (hasReadyEndpoints, failMessage). failMessage is non-empty when
// the Endpoints object is missing/unreadable or carries no ready addresses.
func egressGateReadyEndpoints(kc *k8sChecker, ns, svc string) (hasReady bool, failMsg string) {
	out, stderr, err := kc.kubectl("get", "endpoints", svc, "-n", ns, "-o", "json")
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Sprintf("egress-gate Service %s/%s exists but its Endpoints could not be read: %s", ns, svc, msg)
	}
	var ep struct {
		Subsets []struct {
			Addresses         []json.RawMessage `json:"addresses"`
			NotReadyAddresses []json.RawMessage `json:"notReadyAddresses"`
		} `json:"subsets"`
	}
	if err := json.Unmarshal(out, &ep); err != nil {
		return false, fmt.Sprintf("egress-gate Endpoints %s/%s could not be parsed: %v", ns, svc, err)
	}
	var readyCount, notReadyCount int
	for _, subset := range ep.Subsets {
		readyCount += len(subset.Addresses)
		notReadyCount += len(subset.NotReadyAddresses)
	}
	if readyCount == 0 {
		return false, fmt.Sprintf("egress-gate Service %s/%s has no ready endpoints (%d not-ready): runner egress tunnels would fail until the gate pods are Ready", ns, svc, notReadyCount)
	}
	return true, ""
}

// namespaceLabels returns the namespace object's metadata labels.
func (k *k8sChecker) namespaceLabels(ns string) (map[string]string, error) {
	out, _, err := k.kubectl("get", "namespace", ns, "-o", "json")
	if err != nil {
		return nil, err
	}
	var obj struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(out, &obj); err != nil {
		return nil, err
	}
	return obj.Metadata.Labels, nil
}

// egressGateSelectorNamespace mirrors pkg/render's egressGateSelectorNamespace:
// a cluster-scoped gate address (<svc>.<ns>.svc...) wins over the flag
// namespace; otherwise the flag namespace applies (defaulted to
// render.DefaultEgressGateNamespace).
func egressGateSelectorNamespace(address, flagNS string) string {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(address)); err == nil {
		if ns := clusterServiceNamespace(host); ns != "" {
			return ns
		}
	}
	if ns := strings.TrimSpace(flagNS); ns != "" {
		return ns
	}
	return render.DefaultEgressGateNamespace
}

// egressGateServiceName derives the gate Service name from the gate address
// host (its first DNS label); IP-literal addresses fall back to the default
// addons/egress-gate Service name (egress-gate).
func egressGateServiceName(address string) string {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(address)); err == nil && net.ParseIP(host) == nil {
		if first, _, ok := strings.Cut(host, "."); ok && first != "" {
			return first
		}
	}
	return "egress-gate"
}

// clusterServiceNamespace mirrors the unexported pkg/render helper: it
// returns the namespace component of a cluster service DNS name
// (<svc>.<ns>.svc.<domain>) and "" for anything else (IPs, bare hostnames).
func clusterServiceNamespace(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), ".")
	if len(parts) == 3 {
		if parts[2] == "svc" && parts[1] != "" {
			return parts[1]
		}
		return ""
	}
	if len(parts) < 4 || parts[len(parts)-3] != "svc" || parts[len(parts)-4] == "" {
		return ""
	}
	return parts[len(parts)-4]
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
		var backends []string
		switch {
		case cache.Spec.HostPath != nil:
			backends = append(backends, "hostPath")
		case cache.Spec.PersistentVolumeClaim != nil:
			backends = append(backends, "persistentVolumeClaim")
		}
		if cache.Spec.Remote != nil && cache.Spec.Remote.HTTP != nil {
			backends = append(backends, fmt.Sprintf("remote.http (%s)", remoteHTTPProtocolLabel(cache.Spec.Remote.HTTP)))
		}
		backend := strings.Join(backends, "+")
		if backend == "" {
			backend = "unknown"
		}
		verb := "mounts"
		if cache.Spec.HostPath == nil && cache.Spec.PersistentVolumeClaim == nil {
			verb = "uses"
		}
		report.Add(Check{
			Category: CategoryKubernetes,
			ID:       "k8s.build_cache." + dep.Metadata.Name,
			Status:   StatusWarn,
			Message: fmt.Sprintf("read-only deployment %s/%s %s the AgenticRunnerBuildCache %q writable (backend=%s, readOnly unset): a compromised review session could stage data into, or poison cached artifacts consumed by, other pods sharing this cache",
				ns, dep.Metadata.Name, verb, name, backend),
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
