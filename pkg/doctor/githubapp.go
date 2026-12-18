package doctor

// AgenticRunnerGitHubApp checks (issue #420): when an examined
// AgenticRunnerDeployment references spec.agent.githubAppRef, doctor verifies
// the referenced AgenticRunnerGitHubApp exists in the same namespace, passes
// CR-level validation (required privateKeySecretRef, valid intent, ...), is
// compatible with the deployment's spec.agent.mode (reusing pkg/render's
// intent-vs-mode matrix), and reflects a healthy verification status.phase.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

// githubAppResource is the kubectl resource name for
// AgenticRunnerGitHubApp (plural per
// config/crd/agenticrunnergithubapps.yaml).
const githubAppResource = "agenticrunnergithubapps"

// checkGitHubAppRefs verifies every spec.agent.githubAppRef on the examined
// deployments. Silent for deployments using the legacy inline githubApp*
// fields (no checks emitted). For each reference it emits exactly one
// k8s.githubapp.<deployment> check:
//   - FAIL when the referenced AgenticRunnerGitHubApp is missing (or not
//     queryable) in the deployment's namespace, cannot be parsed, fails
//     CR-level Validate() (e.g. missing spec.privateKeySecretRef, unknown
//     spec.intent), the referenced spec.privateKeySecretRef Secret or the
//     spec.appIdRef/spec.installationIdRef ConfigMaps are absent from the
//     namespace, or the CR carries an intent incompatible with the
//     deployment's spec.agent.mode (same matrix as pkg/render's render-time
//     enforcement);
//   - FAIL when status.phase is Error, Suspended, or UnderPrivileged, and
//     WARN when it is OverPrivileged or Pending with live verification
//     enabled but never verified (status.lastVerifiedAt empty);
//   - PASS otherwise (including Ready, unverified Pending without
//     spec.verify.enabled, and an unset status).
//
// The referenced privateKeySecretRef Secret and the App-ID/Installation-ID
// ConfigMaps are existence-checked here (not via checkDeploymentRefs, which
// only sees the deployment's own refs): a ref-based deployment carries no
// secretName or githubAppConfigMapRef on the deployment itself, so without
// these checks a missing/misnamed PEM Secret or ID ConfigMap would only
// surface as a pod mount error (or a runtime token-minting failure) after
// rollout. spec.clientIdRef is optional and intentionally not existence-
// checked: a missing client-id ConfigMap key is tolerated by the sidecar.
func checkGitHubAppRefs(kc *k8sChecker, deps []v1alpha1.AgenticRunnerDeployment, report *Report) {
	for i := range deps {
		dep := &deps[i]
		ref := dep.Spec.Agent.GitHubAppRef
		if ref == nil {
			continue
		}
		name := strings.TrimSpace(ref.Name)
		checkID := "k8s.githubapp." + dep.Metadata.Name
		ns := dep.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}

		out, _, err := kc.kubectl("get", githubAppResource, name, "-n", ns, "-o", "json")
		if err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("deployment %s/%s references spec.agent.githubAppRef %q, but AgenticRunnerGitHubApp/%s was not found in namespace %s (or could not be queried): %s", dep.Metadata.Namespace, dep.Metadata.Name, name, name, ns, firstLine(err.Error())),
				Hint:     fmt.Sprintf("Create an AgenticRunnerGitHubApp named %q in namespace %s (the deployment's githubAppRef is namespace-scoped and must match it exactly), or drop the reference and use the inline spec.agent.githubApp* fields.", name, ns),
			})
			continue
		}
		var app v1alpha1.AgenticRunnerGitHubApp
		if err := json.Unmarshal(out, &app); err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("deployment %s/%s references AgenticRunnerGitHubApp/%s, but its JSON could not be parsed: %v", dep.Metadata.Namespace, dep.Metadata.Name, name, err),
				Hint:     "Inspect the CR manually: kubectl get agenticrunnergithubapps " + name + " -n " + ns + " -o yaml.",
			})
			continue
		}
		if err := app.Validate(); err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("deployment %s/%s references AgenticRunnerGitHubApp/%s, which fails CR-level validation: %v", dep.Metadata.Namespace, dep.Metadata.Name, name, err),
				Hint:     fmt.Sprintf("Fix the AgenticRunnerGitHubApp/%s spec (spec.privateKeySecretRef is required and spec.intent must be one of review/author/release/merge/controller).", name),
			})
			continue
		}
		// Existence-check the App's private-key PEM Secret: unlike the inline
		// githubAppSecretRef path (covered by checkDeploymentRefs), a ref-based
		// deployment carries no secretName, so a missing Secret would otherwise
		// only surface as a pod mount error after rollout.
		if pemName := strings.TrimSpace(app.Spec.PrivateKeySecretRef.Name); pemName != "" && !kc.namespacedExists("secret", ns, pemName) {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("AgenticRunnerGitHubApp/%s referenced by %s/%s points at spec.privateKeySecretRef.name %q, but Secret/%s was not found in namespace %s", dep.Metadata.Namespace, dep.Metadata.Name, name, pemName, pemName, ns),
				Hint:     fmt.Sprintf("Create the Secret in namespace %s (kubectl create secret generic %s --from-file=private-key.pem=...) or fix spec.privateKeySecretRef on AgenticRunnerGitHubApp/%s.", ns, pemName, name),
			})
			continue
		}
		// Existence-check the ConfigMaps carrying spec.appIdRef and
		// spec.installationIdRef: like the PEM Secret, a ref-based deployment
		// carries no inline githubAppConfigMapRef, so without this check a
		// missing/typo'd ConfigMap renders an absent optional configMapKeyRef
		// env var and pods only fail token minting at runtime (and only when
		// spec.verify.enabled is on would status.phase surface it).
		var missingCMField, missingCMName, missingCMKey string
		for _, cmRef := range []struct {
			field string
			ref   *v1alpha1.ConfigMapKeyRef
		}{
			{"spec.appIdRef", app.Spec.AppIDRef},
			{"spec.installationIdRef", app.Spec.InstallationIDRef},
		} {
			if cmRef.ref == nil {
				continue
			}
			cmName := strings.TrimSpace(cmRef.ref.ConfigMapName)
			if cmName == "" || kc.namespacedExists("configmap", ns, cmName) {
				continue
			}
			missingCMField, missingCMName, missingCMKey = cmRef.field, cmName, strings.TrimSpace(cmRef.ref.Key)
			break
		}
		if missingCMField != "" {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("AgenticRunnerGitHubApp/%s referenced by %s/%s points at %s.configMapName %q, but ConfigMap/%s was not found in namespace %s", name, dep.Metadata.Namespace, dep.Metadata.Name, missingCMField, missingCMName, missingCMName, ns),
				Hint:     fmt.Sprintf("Create the ConfigMap in namespace %s (with the %q key) or fix %s on AgenticRunnerGitHubApp/%s.", ns, missingCMKey, missingCMField, name),
			})
			continue
		}

		if err := render.ValidateGitHubAppIntentMode(dep, &app); err != nil {
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("deployment %s/%s: %v", dep.Metadata.Namespace, dep.Metadata.Name, err),
				Hint:     "Align spec.agent.mode with the App's spec.intent (read-only deployments need read-only-intent Apps: review/controller; write-branch deployments need write-intent Apps: author/merge/release).",
			})
			continue
		}

		phase := ""
		lastVerifiedAt := ""
		if app.Status != nil {
			phase = strings.TrimSpace(app.Status.Phase)
			lastVerifiedAt = strings.TrimSpace(app.Status.LastVerifiedAt)
		}
		verifyEnabled := app.Spec.Verify != nil && app.Spec.Verify.Enabled
		switch {
		case phase == v1alpha1.GitHubAppPhaseError,
			phase == v1alpha1.GitHubAppPhaseSuspended,
			phase == v1alpha1.GitHubAppPhaseUnderPrivileged:
			detail := ""
			if app.Status != nil && strings.TrimSpace(app.Status.Message) != "" {
				detail = ": " + strings.TrimSpace(app.Status.Message)
			}
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusFail,
				Message:  fmt.Sprintf("AgenticRunnerGitHubApp/%s referenced by %s/%s reports status.phase=%s%s", name, dep.Metadata.Namespace, dep.Metadata.Name, phase, detail),
				Hint:     fmt.Sprintf("kubectl describe agenticrunnergithubapps %s -n %s; a non-Ready phase means the live verification (github-app-check Job) found the App's permissions diverge from spec.intent or the installation is unhealthy.", name, ns),
			})
		case phase == v1alpha1.GitHubAppPhaseOverPrivileged:
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("AgenticRunnerGitHubApp/%s referenced by %s/%s reports status.phase=OverPrivileged: the App's live permissions exceed its least-privilege matrix for spec.intent=%s", name, dep.Metadata.Namespace, dep.Metadata.Name, app.Spec.Intent),
				Hint:     "Trim the App's GitHub permissions to the spec.intent matrix (status.excessPermissions lists the offenders), or update spec.intent if the wider grant is intended.",
			})
		case phase == v1alpha1.GitHubAppPhasePending && verifyEnabled && lastVerifiedAt == "":
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("AgenticRunnerGitHubApp/%s referenced by %s/%s has live verification enabled but has never been verified (status.phase=Pending, status.lastVerifiedAt empty)", name, dep.Metadata.Namespace, dep.Metadata.Name),
				Hint:     fmt.Sprintf("Check the agentrunner-controller logs and the ephemeral github-app-check Jobs in namespace %s; annotate the CR with agentrunner.wrossmorrow.org/verify-now to force an immediate check.", ns),
			})
		default:
			phaseDesc := phase
			if phaseDesc == "" {
				phaseDesc = "(unset, not yet reconciled)"
			}
			report.Add(Check{
				Category: CategoryKubernetes,
				ID:       checkID,
				Status:   StatusPass,
				Message:  fmt.Sprintf("AgenticRunnerGitHubApp/%s referenced by %s/%s exists and passes CR-level checks (intent=%s, status.phase=%s)", name, dep.Metadata.Namespace, dep.Metadata.Name, app.Spec.Intent, phaseDesc),
			})
		}
	}
}

// firstLine returns the first line of s, for compact single-line messages.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}
