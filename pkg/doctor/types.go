// Package doctor provides read-only preflight checks that verify whether a
// GitHub repository and its Kubernetes/ARC runners are properly configured for
// the autonomous agent loop.
package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
)

// Status represents the outcome of a single preflight check.
type Status string

const (
	StatusPass Status = "PASS"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
	StatusSkip Status = "SKIP"
)

const (
	CategoryGitHubRepo    = "github-repo"
	CategoryWorkflows     = "workflows"
	CategoryPolicy        = "policy"
	CategoryGitHubActions = "github-actions"
	CategoryKubernetes    = "kubernetes"
)

var categoryOrder = []string{
	CategoryGitHubRepo,
	CategoryWorkflows,
	CategoryPolicy,
	CategoryGitHubActions,
	CategoryKubernetes,
}

// Check records the result of a single diagnostic check.
type Check struct {
	Category string `json:"category"`
	ID       string `json:"id"`
	Status   Status `json:"status"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
}

// Summary tallies checks by status.
type Summary struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

// Report captures all diagnostic checks and summary counts for a run.
type Report struct {
	Repo        string  `json:"repo"`
	Branch      string  `json:"branch"`
	Namespace   string  `json:"namespace,omitempty"`
	KubeContext string  `json:"kubeContext,omitempty"`
	Checks      []Check `json:"checks"`
	Summary     Summary `json:"summary"`
}

// Add appends c to the report and increments the corresponding summary counter.
func (r *Report) Add(c Check) {
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case StatusPass:
		r.Summary.Pass++
	case StatusWarn:
		r.Summary.Warn++
	case StatusFail:
		r.Summary.Fail++
	case StatusSkip:
		r.Summary.Skip++
	}
}

// HasFailures reports whether the report contains any FAIL checks, or any WARN
// checks when strict is true.
func (r *Report) HasFailures(strict bool) bool {
	if r.Summary.Fail > 0 {
		return true
	}
	return strict && r.Summary.Warn > 0
}

// FormatText writes a grouped human-readable report to w.
func (r *Report) FormatText(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "agentrunner-doctor: %s (branch: %s)\n", r.Repo, r.Branch); err != nil {
		return err
	}

	seenCategory := make(map[string]bool)
	for _, cat := range categoryOrder {
		seenCategory[cat] = true
		if err := writeCategorySection(w, cat, r.Checks); err != nil {
			return err
		}
	}
	// Render any unexpected category deterministically if added later.
	for _, c := range r.Checks {
		if seenCategory[c.Category] {
			continue
		}
		seenCategory[c.Category] = true
		if err := writeCategorySection(w, c.Category, r.Checks); err != nil {
			return err
		}
	}

	_, err := fmt.Fprintf(w, "\nSummary: %d passed, %d warnings, %d failed, %d skipped\n",
		r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Skip)
	return err
}

func writeCategorySection(w io.Writer, category string, checks []Check) error {
	var matching []Check
	for _, c := range checks {
		if c.Category == category {
			matching = append(matching, c)
		}
	}
	if len(matching) == 0 {
		return nil
	}
	if _, err := fmt.Fprintf(w, "\n[%s]\n", category); err != nil {
		return err
	}
	for _, c := range matching {
		if _, err := fmt.Fprintf(w, "  [%s] %s: %s\n", c.Status, c.ID, c.Message); err != nil {
			return err
		}
		if c.Hint != "" {
			if _, err := fmt.Fprintf(w, "    hint: %s\n", c.Hint); err != nil {
				return err
			}
		}
	}
	return nil
}

// FormatJSON writes the report as 2-space indented JSON to w.
func (r *Report) FormatJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Options configures a doctor run.
type Options struct {
	Repo        string
	Branch      string
	Namespace   string
	KubeContext string
	SkipK8s     bool
	// EgressProctorAddress is the host:port of the central Envoy egress
	// proctor; validated for dynamic-mode deployments
	// (spec.agent.egress.mode=dynamic).
	EgressProctorAddress string
	// EgressProctorCAConfigMap mirrors the controller's
	// --egress-proctor-ca-configmap flag (defaults to
	// render.DefaultEgressProctorCAConfigMap = "proctor-ca"): the ConfigMap
	// (in each runner namespace) carrying the ca.crt key the decision-point
	// pins when dialing the proctor over TLS (agentrunner-envoyegress
	// >= v0.2.0). The k8s.egress_proctor_ca check FAILs when it is missing.
	EgressProctorCAConfigMap string
	// KubernetesAPIEgressCIDRs lists CIDRs for Kubernetes API server egress;
	// warned when empty and dynamic-mode deployments are present.
	KubernetesAPIEgressCIDRs []string
	// EgressStrictPrivateBlock mirrors the --egress-strict-private-block
	// render/controller flag (default on, EGR-05b); when explicitly set to
	// false (operator opt-out), doctor warns that RFC1918 :443 egress stays
	// open (see EGR-05b in docs/SECURITY.md).
	EgressStrictPrivateBlock bool
	// EgressGateAddress mirrors the controller/render --egress-gate-address
	// flag (EGR-01 1B-Gate): the host:port of the cluster egress-gate
	// Service. When set, doctor verifies the gate Service and endpoints
	// exist, runner namespaces carry the agentrunner.io/egress-gate-peers
	// label, and the rendered runner NetworkPolicies no longer open
	// 0.0.0.0/0; when empty, a deployed gate Service is WARNed as drift.
	EgressGateAddress string
	// EgressGateNamespace mirrors the --egress-gate-namespace flag
	// (defaults to render.DefaultEgressGateNamespace); used to locate the
	// gate Service. A namespace embedded in a cluster-scoped
	// EgressGateAddress (<svc>.<ns>.svc...) wins over this value.
	EgressGateNamespace string
	// EgressGateDNSServers mirrors the controller/render
	// --egress-gate-dns-servers flag (EGR-03): the cluster DNS resolver IPs
	// pinned as nameservers in gated pods' dnsConfig. When set, the
	// k8s.egress_gate.dns_lockdown.* check verifies the live ARS pods carry
	// these nameservers (in addition to requiring a non-empty list); when
	// unset it only requires the list to be non-empty.
	EgressGateDNSServers []string
	// EgressSinkAddress mirrors the controller/render --egress-sink-address
	// flag (docs/notes/future-addons.md §3.4): the host:port of the optional
	// Envoy ALS (AccessLogService) egress sink. Empty disables the sink
	// (default off, fail-open). Mirrored here so doctor invocations carry the
	// same option surface as the controller/render; the sink is fail-open by
	// design (Envoy drops ALS logs when unreachable), so doctor performs no
	// reachability check on it.
	EgressSinkAddress string
	// EgressSinkNamespace mirrors the --egress-sink-namespace flag
	// (defaults to render.DefaultEgressSinkNamespace): the fallback namespace
	// hosting the egress-sink. A namespace embedded in a cluster-scoped
	// EgressSinkAddress (<svc>.<ns>.svc...) wins over this value.
	EgressSinkNamespace string
	// GitHubBroker mirrors the controller/render --gh-broker flag
	// (EGR-15b, issue #352). When set, doctor verifies the broker rewiring
	// of every matching deployment's live AutoscalingRunnerSet: the agent
	// container must not mount gh-token and must carry
	// AGENTRUNNER_GH_BROKER_URL, and the github-auth sidecar must carry
	// GH_BROKER_MODE (broker-capable image wiring) plus the repo-pinned
	// GITHUB_REPO_NAME. Deployments carrying spec.agent.githubBroker: true
	// are verified even when the mirror flag is unset.
	GitHubBroker bool
}

// CmdRunner executes external CLI commands (`gh`, `kubectl`) for inspection.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExecRunner implements CmdRunner via os/exec.CommandContext.
type ExecRunner struct{}

// Run executes name with args and returns stdout, stderr, and any execution error.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}
