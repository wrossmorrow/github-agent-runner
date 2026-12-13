// Command agentrunner-doctor verifies that a GitHub repository and its
// Kubernetes/ARC runners are configured for the autonomous agent loop.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/doctor"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

func main() {
	repo := flag.String("repo", "", "GitHub repository in owner/name form (defaults to current repository via gh repo view)")
	branch := flag.String("branch", "", "target branch to inspect (defaults to repository default_branch)")
	namespace := flag.String("namespace", "", "Kubernetes namespace to query (defaults to all namespaces)")
	kubeContext := flag.String("kube-context", "", "kubectl context name")
	skipK8s := flag.Bool("skip-k8s", false, "skip Kubernetes and ARC runner checks")
	jsonOut := flag.Bool("json", false, "emit machine-readable JSON output")
	strict := flag.Bool("strict", false, "exit non-zero on WARN checks as well as FAIL checks")
	timeout := flag.Duration("timeout", 60*time.Second, "overall diagnostic command timeout")
	init := flag.Bool("init", false, "enter onboarding/setup mode (dry-run preview unless --apply is also set)")
	apply := flag.Bool("apply", false, "execute planned --init actions (requires --init)")
	workflowRef := flag.String("workflow-ref", "v0", "ref embedded in generated reusable-workflow uses: lines")
	reviewRunner := flag.String("review-runner", "", "ARC scale-set label for the review runner (default <repo-name>-review)")
	authorRunner := flag.String("author-runner", "", "ARC scale-set label for the author runner (default <repo-name>-author)")
	reviewBotLogin := flag.String("review-bot-login", "", "optional AGENT_REVIEW_BOT_LOGIN value to set")
	mergeBotAppID := flag.String("merge-bot-app-id", "", "optional MERGE_BOT_APP_ID value to set")
	resolveThreads := flag.Bool("resolve-threads", false, "include the opt-in Path B resolve_threads job in generated agent-review.yml")
	writeWorkflowsDir := flag.String("write-workflows-dir", "", "directory into which to write generated .github/workflows and automerge-policy.json")
	force := flag.Bool("force", false, "allow overwriting existing generated workflow/policy files")
	egressProctorAddress := flag.String("egress-proctor-address", render.DefaultEgressProctorAddress, "host:port of the central Envoy egress proctor (validated for dynamic-mode deployments with spec.agent.egress.mode=dynamic)")
	egressProctorCAConfigMap := flag.String("egress-proctor-ca-configmap", render.DefaultEgressProctorCAConfigMap, "mirror of the controller's --egress-proctor-ca-configmap flag: ConfigMap name (in each runner namespace) carrying the proctor TLS CA bundle (ca.crt) checked for dynamic-mode deployments (agentrunner-envoyegress >= v0.2.0)")
	kubernetesAPIEgressCIDRs := flag.String("kubernetes-api-egress-cidrs", "", "comma-separated CIDRs for Kubernetes API server egress (warns when empty and dynamic-mode deployments are present)")
	egressStrictPrivateBlock := flag.Bool("egress-strict-private-block", true, "mirror of the render/controller flag (default on, EGR-05b): the k8s.egress_strict_private_block WARN now signals an explicit opt-out (--egress-strict-private-block=false) that leaves RFC1918 :443 egress open; prefer --egress-private-allow-cidrs to re-allow specific private ranges")
	egressGateAddress := flag.String("egress-gate-address", "", "mirror of the controller/render --egress-gate-address flag (EGR-01 1B-Gate): host:port of the cluster egress-gate Service. When set, doctor verifies the gate Service/endpoints, the runner-namespace gate-peer label, and that rendered NetworkPolicies no longer open 0.0.0.0/0; when empty, a deployed gate Service is warned as drift.")
	egressGateNamespace := flag.String("egress-gate-namespace", render.DefaultEgressGateNamespace, "Namespace hosting the egress-gate Service (mirror of the controller/render flag). A namespace embedded in a cluster-scoped --egress-gate-address (<svc>.<ns>.svc) wins over this flag.")
	egressGateDNSServers := flag.String("egress-gate-dns-servers", "", "Comma-separated cluster DNS resolver IPs (mirror of the controller/render --egress-gate-dns-servers flag, EGR-03) pinned as dnsConfig.nameservers on gated runner pods. When set, the k8s.egress_gate.dns_lockdown.* check verifies the live ARS pods carry these exact nameservers; when unset it only requires the list to be non-empty.")
	egressSinkAddress := flag.String("egress-sink-address", "", "mirror of the controller/render --egress-sink-address flag: host:port of the optional Envoy ALS (AccessLogService) egress sink (docs/notes/future-addons.md §3.4). Empty disables the sink (default off, fail-open).")
	egressSinkNamespace := flag.String("egress-sink-namespace", render.DefaultEgressSinkNamespace, "Namespace hosting the egress-sink (mirror of the controller/render flag). A namespace embedded in a cluster-scoped --egress-sink-address (<svc>.<ns>.svc) wins over this flag.")
	ghBroker := flag.Bool("gh-broker", false, "mirror of the controller/render --gh-broker flag (EGR-15b, issue #352): when set, doctor verifies the broker rewiring of every matching deployment's live AutoscalingRunnerSet (no gh-token mount on agent, AGENTRUNNER_GH_BROKER_URL present on agent, GH_BROKER_MODE + repo-pinned GITHUB_REPO_NAME on the github-auth sidecar). Deployments carrying spec.agent.githubBroker: true are verified even when this flag is unset.")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	if *apply && !*init {
		fmt.Fprintln(os.Stderr, "agentrunner-doctor: --apply requires --init")
		os.Exit(2)
	}

	if *init {
		result, err := doctor.RunInit(ctx, doctor.ExecRunner{}, doctor.InitOptions{
			Repo:              *repo,
			Branch:            *branch,
			Namespace:         *namespace,
			KubeContext:       *kubeContext,
			SkipK8s:           *skipK8s,
			Init:              *init,
			Apply:             *apply,
			WorkflowRef:       *workflowRef,
			ReviewRunner:      *reviewRunner,
			AuthorRunner:      *authorRunner,
			ReviewBotLogin:    *reviewBotLogin,
			MergeBotAppID:     *mergeBotAppID,
			ResolveThreads:    *resolveThreads,
			WriteWorkflowsDir: *writeWorkflowsDir,
			Force:             *force,

			EgressStrictPrivateBlock: *egressStrictPrivateBlock,
		})
		if err != nil {
			// Print the plan even on hard failure so partial apply state and
			// the verification error are both visible to the operator.
			if result != nil {
				if *jsonOut {
					if err := result.FormatJSON(os.Stdout); err != nil {
						fmt.Fprintf(os.Stderr, "format json: %v\n", err)
					}
				} else {
					if err := result.FormatText(os.Stdout); err != nil {
						fmt.Fprintf(os.Stderr, "format text: %v\n", err)
					}
				}
			}
			fmt.Fprintf(os.Stderr, "agentrunner-doctor: %v\n", err)
			os.Exit(2)
		}
		if *jsonOut {
			if err := result.FormatJSON(os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "format json: %v\n", err)
				os.Exit(2)
			}
		} else {
			if err := result.FormatText(os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "format text: %v\n", err)
				os.Exit(2)
			}
		}
		// Exit 1 when apply-mode failed any action or verification found failures.
		failed := false
		for _, a := range result.Actions {
			if a.Status == "failed" {
				failed = true
				break
			}
		}
		if failed {
			os.Exit(1)
		}
		if result.Report != nil && result.Report.HasFailures(*strict) {
			os.Exit(1)
		}
		return
	}

	report, err := doctor.Run(ctx, doctor.ExecRunner{}, doctor.Options{
		Repo:                     *repo,
		Branch:                   *branch,
		Namespace:                *namespace,
		KubeContext:              *kubeContext,
		SkipK8s:                  *skipK8s,
		EgressProctorAddress:     *egressProctorAddress,
		EgressProctorCAConfigMap: *egressProctorCAConfigMap,
		KubernetesAPIEgressCIDRs: splitCSV(*kubernetesAPIEgressCIDRs),
		EgressStrictPrivateBlock: *egressStrictPrivateBlock,
		EgressGateAddress:        *egressGateAddress,
		EgressGateNamespace:      *egressGateNamespace,
		EgressGateDNSServers:     splitCSV(*egressGateDNSServers),
		EgressSinkAddress:        *egressSinkAddress,
		EgressSinkNamespace:      *egressSinkNamespace,
		GitHubBroker:             *ghBroker,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentrunner-doctor: %v\n", err)
		os.Exit(2)
	}

	if *jsonOut {
		if err := report.FormatJSON(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "format json: %v\n", err)
			os.Exit(2)
		}
	} else {
		if err := report.FormatText(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "format text: %v\n", err)
			os.Exit(2)
		}
	}

	if report.HasFailures(*strict) {
		os.Exit(1)
	}
}

// splitCSV splits a comma-separated flag value into trimmed non-empty entries.
func splitCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
