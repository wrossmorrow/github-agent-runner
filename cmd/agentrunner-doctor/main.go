// Command agentrunner-doctor verifies that a GitHub repository and its
// Kubernetes/ARC runners are configured for the autonomous agent loop.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/doctor"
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
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	report, err := doctor.Run(ctx, doctor.ExecRunner{}, doctor.Options{
		Repo:        *repo,
		Branch:      *branch,
		Namespace:   *namespace,
		KubeContext: *kubeContext,
		SkipK8s:     *skipK8s,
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
