package doctor

import (
	"context"
	"fmt"
	"strings"
)

// Run executes all read-only preflight checks and returns the aggregated Report.
func Run(ctx context.Context, runner CmdRunner, opts Options) (*Report, error) {
	if runner == nil {
		runner = ExecRunner{}
	}

	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		detected, err := detectRepo(ctx, runner)
		if err != nil {
			return nil, err
		}
		repo = detected
	}
	if strings.Count(repo, "/") != 1 {
		return nil, fmt.Errorf("invalid --repo %q (expected owner/name)", repo)
	}
	opts.Repo = repo

	report := &Report{
		Repo:        opts.Repo,
		Branch:      strings.TrimSpace(opts.Branch),
		Namespace:   strings.TrimSpace(opts.Namespace),
		KubeContext: strings.TrimSpace(opts.KubeContext),
	}

	meta, err := checkGitHubRepo(ctx, runner, opts, report)
	if err != nil {
		return nil, err
	}

	wfInfo := checkWorkflowsAndPolicy(ctx, runner, opts.Repo, report.Branch, meta, report)
	checkGitHubActionsConfig(ctx, runner, opts.Repo, wfInfo, report)
	checkKubernetes(ctx, runner, opts, opts.Repo, wfInfo, report)

	return report, nil
}
