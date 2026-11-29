package doctor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

var expectedWorkflows = []string{
	"agent-review.yml",
	"agent-solve-issue.yml",
	"agent-fix-pr.yml",
	"agent-automerge.yml",
}

type repoMeta struct {
	DefaultBranch       string `json:"default_branch"`
	AllowAutoMerge      *bool  `json:"allow_auto_merge"`
	DeleteBranchOnMerge *bool  `json:"delete_branch_on_merge"`
	HTMLURL             string `json:"html_url"`
}

type runnerRef struct {
	Name string
	Role string // "review" or "author"
	From string
}

type workflowInfo struct {
	hasReview    bool
	hasSolve     bool
	hasFix       bool
	hasAutomerge bool
	runners      []runnerRef
}

type automergePolicy struct {
	DryRun                bool      `json:"dryRun"`
	RequireAgentAudit     bool      `json:"requireAgentAudit"`
	AllowedBranchPrefixes *[]string `json:"allowedBranchPrefixes"`
	OptInLabel            string    `json:"optInLabel"`
	BlockLabels           []string  `json:"blockLabels"`
	MaxChangedFiles       int       `json:"maxChangedFiles"`
	MaxChangedLines       int       `json:"maxChangedLines"`
	BlockedPaths          []string  `json:"blockedPaths"`
}

func ghAPI(ctx context.Context, runner CmdRunner, endpoint string) ([]byte, []byte, error) {
	return runner.Run(ctx, "gh", "api", endpoint)
}

func detectRepo(ctx context.Context, runner CmdRunner) (string, error) {
	stdout, stderr, err := runner.Run(ctx, "gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner")
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("detect repository via gh repo view: %s (pass --repo owner/name explicitly)", msg)
	}
	repo := strings.TrimSpace(string(stdout))
	if repo == "" || !strings.Contains(repo, "/") {
		return "", fmt.Errorf("unexpected repository identifier %q from gh repo view (pass --repo owner/name explicitly)", repo)
	}
	return repo, nil
}

func isNotFound(stderr []byte, err error) bool {
	combined := strings.ToLower(string(stderr) + " " + errString(err))
	return strings.Contains(combined, "404") || strings.Contains(combined, "not found")
}

func isForbidden(stderr []byte, err error) bool {
	combined := strings.ToLower(string(stderr) + " " + errString(err))
	return strings.Contains(combined, "403") ||
		strings.Contains(combined, "forbidden") ||
		strings.Contains(combined, "must have admin") ||
		strings.Contains(combined, "not accessible")
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func checkGitHubRepo(ctx context.Context, runner CmdRunner, opts Options, report *Report) (repoMeta, error) {
	var meta repoMeta
	stdout, stderr, err := ghAPI(ctx, runner, "repos/"+opts.Repo)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return meta, fmt.Errorf("fetch repository metadata for %s: %s", opts.Repo, msg)
	}
	if err := json.Unmarshal(stdout, &meta); err != nil {
		return meta, fmt.Errorf("parse repository metadata for %s: %w", opts.Repo, err)
	}

	if strings.TrimSpace(report.Branch) == "" {
		report.Branch = meta.DefaultBranch
	}

	if meta.DeleteBranchOnMerge == nil {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.delete_branch_on_merge",
			Status:   StatusWarn,
			Message:  "unable to verify delete_branch_on_merge (omitted by GitHub API for non-admin tokens)",
			Hint:     "Verify 'Automatically delete head branches' is enabled in GitHub repo Settings -> General (or run with an admin token).",
		})
	} else if *meta.DeleteBranchOnMerge {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.delete_branch_on_merge",
			Status:   StatusPass,
			Message:  "delete_branch_on_merge is enabled",
		})
	} else {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.delete_branch_on_merge",
			Status:   StatusWarn,
			Message:  "delete_branch_on_merge is disabled",
			Hint:     "Enable 'Automatically delete head branches' in GitHub repo Settings -> General to keep bot/* branches clean.",
		})
	}

	checkRepoRulesets(ctx, runner, opts.Repo, report.Branch, meta.DefaultBranch, report)
	return meta, nil
}

type rulesetSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Target      string `json:"target"`
	Enforcement string `json:"enforcement"`
}

type rulesetDetail struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Target      string `json:"target"`
	Enforcement string `json:"enforcement"`
	Conditions  struct {
		RefName struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"ref_name"`
	} `json:"conditions"`
	BypassActors []struct {
		ActorID   int64  `json:"actor_id"`
		ActorType string `json:"actor_type"`
	} `json:"bypass_actors"`
	Rules []struct {
		Type       string `json:"type"`
		Parameters struct {
			RequiredApprovingReviewCount int  `json:"required_approving_review_count"`
			DismissStaleReviewsOnPush    bool `json:"dismiss_stale_reviews_on_push"`
		} `json:"parameters"`
	} `json:"rules"`
}

func checkRepoRulesets(ctx context.Context, runner CmdRunner, ownerRepo, branch, defaultBranch string, report *Report) {
	stdout, stderr, err := ghAPI(ctx, runner, fmt.Sprintf("repos/%s/rulesets?includes_parents=true", ownerRepo))
	if err != nil {
		if isForbidden(stderr, err) || isNotFound(stderr, err) {
			report.Add(Check{
				Category: CategoryGitHubRepo,
				ID:       "repo.rulesets",
				Status:   StatusWarn,
				Message:  "unable to inspect repository rulesets (requires admin/ruleset read permission)",
				Hint:     "Verify a branch ruleset on the default branch requires PRs with at least 1 approving review.",
			})
			return
		}
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.rulesets",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("failed to list rulesets: %s", strings.TrimSpace(string(stderr))),
			Hint:     "Check gh CLI authentication and repository permissions.",
		})
		return
	}

	var list []rulesetSummary
	if err := json.Unmarshal(stdout, &list); err != nil {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.rulesets",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("failed to parse rulesets response: %v", err),
		})
		return
	}

	foundPRRule := false
	bestApprovals := 0
	var matchedNames []string
	var maxBypass int
	staleDismiss := false

	for _, rs := range list {
		if rs.Enforcement != "active" {
			continue
		}
		if rs.Target != "" && rs.Target != "branch" {
			continue
		}
		dOut, _, dErr := ghAPI(ctx, runner, fmt.Sprintf("repos/%s/rulesets/%d", ownerRepo, rs.ID))
		if dErr != nil {
			continue
		}
		var detail rulesetDetail
		if err := json.Unmarshal(dOut, &detail); err != nil {
			continue
		}
		if !rulesetTargetsBranch(detail.Conditions.RefName.Include, detail.Conditions.RefName.Exclude, branch, defaultBranch) {
			continue
		}
		for _, rule := range detail.Rules {
			if rule.Type != "pull_request" {
				continue
			}
			foundPRRule = true
			matchedNames = append(matchedNames, detail.Name)
			if rule.Parameters.RequiredApprovingReviewCount >= bestApprovals {
				bestApprovals = rule.Parameters.RequiredApprovingReviewCount
			}
			if rule.Parameters.DismissStaleReviewsOnPush {
				staleDismiss = true
			}
			if len(detail.BypassActors) > maxBypass {
				maxBypass = len(detail.BypassActors)
			}
		}
	}

	if foundPRRule && bestApprovals >= 1 {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.ruleset_pr_protection",
			Status:   StatusPass,
			Message: fmt.Sprintf("active branch ruleset (%s) targets %s with required_approving_review_count=%d, dismiss_stale=%v, bypass_actors=%d",
				strings.Join(matchedNames, ", "), branch, bestApprovals, staleDismiss, maxBypass),
		})
		return
	}

	msg := fmt.Sprintf("no active PR ruleset requiring >= 1 approval targets %s", branch)
	if foundPRRule {
		msg = fmt.Sprintf("active PR ruleset (%s) targets %s with required_approving_review_count=%d (< 1)",
			strings.Join(matchedNames, ", "), branch, bestApprovals)
	}
	report.Add(Check{
		Category: CategoryGitHubRepo,
		ID:       "repo.ruleset_pr_protection",
		Status:   StatusWarn,
		Message:  msg,
		Hint:     fmt.Sprintf("Add an active branch ruleset on %s requiring pull requests with >= 1 approving review.", branch),
	})
}

func rulesetTargetsBranch(include, exclude []string, branch, defaultBranch string) bool {
	for _, ex := range exclude {
		if refPatternMatches(ex, branch, defaultBranch) {
			return false
		}
	}
	for _, inc := range include {
		if refPatternMatches(inc, branch, defaultBranch) {
			return true
		}
	}
	return false
}

func refPatternMatches(pattern, branch, defaultBranch string) bool {
	switch pattern {
	case "~ALL":
		return true
	case "~DEFAULT_BRANCH":
		return defaultBranch != "" && branch == defaultBranch
	}
	targetRef := "refs/heads/" + branch
	if pattern == targetRef {
		return true
	}
	if strings.HasSuffix(pattern, "/**") && strings.HasPrefix(targetRef, strings.TrimSuffix(pattern, "**")) {
		return true
	}
	return matchRefGlob(pattern, targetRef)
}

// matchRefGlob matches GitHub ruleset ref_name patterns where `*` matches across `/`.
func matchRefGlob(pattern, s string) bool {
	p, t := 0, 0
	starIdx, matchIdx := -1, 0
	for t < len(s) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[t]) {
			p++
			t++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = t
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			t = matchIdx
		} else {
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

type contentEntry struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

func checkWorkflowsAndPolicy(ctx context.Context, runner CmdRunner, ownerRepo, branch string, meta repoMeta, report *Report) workflowInfo {
	var info workflowInfo
	presentFiles := make(map[string]bool)

	stdout, stderr, err := ghAPI(ctx, runner, fmt.Sprintf("repos/%s/contents/.github/workflows?ref=%s", ownerRepo, branch))
	if err != nil {
		if !isNotFound(stderr, err) {
			report.Add(Check{
				Category: CategoryWorkflows,
				ID:       "workflows.list",
				Status:   StatusWarn,
				Message:  fmt.Sprintf("failed to list .github/workflows on %s: %s", branch, strings.TrimSpace(string(stderr))),
			})
		}
	} else {
		var entries []contentEntry
		if err := json.Unmarshal(stdout, &entries); err == nil {
			for _, e := range entries {
				presentFiles[e.Name] = true
			}
		}
	}

	runnerMap := make(map[string]runnerRef)

	for _, wfName := range expectedWorkflows {
		if !presentFiles[wfName] {
			report.Add(Check{
				Category: CategoryWorkflows,
				ID:       "workflow." + wfName,
				Status:   StatusWarn,
				Message:  fmt.Sprintf(".github/workflows/%s not found on %s", wfName, branch),
				Hint:     fmt.Sprintf("Add .github/workflows/%s on %s to enable this stage of the autonomous loop.", wfName, branch),
			})
			continue
		}

		switch wfName {
		case "agent-review.yml":
			info.hasReview = true
		case "agent-solve-issue.yml":
			info.hasSolve = true
		case "agent-fix-pr.yml":
			info.hasFix = true
		case "agent-automerge.yml":
			info.hasAutomerge = true
		}

		raw, err := fetchRepoFileContent(ctx, runner, ownerRepo, ".github/workflows/"+wfName, branch)
		if err != nil {
			report.Add(Check{
				Category: CategoryWorkflows,
				ID:       "workflow." + wfName,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("present on %s but failed to read content: %v", branch, err),
			})
			continue
		}

		mode, refs, parseErr := inspectWorkflowYAML(wfName, raw)
		if parseErr != nil {
			report.Add(Check{
				Category: CategoryWorkflows,
				ID:       "workflow." + wfName,
				Status:   StatusWarn,
				Message:  fmt.Sprintf("present on %s but YAML parse failed: %v", branch, parseErr),
			})
			continue
		}

		var refSummaries []string
		for _, ref := range refs {
			key := ref.Name + "|" + ref.Role
			if _, exists := runnerMap[key]; !exists {
				runnerMap[key] = ref
			}
			refSummaries = append(refSummaries, fmt.Sprintf("%s (%s)", ref.Name, ref.Role))
		}
		sort.Strings(refSummaries)
		runnerDesc := "no self-hosted runner input detected"
		if len(refSummaries) > 0 {
			runnerDesc = "runners: " + strings.Join(refSummaries, ", ")
		}

		report.Add(Check{
			Category: CategoryWorkflows,
			ID:       "workflow." + wfName,
			Status:   StatusPass,
			Message:  fmt.Sprintf("present on %s (%s; %s)", branch, mode, runnerDesc),
		})
	}

	var keys []string
	for k := range runnerMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		info.runners = append(info.runners, runnerMap[k])
	}

	// Evaluate allow_auto_merge once we know whether agent-automerge.yml exists.
	if meta.AllowAutoMerge == nil {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.allow_auto_merge",
			Status:   StatusWarn,
			Message:  "unable to verify allow_auto_merge (omitted by GitHub API for non-admin tokens)",
			Hint:     "Verify 'Allow auto-merge' is enabled in GitHub repo Settings -> General (or run with an admin token).",
		})
	} else if *meta.AllowAutoMerge {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.allow_auto_merge",
			Status:   StatusPass,
			Message:  "allow_auto_merge is enabled",
		})
	} else if info.hasAutomerge {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.allow_auto_merge",
			Status:   StatusFail,
			Message:  "allow_auto_merge is disabled while agent-automerge.yml is present",
			Hint:     "Enable 'Allow auto-merge' in GitHub repo Settings -> General (gh repo edit --enable-auto-merge).",
		})
	} else {
		report.Add(Check{
			Category: CategoryGitHubRepo,
			ID:       "repo.allow_auto_merge",
			Status:   StatusWarn,
			Message:  "allow_auto_merge is disabled",
			Hint:     "Enable 'Allow auto-merge' before adopting agent-automerge.yml.",
		})
	}

	policyBranch := strings.TrimSpace(meta.DefaultBranch)
	if policyBranch == "" {
		policyBranch = branch
	}
	checkAutomergePolicy(ctx, runner, ownerRepo, policyBranch, info.hasAutomerge, report)
	return info
}

func fetchRepoFileContent(ctx context.Context, runner CmdRunner, ownerRepo, path, branch string) ([]byte, error) {
	stdout, stderr, err := ghAPI(ctx, runner, fmt.Sprintf("repos/%s/contents/%s?ref=%s", ownerRepo, path, branch))
	if err != nil {
		if isNotFound(stderr, err) {
			return nil, fmt.Errorf("not found")
		}
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s", msg)
	}
	var entry contentEntry
	if err := json.Unmarshal(stdout, &entry); err != nil {
		return nil, fmt.Errorf("parse contents JSON: %w", err)
	}
	cleaned := strings.ReplaceAll(strings.ReplaceAll(entry.Content, "\n", ""), "\r", "")
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode base64 content: %w", err)
	}
	return raw, nil
}

type parsedWorkflow struct {
	Jobs map[string]struct {
		Uses   string         `json:"uses"`
		RunsOn any            `json:"runs-on"`
		With   map[string]any `json:"with"`
	} `json:"jobs"`
}

func inspectWorkflowYAML(wfName string, raw []byte) (string, []runnerRef, error) {
	var wf parsedWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return "", nil, err
	}

	mode := "inline"
	var refs []runnerRef

	var jobIDs []string
	for id := range wf.Jobs {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)

	for _, jobID := range jobIDs {
		job := wf.Jobs[jobID]
		if strings.Contains(job.Uses, "reusable-") {
			mode = "reusable"
		}
		if r, ok := stringVal(job.With["runner"]); ok {
			role := "author"
			if wfName == "agent-review.yml" {
				role = "review"
			}
			refs = append(refs, runnerRef{Name: r, Role: role, From: wfName})
		}
		if r, ok := stringVal(job.With["review-runner"]); ok {
			refs = append(refs, runnerRef{Name: r, Role: "review", From: wfName})
		}
		if r, ok := stringVal(job.RunsOn); ok && isSelfHostedRunnerLabel(r) {
			role := "author"
			if wfName == "agent-review.yml" || jobID == "audit" || jobID == "review" {
				role = "review"
			}
			refs = append(refs, runnerRef{Name: r, Role: role, From: wfName})
		}
	}

	return mode, refs, nil
}

func stringVal(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "${{") {
		return "", false
	}
	return s, true
}

func isSelfHostedRunnerLabel(label string) bool {
	lower := strings.ToLower(strings.TrimSpace(label))
	if lower == "" {
		return false
	}
	for _, prefix := range []string{"ubuntu-", "macos-", "windows-"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

func checkAutomergePolicy(ctx context.Context, runner CmdRunner, ownerRepo, branch string, hasAutomerge bool, report *Report) {
	raw, err := fetchRepoFileContent(ctx, runner, ownerRepo, ".github/automerge-policy.json", branch)
	if err != nil {
		if err.Error() == "not found" {
			if hasAutomerge {
				report.Add(Check{
					Category: CategoryPolicy,
					ID:       "policy.valid_json",
					Status:   StatusFail,
					Message:  fmt.Sprintf(".github/automerge-policy.json missing on %s while agent-automerge.yml is present", branch),
					Hint:     fmt.Sprintf("Commit .github/automerge-policy.json on %s (reusable-automerge reads policy exclusively from the default branch).", branch),
				})
			} else {
				report.Add(Check{
					Category: CategoryPolicy,
					ID:       "policy.valid_json",
					Status:   StatusSkip,
					Message:  fmt.Sprintf(".github/automerge-policy.json not present on %s (and agent-automerge.yml is absent)", branch),
				})
			}
			return
		}
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.valid_json",
			Status:   StatusFail,
			Message:  fmt.Sprintf("failed to fetch .github/automerge-policy.json on %s: %v", branch, err),
		})
		return
	}

	var policy automergePolicy
	if err := json.Unmarshal(raw, &policy); err != nil {
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.valid_json",
			Status:   StatusFail,
			Message:  fmt.Sprintf(".github/automerge-policy.json is invalid JSON: %v", err),
			Hint:     "Fix JSON syntax in .github/automerge-policy.json on the default branch.",
		})
		return
	}

	report.Add(Check{
		Category: CategoryPolicy,
		ID:       "policy.valid_json",
		Status:   StatusPass,
		Message: fmt.Sprintf("valid JSON on %s (dryRun=%v, requireAgentAudit=%v, optInLabel=%q, maxChangedFiles=%d, maxChangedLines=%d)",
			branch, policy.DryRun, policy.RequireAgentAudit, policy.OptInLabel, policy.MaxChangedFiles, policy.MaxChangedLines),
	})

	if policy.AllowedBranchPrefixes == nil {
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.branch_prefixes",
			Status:   StatusPass,
			Message:  `allowedBranchPrefixes omitted (policy gate defaults to ["bot/"])`,
		})
	} else if len(*policy.AllowedBranchPrefixes) > 0 {
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.branch_prefixes",
			Status:   StatusPass,
			Message:  fmt.Sprintf("allowedBranchPrefixes configured: %v", *policy.AllowedBranchPrefixes),
		})
	} else {
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.branch_prefixes",
			Status:   StatusFail,
			Message:  "allowedBranchPrefixes is explicitly empty (policy gate will reject all PRs)",
			Hint:     `Set "allowedBranchPrefixes": ["bot/"] (or omit the key to use the default) in .github/automerge-policy.json.`,
		})
	}

	hasGitHubBlocked := false
	hasCodeownersBlocked := false
	for _, p := range policy.BlockedPaths {
		switch p {
		case ".github/**":
			hasGitHubBlocked = true
		case "**/CODEOWNERS":
			hasCodeownersBlocked = true
		}
	}
	var missing []string
	if !hasGitHubBlocked {
		missing = append(missing, ".github/**")
	}
	if !hasCodeownersBlocked {
		missing = append(missing, "**/CODEOWNERS")
	}
	if len(missing) == 0 {
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.blocked_paths",
			Status:   StatusPass,
			Message:  fmt.Sprintf("blockedPaths covers critical paths (.github/**, **/CODEOWNERS; total %d rules)", len(policy.BlockedPaths)),
		})
	} else {
		report.Add(Check{
			Category: CategoryPolicy,
			ID:       "policy.blocked_paths",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("blockedPaths is missing recommended protections: %s", strings.Join(missing, ", ")),
			Hint:     `Add ".github/**" and "**/CODEOWNERS" to blockedPaths in .github/automerge-policy.json.`,
		})
	}
}

type actionsVarsResp struct {
	Variables []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"variables"`
}

type actionsSecretsResp struct {
	Secrets []struct {
		Name string `json:"name"`
	} `json:"secrets"`
}

func checkGitHubActionsConfig(ctx context.Context, runner CmdRunner, ownerRepo string, wfInfo workflowInfo, report *Report) {
	vars := make(map[string]string)
	vOut, vErr, err := ghAPI(ctx, runner, fmt.Sprintf("repos/%s/actions/variables?per_page=100", ownerRepo))
	if err != nil {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.variables_access",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("unable to list Actions variables: %s", strings.TrimSpace(string(vErr))),
			Hint:     "Ensure token has Actions read permission or check Settings -> Secrets and variables -> Actions manually.",
		})
	} else {
		var resp actionsVarsResp
		if err := json.Unmarshal(vOut, &resp); err != nil {
			report.Add(Check{
				Category: CategoryGitHubActions,
				ID:       "actions.variables_access",
				Status:   StatusWarn,
				Message:  fmt.Sprintf("failed to parse Actions variables response: %v", err),
				Hint:     "Verify gh api output for /actions/variables manually.",
			})
		} else {
			for _, v := range resp.Variables {
				vars[v.Name] = v.Value
			}
			checkReviewBotVar(vars, report)
			checkMergeBotAppVar(vars, wfInfo, report)
		}
	}

	mergeBotAppIDSet := strings.TrimSpace(vars["MERGE_BOT_APP_ID"]) != ""

	secrets := make(map[string]bool)
	sOut, sErr, err := ghAPI(ctx, runner, fmt.Sprintf("repos/%s/actions/secrets?per_page=100", ownerRepo))
	if err != nil {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.secrets_access",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("unable to list Actions secrets: %s", strings.TrimSpace(string(sErr))),
			Hint:     "Ensure token has Actions read permission or verify MERGE_BOT_PRIVATE_KEY in repo Settings.",
		})
	} else {
		var resp actionsSecretsResp
		if err := json.Unmarshal(sOut, &resp); err != nil {
			report.Add(Check{
				Category: CategoryGitHubActions,
				ID:       "actions.secrets_access",
				Status:   StatusWarn,
				Message:  fmt.Sprintf("failed to parse Actions secrets response: %v", err),
				Hint:     "Verify gh api output for /actions/secrets manually.",
			})
		} else {
			for _, s := range resp.Secrets {
				secrets[s.Name] = true
			}
			checkMergeBotSecret(secrets, wfInfo, mergeBotAppIDSet, report)
		}
	}
}

func checkReviewBotVar(vars map[string]string, report *Report) {
	val, ok := vars["AGENT_REVIEW_BOT_LOGIN"]
	if !ok || strings.TrimSpace(val) == "" {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.var.agent_review_bot_login",
			Status:   StatusWarn,
			Message:  "Actions variable AGENT_REVIEW_BOT_LOGIN is not set (workflows fall back to trusted-maintainer review gating)",
			Hint:     "Set repository Actions variable AGENT_REVIEW_BOT_LOGIN to your review GitHub App login (e.g. my-review-app[bot]) to enable bot review auto-triggering.",
		})
		return
	}
	if !strings.HasSuffix(val, "[bot]") {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.var.agent_review_bot_login",
			Status:   StatusWarn,
			Message:  fmt.Sprintf("AGENT_REVIEW_BOT_LOGIN=%q does not end with [bot]", val),
			Hint:     "GitHub App review logins normally end with '[bot]' (matching pull_request_review.user.login).",
		})
		return
	}
	report.Add(Check{
		Category: CategoryGitHubActions,
		ID:       "actions.var.agent_review_bot_login",
		Status:   StatusPass,
		Message:  fmt.Sprintf("AGENT_REVIEW_BOT_LOGIN=%s", val),
	})
}

func checkMergeBotAppVar(vars map[string]string, wfInfo workflowInfo, report *Report) {
	val, ok := vars["MERGE_BOT_APP_ID"]
	if ok && strings.TrimSpace(val) != "" {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.var.merge_bot_app_id",
			Status:   StatusPass,
			Message:  fmt.Sprintf("MERGE_BOT_APP_ID=%s", val),
		})
		return
	}
	if wfInfo.hasAutomerge {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.var.merge_bot_app_id",
			Status:   StatusWarn,
			Message:  "Actions variable MERGE_BOT_APP_ID is not set (reusable-automerge falls back to github.token)",
			Hint:     "Set repository Actions variable MERGE_BOT_APP_ID (with MERGE_BOT_PRIVATE_KEY) to use a dedicated merge-bot App for approvals/merges.",
		})
		return
	}
	report.Add(Check{
		Category: CategoryGitHubActions,
		ID:       "actions.var.merge_bot_app_id",
		Status:   StatusSkip,
		Message:  "MERGE_BOT_APP_ID not set (agent-automerge.yml absent)",
	})
}

func checkMergeBotSecret(secrets map[string]bool, wfInfo workflowInfo, mergeBotAppIDSet bool, report *Report) {
	if secrets["MERGE_BOT_PRIVATE_KEY"] {
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.secret.merge_bot_private_key",
			Status:   StatusPass,
			Message:  "Actions secret MERGE_BOT_PRIVATE_KEY is configured",
		})
		return
	}
	if wfInfo.hasAutomerge {
		if mergeBotAppIDSet {
			report.Add(Check{
				Category: CategoryGitHubActions,
				ID:       "actions.secret.merge_bot_private_key",
				Status:   StatusFail,
				Message:  "Actions secret MERGE_BOT_PRIVATE_KEY is missing while MERGE_BOT_APP_ID is configured",
				Hint:     "Add the merge-bot GitHub App private key PEM as repository Actions secret MERGE_BOT_PRIVATE_KEY.",
			})
			return
		}
		report.Add(Check{
			Category: CategoryGitHubActions,
			ID:       "actions.secret.merge_bot_private_key",
			Status:   StatusWarn,
			Message:  "Actions secret MERGE_BOT_PRIVATE_KEY is not set (optional while MERGE_BOT_APP_ID is unset; automerge falls back to github.token)",
			Hint:     "Add MERGE_BOT_PRIVATE_KEY alongside MERGE_BOT_APP_ID if using a dedicated merge-bot GitHub App.",
		})
		return
	}
	report.Add(Check{
		Category: CategoryGitHubActions,
		ID:       "actions.secret.merge_bot_private_key",
		Status:   StatusSkip,
		Message:  "MERGE_BOT_PRIVATE_KEY not set (agent-automerge.yml absent)",
	})
}
