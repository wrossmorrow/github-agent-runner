package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// loopLabels are the labels the autonomous loop expects to exist on the repo.
var loopLabels = []string{
	"automerge",
	"needs-human",
	"do-not-merge",
	"skip-automerge",
	"agent-autoloop",
	"skip-agent-review",
	"skip-agent-fix",
}

// InitOptions configures a dry-run/apply onboarding run of agentrunner-doctor.
type InitOptions struct {
	Repo              string // owner/name (defaults to current repo via gh)
	Branch            string // optional target branch (doctor report only)
	Namespace         string
	KubeContext       string
	SkipK8s           bool
	Init              bool   // --init
	Apply             bool   // --apply
	WorkflowRef       string // --workflow-ref (default "v0")
	ReviewRunner      string // --review-runner (default "<repo>-review")
	AuthorRunner      string // --author-runner (default "<repo>-author")
	ReviewBotLogin    string // --review-bot-login (optional)
	MergeBotAppID     string // --merge-bot-app-id (optional)
	ResolveThreads    bool   // --resolve-threads
	WriteWorkflowsDir string // --write-workflows-dir (optional)
	Force             bool   // --force
	// EgressStrictPrivateBlock mirrors the --egress-strict-private-block
	// render/controller flag (default on, EGR-05b); forwarded to the final
	// verification report so the EGR-05b opt-out warning reflects the
	// operator's configuration (WARN only on an explicit false).
	EgressStrictPrivateBlock bool
}

// InitAction is a single planned (or completed) mutation step.
type InitAction struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Status      string `json:"status"` // "planned" | "skipped" | "applied" | "failed"
	Detail      string `json:"detail,omitempty"`
}

// InitResult is the full outcome of an --init run, dry-run or applied.
type InitResult struct {
	Repo              string       `json:"repo"`
	Branch            string       `json:"branch,omitempty"`
	Apply             bool         `json:"apply"`
	WriteWorkflowsDir string       `json:"writeWorkflowsDir,omitempty"`
	Actions           []InitAction `json:"actions"`
	Warnings          []string     `json:"warnings,omitempty"`
	NextSteps         []string     `json:"nextSteps,omitempty"`
	Report            *Report      `json:"report,omitempty"`
}

// ValidateWorkflowRef reports whether ref is safe to embed in a
// `uses: ...@<ref>` line (safe Git ref characters only).
func ValidateWorkflowRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return errors.New("workflow ref must not be empty")
	}
	if len(ref) > 128 {
		return fmt.Errorf("workflow ref %q exceeds 128 characters", ref)
	}
	if strings.Contains(ref, "..") {
		return fmt.Errorf("workflow ref %q must not contain '..'", ref)
	}
	if strings.Contains(ref, "@{") {
		return fmt.Errorf("workflow ref %q must not contain '@{'", ref)
	}
	if strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.Contains(ref, "//") {
		return fmt.Errorf("workflow ref %q must not start/end with '/' or contain '//'", ref)
	}
	if strings.HasPrefix(ref, ".") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("workflow ref %q has an invalid prefix/suffix", ref)
	}
	if strings.HasSuffix(ref, ".") {
		return fmt.Errorf("workflow ref %q must not end with '.'", ref)
	}
	for _, component := range strings.Split(ref, "/") {
		if component == "." || component == ".." || strings.HasPrefix(component, ".") || strings.HasSuffix(component, ".") {
			return fmt.Errorf("workflow ref %q contains an invalid '.' component", ref)
		}
	}
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`).MatchString(ref) {
		return fmt.Errorf("workflow ref %q contains unsafe characters (allowed: [A-Za-z0-9._/-])", ref)
	}
	return nil
}

var errApplyWithoutInit = errors.New("--apply requires --init")

// ValidateInitOptions rejects structurally invalid --init options.
func ValidateInitOptions(opts InitOptions) error {
	if opts.Apply && !opts.Init {
		return errApplyWithoutInit
	}
	if !opts.Init {
		return errors.New("--init is required to run onboarding apply/preview mode")
	}
	if ref := strings.TrimSpace(opts.WorkflowRef); ref == "" {
		return errors.New("workflow ref must not be empty")
	} else if err := ValidateWorkflowRef(ref); err != nil {
		return err
	}
	return nil
}

func repoNameFrom(repo string) string {
	parts := strings.Split(repo, "/")
	name := parts[len(parts)-1]
	return strings.TrimSuffix(name, ".git")
}

type initPlanContext struct {
	meta          repoMeta
	labelsPresent []string // names currently present
	variables     map[string]string
	repoName      string
}

// RunInit builds the onboarding plan, prints it (dry-run) or executes it
// (--apply), and returns the result. In dry-run mode it performs zero mutating
// commands and writes no files.
func RunInit(ctx context.Context, runner CmdRunner, opts InitOptions) (*InitResult, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	if err := ValidateInitOptions(opts); err != nil {
		return nil, err
	}

	opts.WorkflowRef = strings.TrimSpace(opts.WorkflowRef)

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
	repoName := repoNameFrom(repo)

	if strings.TrimSpace(opts.ReviewRunner) == "" {
		opts.ReviewRunner = repoName + "-review"
	}
	if strings.TrimSpace(opts.AuthorRunner) == "" {
		opts.AuthorRunner = repoName + "-author"
	}

	result := &InitResult{
		Repo:              repo,
		Branch:            strings.TrimSpace(opts.Branch),
		Apply:             opts.Apply,
		WriteWorkflowsDir: strings.TrimSpace(opts.WriteWorkflowsDir),
	}

	pc, err := buildInitPlanContext(ctx, runner, repo, opts, result)
	if err != nil {
		return nil, err
	}

	// Repo settings.
	settingsNeed := metaNeedsSettings(pc.meta)
	settingsAction := InitAction{
		ID:     "repo.settings",
		Status: "planned",
	}
	if !settingsNeed {
		settingsAction.Status = "skipped"
		settingsAction.Detail = "allow_auto_merge and delete_branch_on_merge already enabled"
		settingsAction.Description = "no repo settings changes needed"
	} else {
		var want []string
		if metaAllowAutoMerge(pc.meta) == false {
			want = append(want, "allow_auto_merge")
		}
		if metaDeleteBranch(pc.meta) == false {
			want = append(want, "delete_branch_on_merge")
		}
		settingsAction.Description = "enable " + strings.Join(want, " and ")
		settingsAction.Detail = "gh api -X PATCH repos/" + repo
	}
	result.Actions = append(result.Actions, settingsAction)

	// Labels.
	for _, label := range loopLabels {
		if containsString(pc.labelsPresent, label) {
			result.Actions = append(result.Actions, InitAction{
				ID:          "label." + label,
				Description: "ensure label " + label,
				Status:      "skipped",
				Detail:      "label already exists",
			})
			continue
		}
		result.Actions = append(result.Actions, InitAction{
			ID:          "label." + label,
			Description: "ensure label " + label,
			Status:      "planned",
			Detail:      "gh label create --repo " + repo + " --force " + label,
		})
	}

	// Actions variables.
	if opts.ReviewBotLogin != "" {
		cur := strings.TrimSpace(pc.variables["AGENT_REVIEW_BOT_LOGIN"])
		if cur == opts.ReviewBotLogin {
			result.Actions = append(result.Actions, InitAction{
				ID:          "actions.var.AGENT_REVIEW_BOT_LOGIN",
				Description: "set Actions variable AGENT_REVIEW_BOT_LOGIN",
				Status:      "skipped",
				Detail:      "already set",
			})
		} else {
			result.Actions = append(result.Actions, InitAction{
				ID:          "actions.var.AGENT_REVIEW_BOT_LOGIN",
				Description: "set Actions variable AGENT_REVIEW_BOT_LOGIN",
				Status:      "planned",
				Detail:      "gh variable set AGENT_REVIEW_BOT_LOGIN --repo " + repo,
			})
		}
	}
	if opts.MergeBotAppID != "" {
		cur := strings.TrimSpace(pc.variables["MERGE_BOT_APP_ID"])
		if cur == opts.MergeBotAppID {
			result.Actions = append(result.Actions, InitAction{
				ID:          "actions.var.MERGE_BOT_APP_ID",
				Description: "set Actions variable MERGE_BOT_APP_ID",
				Status:      "skipped",
				Detail:      "already set",
			})
		} else {
			result.Actions = append(result.Actions, InitAction{
				ID:          "actions.var.MERGE_BOT_APP_ID",
				Description: "set Actions variable MERGE_BOT_APP_ID",
				Status:      "planned",
				Detail:      "gh variable set MERGE_BOT_APP_ID --repo " + repo,
			})
		}
	}

	// Local scaffolding (dry-run only plans; writes happen on apply).
	if strings.TrimSpace(opts.WriteWorkflowsDir) != "" {
		plannedFiles := workflowFileList(repo, opts)
		planned := make([]string, 0, len(plannedFiles))
		for _, f := range plannedFiles {
			full := filepath.Join(opts.WriteWorkflowsDir, f)
			if _, err := os.Stat(full); err != nil {
				planned = append(planned, "new "+f)
			} else if !opts.Force {
				planned = append(planned, "skip "+f+" (exists)")
			} else {
				planned = append(planned, "overwrite "+f)
			}
		}
		result.Actions = append(result.Actions, InitAction{
			ID:          "files.scaffold",
			Description: "write .github/workflows/*.yml and .github/automerge-policy.json into " + opts.WriteWorkflowsDir,
			Status:      "planned",
			Detail:      strings.Join(planned, "; "),
		})
	}

	// Warnings and next-step hints.
	if opts.ReviewBotLogin != "" && !strings.HasSuffix(opts.ReviewBotLogin, "[bot]") {
		result.Warnings = append(result.Warnings, fmt.Sprintf("AGENT_REVIEW_BOT_LOGIN=%q does not end with [bot]", opts.ReviewBotLogin))
	}
	addManualHints(ctx, runner, repo, result, opts)

	if !opts.Apply {
		return result, nil
	}

	// Apply: execute each planned action.
	for i := range result.Actions {
		a := &result.Actions[i]
		if a.Status != "planned" {
			continue
		}
		switch a.ID {
		case "repo.settings":
			if err := applyRepoSettings(ctx, runner, repo, pc.meta); err != nil {
				a.Status = "failed"
				a.Detail = err.Error()
			} else {
				a.Status = "applied"
				a.Detail = "repo settings enabled"
			}
		case "files.scaffold":
			applied, err := applyWorkflowScaffold(opts, a)
			if err != nil {
				a.Status = "failed"
				a.Detail = err.Error()
			} else {
				a.Status = applied
			}
		default:
			parts := strings.SplitN(a.ID, ".", 2)
			if len(parts) == 2 && parts[0] == "label" {
				label := parts[1]
				if err := applyLabel(ctx, runner, repo, label); err != nil {
					a.Status = "failed"
					a.Detail = err.Error()
				} else {
					a.Status = "applied"
					a.Detail = "label created"
				}
				continue
			}
			if strings.HasPrefix(a.ID, "actions.var.") {
				name := strings.TrimPrefix(a.ID, "actions.var.")
				value := ""
				switch name {
				case "AGENT_REVIEW_BOT_LOGIN":
					value = opts.ReviewBotLogin
				case "MERGE_BOT_APP_ID":
					value = opts.MergeBotAppID
				}
				if err := applyVariable(ctx, runner, repo, name, value); err != nil {
					a.Status = "failed"
					a.Detail = err.Error()
				} else {
					a.Status = "applied"
					a.Detail = "variable set"
				}
				continue
			}
			a.Status = "failed"
			a.Detail = "unknown action " + a.ID
		}
	}

	// Final read-only verification report.
	report, err := Run(ctx, runner, Options{
		Repo:                     opts.Repo,
		Branch:                   opts.Branch,
		Namespace:                opts.Namespace,
		KubeContext:              opts.KubeContext,
		SkipK8s:                  opts.SkipK8s,
		EgressStrictPrivateBlock: opts.EgressStrictPrivateBlock,
	})
	if err != nil {
		return result, fmt.Errorf("verification report after --init --apply: %w", err)
	}
	result.Report = report
	return result, nil
}

func metaAllowAutoMerge(meta repoMeta) bool {
	return meta.AllowAutoMerge != nil && *meta.AllowAutoMerge
}

func metaDeleteBranch(meta repoMeta) bool {
	return meta.DeleteBranchOnMerge != nil && *meta.DeleteBranchOnMerge
}

func metaNeedsSettings(meta repoMeta) bool {
	return !metaAllowAutoMerge(meta) || !metaDeleteBranch(meta)
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func applyRepoSettings(ctx context.Context, runner CmdRunner, repo string, meta repoMeta) error {
	args := []string{"api", "-X", "PATCH", "repos/" + repo}
	if !metaAllowAutoMerge(meta) {
		args = append(args, "-f", "allow_auto_merge=true")
	}
	if !metaDeleteBranch(meta) {
		args = append(args, "-f", "delete_branch_on_merge=true")
	}
	_, stderr, err := runner.Run(ctx, "gh", args...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("PATCH repos/%s: %s", repo, msg)
	}
	return nil
}

func applyLabel(ctx context.Context, runner CmdRunner, repo, label string) error {
	_, stderr, err := runner.Run(ctx, "gh", "label", "create", "--repo", repo, "--force", label)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("gh label create %s: %s", label, msg)
	}
	return nil
}

func applyVariable(ctx context.Context, runner CmdRunner, repo, name, value string) error {
	_, stderr, err := runner.Run(ctx, "gh", "variable", "set", name, "--repo", repo, "--body", value)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("gh variable set %s: %s", name, msg)
	}
	return nil
}

func addManualHints(ctx context.Context, runner CmdRunner, repo string, result *InitResult, opts InitOptions) {
	_ = opts
	// Rulesets: reported by the final verification report; note in hints if absent.
	hasActive := activeRulesetPresent(ctx, runner, repo)
	if !hasActive {
		result.NextSteps = append(result.NextSteps,
			"Create an active branch ruleset on the default branch (not created by --init); agentrunner-doctor will verify it after apply.")
	}
	// MERGE_BOT_PRIVATE_KEY: only fetch secrets when the automerge workflow
	// scaffold is in play or the user asked for the variable.
	if opts.MergeBotAppID != "" {
		if !mergeBotPrivateKeyPresent(ctx, runner, repo) {
			result.NextSteps = append(result.NextSteps,
				"Add the merge-bot private key PEM as Actions secret MERGE_BOT_PRIVATE_KEY (manual; never set by --init).")
		}
	}
}

func activeRulesetPresent(ctx context.Context, runner CmdRunner, repo string) bool {
	stdout, _, err := runner.Run(ctx, "gh", "api", fmt.Sprintf("repos/%s/rulesets?includes_parents=true", repo))
	if err != nil {
		return false
	}
	var list []rulesetSummary
	if err := json.Unmarshal(stdout, &list); err != nil {
		return false
	}
	for _, rs := range list {
		if rs.Enforcement != "active" {
			continue
		}
		if rs.Target != "" && rs.Target != "branch" {
			continue
		}
		return true
	}
	return false
}

func mergeBotPrivateKeyPresent(ctx context.Context, runner CmdRunner, repo string) bool {
	stdout, _, err := runner.Run(ctx, "gh", "api", fmt.Sprintf("repos/%s/actions/secrets?per_page=100", repo))
	if err != nil {
		return false
	}
	var resp actionsSecretsResp
	if err := json.Unmarshal(stdout, &resp); err != nil {
		return false
	}
	for _, s := range resp.Secrets {
		if s.Name == "MERGE_BOT_PRIVATE_KEY" {
			return true
		}
	}
	return false
}

func buildInitPlanContext(ctx context.Context, runner CmdRunner, repo string, opts InitOptions, result *InitResult) (*initPlanContext, error) {
	pc := &initPlanContext{variables: map[string]string{}}

	stdout, stderr, err := runner.Run(ctx, "gh", "api", "repos/"+repo)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("fetch repository metadata for %s: %s", repo, msg)
	}
	if err := json.Unmarshal(stdout, &pc.meta); err != nil {
		return nil, fmt.Errorf("parse repository metadata for %s: %w", repo, err)
	}
	if result.Branch == "" {
		result.Branch = pc.meta.DefaultBranch
	}

	// Labels.
	labelOut, _, labelErr := runner.Run(ctx, "gh", "label", "list", "--repo", repo, "--json", "name")
	if labelErr == nil {
		var entries []struct {
			Name string `json:"name"`
		}
		if jErr := json.Unmarshal(labelOut, &entries); jErr == nil {
			for _, e := range entries {
				pc.labelsPresent = append(pc.labelsPresent, e.Name)
			}
		}
	}
	// Label listing is non-fatal; treat all labels as missing.
	if pc.labelsPresent == nil {
		pc.labelsPresent = []string{}
	}

	// Actions variables (only when overrides were provided).
	if opts.ReviewBotLogin != "" || opts.MergeBotAppID != "" {
		vOut, _, vErr := runner.Run(ctx, "gh", "api", fmt.Sprintf("repos/%s/actions/variables?per_page=100", repo))
		if vErr == nil {
			var resp actionsVarsResp
			if err := json.Unmarshal(vOut, &resp); err == nil {
				for _, v := range resp.Variables {
					pc.variables[v.Name] = v.Value
				}
			}
		}
	}

	pc.repoName = repoNameFrom(repo)
	return pc, nil
}

// workflowFileList returns the relative file paths that scaffolding writes.
func workflowFileList(repo string, opts InitOptions) []string {
	return []string{
		".github/workflows/agent-review.yml",
		".github/workflows/agent-solve-issue.yml",
		".github/workflows/agent-fix-pr.yml",
		".github/workflows/agent-automerge.yml",
		".github/workflows/agent-sync-prs.yml",
		".github/automerge-policy.json",
	}
}

// renderWorkflowScaffolds renders the six scaffolding files for the repo.
func renderWorkflowScaffolds(opts InitOptions) map[string]string {
	files := map[string]string{}
	files[".github/workflows/agent-review.yml"] = renderReviewWorkflow(opts)
	files[".github/workflows/agent-solve-issue.yml"] = renderSolveIssueWorkflow(opts)
	files[".github/workflows/agent-fix-pr.yml"] = renderFixPrWorkflow(opts)
	files[".github/workflows/agent-automerge.yml"] = renderAutomergeWorkflow(opts)
	files[".github/workflows/agent-sync-prs.yml"] = renderSyncPrsWorkflow(opts)
	files[".github/automerge-policy.json"] = renderAutomergePolicy()
	return files
}

// applyWorkflowScaffold writes the scaffolded files. Returns "applied" when any
// file was written or overwritten, "skipped" when nothing was written (existing
// files without --force).
func applyWorkflowScaffold(opts InitOptions, action *InitAction) (string, error) {
	rendered := renderWorkflowScaffolds(opts)
	type outcome struct {
		rel  string
		kind string // "wrote" | "skipped" | "overwrote"
	}
	var outcomes []outcome
	for _, rel := range workflowFileList(opts.Repo, opts) {
		full := filepath.Join(opts.WriteWorkflowsDir, rel)
		content := rendered[rel]
		_, statErr := os.Stat(full)
		existed := statErr == nil
		if existed && !opts.Force {
			outcomes = append(outcomes, outcome{rel, "skipped"})
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			return "", err
		}
		kind := "wrote"
		if existed && opts.Force {
			kind = "overwrote"
		}
		outcomes = append(outcomes, outcome{rel, kind})
	}
	details := make([]string, 0, len(outcomes))
	wrote := 0
	for _, o := range outcomes {
		if o.kind == "skipped" {
			details = append(details, "skip "+o.rel)
			continue
		}
		wrote++
		details = append(details, o.kind+" "+o.rel)
	}
	action.Detail = strings.Join(details, "; ")
	if wrote == 0 {
		return "skipped", nil
	}
	return "applied", nil
}

// FormatText writes the plan to w.
func (r *InitResult) FormatText(w io.Writer) error {
	scaffold := "remote-only"
	if strings.TrimSpace(r.WriteWorkflowsDir) != "" {
		scaffold = "scaffold " + r.WriteWorkflowsDir
	}
	mode := "dry-run (zero mutations)"
	if r.Apply {
		mode = "apply"
	}
	if _, err := fmt.Fprintf(w, "agentrunner-doctor --init: %s (%s; %s)\n", r.Repo, mode, scaffold); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "\nActions:"); err != nil {
		return err
	}
	for _, a := range r.Actions {
		if _, err := fmt.Fprintf(w, "  [%s] %s: %s", a.Status, a.ID, a.Description); err != nil {
			return err
		}
		if a.Detail != "" {
			if _, err := fmt.Fprintf(w, " (%s)", a.Detail); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	if len(r.Warnings) > 0 {
		if _, err := fmt.Fprintln(w, "\nWarnings:"); err != nil {
			return err
		}
		for _, warn := range r.Warnings {
			if _, err := fmt.Fprintf(w, "  - %s\n", warn); err != nil {
				return err
			}
		}
	}
	if len(r.NextSteps) > 0 {
		if _, err := fmt.Fprintln(w, "\nNext steps:"); err != nil {
			return err
		}
		for _, step := range r.NextSteps {
			if _, err := fmt.Fprintf(w, "  - %s\n", step); err != nil {
				return err
			}
		}
	}
	if r.Report != nil {
		if _, err := fmt.Fprintln(w, "\nVerification report:"); err != nil {
			return err
		}
		if err := r.Report.FormatText(w); err != nil {
			return err
		}
	}
	return nil
}

// FormatJSON writes the result as 2-space indented JSON to w.
func (r *InitResult) FormatJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
