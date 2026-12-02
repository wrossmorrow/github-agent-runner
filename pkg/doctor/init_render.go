package doctor

import (
	"fmt"
	"strings"
)

func reusableRepo(opts InitOptions) string {
	return "wrossmorrow/github-agent-runner"
}

func reusableWorkflowUses(opts InitOptions, name string) string {
	return fmt.Sprintf("%s/.github/workflows/%s@%s", reusableRepo(opts), name, opts.WorkflowRef)
}

func renderReviewWorkflow(opts InitOptions) string {
	var b strings.Builder
	b.WriteString("name: Agent Review\n\n")
	b.WriteString("on:\n")
	b.WriteString("  pull_request:\n")
	b.WriteString("    types: [opened, synchronize, reopened, ready_for_review]\n")
	b.WriteString("    paths-ignore:\n")
	b.WriteString("      - '**/*.md'\n")
	b.WriteString("      - 'LICENSE'\n")
	b.WriteString("      - '.gitignore'\n")
	b.WriteString("      - 'docs/**'\n")
	b.WriteString("\n")
	if opts.ResolveThreads {
		b.WriteString("permissions: {}\n\n")
	} else {
		b.WriteString("permissions:\n  contents: read\n  pull-requests: write\n\n")
	}
	b.WriteString("concurrency:\n  group: agent-review-${{ github.event.pull_request.number }}\n  cancel-in-progress: true\n\n")
	b.WriteString("jobs:\n")
	b.WriteString("  review:\n")
	b.WriteString("    name: \"Review PR #${{ github.event.pull_request.number }}\"\n")
	b.WriteString("    if: >-\n")
	b.WriteString("      ${{\n")
	b.WriteString("        !github.event.pull_request.draft &&\n")
	b.WriteString("        github.event.pull_request.head.repo.full_name == github.repository &&\n")
	b.WriteString("        github.actor != 'dependabot[bot]' &&\n")
	b.WriteString("        github.actor != 'renovate[bot]' &&\n")
	b.WriteString("        !contains(github.event.pull_request.labels.*.name, 'skip-agent-review') &&\n")
	b.WriteString("        !contains(github.event.pull_request.title, '[skip review]')\n")
	b.WriteString("      }}\n")
	if opts.ResolveThreads {
		b.WriteString("    permissions:\n      contents: read\n      pull-requests: write\n")
	}
	b.WriteString("    uses: " + reusableWorkflowUses(opts, "reusable-review.yml") + "\n")
	b.WriteString("    with:\n")
	b.WriteString(fmt.Sprintf("      runner: %s\n", opts.ReviewRunner))
	b.WriteString("      fail-on: error\n")
	b.WriteString("      output: suggest\n")
	b.WriteString("      instructions: |\n")
	b.WriteString("        Review the PR diff against the base branch.\n")
	if opts.ResolveThreads {
		b.WriteString("\n  resolve_threads:\n")
		b.WriteString("    name: Resolve Addressed Review Threads\n")
		b.WriteString("    needs: review\n")
		b.WriteString("    if: >-\n")
		b.WriteString("      ${{\n")
		b.WriteString("        always() &&\n")
		b.WriteString("        !cancelled() &&\n")
		b.WriteString("        (needs.review.result == 'success' || needs.review.result == 'failure') &&\n")
		b.WriteString("        vars.AGENT_REVIEW_BOT_LOGIN != '' &&\n")
		b.WriteString("        needs.review.outputs.pending-resolved-thread-ids != '' &&\n")
		b.WriteString("        needs.review.outputs.pending-resolved-thread-ids != '[]'\n")
		b.WriteString("      }}\n")
		b.WriteString("    runs-on: ubuntu-latest\n")
		b.WriteString("    timeout-minutes: 5\n")
		b.WriteString("    permissions:\n")
		b.WriteString("      contents: write\n")
		b.WriteString("      pull-requests: write\n")
		b.WriteString("    steps:\n")
		b.WriteString("      - uses: " + reusableRepo(opts) + "/actions/workflow-helper@" + opts.WorkflowRef + "\n")
		b.WriteString("        with:\n")
		b.WriteString("          mode: resolve-threads\n")
		b.WriteString("          repo: ${{ github.repository }}\n")
		b.WriteString("          token: ${{ github.token }}\n")
		b.WriteString("          pr-number: ${{ github.event.pull_request.number }}\n")
		b.WriteString("          bot-login: ${{ vars.AGENT_REVIEW_BOT_LOGIN }}\n")
		b.WriteString("          thread-ids: ${{ needs.review.outputs.pending-resolved-thread-ids }}\n")
	}
	return b.String()
}

func renderSolveIssueWorkflow(opts InitOptions) string {
	var b strings.Builder
	b.WriteString("name: Agent Solve Issue\n\n")
	b.WriteString("on:\n")
	b.WriteString("  workflow_dispatch:\n")
	b.WriteString("    inputs:\n")
	b.WriteString("      issue_number:\n")
	b.WriteString("        description: GitHub issue number to implement and open a PR for\n")
	b.WriteString("        required: true\n")
	b.WriteString("        type: string\n")
	b.WriteString("  issue_comment:\n")
	b.WriteString("    types: [created]\n\n")
	b.WriteString("permissions:\n")
	b.WriteString("  contents: read\n")
	b.WriteString("  issues: write\n")
	b.WriteString("  actions: read\n\n")
	b.WriteString("concurrency:\n")
	b.WriteString("  group: agent-solve-issue-${{ inputs.issue_number || github.event.issue.number }}\n")
	b.WriteString("  cancel-in-progress: false\n\n")
	b.WriteString("jobs:\n")
	b.WriteString("  solve:\n")
	b.WriteString("    name: \"Solve Issue #${{ inputs.issue_number || github.event.issue.number }}\"\n")
	b.WriteString("    if: >-\n")
	b.WriteString("      ${{\n")
	b.WriteString("        github.event_name == 'workflow_dispatch' ||\n")
	b.WriteString("        (\n")
	b.WriteString("          github.event_name == 'issue_comment' &&\n")
	b.WriteString("          !github.event.issue.pull_request &&\n")
	b.WriteString("          contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association) &&\n")
	b.WriteString("          startsWith(github.event.comment.body, '/solve')\n")
	b.WriteString("        )\n")
	b.WriteString("      }}\n")
	b.WriteString("    uses: " + reusableWorkflowUses(opts, "reusable-solve-issue.yml") + "\n")
	b.WriteString("    with:\n")
	b.WriteString(fmt.Sprintf("      runner: %s\n", opts.AuthorRunner))
	b.WriteString("      issue-number: ${{ inputs.issue_number || github.event.issue.number }}\n")
	b.WriteString("      event-name: ${{ github.event_name }}\n")
	return b.String()
}

func renderFixPrWorkflow(opts InitOptions) string {
	var b strings.Builder
	b.WriteString("name: Agent Fix PR\n\n")
	b.WriteString("on:\n")
	b.WriteString("  workflow_dispatch:\n")
	b.WriteString("    inputs:\n")
	b.WriteString("      pr_number:\n")
	b.WriteString("        description: Pull request number to update in response to review feedback\n")
	b.WriteString("        required: true\n")
	b.WriteString("        type: string\n")
	b.WriteString("  issue_comment:\n")
	b.WriteString("    types: [created]\n")
	b.WriteString("  pull_request_review:\n")
	b.WriteString("    types: [submitted]\n\n")
	b.WriteString("permissions:\n")
	b.WriteString("  contents: read\n")
	b.WriteString("  pull-requests: write\n")
	b.WriteString("  issues: read\n")
	b.WriteString("  actions: read\n\n")
	b.WriteString("concurrency:\n")
	b.WriteString("  group: agent-fix-pr-${{ inputs.pr_number || github.event.pull_request.number || github.event.issue.number }}\n")
	b.WriteString("  cancel-in-progress: false\n\n")
	b.WriteString("jobs:\n")
	b.WriteString("  fix:\n")
	b.WriteString("    name: \"Fix PR #${{ inputs.pr_number || github.event.pull_request.number || github.event.issue.number }}\"\n")
	b.WriteString("    if: >-\n")
	b.WriteString("      ${{\n")
	b.WriteString("        github.event_name == 'workflow_dispatch' ||\n")
	b.WriteString("        (\n")
	b.WriteString("          github.event_name == 'issue_comment' &&\n")
	b.WriteString("          github.event.issue.pull_request &&\n")
	b.WriteString("          contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association) &&\n")
	b.WriteString("          startsWith(github.event.comment.body, '/fix')\n")
	b.WriteString("        ) ||\n")
	b.WriteString("        (\n")
	b.WriteString("          github.event_name == 'pull_request_review' &&\n")
	b.WriteString("          github.event.pull_request.state == 'open' &&\n")
	b.WriteString("          !github.event.pull_request.draft &&\n")
	b.WriteString("          github.event.pull_request.head.repo.full_name == github.repository &&\n")
	b.WriteString("          (\n")
	b.WriteString("            startsWith(github.event.pull_request.head.ref, 'bot/') ||\n")
	b.WriteString("            contains(github.event.pull_request.labels.*.name, 'agent-autoloop')\n")
	b.WriteString("          ) &&\n")
	b.WriteString("          !contains(github.event.pull_request.labels.*.name, 'needs-human') &&\n")
	b.WriteString("          !contains(github.event.pull_request.labels.*.name, 'skip-agent-fix') &&\n")
	b.WriteString("          (\n")
	b.WriteString("            github.event.review.state == 'changes_requested' ||\n")
	b.WriteString("            github.event.review.state == 'commented'\n")
	b.WriteString("          ) &&\n")
	b.WriteString("          github.event.review.user.login != github.event.pull_request.user.login &&\n")
	b.WriteString("          (\n")
	b.WriteString("            (vars.AGENT_REVIEW_BOT_LOGIN != '' && github.event.review.user.login == vars.AGENT_REVIEW_BOT_LOGIN) ||\n")
	b.WriteString("            contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.review.author_association)\n")
	b.WriteString("          )\n")
	b.WriteString("        )\n")
	b.WriteString("      }}\n")
	b.WriteString("    uses: " + reusableWorkflowUses(opts, "reusable-fix-pr.yml") + "\n")
	b.WriteString("    with:\n")
	b.WriteString(fmt.Sprintf("      runner: %s\n", opts.AuthorRunner))
	b.WriteString("      pr-number: ${{ inputs.pr_number || github.event.pull_request.number || github.event.issue.number }}\n")
	b.WriteString("      event-name: ${{ github.event_name }}\n")
	return b.String()
}

func renderAutomergeWorkflow(opts InitOptions) string {
	var b strings.Builder
	b.WriteString("name: Agent Automerge\n\n")
	b.WriteString("on:\n")
	b.WriteString("  pull_request_review:\n")
	b.WriteString("    types: [submitted]\n")
	b.WriteString("  workflow_dispatch:\n")
	b.WriteString("    inputs:\n")
	b.WriteString("      pr_number:\n")
	b.WriteString("        description: Pull request number to evaluate for policy-gated automerge\n")
	b.WriteString("        required: true\n")
	b.WriteString("        type: string\n\n")
	b.WriteString("permissions:\n")
	b.WriteString("  contents: write\n")
	b.WriteString("  pull-requests: write\n")
	b.WriteString("  issues: read\n\n")
	b.WriteString("concurrency:\n")
	b.WriteString("  group: agent-automerge-${{ inputs.pr_number || github.event.pull_request.number }}\n")
	b.WriteString("  cancel-in-progress: false\n\n")
	b.WriteString("jobs:\n")
	b.WriteString("  automerge:\n")
	b.WriteString("    name: \"Automerge PR #${{ inputs.pr_number || github.event.pull_request.number }}\"\n")
	b.WriteString("    if: >-\n")
	b.WriteString("      ${{\n")
	b.WriteString("        github.event_name == 'workflow_dispatch' ||\n")
	b.WriteString("        (\n")
	b.WriteString("          github.event_name == 'pull_request_review' &&\n")
	b.WriteString("          github.event.review.state == 'approved' &&\n")
	b.WriteString("          github.event.pull_request.state == 'open' &&\n")
	b.WriteString("          !github.event.pull_request.draft &&\n")
	b.WriteString("          github.event.pull_request.head.repo.full_name == github.repository &&\n")
	b.WriteString("          github.event.review.user.login != github.event.pull_request.user.login &&\n")
	b.WriteString("          !startsWith(github.event.review.body, 'Approved by merge-bot:') &&\n")
	b.WriteString("          (\n")
	b.WriteString("            (vars.AGENT_REVIEW_BOT_LOGIN != '' && github.event.review.user.login == vars.AGENT_REVIEW_BOT_LOGIN) ||\n")
	b.WriteString("            (!endsWith(github.event.review.user.login, '[bot]') && contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.review.author_association))\n")
	b.WriteString("          )\n")
	b.WriteString("        )\n")
	b.WriteString("      }}\n")
	b.WriteString("    uses: " + reusableWorkflowUses(opts, "reusable-automerge.yml") + "\n")
	b.WriteString("    with:\n")
	b.WriteString(fmt.Sprintf("      review-runner: %s\n", opts.ReviewRunner))
	b.WriteString("      pr-number: ${{ inputs.pr_number || github.event.pull_request.number }}\n")
	b.WriteString("      event-name: ${{ github.event_name }}\n")
	b.WriteString("      review-bot-login: ${{ vars.AGENT_REVIEW_BOT_LOGIN }}\n")
	b.WriteString("      review-login: ${{ github.event.review.user.login }}\n")
	b.WriteString("      review-commit-id: ${{ github.event.review.commit_id }}\n")
	b.WriteString("      merge-bot-app-id: ${{ vars.MERGE_BOT_APP_ID }}\n")
	b.WriteString("    secrets:\n")
	b.WriteString("      MERGE_BOT_PRIVATE_KEY: ${{ secrets.MERGE_BOT_PRIVATE_KEY }}\n")
	return b.String()
}

func renderAutomergePolicy() string {
	return "{\n" +
		"  \"dryRun\": true,\n" +
		"  \"requireAgentAudit\": true,\n" +
		"  \"allowedBranchPrefixes\": [\"bot/\"],\n" +
		"  \"optInLabel\": \"automerge\",\n" +
		"  \"blockLabels\": [\"needs-human\", \"do-not-merge\", \"skip-automerge\"],\n" +
		"  \"maxChangedFiles\": 10,\n" +
		"  \"maxChangedLines\": 500,\n" +
		"  \"blockedPaths\": [\n" +
		"    \".github/**\",\n" +
		"    \"**/CODEOWNERS\"\n" +
		"  ]\n" +
		"}\n"
}
