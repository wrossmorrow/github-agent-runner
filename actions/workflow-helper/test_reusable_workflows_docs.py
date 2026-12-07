#!/usr/bin/env python3
"""Docs-accuracy tests for docs/REUSABLE_WORKFLOWS.md."""

from __future__ import annotations

import json
import os
import re
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOC = os.path.join(REPO_ROOT, "docs", "REUSABLE_WORKFLOWS.md")
README = os.path.join(REPO_ROOT, "README.md")
WORKFLOW_DIR = os.path.join(REPO_ROOT, ".github", "workflows")
POLICY = os.path.join(REPO_ROOT, ".github", "automerge-policy.json")

REUSABLE = [
    "reusable-review.yml",
    "reusable-solve-issue.yml",
    "reusable-fix-pr.yml",
    "reusable-automerge.yml",
    "reusable-sync-prs.yml",
    "reusable-security-audit.yml",
    "reusable-chain-issues.yml",
]

POLICY_SCHEMA = {
    "dryRun": bool,
    "requireAgentAudit": bool,
    "allowedBranchPrefixes": list,
    "optInLabel": str,
    "blockLabels": list,
    "maxChangedFiles": int,
    "maxChangedLines": int,
    "blockedPaths": list,
}


def workflow_block(filename: str, key: str) -> list[str]:
    """Return the keys declared under `    <key>:` in a workflow_call block."""
    with open(os.path.join(WORKFLOW_DIR, filename), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    keys = []
    capture = False
    for line in lines:
        if re.match(rf"^    {key}:\s*$", line):
            capture = True
            continue
        if not capture:
            continue
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent < 6:
            break
        m = re.match(r"^      ([A-Za-z0-9_-]+):", line)
        if m:
            keys.append(m.group(1))
    return keys


def docs_text() -> str:
    with open(DOC, encoding="utf-8") as fh:
        return fh.read()


def job_block(filename: str, job: str) -> str:
    """Return the raw text of a top-level job body (`  <job>:` under `jobs:`)."""
    with open(os.path.join(WORKFLOW_DIR, filename), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    capture = False
    block: list[str] = []
    for line in lines:
        if not capture:
            if re.match(rf"^  {job}:\s*$", line):
                capture = True
            continue
        # Next job key (2-space indent) or non-indented line ends the block.
        if line and not line.startswith(" "):
            break
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", line):
            break
        block.append(line)
    return "\n".join(block)


class ReusableWorkflowsDocsTest(unittest.TestCase):
    def test_doc_covers_all_reusable_workflows(self) -> None:
        doc = docs_text()
        for wf in REUSABLE:
            self.assertIn(wf, doc)

    def test_documented_inputs_match_workflow_definitions(self) -> None:
        doc = docs_text()
        for wf in REUSABLE:
            for name in workflow_block(wf, "inputs"):
                self.assertIn(f"`{name}`", doc, f"missing input {name} in doc")
        for wf_with_secrets in ("reusable-automerge.yml", "reusable-sync-prs.yml"):
            for name in workflow_block(wf_with_secrets, "secrets"):
                self.assertIn(f"`{name}`", doc, f"missing secret {name} in doc")

    def test_required_variables_and_secret_documented(self) -> None:
        doc = docs_text()
        for name in ("AGENT_REVIEW_BOT_LOGIN", "MERGE_BOT_APP_ID", "MERGE_BOT_PRIVATE_KEY"):
            self.assertIn(f"`{name}`", doc)

    def test_permissions_documented(self) -> None:
        doc = docs_text()
        for perm in ("contents: read", "contents: write",
                     "pull-requests: read", "pull-requests: write",
                     "issues: read"):
            self.assertIn(f"`{perm}`", doc)

    def test_policy_schema_documented_and_repo_policy_valid(self) -> None:
        doc = docs_text()
        for key in POLICY_SCHEMA:
            self.assertIn(f"`{key}`", doc, f"missing policy key {key} in doc")
        with open(POLICY, encoding="utf-8") as fh:
            policy = json.load(fh)
        self.assertLessEqual(set(policy), set(POLICY_SCHEMA), "unknown policy keys")
        for key, expected in POLICY_SCHEMA.items():
            if key not in policy:
                continue
            value = policy[key]
            if expected is bool:
                self.assertIsInstance(value, bool, key)
            elif expected is int:
                self.assertIsInstance(value, int, key)
                self.assertGreater(value, 0, key)
            elif expected is str:
                self.assertIsInstance(value, str, key)
            else:
                self.assertIsInstance(value, list, key)
                self.assertTrue(all(isinstance(x, str) for x in value), key)

    def test_sync_prs_status_outcome_plumbing(self) -> None:
        """conflict_fix_status must read the true per-run outcome from status.json.

        The conflict_fix job's failure reporting relies on status.json capturing
        steps.run.outcome under always(), so per-PR outcomes stay accurate even
        if the job's own result is masked (issue #183).
        """
        conflict_fix = job_block("reusable-sync-prs.yml", "conflict_fix")
        self.assertRegex(conflict_fix, r"(?m)^    continue-on-error:\s*true\s*$")
        self.assertIn("steps.run.outcome", conflict_fix)
        status = job_block("reusable-sync-prs.yml", "conflict_fix_status")
        self.assertIn("run_outcome", status)

    def test_sync_prs_sync_job_requests_actions_read(self) -> None:
        """sync job permissions and merge_token must request actions: read (issue #187)."""
        sync_job = job_block("reusable-sync-prs.yml", "sync")
        self.assertRegex(
            sync_job,
            r"(?m)^    permissions:\n(?:      [^\n]+\n)*      actions:\s*read\s*$",
        )
        self.assertRegex(
            sync_job,
            r"(?m)^          permission-actions:\s*read\s*$",
        )
        self.assertIn("`permission-actions: read`", docs_text())

    def test_sync_prs_doc_covers_continue_on_error_policy(self) -> None:
        """§5 of the doc must state the fail-open policy for conflict_fix."""
        doc = docs_text()
        self.assertIn("`continue-on-error: true`", doc)
        self.assertIn("does **not** fail the run", doc)
        self.assertIn("`sync` failures, by contrast, do fail the run", doc)

    def test_readme_links_doc(self) -> None:
        with open(README, encoding="utf-8") as fh:
            self.assertIn("docs/REUSABLE_WORKFLOWS.md", fh.read())


if __name__ == "__main__":
    unittest.main()
