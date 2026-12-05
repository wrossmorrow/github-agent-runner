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

    def test_readme_links_doc(self) -> None:
        with open(README, encoding="utf-8") as fh:
            self.assertIn("docs/REUSABLE_WORKFLOWS.md", fh.read())


if __name__ == "__main__":
    unittest.main()
