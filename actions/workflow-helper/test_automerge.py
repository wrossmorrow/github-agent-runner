#!/usr/bin/env python3
"""Unit tests for the workflow-helper automerge modules."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import automerge_merge
import automerge_policy
from gh_api import append_step_summary, write_github_output


REPO = "owner/repo"
HEAD_SHA = "abc123"
DEFAULT_POLICY = {
    "dryRun": False,
    "requireAgentAudit": True,
    "allowedBranchPrefixes": ["bot/"],
    "optInLabel": "automerge",
    "blockLabels": ["needs-human", "do-not-merge"],
    "maxChangedFiles": 10,
    "maxChangedLines": 500,
    "blockedPaths": [".github/**", "go.mod"],
}


def make_pr(**overrides: Any) -> dict[str, Any]:
    pr = {
        "state": "open",
        "draft": False,
        "mergeable_state": "clean",
        "changed_files": 1,
        "additions": 10,
        "deletions": 2,
        "body": "Closes #7",
        "user": {"login": "author1"},
        "head": {"sha": HEAD_SHA, "ref": "bot/feature",
                 "repo": {"full_name": REPO}},
        "base": {"ref": "main"},
        "labels": [],
    }
    pr.update(overrides)
    return pr


def threads_page(nodes: list[dict[str, Any]], has_next: bool = False, end_cursor: str | None = None) -> dict[str, Any]:
    return {
        "data": {
            "repository": {
                "pullRequest": {
                    "reviewThreads": {
                        "pageInfo": {"hasNextPage": has_next, "endCursor": end_cursor},
                        "nodes": nodes,
                    }
                }
            }
        }
    }


def thread(login: str | None, resolved: bool = False) -> dict[str, Any]:
    node = {"isResolved": resolved, "comments": {"nodes": []}}
    if login is not None:
        node["comments"]["nodes"] = [{"author": {"login": login}}]
    return node


class FakeGh:
    def __init__(self, pr: dict[str, Any] | None = None, reviews: list[dict[str, Any]] | None = None, files: list[dict[str, Any]] | None = None, thread_pages: list[dict[str, Any]] | None = None) -> None:
        self.pr = pr
        self.reviews = list(reviews or [])
        self.files = list(files or [])
        self.thread_pages = list(thread_pages or [threads_page([])])
        self.graphql_requests = []
        self.paginate_calls: list[str] = []
        self._page = 0

    def request(self, url: str, data: dict[str, Any] | None = None) -> Any:
        if "graphql" in url:
            self.graphql_requests.append(data)
            page = self.thread_pages[min(self._page, len(self.thread_pages) - 1)]
            self._page += 1
            return page
        return self.pr

    def paginate(self, url: str) -> list[Any]:
        self.paginate_calls.append(url)
        if "/reviews" in url:
            return list(self.reviews)
        if "/files" in url:
            return list(self.files)
        return []


def policy_kwargs(gh: Any, **overrides: Any) -> dict[str, Any]:
    kwargs = dict(
        repo=REPO,
        pr_num=7,
        event_name="workflow_dispatch",
        token="tok",
        policy=dict(DEFAULT_POLICY),
        default_branch="main",
        bot_login="review-bot[bot]",
        gh=gh,
    )
    kwargs.update(overrides)
    return kwargs


def policy_with(**overrides: Any) -> dict[str, Any]:
    policy = dict(DEFAULT_POLICY)
    policy.update(overrides)
    return policy


def maintainer_review(login: str = "maintainer", sha: str = HEAD_SHA,
                      association: str = "MEMBER", body: str = "LGTM") -> dict[str, Any]:
    return {
        "state": "APPROVED",
        "commit_id": sha,
        "user": {"login": login},
        "author_association": association,
        "body": body,
    }


def patch_with(additions: list[str]) -> str:
    """Build a unified-diff patch with the given post-image (+) lines."""
    lines = [f"@@ -1,1 +1,{max(len(additions), 1)} @@"]
    lines.extend("+" + a for a in additions)
    return "\n".join(lines)


class TestMatchGlob(unittest.TestCase):
    def test_star_not_crossing_separator(self) -> None:
        self.assertTrue(automerge_policy.match_glob("*.py", "foo.py"))
        self.assertTrue(automerge_policy.match_glob("*.py", "a.py"))
        self.assertFalse(automerge_policy.match_glob("*.py", "dir/foo.py"))

    def test_question_mark(self) -> None:
        self.assertTrue(automerge_policy.match_glob("?.py", "a.py"))
        self.assertFalse(automerge_policy.match_glob("?.py", "ab.py"))
        self.assertFalse(automerge_policy.match_glob("?.py", "a/b.py"))

    def test_double_star_matching_anything(self) -> None:
        self.assertTrue(automerge_policy.match_glob("**", "a/b/c.py"))
        self.assertTrue(automerge_policy.match_glob("**/CODEOWNERS", "a/b/CODEOWNERS"))
        self.assertTrue(automerge_policy.match_glob("**/CODEOWNERS", "CODEOWNERS"))

    def test_double_star_slash(self) -> None:
        self.assertTrue(automerge_policy.match_glob(".github/**", ".github/workflows/x.yml"))
        self.assertFalse(automerge_policy.match_glob(".github/**", "src/foo.py"))
        self.assertTrue(automerge_policy.match_glob("charts/**/crds/**", "charts/api/crds/x.yaml"))

    def test_literal_and_etc_paths(self) -> None:
        self.assertTrue(automerge_policy.match_glob("go.mod", "go.mod"))
        self.assertFalse(automerge_policy.match_glob("go.mod", "addons/go.mod"))
        self.assertTrue(automerge_policy.match_glob("addons/**/go.mod", "addons/x/go.mod"))


class TestExtractLinkedIssue(unittest.TestCase):
    def test_close_variants(self) -> None:
        for text in ("Closes #12", "closes #12", "closed #12", "close #12"):
            self.assertEqual(automerge_policy.extract_linked_issue(text), "12", text)

    def test_fix_variants(self) -> None:
        for text in ("Fixes #3", "fixed #3", "fix #3"):
            self.assertEqual(automerge_policy.extract_linked_issue(text), "3", text)

    def test_resolve_variants(self) -> None:
        for text in ("Resolves #4", "resolved #4", "resolve #4"):
            self.assertEqual(automerge_policy.extract_linked_issue(text), "4", text)

    def test_first_match_wins_and_case_insensitive(self) -> None:
        self.assertEqual(automerge_policy.extract_linked_issue("fixes #5 then closes #9"), "5")
        self.assertEqual(automerge_policy.extract_linked_issue("CLOSES #2"), "2")

    def test_no_match(self) -> None:
        self.assertEqual(automerge_policy.extract_linked_issue("no reference here"), "")
        self.assertEqual(automerge_policy.extract_linked_issue(""), "")
        self.assertEqual(automerge_policy.extract_linked_issue(None), "")


class TestEvaluatePolicy(unittest.TestCase):
    def test_allow_happy_path(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[{"filename": "pkg/x.py"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "true")
        self.assertEqual(result["linked_issue"], "7")
        self.assertEqual(result["head_sha"], HEAD_SHA)
        self.assertEqual(result["require_opt_in_label"], "")

    def test_allow_via_pull_request_review_event(self) -> None:
        gh = FakeGh(make_pr(), reviews=[])
        vals = automerge_policy.evaluate_policy(**policy_kwargs(
            gh,
            event_name="pull_request_review",
            review_commit_id=HEAD_SHA,
            review_login="review-bot[bot]",
        ))
        self.assertEqual(vals["eligible"], "true")

    def test_decline_state_not_open(self) -> None:
        gh = FakeGh(make_pr(state="closed"), reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("state is 'closed'", result["reason"])

    def test_decline_draft(self) -> None:
        gh = FakeGh(make_pr(draft=True), reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("draft", result["reason"])

    def test_decline_head_repo_mismatch(self) -> None:
        pr = make_pr()
        pr["head"]["repo"]["full_name"] = "other/repo"
        gh = FakeGh(pr, reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("does not match", result["reason"])

    def test_decline_base_mismatch(self) -> None:
        gh = FakeGh(make_pr(), reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, default_branch="staging"))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("does not match default branch", result["reason"])

    def test_decline_dirty_mergeable_state(self) -> None:
        gh = FakeGh(make_pr(mergeable_state="dirty"), reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("merge conflicts", result["reason"])

    def test_decline_block_label(self) -> None:
        pr = make_pr(labels=[{"name": "needs-human"}])
        gh = FakeGh(pr, reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("needs-human", result["reason"])
        self.assertEqual(result["block_labels"], "do-not-merge,needs-human")

    def test_decline_branch_not_prefixed_without_opt_in_label(self) -> None:
        pr = make_pr()
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("allowedBranchPrefixes", result["reason"])

    def test_allow_with_opt_in_label(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        pr = make_pr(labels=[{"name": "automerge"}])
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=reviews, files=[{"filename": "pkg/x.py"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "true")
        self.assertEqual(result["require_opt_in_label"], "automerge")

    def test_decline_stale_approval_on_pull_request_review_event(self) -> None:
        gh = FakeGh(make_pr(), reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh,
            event_name="pull_request_review",
            review_commit_id="stale-sha",
            review_login="review-bot[bot]",
        ))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("does not match current HEAD", result["reason"])

    def test_decline_no_current_head_approval(self) -> None:
        gh = FakeGh(make_pr(), reviews=[{"state": "APPROVED", "commit_id": "stale-sha",
                                         "user": {"login": "maintainer"},
                                         "author_association": "MEMBER"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("no current-HEAD approval", result["reason"])

    def test_decline_approval_from_pr_author_ignored(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "author1"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")

    def test_decline_approval_from_bot_login(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "someone-else"}, "author_association": "NONE"}]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")

    def test_allow_approval_from_bot_login(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "review-bot[bot]"}, "author_association": "NONE"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[{"filename": "pkg/x.py"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "true")

    def test_decline_too_many_files(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        pr = make_pr(changed_files=11)
        gh = FakeGh(pr, reviews=reviews, files=[{"filename": f"f{i}.py"} for i in range(11)])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedFiles", result["reason"])

    def test_decline_too_many_lines(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        pr = make_pr(additions=400, deletions=200)
        gh = FakeGh(pr, reviews=reviews, files=[{"filename": "a.py"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])

    def test_decline_enumerated_files_over_limit(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        pr = make_pr(changed_files=3)
        gh = FakeGh(pr, reviews=reviews, files=[{"filename": f"f{i}.py"} for i in range(11)])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("enumerated changed files", result["reason"])

    def test_decline_blocked_filename(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[{"filename": ".github/workflows/x.yml"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("blocked path", result["reason"])

    def test_decline_blocked_previous_filename(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews,
                    files=[{"filename": "renamed.py", "previous_filename": "go.mod"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("blocked path", result["reason"])

    def test_decline_unresolved_human_thread(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[threads_page([thread("human-user")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("unresolved blocking review thread", result["reason"])

    def test_allow_unresolved_bot_thread_when_bot_approved(self) -> None:
        # Bot-approved via workflow_dispatch (bot approves head sha from reviews).
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "review-bot[bot]"}, "author_association": "NONE"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[threads_page([thread("review-bot")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "true")

    def test_allow_unresolved_bot_thread_matches_slug_and_suffix(self) -> None:
        # Bot login "review-bot[bot]" matches slug "review-bot" and full login.
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "review-bot[bot]"}, "author_association": "NONE"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[threads_page([thread("review-bot"), thread("review-bot[bot]")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "true")

    def test_decline_unresolved_bot_thread_when_bot_not_approved(self) -> None:
        # Trusted human approval present, but no bot approval -> bot thread blocks.
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[threads_page([thread("review-bot")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")

    def test_resolves_unresolved_threads_ignored(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[threads_page([thread("human-user", resolved=True)])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "true")

    def test_graphql_error_declines(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[{"errors": [{"message": "boom"}]}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("GraphQL reviewThreads query error", result["reason"])

    def test_graphql_missing_review_threads_declines(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[],
                    thread_pages=[{"data": {"repository": {"pullRequest": None}}}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("failed to read PR reviewThreads", result["reason"])

    def test_multi_page_graphql_traversal(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[], thread_pages=[
            threads_page([thread("human-user")], has_next=True, end_cursor="c1"),
            threads_page([], has_next=False),
        ])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")

    def test_pull_request_review_bot_approval_ignores_bot_threads(self) -> None:
        gh = FakeGh(make_pr(), reviews=[], files=[],
                    thread_pages=[threads_page([thread("review-bot")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh,
            event_name="pull_request_review",
            review_commit_id=HEAD_SHA,
            review_login="review-bot[bot]",
        ))
        self.assertEqual(result["eligible"], "true")

    def test_opt_in_label_propagates_into_failure_outputs(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        pr = make_pr(labels=[{"name": "automerge"}])
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=reviews, files=[],
                    thread_pages=[threads_page([thread("human-user")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertEqual(result["require_opt_in_label"], "automerge")

    def test_extracts_linked_issue_from_body(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(body="This fixes #42 and resolves #13"),
                    reviews=reviews, files=[{"filename": "pkg/x.py"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["linked_issue"], "42")

    def test_declines_missing_opt_in_label_only_when_branch_unmatched(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews, files=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        # bot/ prefix -> allowed, no opt-in label required
        self.assertEqual(result["eligible"], "true")
        self.assertEqual(result["require_opt_in_label"], "")


class TestExcludeTestsInChangedLines(unittest.TestCase):
    def approvals(self) -> list[dict[str, Any]]:
        return [maintainer_review()]

    def test_test_files_excluded_from_line_budget(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=[
            {"filename": "pkg/x.py", "additions": 10, "deletions": 2},
            {"filename": "tests/test_x.py", "additions": 400, "deletions": 200},
        ])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=12)))
        self.assertEqual(result["eligible"], "true")
        self.assertIn("12 lines", result["reason"])

    def test_line_budget_boundary_still_applies_to_non_test_files(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=[
            {"filename": "pkg/x.py", "additions": 10, "deletions": 2},
            {"filename": "tests/test_x.py", "additions": 400, "deletions": 200},
        ])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=11)))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])

    def test_default_patterns_exclude_and_override_replaces_wholesale(self) -> None:
        files = [{"filename": "pkg/x_test.py", "additions": 20, "deletions": 0}]
        # Default built-in patterns match **/*_test.py -> excluded.
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=files)
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=12)))
        self.assertEqual(result["eligible"], "true")
        # A testPathPatterns override replaces the list (no merge): the file no
        # longer matches and counts toward the budget.
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=files)
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=12,
                                   testPathPatterns=["**/spec/**"])))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])

    def test_empty_test_path_patterns_matches_no_files(self) -> None:
        # Key-presence semantics: an explicit empty list is a valid wholesale
        # override matching no files, so even a *_test.py file counts toward
        # the line budget.
        files = [{"filename": "tests/test_x.py", "additions": 13, "deletions": 0}]
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=files)
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=12,
                                   testPathPatterns=[])))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])

    def test_load_policy_preserves_explicit_empty_test_path_patterns(self) -> None:
        # A policy file with an explicit empty testPathPatterns key survives
        # the DEFAULT_POLICY merge (the key is only seeded when absent).
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"excludeTestsInChangedLines": True, "testPathPatterns": []}, fh)
            path = fh.name
        try:
            policy = automerge_policy.load_policy(path)
            self.assertEqual(policy["testPathPatterns"], [])
        finally:
            os.unlink(path)
        # A policy file without the key falls back to the built-in list.
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"excludeTestsInChangedLines": True}, fh)
            path = fh.name
        try:
            policy = automerge_policy.load_policy(path)
            self.assertEqual(policy["testPathPatterns"],
                             list(automerge_policy.DEFAULT_TEST_PATH_PATTERNS))
        finally:
            os.unlink(path)

    def test_test_file_under_blocked_path_still_blocks(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(),
                    files=[{"filename": "tests/test_x.py", "additions": 1, "deletions": 0}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True,
                                   blockedPaths=["**/tests/**"])))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("blocked path", result["reason"])

    def test_rename_from_non_test_path_counts_fail_closed(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=[
            {"filename": "tests/test_new.py", "previous_filename": "pkg/app.py",
             "additions": 400, "deletions": 200},
        ])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=12)))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])

    def test_rename_into_non_test_path_counts_fail_closed(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=[
            {"filename": "pkg/app.py", "previous_filename": "tests/test_old.py",
             "additions": 400, "deletions": 200},
        ])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=12)))
        self.assertEqual(result["eligible"], "false")

    def test_rename_between_test_paths_excluded(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(), files=[
            {"filename": "tests/test_b.py", "previous_filename": "tests/test_a.py",
             "additions": 1, "deletions": 1},
        ])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(excludeTestsInChangedLines=True, maxChangedLines=0)))
        self.assertEqual(result["eligible"], "true")


class TestIgnoreCommentsInChangedLines(unittest.TestCase):
    def approvals(self) -> list[dict[str, Any]]:
        return [maintainer_review()]

    def test_comments_and_blank_lines_excluded_via_patch(self) -> None:
        patch = "\n".join([
            "@@ -1,2 +1,5 @@",
            " # module docstring",
            "+def f():",
            "+    return 1",
            "+",
            "+# trailing note",
        ])
        gh = FakeGh(make_pr(additions=200, deletions=100), reviews=self.approvals(),
                    files=[{"filename": "pkg/x.py", "additions": 200, "deletions": 100,
                            "patch": patch}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=2)))
        self.assertEqual(result["eligible"], "true")
        self.assertIn("2 lines", result["reason"])

    def test_missing_patch_falls_back_to_additions_deletions(self) -> None:
        gh = FakeGh(make_pr(), reviews=self.approvals(),
                    files=[{"filename": "pkg/x.py", "additions": 400, "deletions": 200}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=500)))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("changed lines 600 exceeds maxChangedLines", result["reason"])

    def test_unknown_extension_counts_every_line(self) -> None:
        patch = patch_with(["# comment-looking line", "plain line"])
        gh = FakeGh(make_pr(), reviews=self.approvals(),
                    files=[{"filename": "notes.txt", "patch": patch}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=1)))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])

    def test_unclosed_block_comment_counted_closed_one_skipped(self) -> None:
        # A ".css" line is a comment only when single-line "/* ... */" is closed.
        closed = patch_with(["/* closed */"])
        gh = FakeGh(make_pr(), reviews=self.approvals(),
                    files=[{"filename": "style.css", "patch": closed}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=0)))
        self.assertEqual(result["eligible"], "true")

        both = patch_with(["/* closed */", "/* unclosed"])
        gh = FakeGh(make_pr(), reviews=self.approvals(),
                    files=[{"filename": "style.css", "patch": both}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=0)))
        self.assertEqual(result["eligible"], "false")

    def test_comment_prefixes_per_extension(self) -> None:
        cases = [
            ("main.go", ["// comment", "// another"]),
            ("pkg/app.py", ["# comment", "## another"]),
            ("q.sql", ["-- comment"]),
            ("index.html", ["<!-- comment -->"]),
            ("README.md", ["<!-- comment -->"]),
        ]
        for filename, adds in cases:
            with self.subTest(filename=filename):
                gh = FakeGh(make_pr(), reviews=self.approvals(),
                            files=[{"filename": filename, "patch": patch_with(adds)}])
                result = automerge_policy.evaluate_policy(**policy_kwargs(
                    gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=0)))
                self.assertEqual(result["eligible"], "true", filename)

    def test_files_fetched_before_line_check_when_enabled(self) -> None:
        gh = FakeGh(make_pr(additions=600, deletions=0), reviews=self.approvals(),
                    files=[{"filename": "pkg/x.py", "additions": 600, "deletions": 0}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(ignoreCommentsInChangedLines=True, maxChangedLines=500)))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("exceeds maxChangedLines", result["reason"])
        self.assertTrue(any(c.endswith("/files") for c in gh.paginate_calls),
                        "pr_files should be fetched before the line check when enabled")

    def test_files_not_fetched_before_line_check_when_disabled(self) -> None:
        gh = FakeGh(make_pr(additions=600, deletions=0), reviews=self.approvals(),
                    files=[{"filename": "pkg/x.py", "additions": 600, "deletions": 0}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=policy_with(maxChangedLines=500)))
        self.assertEqual(result["eligible"], "false")
        self.assertFalse(any(c.endswith("/files") for c in gh.paginate_calls),
                         "disabled options must keep the additions+deletions short-circuit")


class TestMaintainerApprovalFastPath(unittest.TestCase):
    def fast_policy(self, **overrides: Any) -> dict[str, Any]:
        return policy_with(automergeOnMaintainerApproval=True, **overrides)

    def test_fast_path_bypasses_pr_structure_gates(self) -> None:
        pr = make_pr(changed_files=99, additions=400, deletions=200)
        pr["head"]["ref"] = "feature/x"  # no allowedBranchPrefixes match, no opt-in label
        gh = FakeGh(pr, reviews=[maintainer_review()],
                    files=[{"filename": ".github/workflows/x.yml", "additions": 400,
                            "deletions": 200}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "true")
        self.assertIn("maintainer approval", result["reason"])
        self.assertIn(HEAD_SHA, result["reason"])
        self.assertEqual(result["require_agent_audit"], "false")
        self.assertEqual(result["require_opt_in_label"], "")

    def test_fast_path_declines_when_no_approval(self) -> None:
        gh = FakeGh(make_pr(), reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("no current-HEAD approval", result["reason"])
        self.assertEqual(result["require_agent_audit"], "true")

    def test_fast_path_declines_stale_approval(self) -> None:
        gh = FakeGh(make_pr(), reviews=[maintainer_review(sha="stale-sha")])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("no current-HEAD approval", result["reason"])

    def test_fast_path_declines_approval_from_pr_author(self) -> None:
        gh = FakeGh(make_pr(), reviews=[maintainer_review(login="author1")])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")

    def test_fast_path_ignores_bot_login_approval_but_normal_gate_still_allows(self) -> None:
        # A bot approval never triggers the maintainer fast path, but the
        # pre-existing bot-approval gate still applies (no behavior change).
        reviews = [maintainer_review(login="review-bot[bot]", association="NONE")]
        gh = FakeGh(make_pr(), reviews=reviews, files=[{"filename": "pkg/x.py"}])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "true")
        self.assertNotIn("maintainer approval", result["reason"])
        self.assertEqual(result["require_agent_audit"], "true")

    def test_fast_path_declines_bot_suffixed_login_via_structure_gate(self) -> None:
        # "someone[bot]" with a trusted association is excluded from the fast
        # path; on an unmatched branch the normal prefix gate declines.
        pr = make_pr()
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=[maintainer_review(login="someone[bot]", association="OWNER")])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("allowedBranchPrefixes", result["reason"])

    def test_fast_path_declines_merge_bot_prefix_body_via_structure_gate(self) -> None:
        pr = make_pr()
        pr["head"]["ref"] = "feature/x"
        body = automerge_merge.MERGE_BOT_APPROVAL_PREFIX + " passed policy gate."
        gh = FakeGh(pr, reviews=[maintainer_review(body=body)])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("allowedBranchPrefixes", result["reason"])

    def test_fast_path_declines_untrusted_association(self) -> None:
        gh = FakeGh(make_pr(), reviews=[maintainer_review(login="outsider", association="NONE")])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("no current-HEAD approval", result["reason"])

    def test_fast_path_bot_threads_non_blocking(self) -> None:
        gh = FakeGh(make_pr(), reviews=[maintainer_review()], files=[],
                    thread_pages=[threads_page([thread("review-bot"), thread("review-bot[bot]")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "true")

    def test_fast_path_human_threads_still_block(self) -> None:
        gh = FakeGh(make_pr(), reviews=[maintainer_review()], files=[],
                    thread_pages=[threads_page([thread("human-user")])])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("unresolved blocking review thread", result["reason"])

    def test_core_invariants_still_enforced(self) -> None:
        # dirty mergeable state
        gh = FakeGh(make_pr(mergeable_state="dirty"), reviews=[maintainer_review()])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("merge conflicts", result["reason"])
        # block label
        gh = FakeGh(make_pr(labels=[{"name": "needs-human"}]), reviews=[maintainer_review()])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("blocking label", result["reason"])
        # draft
        gh = FakeGh(make_pr(draft=True), reviews=[maintainer_review()])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("draft", result["reason"])
        # head repo mismatch
        pr = make_pr()
        pr["head"]["repo"]["full_name"] = "other/repo"
        gh = FakeGh(pr, reviews=[maintainer_review()])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy()))
        self.assertEqual(result["eligible"], "false")
        # base ref mismatch
        gh = FakeGh(make_pr(), reviews=[maintainer_review()])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy(),
                                                                  default_branch="release"))
        self.assertEqual(result["eligible"], "false")

    def test_fast_path_honors_dry_run_output(self) -> None:
        gh = FakeGh(make_pr(), reviews=[maintainer_review()])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh, policy=self.fast_policy(dryRun=True)))
        self.assertEqual(result["eligible"], "true")
        self.assertEqual(result["dry_run"], "true")

    def test_review_event_unverified_login_not_honored_without_api_approval(self) -> None:
        # A pull_request_review claiming a human login must still be verified
        # against the reviews API; with no API approval there is no fast path
        # and the normal prefix gate declines.
        pr = make_pr()
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=self.fast_policy(),
            event_name="pull_request_review",
            review_commit_id=HEAD_SHA,
            review_login="maintainer",
        ))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("allowedBranchPrefixes", result["reason"])

    def test_review_event_fast_path_when_api_confirms_approval(self) -> None:
        pr = make_pr()
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=[maintainer_review(login="maintainer")])
        result = automerge_policy.evaluate_policy(**policy_kwargs(
            gh, policy=self.fast_policy(),
            event_name="pull_request_review",
            review_commit_id=HEAD_SHA,
            review_login="maintainer",
        ))
        self.assertEqual(result["eligible"], "true")
        self.assertIn("maintainer approval", result["reason"])
        self.assertTrue(any(c.endswith("/reviews") for c in gh.paginate_calls),
                        "reviews API must be consulted even on pull_request_review events")

    def test_disabled_option_preserves_current_behavior(self) -> None:
        # Without opt-in, an untrusted-but-[bot]-free association flow and the
        # normal gates are unchanged: prefix mismatch declines even with the
        # (trusted) approval present.
        pr = make_pr()
        pr["head"]["ref"] = "feature/x"
        gh = FakeGh(pr, reviews=[maintainer_review()], files=[])
        result = automerge_policy.evaluate_policy(**policy_kwargs(gh))
        self.assertEqual(result["eligible"], "false")
        self.assertIn("allowedBranchPrefixes", result["reason"])
        self.assertEqual(result["require_agent_audit"], "true")


class TestChangedLinesHelpers(unittest.TestCase):
    def test_is_test_file_basics(self) -> None:
        patterns = list(automerge_policy.DEFAULT_TEST_PATH_PATTERNS)
        self.assertTrue(automerge_policy.is_test_file({"filename": "pkg/test_x.py"}, patterns))
        self.assertTrue(automerge_policy.is_test_file({"filename": "src/foo_test.go"}, patterns))
        self.assertTrue(automerge_policy.is_test_file({"filename": "a/b/x.test.js"}, patterns))
        self.assertFalse(automerge_policy.is_test_file({"filename": "pkg/app.py"}, patterns))
        self.assertFalse(automerge_policy.is_test_file({}, patterns))

    def test_changed_lines_from_patch_skips_headers_and_context(self) -> None:
        patch = "\n".join([
            "--- a/pkg/x.py",
            "+++ b/pkg/x.py",
            "@@ -1,2 +1,3 @@",
            " context line",
            "+new line",
            "-# old comment",
            "\\ No newline at end of file",
        ])
        self.assertEqual(automerge_policy.changed_lines_from_patch("pkg/x.py", patch), 1)

    def test_has_maintainer_approval_ignores_merge_bot_prefix(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA, "user": {"login": "maintainer"},
                    "author_association": "MEMBER",
                    "body": automerge_merge.MERGE_BOT_APPROVAL_PREFIX + " nope"}]
        self.assertFalse(automerge_policy.has_maintainer_approval(reviews, HEAD_SHA, "author1", "bot[bot]"))
        self.assertTrue(automerge_policy.has_maintainer_approval(
            [maintainer_review()], HEAD_SHA, "author1", "bot[bot]"))


class TestAutomergeMerge(unittest.TestCase):
    def base_kwargs(self, gh: Any, **overrides: Any) -> dict[str, Any]:
        kwargs = dict(
            repo=REPO,
            pr_num=7,
            expected_sha=HEAD_SHA,
            expected_base="main",
            block_labels={"needs-human"},
            require_opt_in="",
            bot_login="review-bot[bot]",
            token="tok",
            gh=gh,
        )
        kwargs.update(overrides)
        return kwargs

    def test_ok_happy_path(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertTrue(result["ok"])
        self.assertFalse(result["already_approved"])
        self.assertEqual(result["current_sha"], HEAD_SHA)

    def test_fail_on_head_sha_change(self) -> None:
        gh = FakeGh(make_pr())
        pr = gh.pr
        pr["head"]["sha"] = "different-sha"
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("HEAD changed", result["reason"])

    def test_fail_on_state_not_open(self) -> None:
        gh = FakeGh(make_pr(state="closed"))
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("state is 'closed'", result["reason"])

    def test_fail_on_draft(self) -> None:
        gh = FakeGh(make_pr(draft=True))
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("draft", result["reason"])

    def test_fail_on_base_ref_change(self) -> None:
        pr = make_pr()
        pr["base"]["ref"] = "staging"
        gh = FakeGh(pr)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("base ref changed", result["reason"])

    def test_fail_on_late_block_label(self) -> None:
        gh = FakeGh(make_pr(labels=[{"name": "needs-human"}]))
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("blocking label", result["reason"])

    def test_fail_on_missing_opt_in_label(self) -> None:
        gh = FakeGh(make_pr())
        result = automerge_merge.verify_merge(
            **self.base_kwargs(gh, require_opt_in="automerge"))
        self.assertFalse(result["ok"])
        self.assertIn("opt-in label", result["reason"])

    def test_fail_on_missing_approval(self) -> None:
        gh = FakeGh(make_pr(), reviews=[])
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("no active current-HEAD approval", result["reason"])

    def test_fail_on_stale_approval(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": "stale-sha",
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])

    def test_fail_on_author_approval_only(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "author1"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])

    def test_fail_on_unresolved_human_thread(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews,
                    thread_pages=[threads_page([thread("human-user")])])
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("unresolved blocking review thread", result["reason"])

    def test_allow_unresolved_bot_thread_when_bot_approved(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "review-bot[bot]"}, "author_association": "NONE"}]
        gh = FakeGh(make_pr(), reviews=reviews,
                    thread_pages=[threads_page([thread("review-bot")])])
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertTrue(result["ok"])

    def test_fail_closed_on_graphql_error(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews,
                    thread_pages=[{"errors": [{"message": "boom"}]}])
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertFalse(result["ok"])
        self.assertIn("GraphQL reviewThreads query error", result["reason"])

    def test_already_approved_detection(self) -> None:
        reviews = [
            {"state": "APPROVED", "commit_id": HEAD_SHA,
             "user": {"login": "maintainer"}, "author_association": "MEMBER"},
            {"state": "APPROVED", "commit_id": HEAD_SHA,
             "user": {"login": "merge-bot[bot]"}, "author_association": "NONE",
             "body": "Approved by merge-bot: passed policy gate."},
        ]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertTrue(result["ok"])
        self.assertTrue(result["already_approved"])

    def test_already_approved_false_without_prefix(self) -> None:
        reviews = [
            {"state": "APPROVED", "commit_id": HEAD_SHA,
             "user": {"login": "maintainer"}, "author_association": "MEMBER",
             "body": "Approved by human reviewer"},
        ]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertTrue(result["ok"])
        self.assertFalse(result["already_approved"])

    def test_already_approved_ignores_stale_sha(self) -> None:
        reviews = [
            {"state": "APPROVED", "commit_id": HEAD_SHA,
             "user": {"login": "maintainer"}, "author_association": "MEMBER"},
            {"state": "APPROVED", "commit_id": "stale-sha",
             "user": {"login": "merge-bot[bot]"}, "author_association": "NONE",
             "body": "Approved by merge-bot: stale."},
        ]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(**self.base_kwargs(gh))
        self.assertTrue(result["ok"])
        self.assertFalse(result["already_approved"])


class TestCountUnresolvedBlockingThreads(unittest.TestCase):
    def test_coerces_string_pr_num_for_graphql_variables(self) -> None:
        gh = FakeGh(make_pr())
        unresolved, err = automerge_policy.count_unresolved_blocking_threads(
            gh, REPO, "7", "review-bot[bot]", False
        )
        self.assertEqual(err, "")
        self.assertEqual(unresolved, 0)
        self.assertEqual(gh.graphql_requests[0]["variables"]["pr"], 7)
        self.assertIsInstance(gh.graphql_requests[0]["variables"]["pr"], int)

    def test_fails_closed_when_next_page_cursor_missing(self) -> None:
        gh = FakeGh(
            make_pr(),
            thread_pages=[threads_page([thread("human-user")], has_next=True, end_cursor=None)],
        )
        unresolved, err = automerge_policy.count_unresolved_blocking_threads(
            gh, REPO, 7, "review-bot[bot]", False
        )
        self.assertEqual(unresolved, 0)
        self.assertIn("next page cursor missing", err)

    def test_paginates_across_pages(self) -> None:
        pages = [
            threads_page([thread("user-a")], has_next=True, end_cursor="cursor-1"),
            threads_page([thread("user-b")], has_next=False, end_cursor=None),
        ]
        gh = FakeGh(make_pr(), thread_pages=pages)
        unresolved, err = automerge_policy.count_unresolved_blocking_threads(
            gh, REPO, 7, "review-bot[bot]", False
        )
        self.assertEqual(err, "")
        self.assertEqual(unresolved, 2)
        self.assertEqual(gh.graphql_requests[1]["variables"]["cursor"], "cursor-1")

    def test_verify_merge_accepts_string_pr_num(self) -> None:
        reviews = [{"state": "APPROVED", "commit_id": HEAD_SHA,
                    "user": {"login": "maintainer"}, "author_association": "MEMBER"}]
        gh = FakeGh(make_pr(), reviews=reviews)
        result = automerge_merge.verify_merge(
            repo=REPO,
            pr_num="7",
            expected_sha=HEAD_SHA,
            expected_base="main",
            block_labels={"needs-human"},
            require_opt_in="",
            bot_login="review-bot[bot]",
            token="tok",
            gh=gh,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(gh.graphql_requests[0]["variables"]["pr"], 7)


class TestCheckAlreadyMerged(unittest.TestCase):
    def test_true_when_merged(self) -> None:
        gh = FakeGh(make_pr(state="closed", merged=True))
        self.assertTrue(automerge_merge.check_already_merged(REPO, 7, "tok", gh=gh))

    def test_false_when_open(self) -> None:
        gh = FakeGh(make_pr(state="open"))
        self.assertFalse(automerge_merge.check_already_merged(REPO, 7, "tok", gh=gh))

    def test_false_when_closed_without_merge_evidence(self) -> None:
        gh = FakeGh(make_pr(state="closed"))
        self.assertFalse(automerge_merge.check_already_merged(REPO, 7, "tok", gh=gh))

    def test_true_with_merged_at(self) -> None:
        gh = FakeGh(make_pr(state="closed", merged_at="2026-01-01T00:00:00Z"))
        self.assertTrue(automerge_merge.check_already_merged(REPO, 7, "tok", gh=gh))


class TestGithubOutputHelpers(unittest.TestCase):
    def test_write_github_output_plain_and_heredoc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.txt")
            write_github_output({"a": "1", "b": "line1\nline2"}, output_path=path)
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("a=1\n", content)
            self.assertIn("b<<AUTOMERGE_EOF_", content)
            self.assertIn("line1\nline2\n", content)

    def test_append_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "summary.md")
            append_step_summary("# Hello\n", summary_path=path)
            append_step_summary("# World\n", summary_path=path)
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            self.assertEqual(content, "# Hello\n# World\n")

    def test_policy_summary_mentions_pr_and_reason(self) -> None:
        vals = {
            "pr_number": 7,
            "eligible": "true",
            "dry_run": "false",
            "require_agent_audit": "true",
            "linked_issue": "5",
            "reason": "passed all policy gates",
        }
        md = automerge_policy.build_summary(vals)
        self.assertIn("#7", md)
        self.assertIn("#5", md)
        self.assertIn("passed all policy gates", md)


if __name__ == "__main__":
    unittest.main()
