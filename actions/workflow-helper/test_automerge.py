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
        self._page = 0

    def request(self, url: str, data: dict[str, Any] | None = None) -> Any:
        if "graphql" in url:
            self.graphql_requests.append(data)
            page = self.thread_pages[min(self._page, len(self.thread_pages) - 1)]
            self._page += 1
            return page
        return self.pr

    def paginate(self, url: str) -> list[Any]:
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
