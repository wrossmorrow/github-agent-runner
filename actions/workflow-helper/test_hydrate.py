#!/usr/bin/env python3
"""Unit tests for the workflow-helper issue/PR-fix hydration modules."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from contextlib import redirect_stdout
from typing import Any
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gh_api
import hydrate_issue
import hydrate_pr_fix
from test_kill_breaker import KILL_MAX_TURNS, KILL_TIMEOUT, sticky

REPO = "owner/repo"
BOT_EMAIL = "agentrunner-bot@users.noreply.github.com"
HUMAN_EMAIL = "human@example.com"


def make_issue(**overrides: Any) -> dict[str, Any]:
    issue = {
        "number": 12,
        "title": "Fix the login flow",
        "body": "The login flow is broken when the token expires.",
        "html_url": "https://github.com/owner/repo/issues/12",
    }
    issue.update(overrides)
    return issue


def make_pr(**overrides: Any) -> dict[str, Any]:
    pr = {
        "state": "open",
        "title": "Fix the flaky test",
        "html_url": "https://github.com/owner/repo/pull/7",
        "user": {"login": "author1"},
        "head": {"ref": "bot/fix-flaky-test", "repo": {"full_name": REPO}},
        "base": {"ref": "main"},
        "labels": [],
    }
    pr.update(overrides)
    return pr


def make_commit(email: str, sha: str = "abc123") -> dict[str, Any]:
    return {"sha": sha, "commit": {"author": {"email": email}}}


def make_review(**overrides: Any) -> dict[str, Any]:
    review = {
        "id": 101,
        "state": "CHANGES_REQUESTED",
        "user": {"login": "reviewer1"},
        "body": "Please fix the error handling.",
    }
    review.update(overrides)
    return review


def make_artifact(id: int = 1, name: str = "agent-wip-issue-12-555-1", created_at: str = "2024-01-01T00:00:00Z",
                  expired: bool = False, expired_at: str | None = None, workflow_run_id: int | None = None) -> dict[str, Any]:
    run_id = workflow_run_id if workflow_run_id is not None else 555
    artifact = {
        "id": id,
        "name": name,
        "created_at": created_at,
        "expired": expired,
        "expired_at": expired_at,
        "workflow_run": {"id": run_id},
    }
    return artifact


class FakeGh:
    """Test double exposing request/paginate (same interface as GhClient).

    Note: ``paginate`` intentionally re-implements the pagination loop instead of
    delegating to the real ``gh_api.gh_paginate``, so the real loop's ``max_pages``
    and early-break behavior is exercised by ``TestRealGhPaginateMaxPages`` rather
    than through these tests. Keep that test in sync if the loop semantics change.
    """

    def __init__(self, issue: dict[str, Any] | None = None, pr: dict[str, Any] | None = None,
                 commits: list[dict[str, Any]] | None = None, reviews: list[dict[str, Any]] | None = None,
                 review_comments: dict[str, list[dict[str, Any]]] | None = None,
                 artifacts: list[dict[str, Any]] | None = None,
                 pr_sequence: list[dict[str, Any]] | None = None,
                 issue_comments: list[dict[str, Any]] | None = None) -> None:
        self.issue = issue if issue is not None else make_issue()
        self.pr = pr if pr is not None else make_pr()
        self.pr_sequence = list(pr_sequence) if pr_sequence else None
        self.issue_comments = list(issue_comments or [])
        self.commits = list(commits or [])
        self.reviews = list(reviews or [])
        self.review_comments = dict(review_comments or {})
        self.artifacts = list(artifacts or [])
        self.requests = []
        self.posts = []

    def request(self, url: str, data: dict[str, Any] | None = None, method: str | None = None) -> Any:
        self.requests.append(url)
        if method == "POST":
            self.posts.append((url, data))
        if "/actions/artifacts" in url:
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
            per_page = int(q.get("per_page", 100))
            page = int(q.get("page", 1))
            start = (page - 1) * per_page
            return {"total_count": len(self.artifacts),
                    "artifacts": self.artifacts[start:start + per_page]}
        if "/issues/" in url and "/comments" in url:
            per_page, page = self._parse_page(url)
            start = (page - 1) * per_page
            return list(self.issue_comments[start:start + per_page])
        if "/issues/" in url:
            return self.issue
        if "/comments" in url:
            m = re.search(r"/reviews/(\d+)/comments", url)
            rid = m.group(1) if m else ""
            return list(self.review_comments.get(rid, []))
        if "/reviews?" in url:
            return list(self.reviews)
        if "/commits" in url:
            per_page, page = self._parse_page(url)
            start = (page - 1) * per_page
            return list(self.commits[start:start + per_page])
        if self.pr_sequence:
            if len(self.pr_sequence) > 1:
                return self.pr_sequence.pop(0)
            return self.pr_sequence[0]
        return self.pr

    def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
        results = []
        page = 1
        while max_pages is None or page <= max_pages:
            sep = "&" if "?" in url else "?"
            chunk = self.request(f"{url}{sep}per_page={page_size}&page={page}")
            if not isinstance(chunk, list):
                raise TypeError(f"expected a JSON list from {url}, got {type(chunk).__name__}")
            results.extend(chunk)
            if len(chunk) < page_size:
                break
            page += 1
        return results

    def requested_artifact_urls(self) -> list[str]:
        return [u for u in self.requests if "/actions/artifacts" in u]

    @staticmethod
    def _parse_page(url: str) -> tuple[int, int]:
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
        return int(q.get("per_page", 100)), int(q.get("page", 1))


def make_fake(**kwargs: Any) -> FakeGh:
    return FakeGh(**kwargs)


def strip_notice(vals: dict[str, Any]) -> tuple[dict[str, Any], str]:
    out = dict(vals)
    notice = out.pop("notice", "")
    return out, notice


class TestValidateBranch(unittest.TestCase):
    def test_valid_branches(self) -> None:
        for branch in (
            "bot/issue-12",
            "feature/my-branch",
            "bot/issue_123-test",
            "bot/issue/deep-1",
            "a",
            "fix-123",
            ".hidden-branch",
        ):
            self.assertEqual(hydrate_issue.validate_branch(branch), branch)
            self.assertEqual(hydrate_pr_fix.validate_ref(branch), branch)

    def test_protected_branches_rejected(self) -> None:
        for branch in ("main", "master", "head", "Main", "MASTER", "Head"):
            with self.assertRaises(ValueError):
                hydrate_issue.validate_branch(branch)
            with self.assertRaises(ValueError):
                hydrate_pr_fix.validate_ref(branch)

    def test_unsafe_ref_characters_rejected(self) -> None:
        for branch in ("-foo", "/leading", "trailing/", "ends.", "has..dots", "has//slashes"):
            with self.assertRaises(ValueError):
                hydrate_issue.validate_branch(branch)
            with self.assertRaises(ValueError):
                hydrate_pr_fix.validate_ref(branch)

    def test_bad_charset_rejected(self) -> None:
        for branch in ("with space", "bad!char", "", "café"):
            with self.assertRaises(ValueError):
                hydrate_issue.validate_branch(branch)
            with self.assertRaises(ValueError):
                hydrate_pr_fix.validate_ref(branch)


class TestSolveTrigger(unittest.TestCase):
    def test_matching_trigger_parses_guidance(self) -> None:
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve fix the login bug", verify_command="make test",
            gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["branch"], "bot/issue-12")
        self.assertIn("fix the login bug", vals["instructions"])
        self.assertIn("Run `make test`", vals["instructions"])

    def test_non_matching_trigger_skips_cleanly(self) -> None:
        vals, notice = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solvething do not fix this",
            gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["branch"], "")
        self.assertEqual(vals["instructions"], "")
        self.assertIn("/solve", notice)

    def test_bare_trigger_accepted_with_empty_guidance(self) -> None:
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertNotIn("Additional guidance:", vals["instructions"])

    def test_whitespace_trigger(self) -> None:
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve\t\ttab-separated guidance", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertIn("tab-separated guidance", vals["instructions"])

    def test_preamble_then_trigger_skips_cleanly(self) -> None:
        # A /solve trigger later in the body (after a preamble) must not hydrate;
        # the comment must start with /solve for the trigger to register.
        vals, notice = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="some preamble\n/solve fix this", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["instructions"], "")
        self.assertIn("/solve", notice)

    def test_multi_line_comment(self) -> None:
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve please fix\nthe second line", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertIn("please fix\nthe second line", vals["instructions"])

    def test_numeric_issue_number_validated(self) -> None:
        with self.assertRaises(ValueError):
            hydrate_issue.hydrate_issue(repo=REPO, issue_number="nope", gh=make_fake())
        with self.assertRaises(ValueError):
            hydrate_issue.hydrate_issue(repo=REPO, issue_number="", gh=make_fake())

    def test_target_branch_default_and_override(self) -> None:
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", target_branch="", gh=make_fake(),
        ))
        self.assertEqual(vals["branch"], "bot/issue-12")
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", target_branch="custom/branch", gh=make_fake(),
        ))
        self.assertEqual(vals["branch"], "custom/branch")

    def test_protected_default_rejected(self) -> None:
        # Even a valid-looking override is rejected once it matches a protected branch.
        with self.assertRaises(ValueError):
            hydrate_issue.hydrate_issue(
                repo=REPO, issue_number="12", target_branch="main", gh=make_fake(),
            )


class TestIssuePromptFormatting(unittest.TestCase):
    def test_prompt_contains_issue_metadata_and_guidance(self) -> None:
        fake = make_fake(issue=make_issue(title="Fix the login flow",
                                          body="Steps to reproduce...",
                                          html_url="https://github.com/owner/repo/issues/12"))
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12",
            extra_instructions="Do X carefully.", gh=fake,
        ))
        instructions = vals["instructions"]
        self.assertIn("GitHub Issue #12", instructions)
        self.assertIn("https://github.com/owner/repo/issues/12", instructions)
        self.assertIn("Title: Fix the login flow", instructions)
        self.assertIn("Issue description:\nSteps to reproduce...", instructions)
        self.assertIn("Additional guidance:\nDo X carefully.", instructions)
        self.assertIn("Requirements:", instructions)
        self.assertIn("Run `just check`", instructions)
        self.assertIn("Include Closes #12 in your summary.", instructions)
        self.assertEqual(instructions.count("Additional guidance:"), 1)

    def test_empty_body_and_extra_omitted(self) -> None:
        fake = make_fake(issue=make_issue(body=""))
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", extra_instructions="", gh=fake,
        ))
        self.assertNotIn("Issue description:", vals["instructions"])
        self.assertNotIn("Additional guidance:", vals["instructions"])

    def test_custom_verify_command(self) -> None:
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", verify_command="make test", gh=make_fake(),
        ))
        self.assertIn("Run `make test`", vals["instructions"])


class TestPrFixTrigger(unittest.TestCase):
    def test_non_fix_comment_skips_cleanly(self) -> None:
        # e.g. /fixthing must NOT count as a /fix trigger.
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="/fixthing please do this", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["head_ref"], "")
        self.assertEqual(vals["base_ref"], "")
        self.assertEqual(vals["instructions"], "")
        self.assertIn("/fix", notice)

    def test_preamble_then_trigger_skips_cleanly(self) -> None:
        # A /fix trigger later in the body (after a preamble) must not hydrate.
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="some preamble\n/fix tighten the thing", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["instructions"], "")
        self.assertIn("/fix", notice)

    def test_bare_fix_trigger_and_guidance(self) -> None:
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="/fix tighten the error handling", gh=make_fake(),
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertIn("tighten the error handling", vals["instructions"])

    def test_numeric_pr_number_and_max_iterations_validated(self) -> None:
        with self.assertRaises(ValueError):
            hydrate_pr_fix.hydrate_pr_fix(repo=REPO, pr_number="7a", gh=make_fake())
        with self.assertRaises(ValueError):
            hydrate_pr_fix.hydrate_pr_fix(repo=REPO, pr_number="7", max_iterations="three",
                                          gh=make_fake())


class TestPrFixPrStateGates(unittest.TestCase):
    def test_closed_pr_skips(self) -> None:
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=make_fake(pr=make_pr(state="closed")),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertIn("state", notice)

    def test_fork_pr_skips(self) -> None:
        pr = make_pr()
        pr["head"]["repo"]["full_name"] = "someone/fork"
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=make_fake(pr=pr),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertIn("fork", notice)

    def test_invalid_head_ref_rejected(self) -> None:
        pr = make_pr()
        pr["head"]["ref"] = "main"
        with self.assertRaises(ValueError):
            hydrate_pr_fix.hydrate_pr_fix(repo=REPO, pr_number="7", gh=make_fake(pr=pr))
        pr = make_pr()
        pr["head"]["ref"] = "has..dots"
        with self.assertRaises(ValueError):
            hydrate_pr_fix.hydrate_pr_fix(repo=REPO, pr_number="7", gh=make_fake(pr=pr))

    def test_non_open_state_skips_before_ref_validation(self) -> None:
        # A closed PR skips even with an invalid head ref.
        pr = make_pr(state="closed")
        pr["head"]["ref"] = "has..dots"
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=make_fake(pr=pr),
        ))
        self.assertEqual(vals["skip"], "true")


class TestFixRoundsCap(unittest.TestCase):
    def test_two_rounds_under_cap_proceeds(self) -> None:
        # 3 total bot commits, first by bot -> fix_rounds = 2 < 3 -> proceeds.
        commits = [make_commit(BOT_EMAIL, f"s{i}") for i in range(3)]
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="3",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix the thing",
            gh=make_fake(commits=commits),
        ))
        self.assertEqual(vals["skip"], "false")

    def test_three_rounds_at_cap_skips(self) -> None:
        # 4 total bot commits, first by bot -> fix_rounds = 3 >= 3 -> skip.
        commits = [make_commit(BOT_EMAIL, f"s{i}") for i in range(4)]
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="3",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix the thing",
            gh=make_fake(commits=commits),
        ))
        self.assertEqual(vals["skip"], "true")
        self.assertIn("fix cap", notice)

    def test_first_commit_by_human_counts_fully(self) -> None:
        commits = [make_commit(HUMAN_EMAIL, "h")] + [make_commit(BOT_EMAIL, f"b{i}")
                                                     for i in range(3)]
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="3",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix the thing",
            gh=make_fake(commits=commits),
        ))
        self.assertEqual(vals["skip"], "true")

    def test_first_commit_by_bot_subtracts_one(self) -> None:
        commits = [make_commit(BOT_EMAIL, "b0")] + [make_commit(BOT_EMAIL, f"b{i}")
                                                    for i in range(1, 4)]
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="4",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix the thing",
            gh=make_fake(commits=commits),
        ))
        # 4 bot commits -> fix_rounds = 3 < 4 -> proceeds.
        self.assertEqual(vals["skip"], "false")

    def test_pagination_across_pages(self) -> None:
        commits = [make_commit(BOT_EMAIL, f"s{i}") for i in range(150)]
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="50",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix the thing",
            gh=make_fake(commits=commits),
        ))
        # 150 commits (all bot, first bot) -> fix_rounds = 149 >= 50 -> skip
        self.assertEqual(vals["skip"], "true")

    def test_pagination_capped_at_three_pages(self) -> None:
        commits = [make_commit(BOT_EMAIL, f"s{i}") for i in range(500)]
        fake = make_fake(commits=commits)
        fetched = hydrate_pr_fix.fetch_commits(fake, REPO, 7)
        self.assertEqual(len(fetched), 300)

    def test_local_repo_commit_counts_do_not_require_bot_email(self) -> None:
        # A single bot commit (first) should be treated as the original agent commit.
        commits = [make_commit(BOT_EMAIL, "b0")]
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="3",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix the thing",
            gh=make_fake(commits=commits),
        ))
        self.assertEqual(vals["skip"], "false")


class TestCommentedReviewGate(unittest.TestCase):
    def _hydrate(self, fake: FakeGh, body: str, state: str = "commented") -> dict[str, Any]:
        return strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="3",
            event_name="pull_request_review", review_id="101", review_state=state,
            review_user="reviewer1", review_body=body, gh=fake,
        ))

    def test_error_marker_proceeds(self) -> None:
        vals, _ = self._hydrate(make_fake(), "[ERROR] something is broken")
        self.assertEqual(vals["skip"], "false")

    def test_warning_marker_proceeds(self) -> None:
        vals, _ = self._hydrate(make_fake(), "[WARNING] be careful")
        self.assertEqual(vals["skip"], "false")

    def test_warning_marker_case_insensitive(self) -> None:
        vals, _ = self._hydrate(make_fake(), "[warning] lower case marker")
        self.assertEqual(vals["skip"], "false")

    def test_info_only_commented_review_skips(self) -> None:
        vals, notice = self._hydrate(make_fake(), "just an info note, no findings")
        self.assertEqual(vals["skip"], "true")
        self.assertIn("ERROR", notice)

    def test_inline_comments_carrying_marker_proceed(self) -> None:
        fake = make_fake(review_comments={"101": [{"path": "pkg/x.py", "line": 42,
                                                   "body": "[ERROR] broken here"}]})
        vals, _ = self._hydrate(fake, "")
        self.assertEqual(vals["skip"], "false")

    def test_inline_comments_info_only_skip(self) -> None:
        fake = make_fake(review_comments={"101": [{"path": "pkg/x.py", "line": 42,
                                                   "body": "just a note"}]})
        vals, _ = self._hydrate(fake, "")
        self.assertEqual(vals["skip"], "true")

    def test_changes_requested_info_only_proceeds(self) -> None:
        fake = make_fake(review_comments={"101": [{"path": "pkg/x.py", "line": 42,
                                                   "body": "info note"}]})
        vals, _ = self._hydrate(fake, "Please take a look", state="changes_requested")
        self.assertEqual(vals["skip"], "false")


class TestPrFixPromptFormatting(unittest.TestCase):
    def test_prompt_contains_pr_context_review_and_comments(self) -> None:
        fake = make_fake(
            pr=make_pr(title="Fix the flaky test",
                       html_url="https://github.com/owner/repo/pull/7"),
            review_comments={"101": [{"path": "pkg/x.py", "line": 42,
                                     "body": "[ERROR] broken here"}]},
        )
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="Please fix the thing",
            verify_command="make test", gh=fake,
        ))
        instructions = vals["instructions"]
        self.assertIn("Pull Request #7", instructions)
        self.assertIn("https://github.com/owner/repo/pull/7", instructions)
        self.assertIn("Title: Fix the flaky test", instructions)
        self.assertIn("Target branch: bot/fix-flaky-test (base: main)", instructions)
        self.assertIn("Latest review (commented by reviewer1):", instructions)
        self.assertIn("Please fix the thing", instructions)
        self.assertIn("Inline review comments:", instructions)
        self.assertIn("- pkg/x.py:42\n[ERROR] broken here", instructions)
        self.assertIn("Run `make test`", instructions)
        self.assertIn("session-history", instructions)

    def test_inline_comments_capped_at_16k_bytes(self) -> None:
        comments = [{"path": f"pkg/{i}.py", "line": 1, "body": "x" * 1000}
                    for i in range(50)]
        md = hydrate_pr_fix.format_review_comments(comments)
        self.assertLessEqual(len(md.encode("utf-8")), 16000)
        # Truncation preserves the first comment's marker.
        self.assertTrue(md.startswith("- pkg/0.py:1"))

    def test_extra_instructions_appended(self) -> None:
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7",
            event_name="workflow_dispatch", extra_instructions="Do it carefully.",
            gh=make_fake(),
        ))
        self.assertIn("Additional maintainer guidance:\nDo it carefully.", vals["instructions"])


class TestLatestReviewHydration(unittest.TestCase):
    def test_triggering_review_state_used_directly(self) -> None:
        fake = make_fake(reviews=[make_review(id=999, state="COMMENTED",
                                               body="WHY THIS?", user={"login": "someone"})])
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="pull_request_review",
            review_id="101", review_state="commented", review_user="reviewer1",
            review_body="[ERROR] from event", gh=fake,
        ))
        self.assertIn("[ERROR] from event", vals["instructions"])
        self.assertNotIn("WHY THIS?", vals["instructions"])

    def test_latest_review_fetched_when_unspecified(self) -> None:
        fake = make_fake(reviews=[make_review(id=555, state="CHANGES_REQUESTED",
                                              body="Please fix this",
                                              user={"login": "reviewer1"})])
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertIn("Please fix this", vals["instructions"])
        self.assertIn("reviewer1", vals["instructions"])
        self.assertIn("CHANGES_REQUESTED", vals["instructions"])

    def test_latest_review_comments_hydrated_by_id(self) -> None:
        fake = make_fake(
            reviews=[make_review(id=555, state="COMMENTED", body="Please fix this",
                                 user={"login": "reviewer1"})],
            review_comments={"555": [{"path": "pkg/y.py", "line": 7, "body": "body here"}]},
        )
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=fake,
        ))
        self.assertIn("- pkg/y.py:7", vals["instructions"])
        self.assertIn("body here", vals["instructions"])


class TestRealGhPaginateMaxPages(unittest.TestCase):
    def test_max_pages_truncates_result_set(self) -> None:
        page_data = {"1": ["a", "b"], "2": ["c", "d"], "3": ["e", "f"]}

        def fake_request(url: str, token: str, data: dict[str, Any] | None = None) -> list[str]:
            page = int(re.search(r"[?&]page=(\d+)", url).group(1))
            return list(page_data.get(str(page), []))

        with patch.object(gh_api, "gh_request", side_effect=fake_request):
            result = gh_api.gh_paginate("https://api.github.com/repos/o/r/pulls/1/commits",
                                        "tok", page_size=2, max_pages=2)
        self.assertEqual(result, ["a", "b", "c", "d"])


class TestSolveResume(unittest.TestCase):
    def test_plain_solve_does_not_query_artifacts(self) -> None:
        fake = make_fake()
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve do the thing", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(fake.requested_artifact_urls(), [])
        self.assertEqual(vals["resume_artifact_id"], "")
        self.assertEqual(vals["resume_artifact_name"], "")
        self.assertEqual(vals["resume_run_id"], "")
        self.assertNotIn("Resume:", vals["instructions"])

    def test_resume_picks_latest_non_expired_matching_artifact(self) -> None:
        older = make_artifact(id=1, name="agent-wip-issue-12-555-1",
                              created_at="2024-01-01T00:00:00Z")
        newer = make_artifact(id=2, name="agent-wip-issue-12-555-2",
                              created_at="2024-06-01T00:00:00Z")
        expired = make_artifact(id=3, name="agent-wip-issue-12-555-1",
                                created_at="2024-12-01T00:00:00Z", expired=True,
                                expired_at="2025-01-01T00:00:00Z")
        other = make_artifact(id=4, name="agent-wip-issue-99-555-1",
                              created_at="2024-12-01T00:00:00Z")
        fake = make_fake(artifacts=[older, newer, expired, other])
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(fake.requested_artifact_urls() != [], True)
        self.assertEqual(vals["resume_artifact_id"], "2")
        self.assertEqual(vals["resume_artifact_name"], "agent-wip-issue-12-555-2")
        self.assertEqual(vals["resume_run_id"], "555")
        self.assertIn("Resume:", vals["instructions"])
        self.assertIn("session-history", vals["instructions"])

    def test_resume_with_run_id_and_guidance(self) -> None:
        pinned = make_artifact(id=1, name="agent-wip-issue-12-555-1",
                               created_at="2024-01-01T00:00:00Z", workflow_run_id=555)
        other = make_artifact(id=2, name="agent-wip-issue-12-777-1",
                              created_at="2024-06-01T00:00:00Z", workflow_run_id=777)
        fake = make_fake(artifacts=[pinned, other])
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume 555 fix the login bug", gh=fake,
        ))
        self.assertEqual(vals["resume_artifact_id"], "1")
        self.assertEqual(vals["resume_artifact_name"], "agent-wip-issue-12-555-1")
        self.assertEqual(vals["resume_run_id"], "555")
        self.assertIn("Additional guidance:", vals["instructions"])
        self.assertIn("fix the login bug", vals["instructions"])

    def test_resume_matching_by_workflow_run_id(self) -> None:
        artifact = make_artifact(id=9, name="agent-wip-issue-12-999-1",
                                 created_at="2024-01-01T00:00:00Z", workflow_run_id=555)
        fake = make_fake(artifacts=[artifact])
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume 555", gh=fake,
        ))
        self.assertEqual(vals["resume_artifact_id"], "9")

    def test_resume_no_match_falls_back_cleanly(self) -> None:
        fake = make_fake(artifacts=[])
        vals, notice = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume 555", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["resume_artifact_id"], "")
        self.assertEqual(vals["resume_artifact_name"], "")
        self.assertEqual(vals["resume_run_id"], "")
        self.assertNotIn("Resume:", vals["instructions"])
        self.assertIn("No matching WIP artifact", notice)

    def test_resume_403_fails_open(self) -> None:
        class ForbiddenGh(FakeGh):
            def request(self, url: str, data: dict[str, Any] | None = None) -> Any:
                if "/actions/artifacts" in url:
                    raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
                return super().request(url, data)

        fake = ForbiddenGh()
        vals, notice = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["resume_artifact_id"], "")
        self.assertIn("actions: read", notice)

    def test_resume_paginates_beyond_first_page(self) -> None:
        artifacts = [
            make_artifact(id=i, name=f"agent-wip-issue-99-555-1",
                          created_at=f"2024-06-{(i % 28) + 1:02d}T00:00:00Z")
            for i in range(1, 31)
        ]
        hit = make_artifact(id=31, name="agent-wip-issue-12-555-1",
                            created_at="2024-01-01T00:00:00Z")
        fake = make_fake(artifacts=artifacts + [hit])
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume", gh=fake,
        ))
        artifact_pages = fake.requested_artifact_urls()
        self.assertGreaterEqual(len(artifact_pages), 2)
        self.assertEqual(vals["resume_artifact_id"], "31")
        self.assertEqual(vals["resume_artifact_name"], "agent-wip-issue-12-555-1")

    def test_resume_workflow_dispatch_input(self) -> None:
        artifact = make_artifact(id=7, name="agent-wip-issue-12-555-3", created_at="2024-01-01T00:00:00Z")
        fake = make_fake(artifacts=[artifact])
        vals, _ = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="workflow_dispatch",
            resume_run_id="555", gh=fake,
        ))
        self.assertEqual(vals["resume_artifact_id"], "7")
        self.assertEqual(vals["resume_run_id"], "555")
        self.assertIn("Resume:", vals["instructions"])

    def test_resume_pin_does_not_collide_with_issue_number_segment(self) -> None:
        wrong = make_artifact(id=1, name="agent-wip-issue-12-555-1",
                              created_at="2024-06-01T00:00:00Z", workflow_run_id=555)
        fake = make_fake(artifacts=[wrong])
        vals, notice = strip_notice(hydrate_issue.hydrate_issue(
            repo=REPO, issue_number="12", event_name="issue_comment",
            comment_body="/solve resume 12", gh=fake,
        ))
        self.assertEqual(vals["resume_artifact_id"], "")
        self.assertIn("No matching WIP artifact", notice)

    def test_resume_workflow_dispatch_rejects_non_numeric_run_id(self) -> None:
        fake = make_fake()
        with self.assertRaises(ValueError):
            hydrate_issue.hydrate_issue(
                repo=REPO, issue_number="12", event_name="workflow_dispatch",
                resume_run_id="abc", gh=fake,
            )


class TestPrFixResume(unittest.TestCase):
    def test_fix_resume_picks_latest_artifact_and_keeps_guidance(self) -> None:
        older = make_artifact(id=1, name="agent-wip-pr-7-555-1",
                              created_at="2024-01-01T00:00:00Z", workflow_run_id=555)
        newer = make_artifact(id=2, name="agent-wip-pr-7-555-2",
                              created_at="2024-06-01T00:00:00Z", workflow_run_id=555)
        fake = make_fake(artifacts=[older, newer])
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="/fix resume", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["resume_artifact_id"], "2")
        self.assertEqual(vals["resume_artifact_name"], "agent-wip-pr-7-555-2")
        self.assertEqual(vals["resume_run_id"], "555")
        self.assertIn("Resume:", vals["instructions"])
        self.assertIn("session-history", vals["instructions"])

    def test_plain_fix_does_not_query_artifacts(self) -> None:
        fake = make_fake()
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="/fix tighten the error handling", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(fake.requested_artifact_urls(), [])
        self.assertEqual(vals["resume_artifact_id"], "")

    def test_fix_resume_paginates_beyond_first_page(self) -> None:
        artifacts = [
            make_artifact(id=i, name=f"agent-wip-pr-99-555-1",
                          created_at=f"2024-06-{(i % 28) + 1:02d}T00:00:00Z")
            for i in range(1, 31)
        ]
        hit = make_artifact(id=31, name="agent-wip-pr-7-555-1",
                            created_at="2024-01-01T00:00:00Z", workflow_run_id=555)
        fake = make_fake(artifacts=artifacts + [hit])
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="/fix resume", gh=fake,
        ))
        artifact_pages = fake.requested_artifact_urls()
        self.assertGreaterEqual(len(artifact_pages), 2)
        self.assertEqual(vals["resume_artifact_id"], "31")
        self.assertEqual(vals["resume_artifact_name"], "agent-wip-pr-7-555-1")

    def test_fix_workflow_dispatch_input(self) -> None:
        artifact = make_artifact(id=11, name="agent-wip-pr-7-777-1", created_at="2024-01-01T00:00:00Z",
                                 workflow_run_id=777)
        fake = make_fake(artifacts=[artifact])
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="workflow_dispatch",
            resume_run_id="777", gh=fake,
        ))
        self.assertEqual(vals["resume_artifact_id"], "11")
        self.assertEqual(vals["resume_run_id"], "777")

    def test_fix_workflow_dispatch_rejects_non_numeric_run_id(self) -> None:
        fake = make_fake()
        with self.assertRaises(ValueError):
            hydrate_pr_fix.hydrate_pr_fix(
                repo=REPO, pr_number="7", event_name="workflow_dispatch",
                resume_run_id="not-a-number", gh=fake,
            )

    def test_fix_resume_403_fails_open(self) -> None:
        class ForbiddenGh(FakeGh):
            def request(self, url: str, data: dict[str, Any] | None = None) -> Any:
                if "/actions/artifacts" in url:
                    raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
                return super().request(url, data)

        fake = ForbiddenGh()
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", event_name="issue_comment",
            comment_body="/fix resume", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["resume_artifact_id"], "")
        self.assertIn("actions: read", notice)


class TestCliMain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.output = os.path.join(self.tmp.name, "gh_output.txt")
        self.env = {
            "REPO": REPO,
            "GH_TOKEN": "token",
            "GITHUB_OUTPUT": self.output,
            "EXTRA_INSTRUCTIONS": "",
            "COMMENT_BODY": "",
            "TARGET_BRANCH": "",
            "EVENT_NAME": "workflow_dispatch",
            "VERIFY_COMMAND": "",
        }
        self._saved = {}
        for k, v in self.env.items():
            self._saved[k] = os.environ.get(k)
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def _capture(self, module: Any, argv: list[str] | None = None) -> tuple[int, str]:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = module.main(list(argv or []))
        return code, stdout.getvalue()

    def test_issue_comment_non_matching_skips_cleanly(self) -> None:
        os.environ["EVENT_NAME"] = "issue_comment"
        os.environ["ISSUE_NUMBER"] = "12"
        os.environ["COMMENT_BODY"] = "/solvething not a trigger"
        with patch.object(hydrate_issue, "GhClient") as fake_client_cls:
            fake_client_cls.side_effect = lambda token: FakeGh()
            code, out = self._capture(hydrate_issue)
        self.assertEqual(code, 0)
        with open(self.output, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("skip=true", content)
        self.assertIn("/solve", out)

    def test_issue_invalid_number_errors(self) -> None:
        os.environ["ISSUE_NUMBER"] = "not-a-number"
        with patch.object(hydrate_issue, "GhClient") as fake_client_cls:
            fake_client_cls.side_effect = lambda token: FakeGh()
            code, out = self._capture(hydrate_issue)
        self.assertEqual(code, 1)
        self.assertIn("must be numeric", out)

    def test_pr_fix_fixthing_skips_cleanly(self) -> None:
        os.environ["EVENT_NAME"] = "issue_comment"
        os.environ["PR_NUMBER"] = "7"
        os.environ["COMMENT_BODY"] = "/fixthing please"
        with patch.object(hydrate_pr_fix, "GhClient") as fake_client_cls:
            fake_client_cls.side_effect = lambda token: FakeGh()
            code, out = self._capture(hydrate_pr_fix)
        self.assertEqual(code, 0)
        with open(self.output, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("skip=true", content)
        self.assertIn("/fix", out)


class TestConflictsTrigger(unittest.TestCase):
    def test_fix_sync_enters_conflict_mode_with_guidance(self) -> None:
        from hydrate_pr_fix import parse_trigger
        parsed = parse_trigger("/fix sync resolve the conflict in main.go", "fix")
        self.assertIsNotNone(parsed)
        guidance, run_id, subcommand, _force = parsed
        self.assertEqual(subcommand, "sync")
        self.assertIsNone(run_id)
        self.assertEqual(guidance, "resolve the conflict in main.go")

    def test_fix_conflicts_enters_conflict_mode_with_guidance(self) -> None:
        from hydrate_pr_fix import parse_trigger
        parsed = parse_trigger("/fix conflicts keep both sides", "fix")
        self.assertIsNotNone(parsed)
        guidance, run_id, subcommand, _force = parsed
        self.assertEqual(subcommand, "conflicts")
        self.assertIsNone(run_id)
        self.assertEqual(guidance, "keep both sides")

    def test_fix_sync_without_guidance(self) -> None:
        from hydrate_pr_fix import parse_trigger
        parsed = parse_trigger("/fix sync", "fix")
        self.assertIsNotNone(parsed)
        guidance, run_id, subcommand, _force = parsed
        self.assertEqual(subcommand, "sync")
        self.assertIsNone(run_id)
        self.assertEqual(guidance, "")

    def test_plain_fix_unaffected(self) -> None:
        from hydrate_pr_fix import parse_trigger
        parsed = parse_trigger("/fix do the thing", "fix")
        self.assertIsNotNone(parsed)
        guidance, run_id, subcommand, _force = parsed
        self.assertIsNone(subcommand)
        self.assertIsNone(run_id)
        self.assertEqual(guidance, "do the thing")

    def test_fix_resume_unaffected(self) -> None:
        from hydrate_pr_fix import parse_trigger
        parsed = parse_trigger("/fix resume 42 then fix", "fix")
        self.assertIsNotNone(parsed)
        guidance, run_id, subcommand, _force = parsed
        self.assertIsNone(subcommand)
        self.assertEqual(run_id, "42")
        self.assertEqual(guidance, "then fix")

    def test_sync_takes_precedence_over_resume_fallback_guidance(self) -> None:
        # /fix sync without any guidance parses the sync subcommand, not as guidance.
        from hydrate_pr_fix import parse_trigger
        parsed = parse_trigger("/fix sync", "fix")
        self.assertEqual(parsed[2], "sync")


class TestConflictsMode(unittest.TestCase):
    def _hydrate(self, fake, comment_body="/fix sync", **kwargs):
        kwargs.setdefault("event_name", "issue_comment")
        kwargs["comment_body"] = kwargs.pop("comment_body", comment_body)
        kwargs.setdefault("gh", fake)
        return strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", **kwargs
        ))

    def test_dirty_pr_proceeds_with_force_with_lease(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        vals, notice = self._hydrate(fake, comment_body="/fix conflicts keep both sides")
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["force_with_lease"], "true")
        self.assertEqual(vals["base_ref"], "main")
        self.assertEqual(vals["head_ref"], "bot/fix-flaky-test")
        self.assertNotIn("notice", vals)
        instructions = vals["instructions"]
        self.assertIn("Resolve merge conflicts", instructions)
        self.assertIn("git fetch origin main && git rebase origin/main", instructions)
        self.assertIn("Resolve ONLY the merge conflicts", instructions)
        self.assertIn("formatting/compile checks", instructions)
        self.assertIn("targeted package tests", instructions)
        self.assertIn("run the full `just check`", instructions)
        self.assertIn("--force-with-lease", instructions)
        self.assertIn("keep both sides", instructions)

    def test_workflow_dispatch_conflicts_mode_proceeds(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", fix_mode="conflicts",
            event_name="workflow_dispatch", gh=fake,
        ))
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["force_with_lease"], "true")

    def test_workflow_dispatch_review_mode_unchanged(self) -> None:
        # Clean, up-to-date PRs keep fast-forward pushes (force_with_lease=false).
        fake = make_fake(pr=make_pr(mergeable_state="clean"))
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", fix_mode="review",
            event_name="workflow_dispatch", gh=fake,
        ))
        self.assertEqual(vals["force_with_lease"], "false")

    def test_workflow_dispatch_review_mode_dirty_forces_lease(self) -> None:
        # Per issue #173, a dirty review-fix PR now emits force_with_lease=true
        # (even when the Compare API check fails soft, as with the plain fake).
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", fix_mode="review",
            event_name="workflow_dispatch", gh=fake,
        ))
        self.assertEqual(vals["force_with_lease"], "true")
        self.assertEqual(vals["behind_by"], "0")

    def test_clean_mergeable_state_skips_cleanly(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="clean"))
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["force_with_lease"], "false")
        self.assertIn("clean", notice)

    def test_behind_mergeable_state_skips_cleanly(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="behind"))
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("behind", notice)

    def test_retries_unknown_then_settles_dirty(self) -> None:
        pr_seq = [make_pr(mergeable_state=None), make_pr(mergeable_state="unknown"),
                  make_pr(mergeable_state="dirty")]
        fake = make_fake(pr_sequence=pr_seq)
        with patch.object(hydrate_pr_fix.time, "sleep") as sleep:
            vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["force_with_lease"], "true")
        # initial fetch + 2 fetches inside fetch_pr_with_retries (sleep after unknown).
        self.assertEqual(sleep.call_count, 1)
        self.assertEqual(len(fake.requests) >= 3, True)

    def test_retries_unknown_then_settles_clean_and_skips(self) -> None:
        pr_seq = [make_pr(mergeable_state="unknown"), make_pr(mergeable_state="clean")]
        fake = make_fake(pr_sequence=pr_seq)
        with patch.object(hydrate_pr_fix.time, "sleep"):
            vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("clean", notice)

    def test_retries_exhausted_still_unknown_skips(self) -> None:
        pr_seq = [make_pr(mergeable_state=None), make_pr(mergeable_state="unknown"),
                  make_pr(mergeable_state="unknown"), make_pr(mergeable_state=None),
                  make_pr(mergeable_state="unknown")]
        fake = make_fake(pr_sequence=pr_seq)
        with patch.object(hydrate_pr_fix.time, "sleep"):
            vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("unknown after", notice)

    def test_needs_human_label_skips(self) -> None:
        pr = make_pr(mergeable_state="dirty", labels=[{"name": "needs-human"}])
        fake = make_fake(pr=pr)
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("needs-human", notice)

    def test_do_not_merge_label_skips(self) -> None:
        pr = make_pr(mergeable_state="dirty", labels=[{"name": "do-not-merge"}])
        fake = make_fake(pr=pr)
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("do-not-merge", notice)

    def test_closed_pr_skips(self) -> None:
        fake = make_fake(pr=make_pr(state="closed", mergeable_state="dirty"))
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("closed", notice)

    def test_protected_head_branch_skips_with_notice(self) -> None:
        pr = make_pr(mergeable_state="dirty")
        pr["head"]["ref"] = "main"
        fake = make_fake(pr=pr)
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("protected", notice)

    def test_fork_pr_skips(self) -> None:
        pr = make_pr(mergeable_state="dirty")
        pr["head"]["repo"]["full_name"] = "someone/else-repo"
        fake = make_fake(pr=pr)
        vals, notice = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertIn("fork", notice)

    def test_cap_reached_skips(self) -> None:
        body = "<!-- agentrunner:status -->\n| Time (UTC) | Stage | Outcome | Details |\n" \
               "| :--- | :--- | :--- | :--- |\n" \
               "| `2024-01-01 00:00:00Z` | `conflict-fix` | `completed` | x |\n" \
               "| `2024-01-02 00:00:00Z` | `sync` | `completed` | x |\n"
        fake = make_fake(pr=make_pr(mergeable_state="dirty"),
                         issue_comments=[{"id": 1, "body": body}])
        vals, notice = self._hydrate(fake, max_conflict_rounds="2")
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["resolved_fix_mode"], "conflicts")
        self.assertEqual(vals["cap_reached"], "true")
        self.assertIn("cap", notice)

    def test_count_conflict_rounds_ignores_started_and_skipped_rows(self) -> None:
        body = "<!-- agentrunner:status -->\n| Time (UTC) | Stage | Outcome | Details |\n" \
               "| :--- | :--- | :--- | :--- |\n" \
               "| `2024-01-01 00:00:00Z` | `conflict-fix` | `started` | Starting |\n" \
               "| `2024-01-01 00:05:00Z` | `conflict-fix` | `failed` | Failed |\n" \
               "| `2024-01-02 00:00:00Z` | `conflict-fix` | `skipped` | Still unknown |\n"
        comments = [{"id": 1, "body": body}]
        self.assertEqual(hydrate_pr_fix.count_conflict_rounds(comments), 1)
        fake = make_fake(pr=make_pr(mergeable_state="dirty"), issue_comments=comments)
        vals, _ = self._hydrate(fake, max_conflict_rounds="2")
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["resolved_fix_mode"], "conflicts")
        self.assertEqual(vals["cap_reached"], "false")

    def test_resolved_fix_mode_in_review_and_conflicts(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        review_vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", fix_mode="review",
            event_name="workflow_dispatch", gh=fake,
        ))
        self.assertEqual(review_vals["resolved_fix_mode"], "review")
        self.assertEqual(review_vals["cap_reached"], "false")

        sync_vals, _ = self._hydrate(make_fake(pr=make_pr(mergeable_state="clean")), comment_body="/fix sync")
        self.assertEqual(sync_vals["skip"], "true")
        self.assertEqual(sync_vals["resolved_fix_mode"], "conflicts")
        self.assertEqual(sync_vals["cap_reached"], "false")

        commits = [make_commit(HUMAN_EMAIL, "h")] + [make_commit(BOT_EMAIL, f"b{i}") for i in range(3)]
        cap_vals, _ = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", max_iterations="3",
            event_name="pull_request_review", review_id="101", review_state="commented",
            review_user="reviewer1", review_body="[ERROR] fix",
            gh=make_fake(commits=commits),
        ))
        self.assertEqual(cap_vals["skip"], "true")
        self.assertEqual(cap_vals["resolved_fix_mode"], "review")
        self.assertEqual(cap_vals["cap_reached"], "true")

    def test_cap_not_reached_proceeds(self) -> None:
        body = "<!-- agentrunner:status -->\n| Time (UTC) | Stage | Outcome | Details |\n" \
               "| :--- | :--- | :--- | :--- |\n" \
               "| `2024-01-01 00:00:00Z` | `conflict-fix` | `completed` | x |\n"
        fake = make_fake(pr=make_pr(mergeable_state="dirty"),
                         issue_comments=[{"id": 1, "body": body}])
        vals, _ = self._hydrate(fake, max_conflict_rounds="2")
        self.assertEqual(vals["skip"], "false")

    def test_no_status_comment_proceeds(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        vals, _ = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")

    def test_extra_guidance_in_prompt(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        vals, _ = self._hydrate(fake, comment_body="/fix conflicts keep both sides")
        self.assertIn("keep both sides", vals["instructions"])


class TestConflictsMain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.output = os.path.join(self.tmp.name, "gh_output.txt")
        self.env = {
            "REPO": REPO,
            "GH_TOKEN": "token",
            "GITHUB_OUTPUT": self.output,
            "COMMENT_BODY": "",
            "EXTRA_INSTRUCTIONS": "",
            "EVENT_NAME": "workflow_dispatch",
            "FIX_MODE": "conflicts",
            "MAX_CONFLICT_ROUNDS": "3",
            "PR_NUMBER": "7",
        }
        self._saved = {}
        for k, v in self.env.items():
            self._saved[k] = os.environ.get(k)
            os.environ[k] = v

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def _capture(self, module: Any, argv: list[str] | None = None) -> tuple[int, str]:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = module.main(list(argv or []))
        return code, stdout.getvalue()

    def test_main_conflicts_mode_writes_force_with_lease(self) -> None:
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        with patch.object(hydrate_pr_fix, "GhClient") as fake_client_cls:
            fake_client_cls.side_effect = lambda token: fake
            code, _ = self._capture(hydrate_pr_fix)
        self.assertEqual(code, 0)
        with open(self.output, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("force_with_lease=true", content)
        self.assertIn("skip=false", content)

    def test_main_invalid_fix_mode_errors(self) -> None:
        os.environ["FIX_MODE"] = "bogus"
        fake = make_fake(pr=make_pr(mergeable_state="dirty"))
        with patch.object(hydrate_pr_fix, "GhClient") as fake_client_cls:
            fake_client_cls.side_effect = lambda token: fake
            code, out = self._capture(hydrate_pr_fix)
        self.assertEqual(code, 1)
        self.assertIn("fix_mode", out)


class TestSolveParseTriggerForce(unittest.TestCase):
    def test_force_subcommand_parsed(self) -> None:
        parsed = hydrate_issue.parse_trigger("/solve force", "solve")
        self.assertEqual(parsed, ("", None, True))

    def test_force_with_guidance(self) -> None:
        parsed = hydrate_issue.parse_trigger("/solve force tighten the error handling", "solve")
        self.assertEqual(parsed, ("tighten the error handling", None, True))

    def test_force_word_in_guidance_is_not_subcommand(self) -> None:
        parsed = hydrate_issue.parse_trigger("/solve forcefully fix it", "solve")
        self.assertEqual(parsed, ("forcefully fix it", None, False))

    def test_plain_trigger_no_force(self) -> None:
        parsed = hydrate_issue.parse_trigger("/solve fix the login bug", "solve")
        self.assertEqual(parsed, ("fix the login bug", None, False))


class TestSolveKillBreaker(unittest.TestCase):
    """End-to-end consecutive-kill breaker behavior in hydrate_issue (#407)."""

    @staticmethod
    def _kill_rows(n: int = 2) -> list[dict[str, Any]]:
        return sticky([
            ("solve", "failed", KILL_TIMEOUT if i % 2 == 0 else KILL_MAX_TURNS)
            for i in range(n)
        ])

    def _hydrate(self, fake: FakeGh, **kwargs: Any) -> tuple[dict[str, Any], str]:
        out = io.StringIO()
        with redirect_stdout(out):
            vals, notice = strip_notice(hydrate_issue.hydrate_issue(
                repo=REPO, issue_number="12", gh=fake, **kwargs,
            ))
        return vals, out.getvalue() + notice

    def test_trailing_kill_streak_skips_with_label_and_comment(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals, out = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["instructions"], "")
        self.assertIn("kill breaker", out)
        self.assertIn("::warning::", out)
        self.assertIn("needs-human", out)
        label_posts = [(u, d) for u, d in fake.posts if u.endswith("/issues/12/labels")]
        comment_posts = [(u, d) for u, d in fake.posts if u.endswith("/issues/12/comments")]
        self.assertEqual(len(label_posts), 1)
        self.assertEqual(label_posts[0][1], {"labels": ["needs-human"]})
        self.assertEqual(len(comment_posts), 1)
        self.assertIn("<!-- agentrunner:breaker -->", comment_posts[0][1]["body"])

    def test_streak_broken_by_completed_row_does_not_skip(self) -> None:
        rows = sticky([
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "completed", "Opened PR"),
        ])
        fake = FakeGh(issue_comments=rows)
        vals, _ = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(fake.posts)

    def test_cap_one_trips_on_single_kill(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(1))
        vals, _ = self._hydrate(fake, max_consecutive_failures="1")
        self.assertEqual(vals["skip"], "true")

    def test_cap_zero_disables_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(5))
        vals, _ = self._hydrate(fake, max_consecutive_failures="0")
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(any("/issues/12/comments" in u for u in fake.requests))
        self.assertFalse(fake.posts)

    def test_force_parameter_bypasses_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals, _ = self._hydrate(fake, force=True)
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(fake.posts)

    def test_solve_force_comment_bypasses_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals, _ = self._hydrate(fake, event_name="issue_comment",
                                comment_body="/solve force retry the same scope")
        self.assertEqual(vals["skip"], "false")
        self.assertIn("retry the same scope", vals["instructions"])
        self.assertFalse(fake.posts)

    def test_second_dispatch_does_not_duplicate_breaker_comment(self) -> None:
        rows = self._kill_rows(2) + [{
            "id": 2,
            "body": "<!-- agentrunner:breaker -->\nstale suggestion from the previous dispatch",
        }]
        fake = FakeGh(issue_comments=rows)
        vals, _ = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertTrue(any(u.endswith("/issues/12/labels") for u, _ in fake.posts))
        self.assertFalse(any(u.endswith("/issues/12/comments") for u, _ in fake.posts))

    def test_comment_fetch_failure_fails_open(self) -> None:
        class FailingFake(FakeGh):
            def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
                if "/issues/" in url and "/comments" in url:
                    raise OSError("comments API down")
                return super().paginate(url, page_size, max_pages)

        vals, _ = self._hydrate(FailingFake())
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(vals.get("notice", "").startswith("::warning::kill breaker"))

    def test_non_matching_comment_skips_without_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals, out = self._hydrate(fake, event_name="issue_comment",
                                comment_body="lgtm")
        self.assertEqual(vals["skip"], "true")
        self.assertIn("does not start with /solve", out)
        self.assertFalse(fake.posts)
        self.assertFalse(any("/issues/12/comments" in u for u in fake.requests))

    def test_non_numeric_max_consecutive_failures_raises(self) -> None:
        for bad in ("abc", "-1", "1.5", "", None):
            with self.assertRaises(ValueError):
                hydrate_issue.hydrate_issue(
                    repo=REPO, issue_number="12", gh=FakeGh(),
                    max_consecutive_failures=bad)


if __name__ == "__main__":
    unittest.main()
