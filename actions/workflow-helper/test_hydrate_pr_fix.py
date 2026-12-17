#!/usr/bin/env python3
"""Unit tests for PR-fix base-branch freshness hydration (issue #173).

Covers the review-mode Compare API check in ``hydrate_pr_fix``:
up-to-date PRs keep fast-forward pushes (``force_with_lease="false"``, no
rebase instructions), behind/dirty PRs emit ``force_with_lease="true"`` with
a Base Branch Status rebase section, and Compare API failures fail soft with
a ``::warning::`` notice.
"""

from __future__ import annotations

import io
import os
import re
import sys
import unittest
import urllib.error
from contextlib import redirect_stdout
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hydrate_pr_fix
from test_hydrate import BOT_EMAIL, REPO, FakeGh, make_commit, make_pr, strip_notice
from test_kill_breaker import KILL_MAX_TURNS, KILL_TIMEOUT, sticky

COMPARE_RE = re.compile(r"^https://api\.github\.com/repos/([^/]+/[^/]+)/compare/([^/]+)\.\.\.(.+)$")


def make_compare_pr(**overrides: Any) -> dict[str, Any]:
    pr = make_pr(**overrides)
    pr["head"]["sha"] = "deadbeef1234"
    return pr


class CompareFakeGh(FakeGh):
    """FakeGh that serves the REST Compare API from ``compare_by``/``compare_error``."""

    def __init__(self, *, compare_by: Any = 0, compare_error: Exception | None = None,
                 compare_raw: Any = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.compare_by = compare_by
        self.compare_error = compare_error
        self.compare_raw = compare_raw
        self.compare_calls: list[str] = []

    def request(self, url: str, data: dict[str, Any] | None = None, method: str | None = None) -> Any:
        m = COMPARE_RE.match(url)
        if m:
            self.requests.append(url)
            self.compare_calls.append(url)
            if self.compare_error is not None:
                raise self.compare_error
            if self.compare_raw is not None:
                return self.compare_raw
            return {"behind_by": self.compare_by}
        return super().request(url, data)


class TestFetchBaseFreshness(unittest.TestCase):
    def test_returns_behind_by(self) -> None:
        fake = CompareFakeGh(compare_by=3)
        behind_by, note = hydrate_pr_fix.fetch_base_freshness(
            fake, REPO, make_compare_pr())
        self.assertEqual(behind_by, 3)
        self.assertEqual(note, "behind_by=3")
        self.assertEqual(fake.compare_calls, [
            f"https://api.github.com/repos/{REPO}/compare/main...deadbeef1234",
        ])

    def test_http_error_fails_soft(self) -> None:
        fake = CompareFakeGh(compare_error=urllib.error.HTTPError(
            "https://api.github.com", 500, "boom", None, None))  # type: ignore[arg-type]
        behind_by, note = hydrate_pr_fix.fetch_base_freshness(
            fake, REPO, make_compare_pr())
        self.assertEqual(behind_by, 0)
        self.assertTrue(note.startswith("compare check failed"))

    def test_missing_field_fails_soft(self) -> None:
        fake = CompareFakeGh(compare_raw={"status": "ahead"})
        behind_by, note = hydrate_pr_fix.fetch_base_freshness(
            fake, REPO, make_compare_pr())
        self.assertEqual(behind_by, 0)
        self.assertTrue(note.startswith("compare check failed"))

    def test_boolean_behind_by_fails_soft(self) -> None:
        fake = CompareFakeGh(compare_raw={"behind_by": True})
        behind_by, note = hydrate_pr_fix.fetch_base_freshness(
            fake, REPO, make_compare_pr())
        self.assertEqual(behind_by, 0)
        self.assertTrue(note.startswith("compare check failed"))


class TestBaseBranchStatusSection(unittest.TestCase):
    def test_behind_only_mentions_commit_count(self) -> None:
        section = hydrate_pr_fix.build_base_status_section(
            base_ref="main", behind_by=4, mergeable_state="clean",
            verify_command="just check")
        self.assertIn("4 commit(s) behind `origin/main`", section)
        self.assertIn("git rebase origin/main", section)
        self.assertIn("`just check`", section)
        self.assertIn("--force-with-lease", section)
        self.assertNotIn("mergeable_state=dirty", section)

    def test_dirty_only_mentions_conflicts(self) -> None:
        section = hydrate_pr_fix.build_base_status_section(
            base_ref="main", behind_by=0, mergeable_state="dirty",
            verify_command="make test")
        self.assertNotIn("commit(s) behind", section)
        self.assertIn("`mergeable_state=dirty`", section)
        self.assertIn("git rebase origin/main", section)
        self.assertIn("`make test`", section)

    def test_behind_and_dirty(self) -> None:
        section = hydrate_pr_fix.build_base_status_section(
            base_ref="release/x", behind_by=2, mergeable_state="dirty",
            verify_command="just check")
        self.assertIn("2 commit(s) behind `origin/release/x`", section)
        self.assertIn("git rebase origin/release/x", section)
        self.assertIn("mergeable_state=dirty", section)


class TestReviewModeBaseFreshness(unittest.TestCase):
    """End-to-end review-mode hydration with the Compare API stubbed."""

    def _hydrate(self, fake: FakeGh) -> tuple[dict[str, Any], str]:
        out = io.StringIO()
        with redirect_stdout(out):
            vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
                repo=REPO, pr_number="7", gh=fake,
            ))
        return vals, out.getvalue()

    def test_up_to_date_clean_pr_unchanged(self) -> None:
        fake = CompareFakeGh(compare_by=0, pr=make_compare_pr(mergeable_state="clean"))
        vals, stdout = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["force_with_lease"], "false")
        self.assertEqual(vals["behind_by"], "0")
        self.assertNotIn("Base Branch Status", vals["instructions"])
        self.assertNotIn("git rebase", vals["instructions"])
        self.assertNotIn("::warning::", stdout)
        self.assertTrue(any("/compare/main...deadbeef1234" in u for u in fake.requests))

    def test_behind_pr_emits_force_with_lease_and_rebase_instructions(self) -> None:
        fake = CompareFakeGh(compare_by=5, pr=make_compare_pr(mergeable_state="clean"))
        vals, stdout = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["force_with_lease"], "true")
        self.assertEqual(vals["behind_by"], "5")
        self.assertIn("Base Branch Status", vals["instructions"])
        self.assertIn("5 commit(s) behind `origin/main`", vals["instructions"])
        self.assertIn("git rebase origin/main", vals["instructions"])
        # The rebase guidance comes before the review-fix requirements.
        self.assertLess(vals["instructions"].index("git rebase origin/main"),
                        vals["instructions"].index("Requirements:"))
        self.assertNotIn("::warning::", stdout)

    def test_dirty_pr_with_zero_behind_still_forces_lease(self) -> None:
        fake = CompareFakeGh(compare_by=0, pr=make_compare_pr(mergeable_state="dirty"))
        vals, stdout = self._hydrate(fake)
        self.assertEqual(vals["force_with_lease"], "true")
        self.assertEqual(vals["behind_by"], "0")
        self.assertIn("Base Branch Status", vals["instructions"])
        self.assertIn("mergeable_state=dirty", vals["instructions"])
        self.assertIn("git rebase origin/main", vals["instructions"])
        self.assertNotIn("::warning::", stdout)

    def test_behind_and_dirty_pr(self) -> None:
        fake = CompareFakeGh(compare_by=2, pr=make_compare_pr(mergeable_state="dirty"))
        vals, _ = self._hydrate(fake)
        self.assertEqual(vals["force_with_lease"], "true")
        self.assertEqual(vals["behind_by"], "2")
        self.assertIn("2 commit(s) behind `origin/main`", vals["instructions"])
        self.assertIn("mergeable_state=dirty", vals["instructions"])

    def test_compare_api_error_fails_soft_for_clean_pr(self) -> None:
        fake = CompareFakeGh(
            compare_error=urllib.error.HTTPError(
                "https://api.github.com", 502, "bad gateway", None, None),  # type: ignore[arg-type]
            pr=make_compare_pr(mergeable_state="clean"))
        vals, stdout = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["force_with_lease"], "false")
        self.assertEqual(vals["behind_by"], "0")
        self.assertIn("::warning::", stdout)
        self.assertIn("base freshness check skipped", stdout)
        self.assertNotIn("Base Branch Status", vals["instructions"])
        # Normal review-fix prompt content is still hydrated.
        self.assertIn("Address the review feedback", vals["instructions"])

    def test_compare_api_error_but_dirty_still_forces_lease(self) -> None:
        fake = CompareFakeGh(
            compare_error=OSError("network down"),
            pr=make_compare_pr(mergeable_state="dirty"))
        vals, stdout = self._hydrate(fake)
        self.assertEqual(vals["force_with_lease"], "true")
        self.assertEqual(vals["behind_by"], "0")
        self.assertIn("::warning::", stdout)
        self.assertIn("mergeable_state=dirty", vals["instructions"])
        self.assertIn("git rebase origin/main", vals["instructions"])


CAP_REACHED_STATUS_BODY = (
    "<!-- agentrunner:status -->\n| Time (UTC) | Stage | Outcome | Details |\n"
    "| :--- | :--- | :--- | :--- |\n"
)


def make_cap_reached_fake(**kwargs: Any) -> FakeGh:
    """FakeGh whose PR already hit the review-mode fix cap (3 bot commits)."""
    commits = [make_commit(BOT_EMAIL, f"b{i}") for i in range(4)]
    return FakeGh(commits=commits, **kwargs)


class TestCountEscalationRounds(unittest.TestCase):
    def test_counts_both_stages_excluding_started_and_skipped(self) -> None:
        body = CAP_REACHED_STATUS_BODY + (
            "| `2024-01-01 00:00:00Z` | `escalate` | `completed` | x |\n"
            "| `2024-01-02 00:00:00Z` | `escalated-fix` | `failed` | x |\n"
            "| `2024-01-03 00:00:00Z` | `escalate` | `started` | Starting |\n"
            "| `2024-01-04 00:00:00Z` | `escalate` | `skipped` | Declined |\n"
            "| `2024-01-05 00:00:00Z` | `conflict-fix` | `completed` | x |\n"
        )
        self.assertEqual(hydrate_pr_fix.count_escalation_rounds([{"id": 1, "body": body}]), 2)

    def test_no_sticky_comment_returns_zero(self) -> None:
        self.assertEqual(hydrate_pr_fix.count_escalation_rounds([]), 0)
        self.assertEqual(hydrate_pr_fix.count_escalation_rounds(None), 0)
        self.assertEqual(
            hydrate_pr_fix.count_escalation_rounds([{"id": 1, "body": "not a status comment"}]), 0)


class TestEscalationBudgetAccounting(unittest.TestCase):
    """Cap-reached escalation budget accounting (#400, ref #399)."""

    def _hydrate(self, fake: FakeGh, **kwargs: Any) -> dict[str, Any]:
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7",
            review_id="101", review_state="changes_requested",
            gh=fake, **kwargs,
        ))
        if vals["skip"] == "true":
            # The cap notice is expected on the cap path; no other warnings.
            self.assertIn("reached autonomous fix cap", notice)
        return vals

    def test_default_zero_leaves_cap_skip_outputs_unchanged(self) -> None:
        fake = make_cap_reached_fake()
        # The kill breaker (#407) is disabled here so this test keeps asserting
        # that the escalation budget itself triggers no comment pagination.
        vals = self._hydrate(fake, event_name="pull_request_review", max_consecutive_failures="0")
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["cap_reached"], "true")
        self.assertEqual(vals["escalation_available"], "false")
        self.assertEqual(vals["prior_escalations"], "0")
        # Budget disabled: no issue-comment pagination happens.
        self.assertFalse(any("/issues/7/comments" in u for u in fake.requests))

    def test_explicit_zero_matches_default(self) -> None:
        fake = make_cap_reached_fake()
        vals = self._hydrate(fake, event_name="pull_request_review", escalation_rounds="0")
        self.assertEqual(vals["escalation_available"], "false")
        self.assertEqual(vals["prior_escalations"], "0")

    def test_normal_run_always_emits_default_keys(self) -> None:
        fake = FakeGh()
        vals = self._hydrate(fake, event_name="workflow_dispatch")
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["escalation_available"], "false")
        self.assertEqual(vals["prior_escalations"], "0")

    def test_cap_reached_with_budget_available(self) -> None:
        body = CAP_REACHED_STATUS_BODY + (
            "| `2024-01-01 00:00:00Z` | `escalate` | `completed` | x |\n"
            "| `2024-01-02 00:00:00Z` | `escalated-fix` | `started` | Starting |\n"
        )
        fake = make_cap_reached_fake(issue_comments=[{"id": 1, "body": body}])
        vals = self._hydrate(fake, event_name="pull_request_review", escalation_rounds=2)
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["cap_reached"], "true")
        self.assertEqual(vals["head_ref"], "bot/fix-flaky-test")
        self.assertEqual(vals["base_ref"], "main")
        self.assertEqual(vals["prior_escalations"], "1")
        self.assertEqual(vals["escalation_available"], "true")
        self.assertTrue(any("/issues/7/comments" in u for u in fake.requests))

    def test_cap_reached_with_budget_exhausted(self) -> None:
        body = CAP_REACHED_STATUS_BODY + (
            "| `2024-01-01 00:00:00Z` | `escalate` | `completed` | x |\n"
            "| `2024-01-02 00:00:00Z` | `escalated-fix` | `completed` | x |\n"
        )
        fake = make_cap_reached_fake(issue_comments=[{"id": 1, "body": body}])
        vals = self._hydrate(fake, event_name="pull_request_review", escalation_rounds=2)
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["cap_reached"], "true")
        self.assertEqual(vals["prior_escalations"], "2")
        self.assertEqual(vals["escalation_available"], "false")

    def test_cap_reached_comment_fetch_failure_fails_open(self) -> None:
        class FailingCommentsFake(FakeGh):
            def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
                if "/issues/" in url and "/comments" in url:
                    raise OSError("comments API down")
                return super().paginate(url, page_size, max_pages)

        fake = FailingCommentsFake(commits=[make_commit(BOT_EMAIL, f"b{i}") for i in range(4)])
        vals = self._hydrate(fake, event_name="pull_request_review", escalation_rounds=1)
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["cap_reached"], "true")
        self.assertEqual(vals["prior_escalations"], "0")
        # 0 < 1: the budget is still considered available after a fetch failure.
        self.assertEqual(vals["escalation_available"], "true")

    def test_non_numeric_escalation_rounds_raises(self) -> None:
        for bad in ("abc", "-1", "1.5", "2x", ""):
            with self.assertRaises(ValueError):
                hydrate_pr_fix.hydrate_pr_fix(
                    repo=REPO, pr_number="7", gh=FakeGh(), escalation_rounds=bad)


class TestFixKillBreaker(unittest.TestCase):
    """Consecutive-kill breaker in hydrate_pr_fix review mode (#407)."""

    @staticmethod
    def _kill_rows(n: int = 2) -> list[dict[str, Any]]:
        return sticky([
            ("fix", "failed", KILL_TIMEOUT if i % 2 == 0 else KILL_MAX_TURNS)
            for i in range(n)
        ])

    def _hydrate(self, fake: FakeGh, **kwargs: Any) -> dict[str, Any]:
        vals, _notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=fake, **kwargs,
        ))
        return vals

    def test_parse_trigger_force_subcommand(self) -> None:
        parsed = hydrate_pr_fix.parse_trigger("/fix force retry the same scope", "fix")
        self.assertIsNotNone(parsed)
        guidance, run_id, subcommand, force = parsed
        self.assertEqual(guidance, "retry the same scope")
        self.assertIsNone(run_id)
        self.assertIsNone(subcommand)
        self.assertTrue(force)

    def test_parse_trigger_force_flag_false_for_plain(self) -> None:
        parsed = hydrate_pr_fix.parse_trigger("/fix tighten it", "fix")
        self.assertIsNotNone(parsed)
        self.assertFalse(parsed[3])

    def test_trailing_kill_streak_skips_with_label_and_comment(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals, notice = strip_notice(hydrate_pr_fix.hydrate_pr_fix(
            repo=REPO, pr_number="7", gh=fake))
        self.assertEqual(vals["skip"], "true")
        self.assertEqual(vals["cap_reached"], "false")
        self.assertEqual(vals["escalation_available"], "false")
        self.assertEqual(vals["head_ref"], "bot/fix-flaky-test")
        self.assertIn("kill breaker", notice)
        label_posts = [(u, d) for u, d in fake.posts if u.endswith("/issues/7/labels")]
        comment_posts = [(u, d) for u, d in fake.posts if u.endswith("/issues/7/comments")]
        self.assertEqual(len(label_posts), 1)
        self.assertEqual(label_posts[0][1], {"labels": ["needs-human"]})
        self.assertEqual(len(comment_posts), 1)
        self.assertIn("<!-- agentrunner:breaker -->", comment_posts[0][1]["body"])

    def test_streak_broken_by_completed_row_does_not_skip(self) -> None:
        rows = sticky([
            ("fix", "failed", KILL_TIMEOUT),
            ("fix", "failed", KILL_TIMEOUT),
            ("fix", "completed", "Pushed fix update"),
        ])
        fake = FakeGh(issue_comments=rows)
        vals = self._hydrate(fake)
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(fake.posts)

    def test_skipped_breaker_row_preserves_streak(self) -> None:
        rows = sticky([
            ("fix", "failed", KILL_TIMEOUT),
            ("fix", "failed", KILL_TIMEOUT),
            ("fix", "skipped", "Skipped by hydration/loop guard"),
        ])
        vals = self._hydrate(FakeGh(issue_comments=rows), max_consecutive_failures="2")
        self.assertEqual(vals["skip"], "true")

    def test_cap_one_trips_on_single_kill(self) -> None:
        vals = self._hydrate(FakeGh(issue_comments=self._kill_rows(1)),
                             max_consecutive_failures="1")
        self.assertEqual(vals["skip"], "true")

    def test_cap_zero_disables_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(5))
        vals = self._hydrate(fake, max_consecutive_failures="0")
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(any("/issues/7/comments" in u for u in fake.requests))

    def test_force_parameter_bypasses_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals = self._hydrate(fake, force=True)
        self.assertEqual(vals["skip"], "false")
        self.assertFalse(fake.posts)

    def test_fix_force_comment_bypasses_breaker(self) -> None:
        fake = FakeGh(issue_comments=self._kill_rows(2))
        vals = self._hydrate(fake, event_name="issue_comment",
                             comment_body="/fix force retry the same scope")
        self.assertEqual(vals["skip"], "false")
        self.assertIn("retry the same scope", vals["instructions"])
        self.assertFalse(fake.posts)

    def test_conflicts_mode_unaffected_by_breaker(self) -> None:
        pr = make_pr(mergeable_state="dirty")
        fake = FakeGh(pr=pr, issue_comments=self._kill_rows(2))
        vals = self._hydrate(fake, fix_mode="conflicts", max_consecutive_failures="1")
        self.assertEqual(vals["skip"], "false")
        self.assertEqual(vals["resolved_fix_mode"], "conflicts")
        # No breaker label/comment posts even though the `fix` streak is over cap.
        self.assertFalse(fake.posts)

    def test_second_dispatch_does_not_duplicate_breaker_comment(self) -> None:
        rows = self._kill_rows(2) + [{
            "id": 2,
            "body": "<!-- agentrunner:breaker -->\nstale suggestion from the previous dispatch",
        }]
        fake = FakeGh(issue_comments=rows)
        vals = self._hydrate(fake)
        self.assertEqual(vals["skip"], "true")
        self.assertTrue(any(u.endswith("/issues/7/labels") for u, _ in fake.posts))
        self.assertFalse(any(u.endswith("/issues/7/comments") for u, _ in fake.posts))

    def test_comment_fetch_failure_fails_open(self) -> None:
        class FailingFake(FakeGh):
            def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
                if "/issues/" in url and "/comments" in url:
                    raise OSError("comments API down")
                return super().paginate(url, page_size, max_pages)

        vals = self._hydrate(FailingFake())
        self.assertEqual(vals["skip"], "false")

    def test_non_numeric_max_consecutive_failures_raises(self) -> None:
        for bad in ("abc", "-1", "1.5", ""):
            with self.assertRaises(ValueError):
                hydrate_pr_fix.hydrate_pr_fix(
                    repo=REPO, pr_number="7", gh=FakeGh(),
                    max_consecutive_failures=bad)


if __name__ == "__main__":
    unittest.main()
