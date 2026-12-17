#!/usr/bin/env python3
"""Unit tests for the shared consecutive-kill breaker helpers (#407).

Covers the sticky-row kill-token parsing (including the ``sanitize_cell``
round-trip of the ``[end:...]`` details token), the trailing-streak counting
rules, the fail-open breaker check, and the one-time (marker-deduped) breaker
comment + ``needs-human`` label application.
"""

from __future__ import annotations

import os
import sys
import unittest
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kill_breaker
import status_comment

REPO = "owner/repo"


class FakeGh:
    """Minimal request/paginate double (same interface as GhClient)."""

    def __init__(self, issue_comments: list[dict[str, Any]] | None = None) -> None:
        self.issue_comments = list(issue_comments or [])
        self.requests: list[str] = []
        self.posts: list[tuple[str, Any]] = []

    def request(self, url: str, data: dict[str, Any] | None = None,
                method: str | None = None) -> Any:
        self.requests.append(url)
        if method == "POST":
            self.posts.append((url, data))
        return {}

    def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
        self.requests.append(url)
        return list(self.issue_comments)

STATUS_BODY_PREFIX = (
    "<!-- agentrunner:status -->\n"
    "| Time (UTC) | Stage | Outcome | Details |\n"
    "| :--- | :--- | :--- | :--- |\n"
)


def sticky(comments: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    """Build a sticky-comment list from (stage, outcome, details) row tuples."""
    body = STATUS_BODY_PREFIX + "".join(
        status_comment.render_row(f"2024-01-0{i + 1} 00:00:0{i}Z", stage, outcome, details) + "\n"
        for i, (stage, outcome, details) in enumerate(comments)
    )
    return [{"id": 1, "body": body}]


KILL_TIMEOUT = "Solve run failed (result=failure) [end:timeout]"
KILL_MAX_TURNS = "Fix run failed (result=failure) [end:max-turns]"
PLAIN_FAIL = "Solve run failed (result=failure)"


class TestRowParsing(unittest.TestCase):
    def test_stage_outcome_details_extraction(self) -> None:
        row = status_comment.render_row("2024-01-01 00:00:00Z", "solve", "failed", KILL_TIMEOUT)
        self.assertEqual(kill_breaker.status_row_stage(row), "solve")
        self.assertEqual(kill_breaker.status_row_outcome(row), "failed")
        self.assertEqual(kill_breaker.row_kill_reason(row), "timeout")

    def test_no_kill_token(self) -> None:
        row = status_comment.render_row("2024-01-01 00:00:00Z", "fix", "failed", PLAIN_FAIL)
        self.assertEqual(kill_breaker.row_kill_reason(row), "")

    def test_sanitize_cell_round_trip_preserves_token_and_pipes(self) -> None:
        # A details cell containing a raw pipe must survive sanitize_cell escaping
        # and re-parse (the token check re-joins the split cells).
        details = "weird | payload [end:max-turns]"
        row = status_comment.render_row("2024-01-01 00:00:00Z", "solve", "failed", details)
        self.assertEqual(kill_breaker.status_row_stage(row), "solve")
        self.assertEqual(kill_breaker.status_row_outcome(row), "failed")
        self.assertEqual(kill_breaker.row_kill_reason(row), "max-turns")
        details = kill_breaker.status_row_details(row)
        self.assertIn("weird", details)
        self.assertIn("\\|", details)  # escaped pipe survives the split/join
        self.assertIn("[end:max-turns]", details)

    def test_malformed_rows_return_empty(self) -> None:
        self.assertEqual(kill_breaker.status_row_stage("not a row"), "")
        self.assertEqual(kill_breaker.status_row_outcome("not a row"), "")
        self.assertEqual(kill_breaker.row_kill_reason("not a row"), "")


class TestConsecutiveKillStreak(unittest.TestCase):
    def test_trailing_kill_streak(self) -> None:
        comments = sticky([
            ("solve", "completed", "Opened PR"),
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "failed", KILL_MAX_TURNS),
        ])
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "solve"), 2)

    def test_completed_row_resets_streak(self) -> None:
        comments = sticky([
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "completed", "Opened PR"),
        ])
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "solve"), 0)

    def test_non_kill_failed_row_resets_streak(self) -> None:
        comments = sticky([
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "failed", PLAIN_FAIL),
        ])
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "solve"), 0)

    def test_skipped_and_started_rows_are_transparent(self) -> None:
        # The breaker's own skip row must not un-trip the breaker.
        comments = sticky([
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "skipped", "Skipped by hydration/loop guard"),
            ("solve", "started", "Starting issue solve"),
        ])
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "solve"), 2)

    def test_other_stages_are_ignored(self) -> None:
        comments = sticky([
            ("solve", "failed", KILL_TIMEOUT),
            ("fix", "failed", KILL_TIMEOUT),
            ("conflict-fix", "failed", KILL_TIMEOUT),
            ("escalate", "completed", "x"),
            ("solve", "failed", KILL_TIMEOUT),
        ])
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "solve"), 2)
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "fix"), 1)

    def test_non_kill_completed_between_kills_resets(self) -> None:
        comments = sticky([
            ("solve", "failed", KILL_TIMEOUT),
            ("solve", "completed", "Updated branch"),
            ("solve", "failed", KILL_TIMEOUT),
        ])
        self.assertEqual(kill_breaker.consecutive_kill_streak(comments, "solve"), 1)

    def test_no_sticky_comment_or_garbage_returns_zero(self) -> None:
        self.assertEqual(kill_breaker.consecutive_kill_streak([], "solve"), 0)
        self.assertEqual(kill_breaker.consecutive_kill_streak(None, "solve"), 0)
        self.assertEqual(
            kill_breaker.consecutive_kill_streak([{"id": 1, "body": "random chat"}], "solve"), 0)
        self.assertEqual(kill_breaker.consecutive_kill_streak(["junk", 42], "solve"), 0)


class TestCheckKillBreaker(unittest.TestCase):
    def test_disabled_at_zero_cap(self) -> None:
        fake = FakeGh()
        tripped, streak, comments = kill_breaker.check_kill_breaker(
            fake, REPO, "12", stage="solve", max_consecutive=0)
        self.assertFalse(tripped)
        self.assertEqual(streak, 0)
        self.assertEqual(comments, [])
        self.assertFalse(any("/issues/12/comments" in u for u in fake.requests))

    def test_force_bypasses(self) -> None:
        fake = FakeGh(issue_comments=sticky(
            [("solve", "failed", KILL_TIMEOUT)] * 5))
        tripped, streak, comments = kill_breaker.check_kill_breaker(
            fake, REPO, "12", stage="solve", max_consecutive=2, force=True)
        self.assertFalse(tripped)
        self.assertEqual(streak, 0)
        self.assertFalse(any("/issues/12/comments" in u for u in fake.requests))

    def test_trips_at_cap(self) -> None:
        fake = FakeGh(issue_comments=sticky(
            [("solve", "failed", KILL_TIMEOUT), ("solve", "failed", KILL_MAX_TURNS)]))
        tripped, streak, comments = kill_breaker.check_kill_breaker(
            fake, REPO, "12", stage="solve", max_consecutive=2)
        self.assertTrue(tripped)
        self.assertEqual(streak, 2)
        self.assertTrue(comments)

    def test_cap_one_trips_on_single_kill(self) -> None:
        fake = FakeGh(issue_comments=sticky([("solve", "failed", KILL_TIMEOUT)]))
        tripped, streak, _ = kill_breaker.check_kill_breaker(
            fake, REPO, "12", stage="solve", max_consecutive=1)
        self.assertTrue(tripped)
        self.assertEqual(streak, 1)

    def test_below_cap_does_not_trip(self) -> None:
        fake = FakeGh(issue_comments=sticky([("solve", "failed", KILL_TIMEOUT)]))
        tripped, streak, _ = kill_breaker.check_kill_breaker(
            fake, REPO, "12", stage="solve", max_consecutive=2)
        self.assertFalse(tripped)
        self.assertEqual(streak, 1)

    def test_fetch_failure_fails_open(self) -> None:
        class FailingFake(FakeGh):
            def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
                if "/issues/" in url and "/comments" in url:
                    raise OSError("comments API down")
                return super().paginate(url, page_size, max_pages)

        tripped, streak, comments = kill_breaker.check_kill_breaker(
            FailingFake(), REPO, "12", stage="solve", max_consecutive=1)
        self.assertFalse(tripped)
        self.assertEqual(streak, 0)
        self.assertEqual(comments, [])


class TestPostBreakerNotice(unittest.TestCase):
    def test_label_and_comment_posted_once(self) -> None:
        fake = FakeGh()
        warn = kill_breaker.post_breaker_notice(
            fake, REPO, "12", kind="issue", command="/solve",
            stage="solve", streak=2, comments=[])
        self.assertEqual(warn, "")
        label_posts = [(u, d) for u, d in fake.posts if u.endswith("/issues/12/labels")]
        comment_posts = [(u, d) for u, d in fake.posts if u.endswith("/issues/12/comments")]
        self.assertEqual(label_posts, [(f"https://api.github.com/repos/{REPO}/issues/12/labels",
                                        {"labels": ["needs-human"]})])
        self.assertEqual(len(comment_posts), 1)
        self.assertIn(kill_breaker.BREAKER_MARKER, comment_posts[0][1]["body"])
        self.assertIn("2 consecutive", comment_posts[0][1]["body"])

    def test_dedupe_when_marker_comment_exists(self) -> None:
        existing = [{"id": 9, "body": kill_breaker.BREAKER_MARKER + "\nstale"}]
        fake = FakeGh()
        warn = kill_breaker.post_breaker_notice(
            fake, REPO, "12", kind="pull request", command="/fix",
            stage="fix", streak=2, comments=existing)
        self.assertEqual(warn, "")
        self.assertFalse(any(u.endswith("/issues/12/comments") for u, _ in fake.posts))
        # The label add still happens.
        self.assertTrue(any(u.endswith("/issues/12/labels") for u, _ in fake.posts))

    def test_label_failure_fails_open_with_warning(self) -> None:
        class FailingLabels(FakeGh):
            def request(self, url: str, data: dict[str, Any] | None = None,
                        method: str | None = None) -> Any:
                if url.endswith("/labels"):
                    raise OSError("labels API down")
                return super().request(url, data, method)

        warn = kill_breaker.post_breaker_notice(
            FailingLabels(), REPO, "12", kind="issue", command="/solve",
            stage="solve", streak=2, comments=[])
        self.assertIn("::warning::", warn)
        self.assertIn("needs-human", warn)


if __name__ == "__main__":
    unittest.main()