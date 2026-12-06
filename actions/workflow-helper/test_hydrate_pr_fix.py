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
from test_hydrate import REPO, FakeGh, make_pr, strip_notice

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

    def request(self, url: str, data: dict[str, Any] | None = None) -> Any:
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


if __name__ == "__main__":
    unittest.main()