#!/usr/bin/env python3
"""Unit tests for the workflow-helper upsert-issue helper."""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
import urllib.error
from contextlib import redirect_stdout
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import upsert_issue

REPO = "owner/repo"
NOW = datetime(2026, 12, 4, 13, 32, 44, tzinfo=timezone.utc)
MARKER_KEY = "security-audit"
MARKER = "<!-- agentrunner:upsert-issue:security-audit -->"


def make_issue(number: int, body: str | None = None, **extra: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "number": number,
        "title": f"Rolling issue {number}",
        "body": body if body is not None else build_body(number),
        "state": "open",
        "html_url": f"https://github.com/{REPO}/issues/{number}",
    }
    item.update(extra)
    return item


def build_body(number: int = 12) -> str:
    return upsert_issue.build_issue_body(
        marker=MARKER,
        timestamp=upsert_issue.utc_timestamp(NOW),
        issue_body=f"Findings from run {number}",
    )


class FakeGh:
    """Test double exposing request/paginate (same interface as GhClient)."""

    def __init__(self, issues: list[dict[str, Any]] | None = None,
                 fail_with: Exception | None = None, fail_when: Any = None) -> None:
        self.issues = list(issues or [])
        self.fail_with = fail_with
        self.fail_when = fail_when
        self.requests = []

    def _maybe_fail(self, method: str | None, url: str) -> None:
        if self.fail_when and self.fail_when(method, url):
            raise self.fail_with

    def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[dict[str, Any]]:
        self._maybe_fail("GET", url)
        if "state=open" not in url:
            raise AssertionError(f"unexpected paginate URL: {url}")
        return list(self.issues)

    def request(self, url: str, data: dict[str, Any] | None = None, method: str | None = None) -> Any:
        self._maybe_fail(method, url)
        self.requests.append({"method": method, "url": url, "data": data})
        if method == "POST" and url.rstrip("/").endswith("/issues"):
            return {
                "number": 100,
                "title": (data or {}).get("title", ""),
                "html_url": f"https://github.com/{REPO}/issues/100",
            }
        if method == "POST" and url.rstrip("/").endswith("/comments"):
            return {"id": 4321}
        if method == "POST" and url.rstrip("/").endswith("/labels"):
            return []
        if method == "PATCH":
            return {"number": 12, "state": (data or {}).get("state", "open")}
        return {}

    def calls(self, method: str | None = None, url_part: str | None = None) -> list[dict[str, Any]]:
        return [
            r for r in self.requests
            if (method is None or r["method"] == method)
            and (url_part is None or url_part in r["url"])
        ]


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        f"https://api.github.com/repos/{REPO}/issues", code, "reason", {}, None,
    )


def url_error() -> urllib.error.URLError:
    return urllib.error.URLError("connection refused")


def call(fake: FakeGh, **kwargs: Any) -> dict[str, Any]:
    args = dict(
        repo=REPO,
        marker_key=MARKER_KEY,
        has_findings=True,
        issue_title="Security audit findings",
        issue_body="3 medium CVEs across 2 packages",
        token="tok",
        gh=fake,
        now=NOW,
    )
    args.update(kwargs)
    return upsert_issue.upsert_issue(**args)


class TestMarkerAndValidation(unittest.TestCase):
    def test_marker_for_valid_key(self) -> None:
        self.assertEqual(
            upsert_issue.marker_for("security-audit.1_x"),
            "<!-- agentrunner:upsert-issue:security-audit.1_x -->",
        )

    def test_marker_for_rejects_invalid_key(self) -> None:
        for bad in ["", "has space", "bad/slash", "a*b", "<b>", "key;drop"]:
            with self.assertRaises(ValueError, msg=bad):
                upsert_issue.marker_for(bad)

    def test_upsert_raises_valueerror_for_missing_title_when_creating(self) -> None:
        fake = FakeGh()
        with self.assertRaises(ValueError):
            call(fake, issue_title="")
        # No write requests should have been issued.
        self.assertEqual(fake.calls(method="POST"), [])


class TestCreate(unittest.TestCase):
    def test_creates_new_issue_when_missing(self) -> None:
        fake = FakeGh()
        result = call(fake, issue_labels="audit,needs-triage", run_url="https://example.com/run/1")
        self.assertEqual(result["action"], "created")
        self.assertEqual(result["issue_number"], "100")
        self.assertEqual(result["issue_url"], f"https://github.com/{REPO}/issues/100")

        posts = fake.calls(method="POST", url_part="/issues")
        self.assertEqual(len(posts), 1)
        data = posts[0]["data"]
        self.assertEqual(data["title"], "Security audit findings")
        self.assertEqual(data["labels"], ["audit", "needs-triage"])
        body = data["body"]
        self.assertIn(MARKER, body)
        self.assertIn("**Run (UTC):** `2026-12-04 13:32:44Z`", body)
        self.assertIn("[Run](https://example.com/run/1)", body)
        self.assertIn("3 medium CVEs across 2 packages", body)

    def test_create_skips_pr_items_in_issues_response(self) -> None:
        pr_item = {
            "number": 9,
            "title": "Fix security issue",
            "body": MARKER,
            "state": "open",
            "html_url": f"https://github.com/{REPO}/pull/9",
            "pull_request": {"url": f"https://api.github.com/repos/{REPO}/pulls/9"},
        }
        fake = FakeGh(issues=[pr_item])
        result = call(fake)
        self.assertEqual(result["action"], "created")
        self.assertEqual(result["issue_number"], "100")


class TestUpdate(unittest.TestCase):
    def test_updates_body_and_posts_dated_comment(self) -> None:
        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, run_url="https://example.com/run/1",
                      session_url="https://example.com/session/2")
        self.assertEqual(result["action"], "updated")
        self.assertEqual(result["issue_number"], "12")
        self.assertEqual(result["issue_url"], f"https://github.com/{REPO}/issues/12")

        patches = fake.calls(method="PATCH", url_part="/issues/12")
        self.assertEqual(len(patches), 1)
        body = patches[0]["data"]["body"]
        self.assertIn(MARKER, body)
        self.assertIn("**Run (UTC):** `2026-12-04 13:32:44Z`", body)
        self.assertIn("[Run](https://example.com/run/1)", body)
        self.assertIn("[Session](https://example.com/session/2)", body)
        self.assertIn("3 medium CVEs across 2 packages", body)

        posts = fake.calls(method="POST", url_part="/issues/12/comments")
        self.assertEqual(len(posts), 1)
        comment_body = posts[0]["data"]["body"]
        self.assertIn("**Run (UTC):** `2026-12-04 13:32:44Z`", comment_body)
        self.assertIn("[Run](https://example.com/run/1)", comment_body)
        self.assertIn("[Session](https://example.com/session/2)", comment_body)
        self.assertIn("3 medium CVEs across 2 packages", comment_body)

    def test_append_comment_false_skips_comment(self) -> None:
        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, append_comment=False)
        self.assertEqual(result["action"], "updated")
        self.assertEqual(fake.calls(method="POST", url_part="/comments"), [])
        self.assertEqual(len(fake.calls(method="PATCH", url_part="/issues/12")), 1)

    def test_ensures_requested_labels_and_fails_open_on_label_error(self) -> None:
        def fail_label(method: str | None, url: str) -> bool:
            return "/labels" in url

        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, issue_labels="audit,needs-triage")
        self.assertEqual(result["action"], "updated")
        label_posts = fake.calls(method="POST", url_part="/labels")
        self.assertEqual(len(label_posts), 2)
        self.assertEqual(label_posts[0]["data"], {"labels": ["audit"]})
        self.assertEqual(label_posts[1]["data"], {"labels": ["needs-triage"]})

        failing = FakeGh(issues=[make_issue(12)],
                         fail_with=http_error(403),
                         fail_when=fail_label)
        result = call(failing, issue_labels="audit")
        self.assertEqual(result["action"], "updated")
        self.assertIn("label", result["detail"])

    def test_update_preserves_marker_across_runs(self) -> None:
        stale_body = upsert_issue.build_issue_body(
            marker=MARKER, timestamp="2026-12-01 00:00:00Z",
            issue_body="old findings",
        )
        fake = FakeGh(issues=[make_issue(12, body=stale_body)])
        call(fake)
        patched_body = fake.calls(method="PATCH")[0]["data"]["body"]
        self.assertIn(MARKER, patched_body)
        self.assertNotIn("old findings", patched_body)


class TestCleanRun(unittest.TestCase):
    def test_noop_when_no_open_issue(self) -> None:
        fake = FakeGh()
        result = call(fake, has_findings=False, issue_title="")
        self.assertEqual(result["action"], "noop")
        self.assertEqual(fake.calls(method="POST"), [])
        self.assertEqual(fake.calls(method="PATCH"), [])

    def test_comments_and_closes_when_auto_close_clean(self) -> None:
        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, has_findings=False, issue_title="",
                      run_url="https://example.com/run/1",
                      session_url="https://example.com/session/2")
        self.assertEqual(result["action"], "closed")
        self.assertEqual(result["issue_number"], "12")

        posts = fake.calls(method="POST", url_part="/issues/12/comments")
        self.assertEqual(len(posts), 1)
        comment_body = posts[0]["data"]["body"]
        self.assertIn("**Clean run (UTC):** `2026-12-04 13:32:44Z`", comment_body)
        self.assertIn("[Run](https://example.com/run/1)", comment_body)
        self.assertIn("[Session](https://example.com/session/2)", comment_body)
        self.assertIn("No findings.", comment_body)

        patches = fake.calls(method="PATCH", url_part="/issues/12")
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0]["data"], {"state": "closed", "state_reason": "completed"})
        # No body rewrites on a clean run.
        self.assertNotIn("body", patches[0]["data"])

    def test_noop_when_auto_close_clean_false(self) -> None:
        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, has_findings=False, issue_title="", auto_close_clean=False)
        self.assertEqual(result["action"], "noop")
        self.assertEqual(result["issue_number"], "12")
        self.assertEqual(fake.calls(method="POST"), [])
        self.assertEqual(fake.calls(method="PATCH"), [])


class TestDryRun(unittest.TestCase):
    def test_dry_run_create_makes_zero_writes(self) -> None:
        fake = FakeGh()
        result = call(fake, dry_run=True)
        self.assertEqual(result["action"], "dry-run")
        self.assertEqual(fake.calls(method="POST"), [])
        self.assertEqual(fake.calls(method="PATCH"), [])

    def test_dry_run_update_makes_zero_writes(self) -> None:
        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, dry_run=True)
        self.assertEqual(result["action"], "dry-run")
        self.assertEqual(result["issue_number"], "12")
        self.assertEqual(fake.calls(method="POST"), [])
        self.assertEqual(fake.calls(method="PATCH"), [])

    def test_dry_run_clean_close_makes_zero_writes(self) -> None:
        fake = FakeGh(issues=[make_issue(12)])
        result = call(fake, has_findings=False, issue_title="", dry_run=True)
        self.assertEqual(result["action"], "dry-run")
        self.assertEqual(result["issue_number"], "12")
        self.assertEqual(fake.calls(method="POST"), [])
        self.assertEqual(fake.calls(method="PATCH"), [])

    def test_dry_run_noop_when_clean_run_and_no_issue(self) -> None:
        fake = FakeGh()
        result = call(fake, has_findings=False, issue_title="", dry_run=True)
        self.assertEqual(result["action"], "noop")
        self.assertEqual(fake.calls(method="POST"), [])
        self.assertEqual(fake.calls(method="PATCH"), [])


class TestFailOpen(unittest.TestCase):
    def test_fails_open_on_403(self) -> None:
        fake = FakeGh(fail_with=http_error(403), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("issues: write", result["detail"])

    def test_fails_open_on_404(self) -> None:
        fake = FakeGh(fail_with=http_error(404), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("HTTP 404", result["detail"])

    def test_fails_open_on_url_error(self) -> None:
        fake = FakeGh(fail_with=url_error(), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")

    def test_fails_open_on_timeout_during_create(self) -> None:
        fake = FakeGh(
            fail_with=TimeoutError("read timed out"),
            fail_when=lambda m, u: m == "POST",
        )
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("read timed out", result["detail"])

    def test_fails_open_on_malformed_paginate_payload(self) -> None:
        fake = FakeGh(
            fail_with=TypeError("expected a JSON list from https://api.github.com/repos/owner/repo/issues?state=open, got dict"),
            fail_when=lambda m, u: True,
        )
        result = call(fake)
        self.assertEqual(result["action"], "skipped")


class TestMainCli(unittest.TestCase):
    ENV_KEYS = [
        "REPO", "GH_TOKEN", "UPSERT_MARKER_KEY", "HAS_FINDINGS", "ISSUE_TITLE",
        "ISSUE_BODY", "ISSUE_LABELS", "STATUS_RUN_URL", "STATUS_SESSION_URL",
        "APPEND_COMMENT", "AUTO_CLOSE_CLEAN", "DRY_RUN",
        "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY",
    ]

    def setUp(self) -> None:
        self._saved = {k: os.environ.get(k) for k in self.ENV_KEYS}
        for k in self.ENV_KEYS:
            os.environ.pop(k, None)
        os.environ["REPO"] = REPO
        os.environ["GH_TOKEN"] = "token"
        os.environ["UPSERT_MARKER_KEY"] = MARKER_KEY
        os.environ["HAS_FINDINGS"] = "true"
        os.environ["ISSUE_TITLE"] = "Security audit findings"
        os.environ["ISSUE_BODY"] = "3 medium CVEs"

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _capture(self, argv: list[str] | None = None) -> tuple[int, str]:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = upsert_issue.main(list(argv or []))
        return code, stdout.getvalue()

    def test_main_creates_issue_and_exits_zero(self) -> None:
        fake = FakeGh()
        with patch.object(upsert_issue, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertIn("created rolling tracking issue", out)
        posts = fake.calls(method="POST", url_part="/issues")
        self.assertEqual(len(posts), 1)

    def test_main_fails_open_on_403_with_warning(self) -> None:
        fake = FakeGh(fail_with=http_error(403), fail_when=lambda m, u: True)
        with patch.object(upsert_issue, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)
        self.assertIn("issues: write", out)

    def test_main_errors_on_missing_marker_key(self) -> None:
        os.environ.pop("UPSERT_MARKER_KEY")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("marker-key is required", out)

    def test_main_errors_on_invalid_marker_key(self) -> None:
        os.environ["UPSERT_MARKER_KEY"] = "bad/key"
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("invalid marker-key", out)

    def test_main_errors_on_missing_has_findings(self) -> None:
        os.environ.pop("HAS_FINDINGS")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("has-findings must be", out)

    def test_main_errors_on_invalid_has_findings_value(self) -> None:
        os.environ["HAS_FINDINGS"] = "yes"
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("has-findings must be", out)

    def test_main_errors_when_title_missing_for_findings(self) -> None:
        os.environ.pop("ISSUE_TITLE")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("issue-title is required", out)

    def test_main_writes_outputs_and_summary(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "github_output")
            summary_path = os.path.join(tmp, "summary")
            os.environ["GITHUB_OUTPUT"] = out_path
            os.environ["GITHUB_STEP_SUMMARY"] = summary_path
            fake = FakeGh()
            with patch.object(upsert_issue, "GhClient") as cls:
                cls.side_effect = lambda token: fake
                code, out = self._capture()
            self.assertEqual(code, 0)
            with open(out_path) as fh:
                written = fh.read()
            self.assertIn("issue_number=100", written)
            self.assertIn("issue_url=https://github.com/owner/repo/issues/100", written)
            self.assertIn("upsert_action=created", written)
            with open(summary_path) as fh:
                summary = fh.read()
            self.assertIn("Upsert issue", summary)
            self.assertIn("`created`", summary)


class TestActionYmlWiring(unittest.TestCase):
    """action.yml must feed the env var upsert_issue.py reads."""

    def test_action_yml_sets_upsert_marker_key(self) -> None:
        action_yml = os.path.join(os.path.dirname(os.path.abspath(__file__)), "action.yml")
        with open(action_yml) as fh:
            content = fh.read()
        self.assertIn("UPSERT_MARKER_KEY: ${{ inputs['marker-key'] }}", content)
        self.assertNotIn("MARKER_KEY: ${{ inputs['marker-key'] }}", content.replace("UPSERT_MARKER_KEY: ${{ inputs['marker-key'] }}", ""))


if __name__ == "__main__":
    unittest.main()
