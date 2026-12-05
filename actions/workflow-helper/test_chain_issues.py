#!/usr/bin/env python3
"""Unit tests for chain_issues.py (find-ready-dependents mode).

Pure stdlib + injected fake client; no live API calls.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from urllib.error import HTTPError

import chain_issues


def make_issue(number: int, *, state: str = "closed", state_reason: str = "completed",
               body: str = "", labels: list[str] | None = None,
               title: str = "Issue") -> dict:
    return {
        "number": number,
        "title": f"{title} #{number}",
        "state": state,
        "state_reason": state_reason if state == "closed" else None,
        "body": body,
        "labels": [{"name": n} for n in (labels or [])],
    }


def make_queue_issue(number: int, *, body: str = "", labels: list[str] | None = None,
                     title: str = "Queued", is_pr: bool = False) -> dict:
    issue = make_issue(number, state="open", state_reason=None, body=body,
                       labels=labels, title=title)
    if is_pr:
        issue["pull_request"] = {"url": f"https://api.github.com/repos/o/r/pulls/{number}"}
    return issue


def make_open_pr(number: int, head_ref: str) -> dict:
    return {"number": number, "head": {"ref": head_ref}}


class FakeGh:
    """Injectable double for GhClient.

    ``issues`` maps issue number -> single-issue GET response (dict or Exception).
    ``queue`` is the issues-list endpoint response. ``open_prs`` is the
    open-PRs list response. ``delete_results`` maps DELETE URL -> Exception to
    raise (e.g. an HTTPError 404 to simulate a lost claim race).
    """

    def __init__(self, *, issues=None, queue=None, open_prs=None, delete_results=None):
        self.issues = issues or {}
        self.queue = queue or []
        self.open_prs = open_prs or []
        self.delete_results = delete_results or {}
        self.requests: list[dict] = []
        self.paginate_urls: list[str] = []
        self.issue_fetches: list[int] = []

    def paginate(self, url, **kwargs):
        self.paginate_urls.append(url)
        if "/issues?state=open&labels=" in url:
            return list(self.queue)
        if "/pulls?state=open" in url:
            return list(self.open_prs)
        raise AssertionError(f"unexpected paginate call: {url}")

    def request(self, url, data=None, method=None):
        method = method or "GET"
        self.requests.append({"url": url, "method": method, "data": data})
        if method == "DELETE":
            if url in self.delete_results:
                raise self.delete_results[url]
            return {}
        if method == "GET":
            tail = url.rsplit("/issues/", 1)
            if len(tail) == 2 and tail[1].isdigit():
                number = int(tail[1])
                self.issue_fetches.append(number)
                response = self.issues.get(number)
                if response is None:
                    raise AssertionError(f"unexpected single-issue fetch: {url}")
                if isinstance(response, Exception):
                    raise response
                return response
        return {"ok": True}

    def calls(self, method=None, url_substring=None):
        out = []
        for call in self.requests:
            if method and call["method"] != method:
                continue
            if url_substring and url_substring not in call["url"]:
                continue
            out.append(call)
        return out


def http_404(url: str) -> HTTPError:
    return HTTPError(url, 404, "Not Found", {}, None)


def run(gh, **kwargs):
    defaults = dict(repo="o/r", token="t", dry_run=False)
    defaults.update(kwargs)
    return chain_issues.find_ready_dependents(**defaults, gh=gh)


class TestOptions(unittest.TestCase):
    def test_defaults(self):
        opts = chain_issues.resolve_options({})
        self.assertEqual(opts["repo"], "")
        self.assertEqual(opts["issue_number"], "")
        self.assertEqual(opts["queue_label"], "queued-solve")
        self.assertEqual(opts["block_labels"], ["needs-human", "do-not-merge", "blocked"])
        self.assertEqual(opts["max_dispatch"], 2)
        self.assertTrue(opts["dry_run"])

    def test_env_parsing(self):
        opts = chain_issues.resolve_options({
            "REPO": "o/r",
            "GH_TOKEN": "tok",
            "ISSUE_NUMBER": "5",
            "QUEUE_LABEL": "queue-me",
            "BLOCK_LABELS": "x,y",
            "MAX_DISPATCH": "4",
            "DRY_RUN": "false",
        })
        self.assertEqual(opts["repo"], "o/r")
        self.assertEqual(opts["token"], "tok")
        self.assertEqual(opts["issue_number"], "5")
        self.assertEqual(opts["queue_label"], "queue-me")
        self.assertEqual(opts["block_labels"], ["x", "y"])
        self.assertEqual(opts["max_dispatch"], 4)
        self.assertFalse(opts["dry_run"])

    def test_invalid_max_dispatch_falls_back_to_default(self):
        self.assertEqual(chain_issues.resolve_options({"MAX_DISPATCH": "abc"})["max_dispatch"], 2)
        self.assertEqual(chain_issues.resolve_options({"MAX_DISPATCH": "0"})["max_dispatch"], 2)


class TestDependencyParsing(unittest.TestCase):
    def test_both_keyword_variants(self):
        body = "Depends on #2\nBlocked by #3"
        self.assertEqual(chain_issues.parse_dependencies(body), [2, 3])

    def test_keywords_are_case_insensitive(self):
        self.assertEqual(chain_issues.parse_dependencies("depends ON #2"), [2])
        self.assertEqual(chain_issues.parse_dependencies("BLOCKED BY #4"), [4])

    def test_fenced_code_blocks_are_ignored(self):
        body = (
            "Real dependency: Depends on #2\n"
            "```\nBlocked by #9\n```\n"
            "~~~\nDepends on #8\n~~~\n"
        )
        self.assertEqual(chain_issues.parse_dependencies(body), [2])

    def test_cross_repo_and_self_refs_ignored(self):
        body = "Depends on other/repo#5 and #7\nBlocked by #1 (this issue)"
        # self_number=1 removes the self-ref; other/repo#5 is not a bare ref.
        self.assertEqual(chain_issues.parse_dependencies(body, self_number=1), [7])

    def test_dedup_and_order_preserved(self):
        body = "Depends on #3, #2\nBlocked by #3\nDepends on #4"
        self.assertEqual(chain_issues.parse_dependencies(body), [3, 2, 4])

    def test_unrelated_lines_ignored(self):
        self.assertEqual(chain_issues.parse_dependencies("Refs #2, see #3"), [])

    def test_strip_fenced_code_balanced_and_unbalanced(self):
        self.assertEqual(chain_issues.strip_fenced_code("a\n```\nb\n```\nc"), "a\nc")
        self.assertEqual(chain_issues.strip_fenced_code("a\n~~~\nb"), "a")


class TestTriggerGate(unittest.TestCase):
    def _queue_with_trigger_dep(self):
        return [make_queue_issue(7, body="Depends on #5")]

    def test_closed_completed_trigger_proceeds(self):
        gh = FakeGh(
            issues={5: make_issue(5, state="closed", state_reason="completed"),
                    7: make_queue_issue(7, body="Depends on #5")},
            queue=self._queue_with_trigger_dep(),
        )
        result = run(gh, issue_number="5")
        self.assertEqual(result["trigger_gate"], "completed")
        self.assertEqual(result["ready_issues"], [7])

    def test_not_planned_trigger_blocks(self):
        gh = FakeGh(issues={5: make_issue(5, state="closed", state_reason="not_planned")})
        result = run(gh, issue_number="5")
        self.assertEqual(result["trigger_gate"], "not completed")
        self.assertEqual(result["ready_issues"], [])
        self.assertEqual(result["rows"], [])

    def test_open_trigger_blocks(self):
        gh = FakeGh(issues={5: make_issue(5, state="open", state_reason=None)})
        result = run(gh, issue_number="5")
        self.assertEqual(result["trigger_gate"], "not completed")
        self.assertEqual(result["ready_issues"], [])

    def test_no_issue_number_skips_trigger_gate(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
        )
        result = run(gh, issue_number="")
        self.assertIsNone(result["trigger_gate"])
        self.assertEqual(result["ready_issues"], [7])


class TestDependencyGate(unittest.TestCase):
    def test_ready_when_all_deps_completed(self):
        gh = FakeGh(
            issues={5: make_issue(5), 6: make_issue(6)},
            queue=[make_queue_issue(7, body="Depends on #5\nBlocked by #6")],
        )
        result = run(gh)
        self.assertEqual(result["ready_issues"], [7])
        self.assertEqual(result["counts"]["ready"], 1)

    def test_any_open_dep_not_ready(self):
        gh = FakeGh(
            issues={5: make_issue(5), 6: make_issue(6, state="open", state_reason=None)},
            queue=[make_queue_issue(7, body="Depends on #5\nBlocked by #6")],
        )
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("#6", result["rows"][0]["note"])

    def test_not_planned_dep_not_ready(self):
        gh = FakeGh(
            issues={5: make_issue(5, state="closed", state_reason="not_planned")},
            queue=[make_queue_issue(7, body="Depends on #5")],
        )
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])

    def test_dep_fetches_are_cached(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[
                make_queue_issue(7, body="Depends on #5"),
                make_queue_issue(8, body="Blocked by #5"),
            ],
        )
        run(gh)
        self.assertEqual(gh.issue_fetches.count(5), 1)

    def test_no_parsed_dependencies_skipped(self):
        gh = FakeGh(queue=[make_queue_issue(7, body="No deps here")])
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("no parsed dependencies", result["rows"][0]["note"])

    def test_unrelated_queue_issue_skipped_when_trigger_set(self):
        gh = FakeGh(
            issues={5: make_issue(5), 9: make_issue(9)},
            queue=[make_queue_issue(7, body="Depends on #9")],
        )
        result = run(gh, issue_number="5")
        self.assertEqual(result["ready_issues"], [])
        self.assertIn("does not depend on trigger", result["rows"][0]["note"])


class TestQueueScanning(unittest.TestCase):
    def test_pr_entries_in_issues_list_are_skipped(self):
        gh = FakeGh(queue=[make_queue_issue(7, is_pr=True)])
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("pull request", result["rows"][0]["note"])

    def test_block_labels_skip(self):
        gh = FakeGh(queue=[make_queue_issue(7, body="Depends on #5", labels=["needs-human"])])
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])
        self.assertIn("blocked by label", result["rows"][0]["note"])

    def test_existing_open_pr_for_branch_skipped(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
            open_prs=[make_open_pr(99, "bot/issue-7")],
        )
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])
        self.assertIn("open PR exists", result["rows"][0]["note"])

    def test_open_prs_scanned_once_by_head_ref(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[
                make_queue_issue(7, body="Depends on #5"),
                make_queue_issue(8, body="Depends on #5"),
            ],
            open_prs=[make_open_pr(99, "bot/issue-8")],
        )
        result = run(gh)
        self.assertEqual(result["ready_issues"], [7])
        pulls = [u for u in gh.paginate_urls if "/pulls?state=open" in u]
        self.assertEqual(len(pulls), 1)

    def test_queue_scan_uses_queue_label(self):
        gh = FakeGh(queue=[])
        run(gh, queue_label="custom-q")
        self.assertTrue(any("/issues?state=open&labels=custom-q" in u for u in gh.paginate_urls))

    def test_queue_scan_url_encodes_special_label(self):
        gh = FakeGh(queue=[])
        run(gh, queue_label="needs solve & review")
        labels = [u.split("labels=", 1)[1] for u in gh.paginate_urls
                  if "/issues?state=open&labels=" in u]
        self.assertEqual(labels, ["needs%20solve%20%26%20review"])


class TestClaiming(unittest.TestCase):
    def test_live_claim_uses_exact_delete_url(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
        )
        result = run(gh)
        deletes = gh.calls(method="DELETE")
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0]["url"], "https://api.github.com/repos/o/r/issues/7/labels/queued-solve")
        self.assertEqual(result["ready_issues"], [7])
        self.assertIn("claimed", result["rows"][0]["note"])

    def test_live_claim_url_encodes_special_label(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
        )
        result = run(gh, queue_label="needs solve")
        deletes = gh.calls(method="DELETE")
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0]["url"],
                         "https://api.github.com/repos/o/r/issues/7/labels/needs%20solve")
        self.assertEqual(result["ready_issues"], [7])

    def test_404_for_encoded_label_matches_encoded_delete_url(self):
        encoded = "https://api.github.com/repos/o/r/issues/7/labels/a%26b"
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
            delete_results={encoded: http_404(encoded)},
        )
        result = run(gh, queue_label="a&b")
        self.assertEqual(result["ready_issues"], [])
        self.assertIn("lost claim race", result["rows"][0]["note"])

    def test_404_race_is_skipped_and_excluded_from_ready(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
            delete_results={
                "https://api.github.com/repos/o/r/issues/7/labels/queued-solve": http_404(
                    "https://api.github.com/repos/o/r/issues/7/labels/queued-solve"),
            },
        )
        result = run(gh)
        self.assertEqual(result["ready_issues"], [])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertIn("lost claim race", result["rows"][0]["note"])

    def test_dry_run_makes_no_write_calls(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
        )
        result = run(gh, dry_run=True)
        self.assertEqual(gh.calls(method="DELETE"), [])
        self.assertEqual(gh.calls(method="POST"), [])
        self.assertEqual(result["ready_issues"], [7])
        self.assertIn("would claim", result["rows"][0]["note"])

    def test_max_dispatch_truncation(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[
                make_queue_issue(7, body="Depends on #5"),
                make_queue_issue(8, body="Depends on #5"),
                make_queue_issue(9, body="Depends on #5"),
            ],
        )
        result = run(gh, max_dispatch=2)
        self.assertEqual(result["ready_issues"], [7, 8])
        self.assertEqual(result["counts"]["ready"], 2)
        cap_row = [r for r in result["rows"] if r["number"] == 9][0]
        self.assertEqual(cap_row["action"], "skipped")
        self.assertIn("max-dispatch cap reached", cap_row["note"])


class TestFailureIsolation(unittest.TestCase):
    def test_one_failure_does_not_abort_scan(self):
        class FlakyGh(FakeGh):
            def request(self, url, data=None, method=None):
                if url.endswith("/issues/7/labels/queued-solve"):
                    raise Exception("boom")
                return super().request(url, data=data, method=method)

        gh = FlakyGh(
            issues={5: make_issue(5)},
            queue=[
                make_queue_issue(7, body="Depends on #5"),
                make_queue_issue(8, body="Depends on #5"),
            ],
        )
        result = run(gh)
        acts = {r["number"]: r["action"] for r in result["rows"]}
        self.assertEqual(acts[7], "failed")
        self.assertEqual(acts[8], "ready")
        self.assertEqual(result["counts"]["failed"], 1)
        self.assertEqual(result["ready_issues"], [8])


class TestSummaryAndOutputs(unittest.TestCase):
    def _run_main(self, env_extra: dict, gh):
        with tempfile.TemporaryDirectory() as tmp:
            keys = ["GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "REPO", "GH_TOKEN",
                    "ISSUE_NUMBER", "DRY_RUN", "QUEUE_LABEL", "MAX_DISPATCH"]
            old = {k: os.environ.get(k) for k in keys}
            os.environ["GITHUB_OUTPUT"] = os.path.join(tmp, "out")
            os.environ["GITHUB_STEP_SUMMARY"] = os.path.join(tmp, "sum")
            os.environ["REPO"] = "o/r"
            os.environ["GH_TOKEN"] = "t"
            os.environ["DRY_RUN"] = "true"
            os.environ.pop("ISSUE_NUMBER", None)
            os.environ.update(env_extra)
            original = chain_issues.find_ready_dependents
            chain_issues.find_ready_dependents = lambda **kw: original(gh=gh, **kw)
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = chain_issues.main([])
                with open(os.environ["GITHUB_OUTPUT"], encoding="utf-8") as fh:
                    out_text = fh.read()
                with open(os.environ["GITHUB_STEP_SUMMARY"], encoding="utf-8") as fh:
                    summary_text = fh.read()
            finally:
                chain_issues.find_ready_dependents = original
                for k, v in old.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            return code, out_text, summary_text

    def test_compact_json_output_and_summary_written(self):
        gh = FakeGh(
            issues={5: make_issue(5)},
            queue=[make_queue_issue(7, body="Depends on #5")],
        )
        code, out_text, summary_text = self._run_main({}, gh)
        self.assertEqual(code, 0)
        self.assertIn("ready_issues=[7]", out_text)
        self.assertIn("ready=1", out_text)
        self.assertIn("### Chain Issues: Ready Dependents", summary_text)
        self.assertIn("#7", summary_text)
        # compact JSON, no spaces
        line = [ln for ln in out_text.splitlines() if ln.startswith("ready_issues=")][0]
        self.assertEqual(json.loads(line.split("=", 1)[1]), [7])

    def test_empty_ready_list_is_compact_empty_array(self):
        gh = FakeGh(queue=[])
        code, out_text, _ = self._run_main({}, gh)
        self.assertEqual(code, 0)
        self.assertIn("ready_issues=[]", out_text)

    def test_missing_repo_errors_and_returns_1(self):
        old = os.environ.get("REPO")
        os.environ.pop("REPO", None)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = chain_issues.main([])
            self.assertEqual(code, 1)
            self.assertIn("repo is required", buf.getvalue())
        finally:
            if old is not None:
                os.environ["REPO"] = old


if __name__ == "__main__":
    unittest.main()