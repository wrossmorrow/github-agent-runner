#!/usr/bin/env python3
"""Unit tests for the workflow-helper evaluation-gate helper (issue #504).

Covers the per-target trigger-eligibility guards (solve-issue, fix-pr, review,
automerge, chain-issues): every guard clause gets a positive path and one
negative path, review-state case sensitivity (lowercase webhook vs uppercase
REST casing), and the fail-closed contract (unknown targets, unsupported event
names, missing/unset event path, unreadable files, malformed JSON, missing
required fields). Also exercises ``main()`` end-to-end against temp
``GITHUB_OUTPUT`` / ``GITHUB_STEP_SUMMARY`` files.
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import evaluation_gate
from evaluation_gate import evaluate, load_event, main

REPO = "wrossmorrow/github-agent-runner"


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def comment_event(body="/solve do the thing", login="alice", assoc="MEMBER",
                  is_pr=False, drop=None):
    issue = {"number": 7}
    if is_pr:
        issue["pull_request"] = {"url": "https://api.example/pr/7"}
    event = {
        "issue": issue,
        "comment": {
            "body": body,
            "user": {"login": login},
            "author_association": assoc,
        },
    }
    if drop:
        for path in drop:
            cur = event
            parts = path.split(".")
            for p in parts[:-1]:
                cur = cur[p]
            del cur[parts[-1]]
    return event


def pr_event(**overrides):
    pr = {
        "number": 9,
        "state": "open",
        "draft": False,
        "title": "Add feature",
        "labels": [{"name": "agent-autoloop"}],
        "head": {"ref": "bot/issue-9", "repo": {"full_name": REPO}},
        "user": {"login": "alice"},
    }
    pr.update(overrides)
    return {"pull_request": pr}


def review_event(state="changes_requested", body="looks good", login="reviewer",
                 assoc="OWNER", pr=None, drop=None):
    if pr is None:
        pr = pr_event()["pull_request"]
    elif "pull_request" in pr:
        pr = pr["pull_request"]
    event = {
        "pull_request": pr or pr_event(),
        "review": {
            "state": state,
            "body": body,
            "user": {"login": login},
            "author_association": assoc,
        },
    }
    if drop:
        for path in drop:
            cur = event
            parts = path.split(".")
            for p in parts[:-1]:
                cur = cur[p]
            del cur[parts[-1]]
    return event


def label_names(*names):
    return [{"name": n} for n in names]


def drop_field(obj, dotted):
    """Delete the nested key at ``dotted`` from ``obj`` (dict-of-dicts)."""
    parts = dotted.split(".")
    cur = obj
    for p in parts[:-1]:
        cur = cur[p]
    del cur[parts[-1]]


# ---------------------------------------------------------------------------
# Unknown target / shape guards
# ---------------------------------------------------------------------------


class TestUnknownTarget(unittest.TestCase):
    def test_unknown_workflow_target_fails_closed(self):
        should_run, reason = evaluate({}, "workflow_dispatch", "nope", REPO)
        self.assertFalse(should_run)
        self.assertIn("unknown workflow target", reason)

    def test_empty_workflow_target_fails_closed(self):
        should_run, reason = evaluate({}, "workflow_dispatch", "", REPO)
        self.assertFalse(should_run)
        self.assertIn("unknown workflow target", reason)


# ---------------------------------------------------------------------------
# solve-issue
# ---------------------------------------------------------------------------


class TestSolveIssue(unittest.TestCase):
    def test_workflow_dispatch_runs(self):
        self.assertTrue(evaluate({}, "workflow_dispatch", "solve-issue", REPO)[0])

    def test_trusted_issue_comment_runs(self):
        for assoc in ("OWNER", "MEMBER", "COLLABORATOR"):
            self.assertTrue(evaluate(
                comment_event(assoc=assoc), "issue_comment", "solve-issue", REPO)[0], assoc)

    def test_session_hub_bot_comment_runs(self):
        event = comment_event(login="session-hub[bot]", assoc="NONE")
        should_run, _ = evaluate(event, "issue_comment", "solve-issue", REPO,
                                 session_hub_bot="session-hub[bot]")
        self.assertTrue(should_run)

    def test_pr_comment_declined(self):
        should_run, reason = evaluate(
            comment_event(is_pr=True), "issue_comment", "solve-issue", REPO)
        self.assertFalse(should_run)
        self.assertIn("pull request", reason)

    def test_untrusted_author_declined(self):
        should_run, reason = evaluate(
            comment_event(assoc="NONE"), "issue_comment", "solve-issue", REPO)
        self.assertFalse(should_run)
        self.assertIn("not trusted", reason)

    def test_session_hub_bot_unset_disables_bypass(self):
        # Empty SESSION_HUB_BOT: the bot login must NOT get a bypass.
        event = comment_event(login="session-hub[bot]", assoc="NONE")
        should_run, reason = evaluate(event, "issue_comment", "solve-issue", REPO,
                                      session_hub_bot="")
        self.assertFalse(should_run)
        self.assertIn("not trusted", reason)

    def test_wrong_body_prefix_declined(self):
        should_run, reason = evaluate(
            comment_event(body="/fix do the thing"), "issue_comment", "solve-issue", REPO)
        self.assertFalse(should_run)
        self.assertIn("/solve", reason)

    def test_missing_comment_fields_fail_closed(self):
        for drop in ("comment.body", "comment.author_association", "comment.user.login"):
            event = comment_event()
            drop_field(event, drop)
            should_run, reason = evaluate(event, "issue_comment", "solve-issue", REPO)
            self.assertFalse(should_run, drop)
            self.assertIn(drop, reason)

    def test_absent_issue_pull_request_is_not_a_missing_field(self):
        # issue_comment with no issue at all: normal "not a PR" case, so the
        # remaining guards run (body prefix decline, not a fail-closed error).
        event = {"comment": comment_event()["comment"]}
        should_run, reason = evaluate(event, "issue_comment", "solve-issue", REPO)
        self.assertTrue(should_run)

    def test_unsupported_event_name_fails_closed(self):
        should_run, reason = evaluate({}, "pull_request_review", "solve-issue", REPO)
        self.assertFalse(should_run)
        self.assertIn("not supported", reason)


# ---------------------------------------------------------------------------
# fix-pr
# ---------------------------------------------------------------------------


class TestFixPr(unittest.TestCase):
    def test_workflow_dispatch_runs(self):
        self.assertTrue(evaluate({}, "workflow_dispatch", "fix-pr", REPO)[0])

    def test_trusted_pr_comment_runs(self):
        event = comment_event(body="/fix please", is_pr=True, assoc="COLLABORATOR")
        self.assertTrue(evaluate(event, "issue_comment", "fix-pr", REPO)[0])

    def test_session_hub_bot_pr_comment_runs(self):
        event = comment_event(body="/fix", login="session-hub[bot]", assoc="NONE", is_pr=True)
        self.assertTrue(evaluate(event, "issue_comment", "fix-pr", REPO,
                                 session_hub_bot="session-hub[bot]")[0])

    def test_issue_comment_declined_on_plain_issue(self):
        should_run, reason = evaluate(
            comment_event(body="/fix"), "issue_comment", "fix-pr", REPO)
        self.assertFalse(should_run)
        # Names the normal not-a-PR condition, not a missing-field error.
        self.assertIn("comment is on an issue", reason)
        self.assertNotIn("missing required field", reason)

    def test_wrong_body_prefix_declined(self):
        should_run, reason = evaluate(
            comment_event(body="/solve", is_pr=True), "issue_comment", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("/fix", reason)

    # -- pull_request_review arm -------------------------------------------

    def test_review_changes_requested_on_bot_branch_runs(self):
        self.assertTrue(evaluate(
            review_event(state="changes_requested", login="reviewer", assoc="OWNER"),
            "pull_request_review", "fix-pr", REPO)[0])

    def test_review_commented_runs(self):
        self.assertTrue(evaluate(
            review_event(state="commented", login="reviewer", assoc="MEMBER"),
            "pull_request_review", "fix-pr", REPO)[0])

    def test_review_state_case_insensitive(self):
        # Webhook payloads are lowercase; REST/API casing is uppercase.
        self.assertTrue(evaluate(
            review_event(state="CHANGES_REQUESTED"),
            "pull_request_review", "fix-pr", REPO)[0])
        self.assertTrue(evaluate(
            review_event(state="COMMENTED"),
            "pull_request_review", "fix-pr", REPO)[0])

    def test_review_approved_declined_for_fix_pr(self):
        should_run, reason = evaluate(
            review_event(state="approved"), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("changes_requested", reason)

    def test_review_pinned_bot_login_runs(self):
        event = review_event(login="review-bot[bot]", assoc="NONE")
        self.assertTrue(evaluate(event, "pull_request_review", "fix-pr", REPO,
                                 review_bot_login="review-bot[bot]")[0])

    def test_agent_autoloop_label_runs_without_bot_prefix(self):
        pr = pr_event(head={"ref": "feature/x", "repo": {"full_name": REPO}},
                      labels=label_names("agent-autoloop"))
        self.assertTrue(evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)[0])

    def test_closed_pr_declined(self):
        pr = pr_event(state="closed")
        should_run, reason = evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("closed", reason)

    def test_draft_pr_declined(self):
        pr = pr_event(draft=True)
        should_run, reason = evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("draft", reason)

    def test_fork_declined(self):
        pr = pr_event(head={"ref": "bot/issue-9", "repo": {"full_name": "evil/repo"}})
        should_run, reason = evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("fork", reason)

    def test_missing_repo_fails_closed(self):
        should_run, reason = evaluate(
            review_event(), "pull_request_review", "fix-pr", "")
        self.assertFalse(should_run)
        self.assertIn("repo", reason)

    def test_non_agent_branch_declined(self):
        pr = pr_event(head={"ref": "feature/x", "repo": {"full_name": REPO}},
                      labels=label_names("bug"))
        should_run, reason = evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("bot/", reason)

    def test_needs_human_label_declined(self):
        pr = pr_event(labels=label_names("agent-autoloop", "needs-human"))
        should_run, reason = evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("needs-human", reason)

    def test_skip_agent_fix_label_declined(self):
        pr = pr_event(labels=label_names("agent-autoloop", "skip-agent-fix"))
        should_run, reason = evaluate(
            review_event(pr=pr), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("skip-agent-fix", reason)

    def test_self_review_declined(self):
        pr = pr_event(user={"login": "reviewer"})
        should_run, reason = evaluate(
            review_event(pr=pr, login="reviewer"), "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("self-review", reason)

    def test_untrusted_reviewer_declined(self):
        event = review_event(login="random", assoc="NONE")
        should_run, reason = evaluate(event, "pull_request_review", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("not trusted", reason)

    def test_missing_review_fields_fail_closed(self):
        for drop in ("review.state", "review.user.login", "review.author_association",
                     "pull_request.state", "pull_request.draft",
                     "pull_request.head.repo.full_name", "pull_request.head.ref",
                     "pull_request.labels", "pull_request.user.login"):
            event = review_event()
            drop_field(event, drop)
            should_run, reason = evaluate(event, "pull_request_review", "fix-pr", REPO)
            self.assertFalse(should_run, drop)
            self.assertIn(drop, reason)

    def test_unsupported_event_name_fails_closed(self):
        should_run, reason = evaluate({}, "issues", "fix-pr", REPO)
        self.assertFalse(should_run)
        self.assertIn("not supported", reason)


# ---------------------------------------------------------------------------
# review
# ---------------------------------------------------------------------------


class TestReview(unittest.TestCase):
    def base(self, **overrides):
        kwargs = {"actor": "alice"}
        kwargs.update(overrides)
        return evaluate(pr_event(), "pull_request", "review", REPO, **kwargs)

    def test_eligible_pr_runs(self):
        should_run, reason = self.base()
        self.assertTrue(should_run, reason)

    def test_draft_declined(self):
        pr = pr_event(draft=True)
        should_run, reason = evaluate(
            pr, "pull_request", "review", REPO, actor="alice")
        self.assertFalse(should_run)
        self.assertIn("draft", reason)

    def test_fork_declined(self):
        pr = pr_event(head={"ref": "bot/x", "repo": {"full_name": "evil/repo"}})
        should_run, reason = evaluate(pr, "pull_request", "review", REPO, actor="alice")
        self.assertFalse(should_run)
        self.assertIn("fork", reason)

    def test_dependabot_actor_declined(self):
        for actor in ("dependabot[bot]", "renovate[bot]"):
            should_run, reason = evaluate(
                pr_event(), "pull_request", "review", REPO, actor=actor)
            self.assertFalse(should_run, actor)
            self.assertIn("excluded dependency bot", reason)

    def test_skip_agent_review_label_declined(self):
        pr = pr_event(labels=label_names("skip-agent-review"))
        should_run, reason = evaluate(pr, "pull_request", "review", REPO, actor="alice")
        self.assertFalse(should_run)
        self.assertIn("skip-agent-review", reason)

    def test_skip_review_title_marker_declined(self):
        pr = pr_event(title="WIP [skip review] refactor")
        should_run, reason = evaluate(pr, "pull_request", "review", REPO, actor="alice")
        self.assertFalse(should_run)
        self.assertIn("[skip review]", reason)

    def test_missing_actor_fails_closed(self):
        should_run, reason = evaluate(pr_event(), "pull_request", "review", REPO)
        self.assertFalse(should_run)
        self.assertIn("actor", reason)

    def test_missing_required_fields_fail_closed(self):
        for drop in ("pull_request.draft", "pull_request.head.repo.full_name",
                     "pull_request.labels", "pull_request.title"):
            event = pr_event()
            drop_field(event, drop)
            should_run, reason = evaluate(event, "pull_request", "review", REPO, actor="alice")
            self.assertFalse(should_run, drop)
            self.assertIn(drop, reason)

    def test_unsupported_event_name_fails_closed(self):
        should_run, reason = evaluate({}, "issues", "review", REPO, actor="alice")
        self.assertFalse(should_run)
        self.assertIn("not supported", reason)


# ---------------------------------------------------------------------------
# automerge
# ---------------------------------------------------------------------------


class TestAutomerge(unittest.TestCase):
    def test_workflow_dispatch_runs(self):
        self.assertTrue(evaluate({}, "workflow_dispatch", "automerge", REPO)[0])

    def test_trusted_approval_runs(self):
        should_run, reason = evaluate(
            review_event(state="approved", login="maintainer", assoc="MEMBER", body="LGTM"),
            "pull_request_review", "automerge", REPO)
        self.assertTrue(should_run, reason)

    def test_approved_state_case_insensitive(self):
        self.assertTrue(evaluate(
            review_event(state="APPROVED", body="LGTM"),
            "pull_request_review", "automerge", REPO)[0])

    def test_pinned_review_bot_approval_runs_without_trusted_association(self):
        event = review_event(state="approved", login="review-bot[bot]", assoc="NONE",
                             body="LGTM")
        should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO,
                                      review_bot_login="review-bot[bot]")
        self.assertTrue(should_run, reason)

    def test_non_approved_state_declined(self):
        should_run, reason = evaluate(
            review_event(state="changes_requested"), "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("approved", reason)

    def test_closed_pr_declined(self):
        should_run, reason = evaluate(
            review_event(state="approved", body="LGTM", pr=pr_event(state="closed")),
            "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("closed", reason)

    def test_draft_pr_declined(self):
        should_run, reason = evaluate(
            review_event(state="approved", body="LGTM", pr=pr_event(draft=True)),
            "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("draft", reason)

    def test_fork_declined(self):
        pr = pr_event(head={"ref": "bot/x", "repo": {"full_name": "evil/repo"}})
        should_run, reason = evaluate(
            review_event(state="approved", body="LGTM", pr=pr),
            "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("fork", reason)

    def test_self_review_declined(self):
        pr = pr_event(user={"login": "maintainer"})
        should_run, reason = evaluate(
            review_event(state="approved", body="LGTM", login="maintainer", pr=pr),
            "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("self-review", reason)

    def test_merge_bot_marker_body_declined(self):
        should_run, reason = evaluate(
            review_event(state="approved", body="Approved by merge-bot: abc123"),
            "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("merge-bot", reason)

    def test_other_bot_without_pinned_login_declined(self):
        event = review_event(state="approved", body="LGTM", login="ci-helper[bot]",
                             assoc="MEMBER")
        should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("bot", reason)

    def test_untrusted_human_declined(self):
        event = review_event(state="approved", body="LGTM", login="random", assoc="NONE")
        should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("not trusted", reason)

    def test_missing_review_body_fails_closed(self):
        event = review_event(state="approved")
        del event["review"]["body"]
        should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("review.body", reason)

    def test_null_review_body_treated_as_empty_string_pinned_bot(self):
        # Comment-less approvals (UI "Approve" without a comment) carry
        # review.body: null. The gate accepts null as "" (matching the YAML
        # !startsWith() guard) and proceeds through the pinned-bot check.
        event = review_event(state="approved", body=None, login="review-bot[bot]",
                             assoc="NONE")
        should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO,
                                      review_bot_login="review-bot[bot]")
        self.assertTrue(should_run, reason)

    def test_null_review_body_treated_as_empty_string_trusted_association(self):
        # Same null-as-"" handling via the trusted-association path.
        event = review_event(state="approved", body=None, login="maintainer",
                             assoc="MEMBER")
        should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO)
        self.assertTrue(should_run, reason)

    def test_non_string_review_body_fails_closed(self):
        for body in (123, {}, []):
            event = review_event(state="approved", body=body)
            should_run, reason = evaluate(event, "pull_request_review", "automerge", REPO)
            self.assertFalse(should_run, body)
            self.assertIn("review.body", reason)

    def test_unsupported_event_name_fails_closed(self):
        should_run, reason = evaluate({}, "issue_comment", "automerge", REPO)
        self.assertFalse(should_run)
        self.assertIn("not supported", reason)


# ---------------------------------------------------------------------------
# chain-issues
# ---------------------------------------------------------------------------


class TestChainIssues(unittest.TestCase):
    def test_workflow_dispatch_runs(self):
        self.assertTrue(evaluate({}, "workflow_dispatch", "chain-issues", REPO)[0])

    def test_completed_issue_runs(self):
        event = {"issue": {"number": 3, "state_reason": "completed"}}
        self.assertTrue(evaluate(event, "issues", "chain-issues", REPO)[0])

    def test_pr_attached_issue_declined(self):
        event = {"issue": {"number": 3, "state_reason": "completed",
                           "pull_request": {"url": "x"}}}
        should_run, reason = evaluate(event, "issues", "chain-issues", REPO)
        self.assertFalse(should_run)
        self.assertIn("pull request", reason)

    def test_not_planned_state_reason_declined(self):
        event = {"issue": {"number": 3, "state_reason": "not_planned"}}
        should_run, reason = evaluate(event, "issues", "chain-issues", REPO)
        self.assertFalse(should_run)
        self.assertIn("not_planned", reason)

    def test_missing_state_reason_fails_closed(self):
        should_run, reason = evaluate({"issue": {"number": 3}}, "issues", "chain-issues", REPO)
        self.assertFalse(should_run)
        self.assertIn("issue.state_reason", reason)

    def test_absent_issue_pull_request_is_not_a_missing_field(self):
        # No issue.pull_request key: normal "not a PR" case; the remaining
        # guard (state_reason) decides, not a fail-closed field error.
        event = {"issue": {"number": 3}}
        should_run, reason = evaluate(event, "issues", "chain-issues", REPO)
        self.assertFalse(should_run)
        self.assertIn("issue.state_reason", reason)

    def test_unsupported_event_name_fails_closed(self):
        should_run, reason = evaluate({}, "pull_request", "chain-issues", REPO)
        self.assertFalse(should_run)
        self.assertIn("not supported", reason)


# ---------------------------------------------------------------------------
# load_event fail-closed behavior
# ---------------------------------------------------------------------------


class TestLoadEvent(unittest.TestCase):
    def test_unset_path_fails_closed(self):
        event, reason = load_event("")
        self.assertIsNone(event)
        self.assertIn("not set", reason)

    def test_missing_file_fails_closed(self):
        event, reason = load_event("/nonexistent/event.json")
        self.assertIsNone(event)
        self.assertIn("cannot read event file", reason)

    def test_directory_path_fails_closed(self):
        event, reason = load_event(tempfile.gettempdir())
        self.assertIsNone(event)
        self.assertIn("cannot read event file", reason)

    def test_malformed_json_fails_closed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        try:
            event, reason = load_event(path)
            self.assertIsNone(event)
            self.assertIn("not valid JSON", reason)
        finally:
            os.unlink(path)

    def test_non_object_json_fails_closed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([1, 2, 3], fh)
            path = fh.name
        try:
            event, reason = load_event(path)
            self.assertIsNone(event)
            self.assertIn("not a JSON object", reason)
        finally:
            os.unlink(path)

    def test_valid_event_loads(self):
        event = {"comment": {"body": "/solve"}}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(event, fh)
            path = fh.name
        try:
            loaded, reason = load_event(path)
            self.assertEqual(loaded, event)
            self.assertEqual(reason, "")
        finally:
            os.unlink(path)


# ---------------------------------------------------------------------------
# main() end-to-end
# ---------------------------------------------------------------------------


class TestMain(unittest.TestCase):
    def _run_main(self, argv, env, output_file, summary_file):
        environ = {
            "GITHUB_OUTPUT": output_file,
            "GITHUB_STEP_SUMMARY": summary_file,
            "GITHUB_ACTOR": env.pop("actor", "alice"),
            "EVENT_NAME": env.pop("event_name", ""),
            "REPO": REPO,
            "GITHUB_EVENT_PATH": env.pop("event_path", ""),
            "SESSION_HUB_BOT": env.pop("session_hub_bot", ""),
            "BOT_LOGIN": env.pop("bot_login", ""),
            "GATE_WORKFLOW": env.pop("gate_workflow", ""),
        }
        with mock.patch.dict(os.environ, environ, clear=True), redirect_stdout(io.StringIO()) as buf:
            rc = main(argv)
        return rc, buf.getvalue()

    def test_end_to_end_writes_outputs_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            event_path = os.path.join(tmp, "event.json")
            with open(event_path, "w") as fh:
                json.dump(comment_event(is_pr=False), fh)
            output_path = os.path.join(tmp, "output")
            summary_path = os.path.join(tmp, "summary")
            rc, stdout = self._run_main(
                ["--workflow", "solve-issue", "--event-path", event_path],
                {"event_name": "issue_comment"}, output_path, summary_path)
            self.assertEqual(rc, 0)
            self.assertIn("should_run=true", stdout)
            with open(output_path) as fh:
                out = fh.read()
            self.assertIn("should_run=true\n", out)
            self.assertIn("reason=", out)
            with open(summary_path) as fh:
                summary = fh.read()
            self.assertIn("evaluation-gate[solve-issue/issue_comment]", summary)
            self.assertIn("should_run=true", summary)

    def test_end_to_end_decline_writes_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            event_path = os.path.join(tmp, "event.json")
            with open(event_path, "w") as fh:
                json.dump(comment_event(body="/fix", is_pr=False), fh)
            output_path = os.path.join(tmp, "output")
            summary_path = os.path.join(tmp, "summary")
            rc, stdout = self._run_main(
                ["--workflow", "solve-issue", "--event-path", event_path],
                {"event_name": "issue_comment"}, output_path, summary_path)
            self.assertEqual(rc, 0)
            self.assertIn("should_run=false", stdout)
            with open(output_path) as fh:
                out = fh.read()
            self.assertIn("should_run=false\n", out)
            self.assertIn("reason=", out)

    def test_end_to_end_missing_event_path_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            output_path = os.path.join(tmp, "output")
            summary_path = os.path.join(tmp, "summary")
            rc, stdout = self._run_main(
                ["--workflow", "solve-issue"], {"event_name": "issue_comment"},
                output_path, summary_path)
            self.assertEqual(rc, 0)
            with open(output_path) as fh:
                out = fh.read()
            self.assertIn("should_run=false\n", out)
            self.assertIn("GITHUB_EVENT_PATH is not set", out)

    def test_end_to_end_env_driven_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            event_path = os.path.join(tmp, "event.json")
            with open(event_path, "w") as fh:
                json.dump(review_event(state="changes_requested", assoc="OWNER"), fh)
            output_path = os.path.join(tmp, "output")
            summary_path = os.path.join(tmp, "summary")
            rc, _ = self._run_main(
                ["--event-path", event_path],
                {"gate_workflow": "fix-pr", "event_name": "pull_request_review"},
                output_path, summary_path)
            self.assertEqual(rc, 0)
            with open(output_path) as fh:
                out = fh.read()
            self.assertIn("should_run=true\n", out)

    def test_end_to_end_reason_is_single_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            event_path = os.path.join(tmp, "event.json")
            with open(event_path, "w") as fh:
                json.dump(comment_event(is_pr=True), fh)
            output_path = os.path.join(tmp, "output")
            summary_path = os.path.join(tmp, "summary")
            self._run_main(
                ["--workflow", "solve-issue", "--event-path", event_path],
                {"event_name": "issue_comment"}, output_path, summary_path)
            with open(output_path) as fh:
                lines = fh.read().splitlines()
            reason_lines = [ln for ln in lines if ln.startswith("reason=")]
            self.assertEqual(len(reason_lines), 1)
            # A single key=value line means the reason contained no newline.
            self.assertNotIn("should_run", reason_lines[0][len("reason="):])


if __name__ == "__main__":
    unittest.main()