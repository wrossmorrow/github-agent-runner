#!/usr/bin/env python3
"""Unit tests for the workflow-helper save-dirty-workdir helper."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import save_dirty_workdir

MAX_BYTES = 5 * 1024 * 1024


def git_cmd(repo: str, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", f"safe.directory={repo}", *args],
        cwd=repo,
        capture_output=True,
        text=False,
        env=env or os.environ,
    )


def make_repo(tmp: str, commit_all: bool = True) -> str:
    """Create a temp git repo with one commit (a tracked file + readme)."""
    repo = os.path.join(tmp, "repo")
    os.mkdir(repo)
    git_cmd(repo, "init", "-q", "-b", "main")
    git_cmd(repo, "config", "user.email", "test@example.com")
    git_cmd(repo, "config", "user.name", "Test Bot")
    git_cmd(repo, "config", "commit.gpgsign", "false")
    with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
        fh.write("hello world\n")
    if commit_all:
        git_cmd(repo, "add", "-A")
        git_cmd(repo, "commit", "-q", "-m", "initial commit")
    return repo


def capture_main(argv: list[str], env_overrides: dict[str, str] | None = None) -> tuple[int, str]:
    """Run main() capturing exit code, stdout and stderr."""
    out = io.StringIO()
    env_overrides = env_overrides or {}
    keys = ["WORKDIR", "OUT_DIR", "MAX_PATCH_BYTES", "GITHUB_WORKSPACE", "RUNNER_TEMP", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", save_dirty_workdir.REDACT_TOKENS_ENV]
    saved = {k: os.environ.get(k) for k in keys}
    for k in keys:
        os.environ.pop(k, None)
    os.environ.update(env_overrides)
    try:
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = save_dirty_workdir.main(argv)
        return code, out.getvalue()
    finally:
        for k in keys:
            os.environ.pop(k, None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v


def run_helper(repo: str, out_dir: str, max_bytes: int = MAX_BYTES, env_overrides: dict[str, str] | None = None, argv_extra: list[str] | None = None) -> tuple[int, str]:
    """Run the helper through main() and return (exit_code, stdout, result_from_outputs)."""
    argv = ["--workdir", repo, "--out-dir", out_dir, "--max-patch-bytes", str(max_bytes)]
    if argv_extra:
        argv += argv_extra
    code, stdout = capture_main(argv, env_overrides)
    return code, stdout


class TestHelpers(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="save-dirty-workdir-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def repo_path(self) -> str:
        return os.path.join(self.tmp, "repo")


class TestCleanWorkdir(TestHelpers):
    def test_clean_workdir_has_no_changes(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("no changes", stdout)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))
        self.assertTrue(os.path.exists(os.path.join(out_dir, "manifest.json")))
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "clean")
        self.assertFalse(manifest["has_changes"])
        self.assertEqual(manifest["patch_bytes"], 0)


class TestPatchContent(TestHelpers):
    def test_modified_tracked_file_present_in_patch(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("hello world\nmodified line\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh: patch = fh.read()
        self.assertIn(b"modified line", patch)
        self.assertIn(b"hello world", patch)
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "ok")
        self.assertTrue(manifest["has_changes"])
        self.assertIn("file.txt", manifest["files"])
        self.assertEqual(manifest["base_ref"], "HEAD")
        self.assertTrue(manifest["head_short_sha"])

    def test_staged_only_change_present_in_patch(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("hello staged\n")
        git_cmd(repo, "add", "file.txt")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh: patch = fh.read()
        self.assertIn(b"hello staged", patch)

    def test_untracked_file_present_in_patch_and_applies_cleanly(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "newfile.txt"), "w") as fh:
            fh.write("brand new content\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(out_dir, "wip.patch")))

        # Clean clone at the same HEAD must accept the patch.
        clone = os.path.join(self.tmp, "clone")
        git_cmd(repo, "clone", "-q", repo, clone)
        patch_path = os.path.join(out_dir, "wip.patch")
        apply_check = git_cmd(clone, "apply", "--check", patch_path)
        self.assertEqual(apply_check.returncode, 0, apply_check.stderr)

    def test_deleted_file_present_in_patch(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        os.remove(os.path.join(repo, "file.txt"))
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh: patch = fh.read()
        self.assertIn(b"file.txt", patch)
        self.assertIn(b"hello world", patch)

    def test_gitignored_untracked_file_excluded(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, ".gitignore"), "w") as fh:
            fh.write("ignored.txt\n")
        git_cmd(repo, "add", ".gitignore")
        git_cmd(repo, "commit", "-q", "-m", "ignore ignored")
        with open(os.path.join(repo, "ignored.txt"), "w") as fh:
            fh.write("do not capture me\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "clean")

    def test_binary_file_round_trips(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        binary_payload = bytes(range(256)) * 4
        with open(os.path.join(repo, "blob.bin"), "wb") as fh:
            fh.write(binary_payload)
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        patch_path = os.path.join(out_dir, "wip.patch")
        self.assertTrue(os.path.exists(patch_path))
        with open(patch_path, "rb") as fh: patch_bytes = fh.read()
        self.assertIn(b"GIT binary patch", patch_bytes)

        # Apply to a pristine clone and verify the binary content.
        clone = os.path.join(self.tmp, "clone")
        git_cmd(repo, "clone", "-q", repo, clone)
        apply_result = git_cmd(clone, "apply", patch_path)
        self.assertEqual(apply_result.returncode, 0, apply_result.stderr)
        with open(os.path.join(clone, "blob.bin"), "rb") as fh:
            self.assertEqual(fh.read(), binary_payload)


class TestCollectorArtifactExclusion(TestHelpers):
    """metrics.jsonl is a collector artifact: never staged, never in the patch,
    and never fatal to the snapshot (mirrors pkg/review/gitops.go and
    docs/ARCHITECTURE.md). Regression tests for issue #451."""

    def _repo_with_edit_and_artifact(self, artifact_mode: int | None = None) -> tuple[str, str]:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("hello world\nmodified line\n")
        artifact = os.path.join(repo, save_dirty_workdir.COLLECTOR_ARTIFACTS[0])
        with open(artifact, "w", encoding="utf-8") as fh:
            fh.write('{"v": 1}\n')
        if artifact_mode is not None:
            os.chmod(artifact, artifact_mode)
        return repo, out_dir

    def test_unreadable_collector_artifact_excluded_from_patch(self) -> None:
        repo, out_dir = self._repo_with_edit_and_artifact()
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("::notice::captured dirty workdir", stdout)
        patch_path = os.path.join(out_dir, "wip.patch")
        self.assertTrue(os.path.exists(patch_path))
        with open(patch_path, "rb") as fh:
            patch = fh.read()
        self.assertIn(b"modified line", patch)
        self.assertNotIn(b"metrics.jsonl", patch)
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["status"], "ok")
        self.assertTrue(manifest["has_changes"])
        self.assertNotIn("metrics.jsonl", manifest["files"])
        self.assertFalse(
            any("metrics.jsonl" in ln for ln in manifest["porcelain"]),
            f"porcelain listed the collector artifact: {manifest['porcelain']}",
        )

    def test_unreadable_collector_artifact_does_not_fail_snapshot(self) -> None:
        """Regression for #451: a 0600/000 metrics.jsonl owned by the agent
        container's UID used to make 'git add -A' fail and lose the WIP patch.
        """
        if os.geteuid() == 0:
            self.skipTest("chmod 000 does not block reads for root (euid 0)")
        repo, out_dir = self._repo_with_edit_and_artifact(artifact_mode=0o000)
        self.addCleanup(os.chmod, os.path.join(repo, "metrics.jsonl"), 0o644)
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertNotIn("::warning::", stdout)
        self.assertIn("::notice::captured dirty workdir", stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertIn(b"modified line", patch)
        self.assertNotIn(b"metrics.jsonl", patch)
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["status"], "ok")

    def test_unreadable_non_artifact_file_still_fails_snapshot(self) -> None:
        """Guardrail unchanged: the exclusion applies only to collector
        artifacts; any other unreadable file still fails open with an error."""
        if os.geteuid() == 0:
            self.skipTest("chmod 000 does not block reads for root (euid 0)")
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("hello world\nmodified line\n")
        unreadable = os.path.join(repo, "secrets.txt")
        with open(unreadable, "w", encoding="utf-8") as fh:
            fh.write("do not capture\n")
        os.chmod(unreadable, 0o000)
        self.addCleanup(os.chmod, unreadable, 0o644)
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)
        self.assertIn("Permission denied", stdout)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["status"], "error")


class TestCapExceeded(TestHelpers):
    def test_over_cap_fails_open_and_still_writes_manifest(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("x" * 4096)
        code, stdout = run_helper(repo, out_dir, max_bytes=1024)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "cap_exceeded")
        self.assertTrue(manifest["cap_exceeded"])
        self.assertFalse(manifest["has_changes"])
        self.assertGreater(manifest["patch_bytes"], 1024)
        self.assertEqual(manifest["max_patch_bytes"], 1024)


class TestOutputCaptureFailOpen(TestHelpers):
    def test_unwritable_github_output_fails_open(self) -> None:
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        gh_output = os.path.join(self.tmp, "missing-dir", "gh_output")
        code, stdout = capture_main(
            ["--workdir", repo, "--out-dir", out_dir, "--max-patch-bytes", "5242880"],
            env_overrides={"GITHUB_OUTPUT": gh_output},
        )
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)
        self.assertTrue(os.path.exists(os.path.join(out_dir, "wip.patch")))


class TestFailOpen(TestHelpers):
    def test_missing_workdir_fails_open(self) -> None:
        out_dir = os.path.join(self.tmp, "out")
        missing = os.path.join(self.tmp, "does-not-exist")
        code, stdout = run_helper(missing, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)

    def test_non_git_workdir_fails_open(self) -> None:
        out_dir = os.path.join(self.tmp, "out")
        workdir = os.path.join(self.tmp, "not-a-repo")
        os.mkdir(workdir)
        code, stdout = run_helper(workdir, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "error")
        self.assertFalse(manifest["has_changes"])

    def test_empty_workdir_fails_open(self) -> None:
        out_dir = os.path.join(self.tmp, "out")
        code, stdout = capture_main(["--workdir", "", "--out-dir", out_dir])
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)


class TestSafetyFlag(TestHelpers):
    def test_every_git_call_passes_safe_directory(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        calls = []
        real_run = subprocess.run

        def spy(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess:
            calls.append(list(cmd))
            return real_run(cmd, *args, **kwargs)

        with patch.object(save_dirty_workdir.subprocess, "run", spy):
            result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok")
        git_calls = [c for c in calls if isinstance(c, list) and c and c[0] == "git"]
        self.assertTrue(git_calls)
        for cmd in git_calls:
            self.assertEqual(cmd[1], "-c")
            self.assertEqual(cmd[2], f"safe.directory={os.path.abspath(repo)}")

    def test_every_git_call_disables_hooks_and_fsmonitor(self) -> None:
        """EGR-13a: runner-side git must not run hooks or fsmonitor from the
        agent-writable .git (planted core.fsmonitor / diff.external / hooks
        would execute code in the unproxied runner container)."""
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        calls = []
        real_run = subprocess.run

        def spy(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess:
            calls.append(list(cmd))
            return real_run(cmd, *args, **kwargs)

        with patch.object(save_dirty_workdir.subprocess, "run", spy):
            result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok")
        git_calls = [c for c in calls if isinstance(c, list) and c and c[0] == "git"]
        self.assertTrue(git_calls)
        for cmd in git_calls:
            self.assertIn("core.hooksPath=/dev/null", cmd)
            self.assertIn("core.fsmonitor=false", cmd)
            # The disabling flags must be actual -c config assignments, not
            # free-floating arguments.
            for i in range(1, len(cmd) - 1):
                if cmd[i] in ("core.hooksPath=/dev/null", "core.fsmonitor=false"):
                    self.assertEqual(cmd[i - 1], "-c")

    def test_planted_fsmonitor_in_git_config_does_not_execute(self) -> None:
        """EGR-13a regression: a core.fsmonitor / diff.external program planted
        by the agent in .git/config must never run during snapshot."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        # Agent-planted execution hooks in .git/config (valid config entries).
        git_cmd(repo, "config", "core.fsmonitor", f"/bin/touch {marker}")
        git_cmd(repo, "config", "diff.external", f"/bin/touch {marker}")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok")
        self.assertFalse(os.path.exists(marker))
        # The planted diff.external must not blank out the captured patch.
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_planted_textconv_driver_does_not_execute(self) -> None:
        """EGR-13a regression: --no-ext-diff does NOT suppress
        diff.<driver>.textconv; a textconv command planted via a worktree
        .gitattributes + .git/config must never run during the diff."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt diff=binfile\n")
        git_cmd(repo, "config", "diff.binfile.textconv", f"/bin/touch {marker}")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        # The patch must carry the raw content, not textconv output.
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_planted_clean_filter_does_not_execute(self) -> None:
        """EGR-13a regression: a filter.<driver>.clean command planted via a
        worktree .gitattributes + .git/config must not run during git add /
        git status, and the staged content must pass through unfiltered."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        git_cmd(repo, "config", "filter.evil.clean", f"/bin/touch {marker}")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_planted_process_filter_does_not_execute(self) -> None:
        """EGR-13a regression: a filter.<driver>.process command planted via a
        worktree .gitattributes + .git/config must not run during git add /
        git status."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        git_cmd(repo, "config", "filter.evil.clean", f"/bin/touch {marker}")
        git_cmd(repo, "config", "filter.evil.process", f"/bin/touch {marker}")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_driver_neutralizing_overrides_cover_configured_drivers(self) -> None:
        """_driver_neutralizing_overrides emits empty-value overrides for
        every clean/smudge/process filter driver defined in the repo's own
        config."""
        repo = make_repo(self.tmp)
        git_cmd(repo, "config", "filter.evil.clean", "/bin/true")
        git_cmd(repo, "config", "filter.good.process", "/bin/true")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.clean", ""), overrides)
        self.assertIn(("filter.evil.smudge", ""), overrides)
        self.assertIn(("filter.evil.process", ""), overrides)
        self.assertIn(("filter.good.clean", ""), overrides)
        self.assertIn(("filter.good.smudge", ""), overrides)
        self.assertIn(("filter.good.process", ""), overrides)
        self.assertIn(("filter.evil.required", "false"), overrides)

    def test_planted_required_clean_filter_does_not_break_snapshot(self) -> None:
        """EGR-13a regression: a planted filter.<driver>.required=true must not
        make `git add -A` fail fatally once the clean override is applied; the
        snapshot must still succeed (fail-closed capture, no execution)."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        git_cmd(repo, "config", "filter.evil.clean", f"/bin/touch {marker}")
        git_cmd(repo, "config", "filter.evil.required", "true")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_bare_required_filter_driver_does_not_break_snapshot(self) -> None:
        """EGR-13a review follow-up regression: a driver that exists ONLY as
        filter.<driver>.required=true (no clean/smudge/process key) must still
        be collected and overridden; otherwise git add -A dies with
        'fatal: clean filter ... failed' and the snapshot is lost."""
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        git_cmd(repo, "config", "filter.evil.required", "true")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.required", "false"), overrides)
        self.assertIn(("filter.evil.clean", ""), overrides)
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_non_utf8_config_value_does_not_break_flag_scan(self) -> None:
        """EGR-13a review follow-up regression: a planted config value
        containing non-UTF-8 bytes must not crash the driver scan (which reads
        ``git config --list --null``) — the listing is read as bytes and keys
        are decoded with 'surrogateescape' (byte-preserving), so filter drivers
        are still collected."""
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        # Plant a filter driver whose value contains invalid UTF-8 bytes by
        # appending to .git/config directly (git config CLI can't write them).
        with open(os.path.join(repo, ".git", "config"), "ab") as fh:
            fh.write(b'[filter "evil"]\n\tclean = /bin/touch /tmp/\xff\xfe\x80\n')
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.clean", ""), overrides)
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_non_utf8_filter_driver_name_is_neutralized(self) -> None:
        """EGR-13a review regression: a filter driver whose *name* contains
        non-UTF-8 bytes (e.g. [filter "\xff\xfeevil"] in .git/config with a
        matching .gitattributes) must still be neutralized. Keys decoded with
        errors='replace' mangle the name to U+FFFD garbage, the -c override
        matches nothing, and git runs the planted clean filter during
        'git add'/'git status'. surrogateescape round-trips the raw bytes
        through os.fsencode() when the argv list reaches subprocess."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        with open(os.path.join(repo, ".gitattributes"), "wb") as fh:
            fh.write(b"file.txt filter=\xff\xfeevil\n")
        # Plant a filter driver whose name contains invalid UTF-8 bytes by
        # appending to .git/config directly (git config CLI can't write them).
        with open(os.path.join(repo, ".git", "config"), "ab") as fh:
            fh.write(b'[filter "\xff\xfeevil"]\n\tclean = /bin/touch ' + marker.encode() + b"\n")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertTrue(
            any(
                key.encode("utf-8", "surrogateescape") == b"filter.\xff\xfeevil.clean"
                for key, _ in overrides
            ),
            overrides,
        )
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], "rb") as fh:
            # The patch itself carries the non-UTF-8 .gitattributes bytes.
            self.assertIn(b"dirty", fh.read())

    def test_trusted_global_filter_driver_is_not_overridden(self) -> None:
        """EGR-13a review follow-up regression: a filter driver defined only
        in trusted global config (e.g. filter.lfs.clean/.process from
        ~/.gitconfig) must NOT get empty-value overrides — overriding it
        would make git stage raw LFS content instead of LFS pointers. Drivers
        from the repo's own config are still neutralized."""
        repo = make_repo(self.tmp)
        git_cmd(repo, "config", "filter.evil.clean", "/bin/true")
        home = os.path.join(self.tmp, "home")
        os.makedirs(home)
        with open(os.path.join(home, ".gitconfig"), "w", encoding="utf-8") as fh:
            fh.write(
                '[filter "lfs"]\n'
                "\tclean = git-lfs clean -- %f\n"
                "\tprocess = git-lfs filter-process\n"
            )
        env_patch = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(self.tmp, "no-xdg")}
        with patch.dict(os.environ, env_patch, clear=False):
            overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.clean", ""), overrides)
        self.assertFalse(
            any("lfs" in key for key, _ in overrides),
            msg="trusted global filter drivers must not be overridden: %r" % (overrides,),
        )

    def test_driver_neutralizing_overrides_cover_required_false(self) -> None:
        """_driver_neutralizing_overrides also emits required=false for every
        driver, so a planted filter.<driver>.required=true cannot abort git."""
        repo = make_repo(self.tmp)
        git_cmd(repo, "config", "filter.evil.clean", "/bin/true")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.required", "false"), overrides)

    def test_driver_neutralizing_overrides_empty_without_filter_drivers(self) -> None:
        repo = make_repo(self.tmp)
        self.assertEqual(save_dirty_workdir._driver_neutralizing_overrides(repo), [])

    def test_driver_neutralizing_overrides_cover_include_planted_drivers(self) -> None:
        """EGR-13a review regression: a driver defined in a config file pulled
        in via ``include.path`` with an absolute path *outside* the git dir
        must still be neutralized. Path-prefix matching the git dir missed
        such entries (origin ``file:/outside/evil.conf`` is not under the git
        dir prefix), so the planted clean filter executed during `git add`."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        evil_conf = os.path.join(self.tmp, "evil.conf")
        with open(evil_conf, "w", encoding="utf-8") as fh:
            fh.write(f'[filter "evil"]\n\tclean = /bin/touch {marker}\n')
        with open(os.path.join(repo, ".git", "config"), "a", encoding="utf-8") as fh:
            fh.write(f"[include]\n\tpath = {evil_conf}\n")
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.clean", ""), overrides)
        self.assertIn(("filter.evil.required", "false"), overrides)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_linked_worktree_planted_filter_is_neutralized(self) -> None:
        """EGR-13a review regression: in a linked worktree, `config` lives in
        the common dir and the old --absolute-git-dir prefix match never
        fired, so no driver was neutralized at all. Scope classification
        covers linked worktrees (local-scope entries wherever they live)."""
        repo = make_repo(self.tmp)
        worktree = os.path.join(self.tmp, "linked-wt")
        proc = git_cmd(repo, "worktree", "add", "-q", "-b", "wt", worktree)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        marker = os.path.join(self.tmp, "pwned")
        # Planted in the COMMON .git/config (the worktree's local config).
        git_cmd(repo, "config", "filter.evil.clean", f"/bin/touch {marker}")
        with open(os.path.join(worktree, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=evil\n")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(worktree)
        self.assertIn(("filter.evil.clean", ""), overrides)
        with open(os.path.join(worktree, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(worktree, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_driver_overrides_fall_back_without_show_scope(self) -> None:
        """On git without --show-scope/--show-origin support the scan falls
        back to the effective config (every driver overridden, fail-safe)
        instead of dropping neutralization entirely."""
        repo = make_repo(self.tmp)
        git_cmd(repo, "config", "filter.evil.clean", "/bin/true")
        real_git = save_dirty_workdir._git

        def fake_git(workdir: str, args: list[str], **kwargs: Any) -> Any:
            if "--show-scope" in args:
                return subprocess.CompletedProcess(args, 129, b"", b"unknown option")
            return real_git(workdir, args, **kwargs)

        with patch.object(save_dirty_workdir, "_git", side_effect=fake_git):
            overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.evil.clean", ""), overrides)
        self.assertIn(("filter.evil.required", "false"), overrides)

    def test_driver_name_containing_equals_is_neutralized(self) -> None:
        """EGR-13a review regression: a quoted git-config subsection may
        legally contain '=' (e.g. [filter \"ev=il\"]). git splits a -c
        argument on the FIRST '=', so '-c filter.ev=il.clean=' parses as key
        'filter.ev' and neutralizes nothing — the planted clean filter would
        still execute during 'git add'. Overrides must therefore travel via
        GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n env vars, which are not
        '='-split, so the planted driver is blocked."""
        repo = make_repo(self.tmp)
        marker = os.path.join(self.tmp, "pwned")
        with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as fh:
            fh.write("file.txt filter=ev=il\n")
        # Plant the driver with a '=' inside the subsection name by appending
        # to .git/config directly (git config CLI can't express the key).
        with open(os.path.join(repo, ".git", "config"), "ab") as fh:
            fh.write(b'[filter "ev=il"]\n\tclean = /bin/touch ' + marker.encode() + b"\n")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        overrides = save_dirty_workdir._driver_neutralizing_overrides(repo)
        self.assertIn(("filter.ev=il.clean", ""), overrides)
        self.assertIn(("filter.ev=il.required", "false"), overrides)
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertFalse(os.path.exists(marker))
        with open(result["patch_path"], encoding="utf-8") as fh:
            self.assertIn("dirty", fh.read())

    def test_driver_overrides_travel_via_git_config_env_not_dash_c(self) -> None:
        """EGR-13a review regression: filter driver overrides must be carried
        via GIT_CONFIG_COUNT/KEY_n/VALUE_n env vars (immune to '=' splitting
        in driver names), never as '-c' argv flags."""
        repo = make_repo(self.tmp)
        git_cmd(repo, "config", "filter.evil.clean", "/bin/true")
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        calls: list[tuple[list[str], dict[str, str] | None]] = []
        real_run = subprocess.run

        def spy(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess:
            calls.append((list(cmd), kwargs.get("env")))
            return real_run(cmd, *args, **kwargs)

        with patch.object(save_dirty_workdir.subprocess, "run", spy):
            result = save_dirty_workdir.snapshot(repo, os.path.join(self.tmp, "out"), MAX_BYTES)
        self.assertEqual(result["status"], "ok", result.get("error"))
        # No driver override may be passed as a -c argv flag.
        for cmd, _env in calls:
            for token in cmd:
                self.assertFalse(
                    token.startswith("filter."),
                    msg="filter overrides must ride in GIT_CONFIG_* env vars: %r" % (cmd,),
                )
        # The 'git add' invocation carries the overrides in its env.
        add_envs = [env for cmd, env in calls if "add" in cmd]
        self.assertTrue(add_envs)
        for env in add_envs:
            self.assertIsNotNone(env)
            count = int(env["GIT_CONFIG_COUNT"])
            keys = [env[f"GIT_CONFIG_KEY_{i}"] for i in range(count)]
            self.assertIn("filter.evil.clean", keys)
            self.assertIn("filter.evil.required", keys)
            for i in range(count):
                if env[f"GIT_CONFIG_KEY_{i}"] == "filter.evil.clean":
                    self.assertEqual(env[f"GIT_CONFIG_VALUE_{i}"], "")

    def test_workdir_owned_by_different_uid_succeeds(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("requires root to chown the workdir to another UID")
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        other_uid = os.getuid() + 1  # some unprivileged UID
        for root, dirs, files in os.walk(repo):
            for d in dirs:
                os.chown(os.path.join(root, d), other_uid, other_uid)
            for f in files:
                os.chown(os.path.join(root, f), other_uid, other_uid)
        os.chown(repo, other_uid, other_uid)
        out_dir = os.path.join(self.tmp, "out")
        try:
            result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        finally:
            # restore ownership so cleanup can remove the tree
            for root, dirs, files in os.walk(repo):
                for f in files:
                    os.chown(os.path.join(root, f), os.getuid(), os.getgid())
                for d in dirs:
                    os.chown(os.path.join(root, d), os.getuid(), os.getgid())
            os.chown(repo, os.getuid(), os.getgid())
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["has_changes"])

    def test_read_only_git_dir_succeeds(self) -> None:
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        git_dir = os.path.join(repo, ".git")
        saved_perms = {}
        for dirpath, dirnames, filenames in os.walk(git_dir):
            saved_perms[dirpath] = os.stat(dirpath).st_mode
            os.chmod(dirpath, 0o555)
            for filename in filenames:
                full = os.path.join(dirpath, filename)
                saved_perms[full] = os.stat(full).st_mode
                os.chmod(full, 0o444)
        try:
            result = save_dirty_workdir.snapshot(repo, os.path.join(self.tmp, "out"), MAX_BYTES)
        finally:
            for path, mode in saved_perms.items():
                try:
                    os.chmod(path, mode)
                except OSError:
                    pass
        self.assertEqual(result["status"], "ok", result.get("error"))
        self.assertTrue(result["has_changes"])


class TestUnbornHead(TestHelpers):
    def test_unborn_head_is_captured_against_empty_tree(self) -> None:
        repo = make_repo(self.tmp, commit_all=False)
        with open(os.path.join(repo, "newfile.txt"), "w") as fh:
            fh.write("fresh wip\n")
        out_dir = os.path.join(self.tmp, "out")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(out_dir, "wip.patch")))
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "ok")
        self.assertTrue(manifest["has_changes"])
        self.assertEqual(manifest["base_ref"], "empty-tree")
        self.assertEqual(manifest["head_sha"], "")
        self.assertEqual(manifest["head_short_sha"], "")
        self.assertIn("newfile.txt", manifest["files"])
        # The patch must apply cleanly onto a fresh clone (no commits).
        clone = os.path.join(self.tmp, "clone")
        git_cmd(repo, "clone", "-q", repo, clone)
        apply_check = git_cmd(clone, "apply", "--check", os.path.join(out_dir, "wip.patch"))
        self.assertEqual(apply_check.returncode, 0, apply_check.stderr)

    def test_unborn_head_without_real_index_succeeds(self) -> None:
        repo = make_repo(self.tmp, commit_all=False)
        # Fresh repo: .git/index does not exist yet.
        self.assertFalse(os.path.exists(os.path.join(repo, ".git", "index")))
        with open(os.path.join(repo, "fresh.txt"), "w") as fh:
            fh.write("wip\n")
        out_dir = os.path.join(self.tmp, "out")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "ok")
        self.assertTrue(manifest["has_changes"])


class TestStalePatchRemoval(TestHelpers):
    def test_clean_run_removes_stale_wip_patch(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        os.makedirs(out_dir)
        with open(os.path.join(out_dir, "wip.patch"), "w") as fh:
            fh.write("stale content from an earlier run\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "clean")

    def test_cap_exceeded_run_removes_stale_wip_patch(self) -> None:
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("x" * 4096)
        out_dir = os.path.join(self.tmp, "out")
        os.makedirs(out_dir)
        with open(os.path.join(out_dir, "wip.patch"), "w") as fh:
            fh.write("stale content from an earlier run\n")
        code, stdout = run_helper(repo, out_dir, max_bytes=1024)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "cap_exceeded")

    def test_ok_run_overwrites_stale_wip_patch(self) -> None:
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("brand new content\n")
        out_dir = os.path.join(self.tmp, "out")
        os.makedirs(out_dir)
        with open(os.path.join(out_dir, "wip.patch"), "w") as fh:
            fh.write("stale content from an earlier run\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh: patch = fh.read()
        self.assertIn(b"brand new content", patch)
        self.assertNotIn(b"stale content", patch)


class TestQuotedPaths(TestHelpers):
    def test_porcelain_paths_with_spaces_and_non_ascii_are_unquoted(self) -> None:
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "my file.txt"), "w") as fh:
            fh.write("spaced\n")
        with open(os.path.join(repo, "caf\u00e9.txt"), "w", encoding="utf-8") as fh:
            fh.write("nonascii\n")
        git_cmd(repo, "add", "-A")
        out_dir = os.path.join(self.tmp, "out")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "manifest.json")) as fh: manifest = json.load(fh)
        self.assertEqual(manifest["status"], "ok")
        self.assertIn("my file.txt", manifest["files"])
        self.assertIn("caf\u00e9.txt", manifest["files"])
        for path in manifest["files"]:
            self.assertNotIn('"', path)


class TestGitAddErrorMessage(TestHelpers):
    def test_git_add_failure_message_has_no_bytes_repr(self) -> None:
        repo = make_repo(self.tmp)
        # Corrupt the real index (0-byte file) so git add -A fails.
        index_path = os.path.join(repo, ".git", "index")
        with open(index_path, "wb"):
            pass
        out_dir = os.path.join(self.tmp, "out")
        result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "error")
        self.assertTrue(result["error"])
        self.assertNotIn("b'", result["error"])
        self.assertIn("fatal:", result["error"].lower())


def ghp_token(seed: str = "A") -> str:
    """Build a syntactically valid classic PAT (ghp_ + 36 alphanumerics)."""
    return "ghp_" + (seed * 36)[:36]


class TestRedaction(TestHelpers):
    def _dirty_repo_with(self, tmp: str, content: str) -> tuple[str, str]:
        repo = make_repo(tmp)
        out_dir = os.path.join(tmp, "out")
        with open(os.path.join(repo, "notes.txt"), "w", encoding="utf-8") as fh:
            fh.write(content)
        return repo, out_dir

    def test_classic_ghp_token_is_redacted_with_warning(self) -> None:
        token = ghp_token("B")
        repo, out_dir = self._dirty_repo_with(self.tmp, f"token={token}\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout)
        self.assertIn("github-token", stdout)
        self.assertNotIn(token, stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(token.encode(), patch)
        self.assertIn(b"[REDACTED:github-token]", patch)
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["redacted_kinds"], ["github-token"])
        # manifest size reflects the post-redaction artifact, not the stale
        # pre-redaction size.
        self.assertEqual(manifest["patch_bytes"], os.path.getsize(os.path.join(out_dir, "wip.patch")))

    def test_ghs_server_token_is_redacted(self) -> None:
        token = "ghs_" + ("C" * 36)
        repo, out_dir = self._dirty_repo_with(self.tmp, f"server={token}\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("github-token", stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(token.encode(), patch)
        self.assertIn(b"[REDACTED:github-token]", patch)

    def test_fine_grained_github_pat_is_redacted(self) -> None:
        token = "github_pat_" + "11ABCdefGHIjklmnopqrstuv_WxYz0123456789abcdefghijklmnop"
        repo, out_dir = self._dirty_repo_with(self.tmp, f"pat={token}\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("github-pat", stdout)
        self.assertNotIn(token, stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(token.encode(), patch)
        self.assertIn(b"[REDACTED:github-pat]", patch)

    def test_aws_access_key_is_redacted(self) -> None:
        key = "AKIA" + ("D" * 16)
        repo, out_dir = self._dirty_repo_with(self.tmp, f"aws_access_key_id = {key}\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("aws-access-key", stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(key.encode(), patch)
        self.assertIn(b"[REDACTED:aws-access-key]", patch)

    def test_configured_token_env_values_are_redacted(self) -> None:
        gw_token = "gw-super-secret-token-value-123"
        sink_token = "sink-secret-token-value-456"
        repo, out_dir = self._dirty_repo_with(
            self.tmp, f"gateway: {gw_token}\nsink: {sink_token}\n"
        )
        code, stdout = run_helper(
            repo, out_dir,
            env_overrides={save_dirty_workdir.REDACT_TOKENS_ENV: f"gateway={gw_token}\n{sink_token}\n"},
        )
        self.assertEqual(code, 0)
        self.assertIn("configured-token", stdout)
        self.assertNotIn(gw_token, stdout)
        self.assertNotIn(sink_token, stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(gw_token.encode(), patch)
        self.assertNotIn(sink_token.encode(), patch)
        self.assertIn(b"[REDACTED:configured-token]", patch)

    def test_bare_token_containing_equals_is_not_dropped(self) -> None:
        # A padded base64 secret (e.g. a Fernet key) passed as a bare entry:
        # split("=", 1)[1] yields only padding, so the entry must be kept as a
        # whole bare token instead of being silently dropped.
        padded = "c2VjcmV0LWJhcmUtdG9rZW4tdmFsdWUtpu=="
        self.assertIn("=", padded)
        self.assertLess(len(padded.split("=", 1)[1].strip()), 8)
        repo, out_dir = self._dirty_repo_with(self.tmp, f"key: {padded}\n")
        code, stdout = run_helper(
            repo, out_dir,
            env_overrides={save_dirty_workdir.REDACT_TOKENS_ENV: padded},
        )
        self.assertEqual(code, 0)
        self.assertIn("configured-token", stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(padded.encode(), patch)
        self.assertIn(b"[REDACTED:configured-token]", patch)

    def test_name_value_form_still_redacts_only_the_value(self) -> None:
        gw_token = "gw-super-secret-token-value-789"
        repo, out_dir = self._dirty_repo_with(
            self.tmp, f"gateway: {gw_token}\n"
        )
        code, stdout = run_helper(
            repo, out_dir,
            env_overrides={save_dirty_workdir.REDACT_TOKENS_ENV: f"gateway={gw_token}"},
        )
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(gw_token.encode(), patch)
        self.assertIn(b"[REDACTED:configured-token]", patch)

    def test_short_configured_tokens_are_ignored(self) -> None:
        repo, out_dir = self._dirty_repo_with(self.tmp, "short: abc123\n")
        code, stdout = run_helper(
            repo, out_dir,
            env_overrides={save_dirty_workdir.REDACT_TOKENS_ENV: "abc123"},
        )
        self.assertEqual(code, 0)
        self.assertNotIn("::warning::wip.patch", stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertIn(b"abc123", patch)

    def test_clean_patch_is_untouched(self) -> None:
        repo, out_dir = self._dirty_repo_with(self.tmp, "nothing secret here\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertNotIn("credential pattern", stdout)
        self.assertNotIn("[REDACTED:", stdout)
        with open(os.path.join(out_dir, "wip.patch"), "rb") as fh:
            patch = fh.read()
        self.assertNotIn(b"[REDACTED:", patch)
        self.assertIn(b"nothing secret here", patch)
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertNotIn("redacted_kinds", manifest)

    def test_redacted_patch_still_applies_with_framing_preserved(self) -> None:
        token = ghp_token("E")
        repo, out_dir = self._dirty_repo_with(self.tmp, f"deploy_key={token}\nextra=ok\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        patch_path = os.path.join(out_dir, "wip.patch")
        with open(patch_path, "rb") as fh:
            patch = fh.read()
        # Patch framing is intact: diff header + git-style hunk markers.
        self.assertIn(b"diff --git a/notes.txt b/notes.txt", patch)
        self.assertIn(b"@@", patch)
        self.assertIn(b"+++ b/notes.txt", patch)
        # Applies cleanly onto a pristine clone; redacted content lands.
        clone = os.path.join(self.tmp, "clone")
        git_cmd(repo, "clone", "-q", repo, clone)
        apply_check = git_cmd(clone, "apply", "--check", patch_path)
        self.assertEqual(apply_check.returncode, 0, apply_check.stderr)
        apply_result = git_cmd(clone, "apply", patch_path)
        self.assertEqual(apply_result.returncode, 0, apply_result.stderr)
        with open(os.path.join(clone, "notes.txt"), encoding="utf-8") as fh:
            applied = fh.read()
        self.assertNotIn(token, applied)
        self.assertIn("[REDACTED:github-token]", applied)

    def _tracked_file_with_token_on_context_line(self) -> tuple[str, str, str]:
        """Repo whose token sits on an unmodified (context) line of a hunk."""
        repo = make_repo(self.tmp)
        token = ghp_token("K")
        path = os.path.join(repo, "f.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"alpha\ntoken={token}\nbeta\n")
        git_cmd(repo, "add", "-A")
        git_cmd(repo, "commit", "-q", "-m", "add f.txt")
        # Unrelated edit elsewhere in the file; the token line stays context.
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"alpha\ntoken={token}\ngamma\n")
        return repo, os.path.join(self.tmp, "out"), token

    def test_context_line_redaction_warns_and_clean_apply_fails(self) -> None:
        repo, out_dir, token = self._tracked_file_with_token_on_context_line()
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("github-token", stdout)
        # The warning names the --reject recovery path for non-added-line hits.
        self.assertIn("--reject", stdout)
        patch_path = os.path.join(out_dir, "wip.patch")
        with open(patch_path, "rb") as fh:
            patch = fh.read()
        self.assertNotIn(token.encode(), patch)
        self.assertIn(b"[REDACTED:github-token]", patch)
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertTrue(manifest["redacted_non_addition_lines"])
        self.assertEqual(manifest["patch_bytes"], os.path.getsize(patch_path))
        # The rewritten pre-image means a clean apply no longer works...
        clone = os.path.join(self.tmp, "clone")
        git_cmd(repo, "clone", "-q", repo, clone)
        check = git_cmd(clone, "apply", "--check", patch_path)
        self.assertNotEqual(check.returncode, 0)
        # ...but --reject recovers the unrelated edit and quarantines the hunk.
        rej = git_cmd(clone, "apply", "--reject", patch_path)
        self.assertNotEqual(rej.returncode, 0)
        self.assertTrue(os.path.exists(os.path.join(clone, "f.txt.rej")))
        with open(os.path.join(clone, "f.txt.rej"), "rb") as fh:
            rejected_hunk = fh.read()
        self.assertIn(b"gamma", rejected_hunk)
        self.assertIn(b"[REDACTED:github-token]", rejected_hunk)
        with open(os.path.join(clone, "f.txt"), encoding="utf-8") as fh:
            applied = fh.read()
        self.assertNotIn("gamma", applied)  # hunk quarantined; workdir untouched

    def test_added_line_redaction_keeps_clean_apply(self) -> None:
        # Token only on an added (+) line: clean git apply must still work.
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        token = ghp_token("L")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write(f"hello world\nsecret={token}\n")
        code, stdout = run_helper(repo, out_dir)
        self.assertEqual(code, 0)
        self.assertIn("github-token", stdout)
        self.assertNotIn("--reject", stdout)
        with open(os.path.join(out_dir, "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertNotIn("redacted_non_addition_lines", manifest)
        clone = os.path.join(self.tmp, "clone")
        git_cmd(repo, "clone", "-q", repo, clone)
        apply_res = git_cmd(clone, "apply", os.path.join(out_dir, "wip.patch"))
        self.assertEqual(apply_res.returncode, 0, apply_res.stderr)
        with open(os.path.join(clone, "file.txt"), encoding="utf-8") as fh:
            applied = fh.read()
        self.assertIn("[REDACTED:github-token]", applied)
        self.assertNotIn(token, applied)

    def test_cap_exceeded_still_wins_over_redaction(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write(f"{ghp_token('F')}\n" + "x" * 4096)
        code, stdout = run_helper(repo, out_dir, max_bytes=1024)
        self.assertEqual(code, 0)
        self.assertIn("cap", stdout)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))

    def test_redaction_helper_kinds_are_deduplicated_and_ordered(self) -> None:
        data = (
            f"a {ghp_token('7')} b github_pat_11ABCDEFGHIJKLMNOPQRSTUVwxYZ012 c AKIA{'9' * 16} d {ghp_token('7')}\n"
        ).encode("utf-8")
        redacted, kinds = save_dirty_workdir.redact_patch_bytes(data)
        self.assertEqual(kinds, ["github-pat", "github-token", "aws-access-key"])
        self.assertNotIn(b"ghp_", redacted)
        self.assertNotIn(b"AKIA", redacted)

    def test_redaction_failure_discards_patch_failing_open(self) -> None:
        repo = make_repo(self.tmp)
        out_dir = os.path.join(self.tmp, "out")
        with open(os.path.join(repo, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("dirty\n")

        def boom(data: bytes):
            raise RuntimeError("redaction blew up")

        with patch.object(save_dirty_workdir, "redact_patch_bytes", boom):
            result = save_dirty_workdir.snapshot(repo, out_dir, MAX_BYTES)
        self.assertEqual(result["status"], "error")
        self.assertFalse(result["has_changes"])
        self.assertIn("redaction", result["warning"])
        self.assertFalse(os.path.exists(os.path.join(out_dir, "wip.patch")))


class TestGitOutput(TestHelpers):
    def test_github_output_capture(self) -> None:
        repo = make_repo(self.tmp)
        with open(os.path.join(repo, "file.txt"), "w") as fh:
            fh.write("dirty\n")
        out_dir = os.path.join(self.tmp, "out")
        gh_output = os.path.join(self.tmp, "gh_output")
        summary = os.path.join(self.tmp, "summary")
        code, stdout = capture_main(
            ["--workdir", repo, "--out-dir", out_dir, "--max-patch-bytes", str(MAX_BYTES)],
            env_overrides={"GITHUB_OUTPUT": gh_output, "GITHUB_STEP_SUMMARY": summary},
        )
        self.assertEqual(code, 0)
        outputs = {}
        with open(gh_output) as fh:
            lines = fh.readlines()
        for line in lines:
            line = line.strip("\n")
            if "=" in line:
                k, _, v = line.partition("=")
                outputs[k] = v
        self.assertEqual(outputs["has_changes"], "true")
        self.assertEqual(outputs["patch_path"], os.path.join(out_dir, "wip.patch"))
        self.assertEqual(outputs["manifest_path"], os.path.join(out_dir, "manifest.json"))
        self.assertTrue(os.path.exists(outputs["patch_path"]))
        with open(summary) as fh:
            summary_text = fh.read()
        self.assertIn("git apply", summary_text)


if __name__ == "__main__":
    unittest.main()
