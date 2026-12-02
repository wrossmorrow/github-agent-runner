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
    keys = ["WORKDIR", "OUT_DIR", "MAX_PATCH_BYTES", "GITHUB_WORKSPACE", "RUNNER_TEMP", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"]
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
