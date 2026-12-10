"""Tests for the EGR-13a EXIT trap embedded in action/action.yml.

The trap restores the pre-run ``.git/config`` snapshot and purges
``.git/hooks``. EGR-13a review follow-up: the agent sidecar has group-write
on the workspace and may replace ``$GITHUB_WORKSPACE/.git`` itself with a
symlink to an attacker-chosen directory, so the trap's destructive steps
(``cp --remove-destination`` and ``rm -rf .../.git/hooks``) must be skipped
when ``.git`` is a symlink instead of a real directory.

The trap body is extracted verbatim from action/action.yml and executed with
bash so the tests exercise the shipped shell code, not a copy.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest

ACTION_YML = os.path.normpath(
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "..",
        "action",
        "action.yml",
    )
)


def _extract_egr13a_trap() -> str:
    """Extract the multi-line EGR-13a EXIT trap body from action/action.yml."""
    with open(ACTION_YML, encoding="utf-8") as fh:
        text = fh.read()
    match = re.search(r"trap '\n(.*?)\n\s*' EXIT", text, re.DOTALL)
    if match is None:
        raise AssertionError("EGR-13a EXIT trap not found in action/action.yml")
    return match.group(1)


class ExitTrapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="egr13a-trap-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.workspace = os.path.join(self.tmp, "workspace")
        os.makedirs(self.workspace)
        self.snapshot_dir = os.path.join(self.tmp, "snapshot")
        os.makedirs(self.snapshot_dir)
        with open(os.path.join(self.snapshot_dir, "config"), "w", encoding="utf-8") as fh:
            fh.write("snapshot-config\n")
        self.tmp_out = os.path.join(self.tmp, "tmp_out")
        with open(self.tmp_out, "w", encoding="utf-8") as fh:
            fh.write("x")
        self.trap_body = _extract_egr13a_trap()

    def _run_trap(self) -> subprocess.CompletedProcess[str]:
        script = f"trap '\n{self.trap_body}\n' EXIT\nexit 0\n"
        env = dict(os.environ)
        env.update(
            {
                "GITHUB_WORKSPACE": self.workspace,
                "git_config_snapshot": self.snapshot_dir,
                "git_config_restore": "true",
                "tmp_out": self.tmp_out,
            }
        )
        return subprocess.run(
            ["bash", "-c", script], env=env, text=True, capture_output=True
        )

    def test_real_git_dir_restores_config_and_purges_hooks(self) -> None:
        git_dir = os.path.join(self.workspace, ".git")
        os.makedirs(os.path.join(git_dir, "hooks"))
        with open(os.path.join(git_dir, "config"), "w", encoding="utf-8") as fh:
            fh.write("planted-config\n")
        hook_file = os.path.join(git_dir, "hooks", "planted-hook")
        with open(hook_file, "w", encoding="utf-8") as fh:
            fh.write("evil\n")
        proc = self._run_trap()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(git_dir, "config"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "snapshot-config\n")
        self.assertFalse(os.path.exists(hook_file))
        self.assertFalse(os.path.exists(self.tmp_out))
        self.assertFalse(os.path.exists(self.snapshot_dir))

    def test_config_replaced_by_directory_warns_instead_of_nesting(self) -> None:
        # The agent may replace .git/config with a real directory; cp would
        # nest the snapshot inside it and exit 0, so the trap must warn
        # instead of silently no-op'ing.
        git_dir = os.path.join(self.workspace, ".git")
        config_path = os.path.join(git_dir, "config")
        os.makedirs(config_path)
        with open(os.path.join(config_path, "planted"), "w", encoding="utf-8") as fh:
            fh.write("planted\n")
        proc = self._run_trap()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("EGR-13a", proc.stdout)
        # The snapshot must not have been nested inside the directory.
        self.assertFalse(os.path.exists(os.path.join(config_path, "config")))
        # The trap still cleans up its own temp files.
        self.assertFalse(os.path.exists(self.tmp_out))
        self.assertFalse(os.path.exists(self.snapshot_dir))

    def test_symlinked_git_dir_skips_restore_and_purge(self) -> None:
        # Attacker-chosen target directory outside the workspace.
        victim = os.path.join(self.tmp, "victim")
        os.makedirs(os.path.join(victim, "hooks"))
        with open(os.path.join(victim, "config"), "w", encoding="utf-8") as fh:
            fh.write("victim-config\n")
        victim_hook = os.path.join(victim, "hooks", "important")
        with open(victim_hook, "w", encoding="utf-8") as fh:
            fh.write("do-not-delete\n")
        os.symlink(victim, os.path.join(self.workspace, ".git"))

        proc = self._run_trap()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("EGR-13a", proc.stdout)
        # The victim's files must be untouched, and hooks must not be purged.
        with open(os.path.join(victim, "config"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "victim-config\n")
        self.assertTrue(os.path.exists(victim_hook))
        # The trap still cleans up its own temp files.
        self.assertFalse(os.path.exists(self.tmp_out))
        self.assertFalse(os.path.exists(self.snapshot_dir))


    def test_gitfile_git_dir_warns_and_skips_purge(self) -> None:
        # Linked-worktree layout: .git is a regular gitfile, so the hooks
        # path sits under a regular file; the trap must warn and skip the
        # purge instead of failing on a path through a regular file.
        gitfile = os.path.join(self.workspace, ".git")
        with open(gitfile, "w", encoding="utf-8") as fh:
            fh.write("gitdir: /somewhere/else/.git/worktrees/wt\n")

        proc = self._run_trap()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("EGR-13a", proc.stdout)
        # The gitfile itself must be untouched.
        with open(gitfile, encoding="utf-8") as fh:
            self.assertTrue(fh.read().startswith("gitdir: "))
        # The trap still cleans up its own temp files.
        self.assertFalse(os.path.exists(self.tmp_out))
        self.assertFalse(os.path.exists(self.snapshot_dir))


if __name__ == "__main__":
    unittest.main()