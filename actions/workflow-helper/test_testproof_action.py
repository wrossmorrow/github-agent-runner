"""Tests for the actions/testproof composite action.

The composite action wraps the ``testproof`` CLI (verify / attest / pending):
binary resolution (PATH or pinned release download with SHA-256 verification),
JSON-driven output mapping (hit/state/tree-sha/run-url/banner), and fail-open
handling for store outages, verify misses, and attest errors.

The shell body is extracted verbatim from actions/testproof/action.yml and
executed with bash (plus ``bash -n``) so the tests exercise the shipped code,
not a copy — following the convention in test_action_yml_egr13a_trap.py. A
stub ``testproof`` binary on PATH stands in for the real CLI.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
ACTION_YML = os.path.join(REPO_ROOT, "actions", "testproof", "action.yml")
PARSE_RESULT_PY = os.path.join(REPO_ROOT, "actions", "testproof", "parse_result.py")

EXPECTED_INPUTS = {
    "mode": {"required": True, "default": None},
    "backend": {"required": False, "default": "http"},
    "server": {"required": False, "default": ""},
    "repo": {"required": False, "default": ""},
    "tree": {"required": False, "default": ""},
    "kind": {"required": False, "default": "test-pass"},
    "cmd": {"required": False, "default": "just check"},
    "toolchain": {"required": False, "default": ""},
    "wait": {"required": False, "default": "0"},
    "egress": {"required": False, "default": "blocked"},
    "version": {"required": False, "default": "v0.14.0"},
    "sha256-amd64": {
        "required": False,
        "default": "440deed07ab1f7a4fa497288b96d8c38a5e2799ed7bcc48397c470d257f99a2a",
    },
    "sha256-arm64": {
        "required": False,
        "default": "bc030ab9db17d1410a3fd3ac5de38ede75e75c68689fb759b7c47bd278810fbf",
    },
    "fail-open": {"required": False, "default": "true"},
}
EXPECTED_OUTPUTS = ["hit", "state", "tree-sha", "run-url", "banner"]


def _read_action() -> str:
    with open(ACTION_YML, encoding="utf-8") as fh:
        return fh.read()


def _parse_top_level_map(text: str, section: str) -> dict[str, dict[str, str]]:
    """Minimal indentation-based parse of an ``inputs:``/``outputs:`` block.

    Returns {name: {key: value}} for the direct children of the section; the
    action.yml structure is regular enough that a YAML library is unnecessary.
    """
    entries: dict[str, dict[str, str]] = {}
    in_section = False
    current: str | None = None
    for line in text.split("\n"):
        if line and not line.startswith(" ") and line.endswith(":"):
            in_section = line == section + ":"
            current = None
            continue
        if not in_section:
            continue
        top = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if top:
            current = top.group(1)
            entries[current] = {}
            continue
        prop = re.match(r"^    ([A-Za-z0-9_-]+):\s*(.*)$", line)
        if prop and current is not None:
            entries[current][prop.group(1)] = prop.group(2).strip().strip('"')
    return entries


def _extract_run_script(text: str) -> str:
    """Extract the composite step's shell body verbatim from action.yml.

    Returns the script de-indented by the ``run: |`` block scalar's base
    indentation (GitHub strips that indentation before bash sees it).
    """
    match = re.search(r"      run: \|\n(.*)\Z", text, re.DOTALL)
    if match is None:
        raise AssertionError("run: | block not found in actions/testproof/action.yml")
    lines: list[str] = []
    for line in match.group(1).split("\n"):
        if line.strip() == "":
            lines.append("")
        elif line.startswith(" " * 8):
            lines.append(line[8:])
        else:
            raise AssertionError("unexpected indentation in run block: %r" % line)
    return "\n".join(lines)


STUB_TESTPROOF = r"""#!/usr/bin/env python3
""" + '"""Stub testproof CLI for the actions/testproof action tests."""\n' + r'''
import json
import os
import sys

args = sys.argv[1:]
cmd = args[0] if args else ""
log = os.environ.get("TP_CALL_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps([cmd] + args[1:]) + "\n")

if cmd == "verify":
    mode = os.environ.get("TP_VERIFY_MODE", "miss")
    if mode == "error":
        sys.stderr.write(
            "testproof: proof store unreachable or errored (fail open, "
            "running tests): dial tcp: lookup claims.test\n"
        )
        sys.exit(1)
    if mode == "garbage":
        sys.stdout.write("not json at all\n")
        sys.exit(1)
    if mode == "hit":
        print(json.dumps({
            "result": "hit",
            "reason": "verified proof hit (run_url=https://example.test/run/7)",
            "repo": "o/r",
            "git_tree": "abc123",
            "kind": "test-pass",
            "command_hash": "sha256:deadbeef",
            "toolchain": "go1.26.10/linux-amd64",
            "run_url": "https://example.test/run/7",
            "issuer": ".github/workflows/ci.yml@refs/heads/main",
        }))
        sys.exit(0)
    if mode == "hit_crlf_inject":
        # Hostile run_url attempting $GITHUB_OUTPUT line injection.
        print(json.dumps({
            "result": "hit",
            "run_url": "https://example.test/run/7\nstate=pending\nhit=false\r\n",
            "issuer": "i",
        }))
        sys.exit(0)
    if mode == "miss_pending_reason":
        print(json.dumps({
            "result": "miss",
            "reason": "verification in progress "
                      "(run_url=https://example.test/run/9, "
                      "lease_expires_at=2026-01-01T00:00:00Z); "
                      "re-run with --wait to poll",
        }))
        sys.exit(1)
    print(json.dumps({
        "result": "miss",
        "reason": "no verified claim for (o/r, abc123, kind=test-pass)",
    }))
    sys.exit(1)

if cmd == "pending":
    if os.environ.get("TP_PENDING_MODE") == "error":
        sys.stderr.write("testproof: pending failed: store unreachable\n")
        sys.exit(1)
    leases = json.loads(os.environ.get("TP_PENDING_LEASES", "[]"))
    print(json.dumps({"pending": leases}))
    sys.exit(0)

if cmd == "attest":
    token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    rc = int(os.environ.get("TP_ATTEST_RC", "0"))
    if rc != 0:
        # Simulate a CLI error that mentions the ambient token; the action
        # must never echo this into logs/outputs.
        sys.stderr.write("testproof: attest failed: OIDC exchange denied for %s\n" % token)
        sys.exit(rc)
    print(json.dumps({"id": 1, "envelope": {"payloadType": "application/vnd.agentrunner.claim.v1+json"}}))
    sys.exit(0)

sys.stderr.write("stub: unknown command %r\n" % cmd)
sys.exit(2)
'''


def parse_github_output(path: str) -> dict[str, str]:
    """Parse a GITHUB_OUTPUT file (key=value and key<<delim multiline forms)."""
    outputs: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<" in line:
            key, delim = line.split("<<", 1)
            i += 1
            buf = []
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            outputs[key] = "\n".join(buf)
        elif "=" in line:
            key, value = line.split("=", 1)
            outputs[key] = value
        i += 1
    return outputs


class ActionStructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read_action()

    def test_valid_composite_action_structure(self) -> None:
        self.assertIn("runs:\n  using: composite\n", self.text)
        inputs = _parse_top_level_map(self.text, "inputs")
        self.assertEqual(set(inputs), set(EXPECTED_INPUTS))
        for name, expected in EXPECTED_INPUTS.items():
            entry = inputs[name]
            required = entry.get("required") == "true"
            self.assertEqual(required, expected["required"], name)
            if expected["default"] is not None:
                self.assertEqual(entry.get("default"), expected["default"], name)
        outputs = _parse_top_level_map(self.text, "outputs")
        self.assertEqual(sorted(outputs), sorted(EXPECTED_OUTPUTS))
        # Every output must be wired to the step via an explicit value:
        # GitHub does not auto-bind same-named step outputs.
        for name in EXPECTED_OUTPUTS:
            self.assertEqual(
                outputs[name].get("value"),
                "${{ steps.testproof.outputs.%s }}" % name,
                "output %r is not wired to steps.testproof" % name,
            )
        # The env block must map every input into the shell step.
        for name in EXPECTED_INPUTS:
            ref = "inputs.%s" % name if re.match(r"^[a-z]+$", name) else "inputs['%s']" % name
            self.assertIn(ref, self.text, "env mapping missing for input %s" % name)

    def test_description_states_attest_rules_and_backend_caveats(self) -> None:
        desc_match = re.search(r"^description: >-\n((?:  .*\n)+)", self.text, re.M)
        self.assertIsNotNone(desc_match)
        description = " ".join(line.strip() for line in desc_match.group(1).split("\n"))
        # §3.1/§3.2 rule: agent-free attest jobs only.
        self.assertIn("agent-free", description)
        self.assertIn("id-token: write", description)
        self.assertIn("zero PR code", description)
        # Backend caveats must be documented.
        self.assertIn("fails closed", description)
        self.assertIn("not-implemented", description)

    def test_shell_step_passes_bash_n(self) -> None:
        script = _extract_run_script(self.text)
        proc = subprocess.run(
            ["bash", "-n"], input=script, text=True, capture_output=True
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("shell: bash", self.text)

    def test_shell_step_passes_shellcheck_when_available(self) -> None:
        if shutil.which("shellcheck") is None:
            self.skipTest("shellcheck not installed")
        script = _extract_run_script(self.text)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".sh", delete=False, encoding="utf-8"
        ) as fh:
            fh.write(script)
            path = fh.name
        try:
            proc = subprocess.run(
                ["shellcheck", "-s", "bash", path], text=True, capture_output=True
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        finally:
            os.unlink(path)


class ParseResultPyTests(unittest.TestCase):
    def _run(self, mode: str, stdin: str) -> str:
        proc = subprocess.run(
            ["python3", PARSE_RESULT_PY, mode],
            input=stdin,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_verify_fields(self) -> None:
        doc = json.dumps(
            {"result": "hit", "reason": "verified proof hit", "run_url": "u", "issuer": "i"}
        )
        self.assertEqual(self._run("verify", doc), "hit\tverified proof hit\tu\ti\n")

    def test_verify_missing_fields_and_garbage(self) -> None:
        self.assertEqual(self._run("verify", json.dumps({"result": "miss"})), "miss\t\t\t\n")
        self.assertEqual(self._run("verify", "not json"), "\t\t\t\n")
        self.assertEqual(self._run("verify", json.dumps(["list"])), "\t\t\t\n")

    def test_pending_count_and_run_url(self) -> None:
        doc = json.dumps({"pending": [{"run_url": "u1"}, {"run_url": "u2"}]})
        self.assertEqual(self._run("pending", doc), "2\tu1\n")
        self.assertEqual(self._run("pending", json.dumps({"pending": []})), "0\t\n")
        self.assertEqual(self._run("pending", "garbage"), "0\t\n")


class ActionRunTests(unittest.TestCase):
    """Exercise the shipped shell with a stub testproof on PATH."""

    def setUp(self) -> None:
        self.text = _read_action()
        self.script = _extract_run_script(self.text)
        self.tmp = tempfile.mkdtemp(prefix="testproof-action-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.shim = os.path.join(self.tmp, "shim")
        os.makedirs(self.shim)
        stub_path = os.path.join(self.shim, "testproof")
        with open(stub_path, "w", encoding="utf-8") as fh:
            fh.write(STUB_TESTPROOF)
        os.chmod(stub_path, 0o755)
        self.call_log = os.path.join(self.tmp, "calls.jsonl")
        self.github_output = os.path.join(self.tmp, "github_output")
        open(self.github_output, "w", encoding="utf-8").close()
        self.runner_temp = os.path.join(self.tmp, "runner_temp")
        os.makedirs(self.runner_temp)

    def _run_action(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        # Strip ambient testproof/GitHub state so the run is hermetic.
        for key in list(env):
            if key.startswith("TESTPROOF_") or key.startswith("TP_"):
                del env[key]
        defaults = {
            "MODE": "verify",
            "BACKEND": "http",
            "SERVER": "https://claims.test",
            "REPO": "o/r",
            "TREE": "abc123",
            "KIND": "test-pass",
            "CMD": "just check",
            "TOOLCHAIN": "go1.26.10/linux-amd64",
            "WAIT": "0",
            "EGRESS": "blocked",
            "VERSION": "v0.14.0",
            "SHA256_AMD64": "0" * 64,
            "SHA256_ARM64": "0" * 64,
            "FAIL_OPEN": "true",
            "GITHUB_OUTPUT": self.github_output,
            "RUNNER_TEMP": self.runner_temp,
            "ACTION_PATH": os.path.dirname(PARSE_RESULT_PY),
            "GITHUB_REPOSITORY": "o/r",
            "TP_CALL_LOG": self.call_log,
            "PATH": self.shim + os.pathsep + env.get("PATH", ""),
        }
        env.update(defaults)
        env.update(overrides)
        return subprocess.run(
            ["bash", "-c", self.script], env=env, text=True, capture_output=True
        )

    def _outputs(self) -> dict[str, str]:
        return parse_github_output(self.github_output)

    def _calls(self) -> list[list[str]]:
        if not os.path.exists(self.call_log):
            return []
        with open(self.call_log, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    # ---- verify ----

    def test_verify_hit(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="hit", WAIT="2m")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["hit"], "true")
        self.assertEqual(outputs["state"], "verified")
        self.assertEqual(outputs["tree-sha"], "abc123")
        self.assertEqual(outputs["run-url"], "https://example.test/run/7")
        banner = outputs["banner"]
        self.assertIn("Verified test proof", banner)
        self.assertIn(".github/workflows/ci.yml@refs/heads/main", banner)
        self.assertIn("tree=abc123", banner)
        self.assertIn("egress=blocked", banner)
        self.assertIn("https://example.test/run/7", banner)
        self.assertIn("Do not re-run the full suite", banner)
        # --wait is forwarded, --server passed for the http backend.
        verify_calls = [c for c in self._calls() if c[0] == "verify"]
        self.assertEqual(len(verify_calls), 1)
        self.assertIn("--wait", verify_calls[0])
        self.assertIn("--server", verify_calls[0])
        self.assertIn("--json", verify_calls[0])

    def test_verify_clean_miss(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="miss")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["hit"], "false")
        self.assertEqual(outputs["state"], "miss")
        self.assertEqual(outputs["run-url"], "")
        self.assertEqual(outputs["banner"], "")

    def test_verify_miss_pending_by_reason_text(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="miss_pending_reason")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["state"], "pending")
        self.assertEqual(outputs["hit"], "false")
        self.assertEqual(outputs["run-url"], "https://example.test/run/9")
        self.assertIn("Verification in progress", outputs["banner"])
        self.assertIn("https://example.test/run/9", outputs["banner"])

    def test_verify_miss_followed_by_pending_lease_probe(self) -> None:
        lease = {"status": "pending", "run_url": "https://example.test/run/11"}
        proc = self._run_action(
            TP_VERIFY_MODE="miss", TP_PENDING_LEASES=json.dumps([lease])
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["state"], "pending")
        self.assertEqual(outputs["run-url"], "https://example.test/run/11")
        self.assertIn("Verification in progress", outputs["banner"])
        # A clean miss must be followed by a pending --json probe scoped by
        # the same lookup key as verify (kind + toolchain).
        pending_calls = [c for c in self._calls() if c[0] == "pending"]
        self.assertEqual(len(pending_calls), 1)
        self.assertIn("--json", pending_calls[0])
        self.assertIn("--kind", pending_calls[0])
        self.assertEqual(pending_calls[0][pending_calls[0].index("--kind") + 1],
                         "test-pass")
        self.assertIn("--toolchain", pending_calls[0])
        self.assertEqual(
            pending_calls[0][pending_calls[0].index("--toolchain") + 1],
            "go1.26.10/linux-amd64",
        )

    def test_verify_run_url_crlf_injection_is_sanitized(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="hit_crlf_inject")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        # The injected key=value lines must not survive as output keys: a
        # single-line field cannot contain CR/LF, and state stays verified.
        self.assertEqual(outputs["state"], "verified")
        self.assertEqual(outputs["hit"], "true")
        self.assertNotIn("\n", outputs["run-url"])
        with open(self.github_output, encoding="utf-8") as fh:
            content = fh.read()
        # The file must contain exactly one state= and one hit= key line
        # (the injected duplicates were stripped of their newlines).
        self.assertEqual(len([l for l in content.split("\n") if l.startswith("state=")]), 1)
        self.assertEqual(len([l for l in content.split("\n") if l.startswith("hit=")]), 1)

    def test_verify_store_outage_fails_open(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="error")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["hit"], "false")
        self.assertEqual(outputs["state"], "error")

    def test_verify_unparseable_output_falls_to_error(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="garbage")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._outputs()["state"], "error")

    def test_verify_fail_open_disabled_fails_step(self) -> None:
        proc = self._run_action(TP_VERIFY_MODE="miss", FAIL_OPEN="false")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("::error::", proc.stdout)
        # Outputs are still emitted so downstream steps can branch.
        self.assertEqual(self._outputs()["hit"], "false")

    def test_verify_missing_binary_fails_open(self) -> None:
        # Remove the stub from PATH and make any download attempt fail via a
        # curl stub (never hits the network in tests).
        os.unlink(os.path.join(self.shim, "testproof"))
        curl_stub = os.path.join(self.shim, "curl")
        with open(curl_stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 22\n")
        os.chmod(curl_stub, 0o755)
        proc = self._run_action(TP_VERIFY_MODE="hit")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("binary unavailable", proc.stdout)
        outputs = self._outputs()
        self.assertEqual(outputs["hit"], "false")
        self.assertEqual(outputs["state"], "miss")
        self.assertEqual(self._calls(), [])

    def test_verify_unsupported_arch_fails_open(self) -> None:
        os.unlink(os.path.join(self.shim, "testproof"))
        uname_stub = os.path.join(self.shim, "uname")
        with open(uname_stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho riscv64\n")
        os.chmod(uname_stub, 0o755)
        curl_stub = os.path.join(self.shim, "curl")
        with open(curl_stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 22\n")
        os.chmod(curl_stub, 0o755)
        proc = self._run_action()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("riscv64", proc.stdout)
        self.assertEqual(self._calls(), [])

    def test_verify_darwin_platform_fails_open_with_warning(self) -> None:
        # Release assets are linux-only: a macOS runner (Darwin) must warn
        # and fail open instead of downloading a linux binary.
        os.unlink(os.path.join(self.shim, "testproof"))
        uname_stub = os.path.join(self.shim, "uname")
        with open(uname_stub, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\nif [ "$1" = "-s" ]; then echo Darwin; else echo arm64; fi\n')
        os.chmod(uname_stub, 0o755)
        curl_stub = os.path.join(self.shim, "curl")
        with open(curl_stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 22\n")
        os.chmod(curl_stub, 0o755)
        proc = self._run_action(TP_VERIFY_MODE="hit")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("Darwin/arm64", proc.stdout)
        self.assertEqual(self._calls(), [])
        outputs = self._outputs()
        self.assertEqual(outputs["hit"], "false")
        self.assertEqual(outputs["state"], "miss")

    def test_parse_failure_degrades_without_failing_step(self) -> None:
        # If parse_result.py cannot run (e.g. missing file), the parse
        # fallback keeps the step alive with outputs still emitted:
        # verify degrades to state=error, pending to state=miss (0 leases).
        empty_action_path = os.path.join(self.tmp, "no-parser")
        os.makedirs(empty_action_path)
        proc = self._run_action(
            TP_VERIFY_MODE="hit", ACTION_PATH=empty_action_path
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._outputs()["state"], "error")
        proc = self._run_action(
            MODE="pending", ACTION_PATH=empty_action_path,
            TP_PENDING_LEASES=json.dumps([{"run_url": "https://example.test/run/1"}]),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._outputs()["state"], "miss")

    def test_tree_defaults_to_git_head_tree(self) -> None:
        repo = os.path.join(self.tmp, "repo")
        os.makedirs(repo)
        git = shutil.which("git")
        if git is None:
            self.skipTest("git not installed")
        env_prefix = (
            "git -C {repo} init -q && git -C {repo} -c user.email=t@t -c user.name=t "
            "commit -q --allow-empty -m x"
        ).format(repo=repo)
        subprocess.run(env_prefix, shell=True, check=True, capture_output=True)
        expected = subprocess.run(
            [git, "-C", repo, "rev-parse", "HEAD^{tree}"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        proc = self._run_action(TREE="", TP_VERIFY_MODE="miss")
        # The action runs in the test's cwd; point git at the temp repo by
        # running from it instead.
        proc = subprocess.run(
            ["bash", "-c", self.script],
            cwd=repo,
            env={
                **{
                    k: v
                    for k, v in os.environ.items()
                    if not k.startswith(("TESTPROOF_", "TP_"))
                },
                "MODE": "verify",
                "BACKEND": "http",
                "REPO": "o/r",
                "KIND": "test-pass",
                "CMD": "just check",
                "WAIT": "0",
                "EGRESS": "blocked",
                "VERSION": "v0.14.0",
                "SHA256_AMD64": "0" * 64,
                "SHA256_ARM64": "0" * 64,
                "FAIL_OPEN": "true",
                "GITHUB_OUTPUT": self.github_output,
                "RUNNER_TEMP": self.runner_temp,
                "ACTION_PATH": os.path.dirname(PARSE_RESULT_PY),
                "GITHUB_REPOSITORY": "o/r",
                "TP_VERIFY_MODE": "miss",
                "TP_CALL_LOG": self.call_log,
                "PATH": self.shim + os.pathsep + os.environ.get("PATH", ""),
            },
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._outputs()["tree-sha"], expected)

    # ---- attest ----

    def test_attest_success(self) -> None:
        proc = self._run_action(MODE="attest", TP_ATTEST_RC="0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["state"], "attested")
        self.assertEqual(outputs["hit"], "false")
        attest_calls = [c for c in self._calls() if c[0] == "attest"]
        self.assertEqual(len(attest_calls), 1)
        self.assertIn("--egress", attest_calls[0])

    def test_attest_failure_fails_open_with_warning(self) -> None:
        token = "supersecret-" + "value-that-must-not-leak"
        proc = self._run_action(MODE="attest", TP_ATTEST_RC="1",
                                ACTIONS_ID_TOKEN_REQUEST_TOKEN=token)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("testproof attest failed (non-blocking)", proc.stdout)
        self.assertEqual(self._outputs()["state"], "error")
        # No token-shaped or raw token content may leak into logs/outputs.
        self.assertNotIn(token, proc.stdout)
        self.assertNotIn(token, proc.stderr)
        with open(self.github_output, encoding="utf-8") as fh:
            self.assertNotIn(token, fh.read())

    def test_attest_failure_fail_closed(self) -> None:
        proc = self._run_action(MODE="attest", TP_ATTEST_RC="1", FAIL_OPEN="false")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("::error::", proc.stdout)
        self.assertEqual(self._outputs()["state"], "error")

    def test_attest_github_backend_caveat_is_miss_not_error(self) -> None:
        proc = self._run_action(MODE="attest", BACKEND="github")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("not implemented", proc.stdout)
        self.assertEqual(self._outputs()["state"], "miss")
        # The CLI must not even be invoked (it fails fast anyway).
        self.assertEqual([c for c in self._calls() if c[0] == "attest"], [])

    # ---- pending ----

    def test_pending_with_lease(self) -> None:
        lease = {"status": "pending", "run_url": "https://example.test/run/12"}
        proc = self._run_action(MODE="pending", TP_PENDING_LEASES=json.dumps([lease]))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["state"], "pending")
        self.assertEqual(outputs["run-url"], "https://example.test/run/12")
        self.assertIn("Verification in progress", outputs["banner"])

    def test_pending_empty_list_is_miss(self) -> None:
        proc = self._run_action(MODE="pending")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["state"], "miss")
        self.assertEqual(outputs["banner"], "")

    def test_pending_mode_is_not_kind_scoped(self) -> None:
        # Standalone pending mode intentionally lists unfiltered (for
        # debugging); only the post-miss verify probe is kind-scoped.
        lease = {"status": "pending", "run_url": "https://example.test/run/12"}
        proc = self._run_action(MODE="pending", TP_PENDING_LEASES=json.dumps([lease]))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        pending_calls = [c for c in self._calls() if c[0] == "pending"]
        self.assertEqual(len(pending_calls), 1)
        self.assertNotIn("--kind", pending_calls[0])
        self.assertNotIn("--toolchain", pending_calls[0])

    def test_pending_run_url_crlf_injection_is_sanitized(self) -> None:
        lease = {"run_url": "https://example.test/r\nhit=true"}
        proc = self._run_action(MODE="pending", TP_PENDING_LEASES=json.dumps([lease]))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = self._outputs()
        self.assertEqual(outputs["state"], "pending")
        # The injected hit=true line must not survive as an output key.
        self.assertEqual(outputs["hit"], "false")
        self.assertNotIn("\n", outputs["run-url"])

    def test_pending_store_error_fails_open(self) -> None:
        proc = self._run_action(MODE="pending", TP_PENDING_MODE="error")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::warning::", proc.stdout)
        self.assertEqual(self._outputs()["state"], "error")

    # ---- dispatch ----

    def test_unsupported_mode_errors(self) -> None:
        proc = self._run_action(MODE="bogus")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("unsupported mode", proc.stdout)

    def test_github_backend_verify_miss_gets_notice(self) -> None:
        proc = self._run_action(BACKEND="github", TP_VERIFY_MODE="miss")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("::notice::", proc.stdout)
        self.assertIn("fails closed", proc.stdout)
        self.assertEqual(self._outputs()["state"], "miss")


if __name__ == "__main__":
    unittest.main()