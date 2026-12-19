#!/usr/bin/env python3
"""Docs-accuracy tests for README.md, docs/ONBOARDING.md, docs/ARCHITECTURE.md.

The new onboarding/architecture docs reference CRD fields, CLI flags, workflow
inputs, repo paths and Markdown links. These tests keep the docs honest:
every referenced path must exist, every flag/field/input must exist in the
repo, and every internal Markdown link must resolve.
"""

from __future__ import annotations

import os
import re
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
README = os.path.join(REPO_ROOT, "README.md")
ONBOARDING = os.path.join(REPO_ROOT, "docs", "ONBOARDING.md")
ARCHITECTURE = os.path.join(REPO_ROOT, "docs", "ARCHITECTURE.md")
QUICKSTART = os.path.join(REPO_ROOT, "site", "guide", "quickstart.md")
DOCS = [README, ONBOARDING, ARCHITECTURE]

CRD_FILES = {
    "AgenticRunnerToolchain": os.path.join(REPO_ROOT, "config", "crd", "agenticrunnertoolchains.yaml"),
    "AgenticRunnerDeployment": os.path.join(REPO_ROOT, "config", "crd", "agenticrunnerdeployments.yaml"),
    "AgenticRunnerMCPServer": os.path.join(REPO_ROOT, "config", "crd", "agenticrunnermcpservers.yaml"),
    "AgenticRunnerBuildCache": os.path.join(REPO_ROOT, "config", "crd", "agenticrunnerbuildcaches.yaml"),
    "AgenticRunnerGitHubApp": os.path.join(REPO_ROOT, "config", "crd", "agenticrunnergithubapps.yaml"),
}

# CRD paths referenced by the docs, mapped to their CRD manifest.
CRD_FIELDS = {
    "agenticrunnertoolchains.yaml": [
        "image", "resources", "egressAllowlist", "agentsMd",
    ],
    "agenticrunnerdeployments.yaml": [
        "githubConfigUrl", "githubConfigSecret", "runnerScaleSetName",
        "minRunners", "maxRunners", "runnerImage", "serviceAccountName",
        "toolchainRef", "buildCacheRef", "harness", "mode", "provider", "model", "allowedModels",
        "gateway", "limits", "maxTurns", "maxDuration", "maxCostUsd", "maxTokens",
        "contextWindow", "protectedBranches", "mcpServerRefs", "mcpServers",
        "sessionSink", "systemPromptRef", "githubAppSecretRef",
        "githubAppConfigMapRef", "githubAppId", "githubAppInstallationId",
        "githubAppRef", "githubBroker",
        "egressAllowlist", "agentsMd", "authSecretRef",
        "projectedToken", "audience", "expirationSeconds",
        "url", "command", "args", "headers",
    ],
    "agenticrunnermcpservers.yaml": [
        "url", "command", "args", "headers", "authSecretRef",
        "egressAllowlist", "agentsMd",
        "projectedToken", "audience", "expirationSeconds",
    ],
    "agenticrunnerbuildcaches.yaml": [
        "persistentVolumeClaim", "claimName", "storageClassName", "size",
        "accessModes", "hostPath", "subPath", "readOnly",
        "remote", "http", "endpoint", "prefix", "protocol",
        "authSecretRef", "authScheme",
    ],
    "agenticrunnergithubapps.yaml": [
        "intent", "appId", "appIdRef", "installationId", "installationIdRef",
        "privateKeySecretRef", "urls", "verify", "enabled", "interval",
    ],
}

# CLI flags the onboarding doc tells operators to use (must exist in cmd/agentrunner-doctor/main.go).
DOCTOR_FLAGS = [
    "--repo", "--branch", "--namespace", "--kube-context",
    "--skip-k8s", "--json", "--strict", "--timeout",
]

# Reusable-workflow inputs the onboarding doc mentions (must exist in the workflows).
WORKFLOW_INPUTS = [
    "verify-command", "timeout-minutes", "max-iterations", "policy-path",
    "audit-model", "merge-bot-app-id", "output", "instructions", "runner",
]

# File paths referenced by the docs that must exist in the repo.
REFERENCED_PATHS = [
    "docs/KIND_TESTING.md",
    "docs/REUSABLE_WORKFLOWS.md",
    "docs/ONBOARDING.md",
    "docs/ARCHITECTURE.md",
    ".github/automerge-policy.json",
    "examples/toolchain-go.yaml",
    "examples/deployment-go-reviewer.yaml",
    "examples/FUTURE.md",
    "scripts/release.sh",
    "justfile",
    "addons/usage-sink/README.md",
    "addons/mcp-gateway/README.md",
    "charts/agentrunner-mcp-gateway/README.md",
    "charts/config-validator-mcp/README.md",
    "config/crd/toolgrants.yaml",
    "charts/agentrunner-controller/crds",
    "config/crd",
    ".github/workflows/reusable-review.yml",
    ".github/workflows/reusable-solve-issue.yml",
    ".github/workflows/reusable-fix-pr.yml",
    ".github/workflows/reusable-automerge.yml",
    "cmd/agentrunner-doctor/main.go",
    "README.md",
]

# Policy keys used by the onboarding/architecture docs (must be in the real policy file).
POLICY_KEYS = [
    "dryRun", "requireAgentAudit", "optInLabel", "blockLabels",
    "maxChangedFiles", "maxChangedLines", "blockedPaths",
]


def doc_text() -> dict[str, str]:
    out = {}
    for path in DOCS:
        with open(path, encoding="utf-8") as fh:
            out[path] = fh.read()
    return out


def doc_refs(path: str) -> list[str]:
    """All file references used inside docs (relative to repo root)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    refs = []
    for m in re.finditer(r'\]\(([^)]+)\)', text):
        target = m.group(1).strip().split("#")[0]
        if target and not target.startswith(("http", "mailto")):
            p = os.path.normpath(os.path.join(os.path.dirname(path), target))
            refs.append(p)
    return refs


class DocsAccuracyTest(unittest.TestCase):
    def test_docs_exist(self) -> None:
        for path in DOCS:
            self.assertTrue(os.path.exists(path), path)

    def test_internal_markdown_links_resolve(self) -> None:
        for path in DOCS:
            for ref in doc_refs(path):
                self.assertTrue(
                    os.path.exists(os.path.join(REPO_ROOT, ref)),
                    f"{os.path.relpath(path, REPO_ROOT)} links to missing {ref}",
                )

    def test_readme_links_new_docs(self) -> None:
        with open(README, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("docs/ONBOARDING.md", text)
        self.assertIn("docs/ARCHITECTURE.md", text)

    def test_referenced_paths_exist(self) -> None:
        for rel in REFERENCED_PATHS:
            self.assertTrue(os.path.exists(os.path.join(REPO_ROOT, rel)), rel)

    def test_crd_fields_exist(self) -> None:
        for fname, fields in CRD_FIELDS.items():
            with open(os.path.join(REPO_ROOT, "config", "crd", fname), encoding="utf-8") as fh:
                text = fh.read()
            for field in fields:
                self.assertRegex(
                    text,
                    r'(^|\s)' + re.escape(f"{field}:"),
                    f"{fname} missing field {field}",
                )

    def test_doctor_flags_exist(self) -> None:
        with open(os.path.join(REPO_ROOT, "cmd", "agentrunner-doctor", "main.go"), encoding="utf-8") as fh:
            text = fh.read()
        for flag in DOCTOR_FLAGS:
            name = flag.lstrip("-")
            self.assertIn(f'"{name}"', text, f"agentrunner-doctor missing flag {flag}")

    def test_workflow_inputs_exist(self) -> None:
        workflow_dir = os.path.join(REPO_ROOT, ".github", "workflows")
        combined = ""
        for wf in ("reusable-review.yml", "reusable-solve-issue.yml", "reusable-fix-pr.yml", "reusable-automerge.yml"):
            with open(os.path.join(workflow_dir, wf), encoding="utf-8") as fh:
                combined += fh.read()
        for name in WORKFLOW_INPUTS:
            pattern = re.compile(r'^      ' + re.escape(name) + r':', re.MULTILINE)
            self.assertTrue(pattern.search(combined), f"reusable workflows missing input {name}")

    def test_policy_keys_exist(self) -> None:
        with open(os.path.join(REPO_ROOT, ".github", "automerge-policy.json"), encoding="utf-8") as fh:
            text = fh.read()
        for key in POLICY_KEYS:
            self.assertIn(f'"{key}"', text, f".github/automerge-policy.json missing key {key}")

    def test_docs_mention_platform_pieces(self) -> None:
        docs = doc_text()
        readme = docs[README]
        onboarding = docs[ONBOARDING]
        architecture = docs[ARCHITECTURE]
        # the platform additions from the issue
        for item in ("AgenticRunnerMCPServer", "session-hub", "usage-sink", "agentrunner-doctor", "just release"):
            self.assertIn(item, readme, f"README missing {item}")
        # both new docs name the security boundary and CRD schemas
        self.assertIn("isolation", architecture.lower())
        self.assertIn("AgenticRunnerToolchain", architecture)
        self.assertIn("AgenticRunnerDeployment", architecture)
        self.assertIn("AgenticRunnerMCPServer", architecture)
        # onboarding covers the four caller workflows + policy file
        for wf in ("agent-review", "agent-solve-issue", "agent-fix-pr", "agent-automerge"):
            self.assertIn(wf, onboarding)
        self.assertIn(".github/automerge-policy.json", onboarding)
        # the MCP gateway architecture + projectedToken docs (issue #387)
        self.assertIn("MCP Gateway", architecture)
        self.assertIn("ToolGrant", architecture)
        self.assertIn("TokenReview", architecture)
        self.assertIn("projectedToken", architecture)
        self.assertIn("mcp-gateway", onboarding)
        self.assertIn("projectedToken", onboarding)
        # the AgenticRunnerGitHubApp architecture + quickstart docs (issue #420)
        self.assertIn("AgenticRunnerGitHubApp", architecture)
        self.assertIn("spec.agent.githubAppRef", architecture)
        self.assertIn("github-app-check", architecture)
        self.assertIn("termination", architecture)
        self.assertIn("AgenticRunnerGitHubApp", onboarding)
        self.assertIn("spec.agent.githubAppRef", onboarding)

    def test_onboarding_example_agent_review_grants_write_permissions(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        fence = re.findall(r"```yaml(.*?)```", text, re.DOTALL)
        example = next((f for f in fence if "reusable-review.yml" in f), None)
        self.assertIsNotNone(example, "ONBOARDING.md is missing the agent-review.yml example")
        self.assertIn("contents: read", example)
        self.assertIn("pull-requests: write", example,
                      "agent-review.yml example must grant pull-requests: write (sticky status comments)")

    def test_onboarding_bot_login_example_uses_bot_suffix(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("review-bot[bot]", text)
        # the prior bare example (e.g. `review-bot`) must be gone
        self.assertNotIn("`review-bot`)", text)

    def test_onboarding_documents_sticky_status_comments_and_session_hub_url(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("status-comments", text)
        self.assertIn("session-hub-url", text)
        self.assertIn("pull-requests: write", text)
        self.assertIn("issues: write", text)

    def test_onboarding_recommends_ci_gate_aggregator(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("CI Gate", text)
        self.assertIn(".github/workflows/ci.yml", text)

    def test_onboarding_keeps_max_duration_below_timeout_minutes(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        for item in ("maxDuration", "timeout-minutes", "save-dirty-workdir", "[WIP patch]"):
            self.assertIn(item, text)

    def test_onboarding_mentions_resolve_threads_path_b(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("resolve_threads", text)
        self.assertIn("pending-resolved-thread-ids", text)
        self.assertIn("REUSABLE_WORKFLOWS.md", text)

    def test_quickstart_review_example_grants_permissions(self) -> None:
        with open(QUICKSTART, encoding="utf-8") as fh:
            text = fh.read()
        fence = re.findall(r"```yaml(.*?)```", text, re.DOTALL)
        example = next((f for f in fence if "reusable-review.yml" in f), None)
        self.assertIsNotNone(example, "quickstart.md is missing the reusable-review.yml example")
        self.assertIn("permissions:", example)
        self.assertIn("contents: read", example)
        self.assertIn("pull-requests: write", example)

    def test_onboarding_covers_sized_requirements(self) -> None:
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        # sizing notes from the issue
        self.assertIn("ephemeral-storage", text)
        self.assertIn("8Gi", text)
        self.assertIn("4Gi", text)
        self.assertIn("maxTokens", text)
        self.assertIn("32768", text)
        self.assertIn("maxDuration", text)
        self.assertIn("15m", text)
        # egress quirks from the issue (Squid is gone; Envoy owns the allowlist)
        self.assertIn("storage.googleapis.com", text)
        self.assertIn("proxy.golang.org", text)
        self.assertIn("Envoy allowlist", text)
        self.assertIn("*.example.com", text)
        # automerge ramp-up from the issue
        self.assertIn("dryRun: true", text)
        self.assertIn("dryRun: false", text)
        self.assertIn("Allow auto-merge", text)
        # 3 GitHub Apps + the optional 4th
        for app in ("arc-github-auth", "review-bot", "author-bot", "merge-bot"):
            self.assertIn(app, text)


    def test_readme_solve_stage_never_reopens_pr(self) -> None:
        # /fix pushes to the existing PR branch (open-pr: "false" in
        # reusable-fix-pr.yml); nothing re-opens the PR.
        with open(README, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("re-opens the original PR", text)
        self.assertIn("opens a PR", text)

    def test_architecture_clusterrole_bullet_matches_chart_rbac(self) -> None:
        with open(
            os.path.join(REPO_ROOT, "charts", "agentrunner-controller", "templates", "rbac.yaml"),
            encoding="utf-8",
        ) as fh:
            rbac = fh.read()

        def verbs_for(resource: str) -> list[str]:
            # verbs may be preceded by explanatory comment lines (issue #419
            # annotated the least-privilege verbs in place).
            m = re.search(
                r'resources: \["' + re.escape(resource) + r'"\]\s*((?:#[^\n]*\n\s*)*)verbs: \[([^\]]*)\]',
                rbac,
            )
            return [v.strip().strip('"') for v in m.group(2).split(",")] if m else []

        # issue #419: pods gained list (termination-message reads) but no
        # watch; secrets stay without get/list/watch (the controller ClusterRole
        # must never read Secret contents).
        self.assertEqual(verbs_for("pods"), ["create", "delete", "get", "list"])
        self.assertEqual(verbs_for("pods/status"), ["get"])
        self.assertEqual(verbs_for("secrets"), ["create", "delete", "patch", "update"])
        self.assertEqual(verbs_for("serviceaccounts"), ["create", "delete", "get", "patch", "update"])

        with open(ARCHITECTURE, encoding="utf-8") as fh:
            text = fh.read()
        # pods must stay out of the RW group and keep their exact verb list
        self.assertNotIn("roles/rolebindings, pods, secrets", text)
        self.assertIn("create/delete/get/list on pods (plus pods/status get", text)
        self.assertIn("create/delete/patch/update on secrets", text)
        self.assertIn("create/delete/get/patch/update on serviceaccounts", text)

    def test_architecture_diagram_proxy_annotations(self) -> None:
        with open(ARCHITECTURE, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        # EGR-00 replaced Squid with Envoy: the diagram row is now the envoy sidecar.
        envoy_lines = [l for l in lines if l.lstrip().startswith("|  envoy (sidecar)")]
        self.assertTrue(envoy_lines, "diagram missing envoy (sidecar) row")
        for l in envoy_lines:
            # the stock runner is never proxy-configured; HTTP_PROXY lives on the agent sidecar
            self.assertNotIn("HTTP_PROXY", l)
        self.assertTrue(any("HTTP_PROXY" in l and "agent" in l for l in lines))
        # the allowlist covers gateway/session-sink endpoint hosts, not just toolchain/deployment/MCP lists
        joined = "\n".join(lines)
        self.assertIn("gateway/session-sink endpoint hosts", joined)

    def test_onboarding_egress_note_no_instead(self) -> None:
        # addEndpoint adds the host to the Envoy allowlist whether or not the
        # endpoint is in-cluster; NO_PROXY is only the *additional* in-cluster handling.
        with open(ONBOARDING, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(
            "added to the Envoy allowlist automatically whether the endpoint is external or in-cluster",
            text,
        )
        self.assertNotIn("go into `NO_PROXY` instead", text)

    def test_remote_build_cache_docs_cover_all_three_protocols(self) -> None:
        # issue #444: remote build caching is no longer Go-only; the docs and
        # tutorials must document the shipped bazel-remote/webdav/http protocols.
        with open(os.path.join(REPO_ROOT, "docs", "notes", "build-caching.md"), encoding="utf-8") as fh:
            build_caching = fh.read()
        self.assertIn("Implemented for Go, Rust, and Java", build_caching)
        self.assertIn("protocol: webdav", build_caching)
        self.assertIn("protocol: http", build_caching)
        self.assertIn("SCCACHE_WEBDAV_RW_MODE=READ_ONLY", build_caching)
        self.assertIn("AGENTRUNNER_GRADLE_CACHE_READONLY", build_caching)
        # GCS/S3 stay listed as future work; the Rust/Gradle injection is settled
        self.assertIn("spec.remote.gcs", build_caching)
        self.assertIn("remote cache injection (delivered)", build_caching)
        self.assertNotIn("planned)", build_caching)

        with open(os.path.join(REPO_ROOT, "docs", "ARCHITECTURE.md"), encoding="utf-8") as fh:
            architecture = fh.read()
        self.assertIn("spec.remote.http.protocol", architecture)
        self.assertIn("`webdav` injects Rust", architecture)
        self.assertIn("`http` injects Java/Gradle", architecture)

        with open(os.path.join(REPO_ROOT, "docs", "SECURITY.md"), encoding="utf-8") as fh:
            security = fh.read()
        for item in (
            "SCCACHE_WEBDAV_ENDPOINT",
            "AGENTRUNNER_GRADLE_CACHE_URL",
            "SCCACHE_WEBDAV_RW_MODE=READ_ONLY",
            "AGENTRUNNER_GRADLE_CACHE_READONLY=true",
            "all three remote build-cache protocols",
        ):
            self.assertIn(item, security, f"SECURITY.md missing {item}")

        tutorial = os.path.join(REPO_ROOT, "site", "tutorials", "04-fast-builds-and-telemetry.md")
        with open(tutorial, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("protocol: webdav", text)
        self.assertIn("protocol: http", text)
        # the tutorial must no longer frame Rust/Gradle remote caching as future work
        self.assertNotIn("designed to share the same", text)


if __name__ == "__main__":
    unittest.main()
