#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/release.sh <vX.Y.Z[-prerelease]> [--push] [--no-major-tag] [--remote <name>] [--base <ref>]

Creates a detached release commit off <base> (default: origin/main) that pins
wrossmorrow/github-agent-runner/{action,actions/workflow-helper,actions/testproof}@main refs in
.github/workflows/reusable-*.yml to <vX.Y.Z[-prerelease]>, tags the detached commit as
<vX.Y.Z[-prerelease]> and pkg/egresswire/<vX.Y.Z[-prerelease]> (for Go nested-module
consumers; optionally moves the floating major tag vX for stable releases), and
leaves main untouched.

Dry-run by default: previews the exact diff and git commands without creating
tags or pushing. Pass --push to commit locally in a temp worktree, tag, and push.

Options:
  --push            Create the tag(s) and push to <remote> (default: dry-run)
  --no-major-tag    Do not update the floating major tag (e.g. v0; automatically skipped for prereleases)
  --remote <name>   Git remote to inspect/push (default: origin)
  --base <ref>      Base ref to branch the detached release commit from (default: <remote>/main)
  -h, --help        Show this help message
EOF
}

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

VERSION=""
PUSH=false
UPDATE_MAJOR=true
REMOTE="origin"
BASE=""

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --push)
      PUSH=true
      shift
      ;;
    --no-major-tag)
      UPDATE_MAJOR=false
      shift
      ;;
    --remote)
      if [ $# -lt 2 ]; then
        echo "error: --remote requires a value" >&2
        exit 2
      fi
      REMOTE="$2"
      shift 2
      ;;
    --base)
      if [ $# -lt 2 ]; then
        echo "error: --base requires a value" >&2
        exit 2
      fi
      BASE="$2"
      shift 2
      ;;
    -*)
      echo "error: unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$VERSION" ]; then
        echo "error: unexpected argument: $1" >&2
        usage >&2
        exit 2
      fi
      VERSION="$1"
      shift
      ;;
  esac
done

if [[ ! "$VERSION" =~ ^v([0-9]+)\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
  echo "error: version must match vX.Y.Z or vX.Y.Z-<prerelease> (got: ${VERSION:-<empty>})" >&2
  exit 2
fi
MAJOR="v${BASH_REMATCH[1]}"
EGRESSWIRE_TAG="pkg/egresswire/${VERSION}"
EGRESS_PROCTOR_TAG="addons/egress-proctor/${VERSION}"
IS_PRERELEASE=false
if [ -n "${BASH_REMATCH[2]:-}" ]; then
  IS_PRERELEASE=true
  if [ "$UPDATE_MAJOR" = "true" ]; then
    echo "==> Prerelease tag ${VERSION}; skipping floating major tag ${MAJOR}."
    UPDATE_MAJOR=false
  fi
fi

if [ -z "$BASE" ]; then
  BASE="${REMOTE}/main"
fi

# Preflight: ensure clean working tree before fetching/creating worktree.
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "error: working tree has uncommitted changes; commit or stash them first" >&2
  exit 1
fi

echo "==> Fetching tags and main from ${REMOTE}..."
git fetch --tags --force "$REMOTE" main

BASE_SHA=$(git rev-parse --verify "$BASE")
HEAD_SHA=$(git rev-parse HEAD)
if [ "$HEAD_SHA" != "$BASE_SHA" ]; then
  echo "error: HEAD (${HEAD_SHA:0:12}) does not match ${BASE} (${BASE_SHA:0:12})" >&2
  echo "hint: run 'git checkout main && git pull --ff-only' (or pass --base <ref>) and retry" >&2
  exit 1
fi

if git rev-parse -q --verify "refs/tags/${VERSION}" >/dev/null; then
  echo "error: tag ${VERSION} already exists locally" >&2
  exit 1
fi
if [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/${VERSION}")" ]; then
  echo "error: tag ${VERSION} already exists on ${REMOTE}" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/${EGRESSWIRE_TAG}" >/dev/null; then
  echo "error: tag ${EGRESSWIRE_TAG} already exists locally" >&2
  exit 1
fi
if [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/${EGRESSWIRE_TAG}")" ]; then
  echo "error: tag ${EGRESSWIRE_TAG} already exists on ${REMOTE}" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/${EGRESS_PROCTOR_TAG}" >/dev/null; then
  echo "error: tag ${EGRESS_PROCTOR_TAG} already exists locally" >&2
  exit 1
fi
if [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/${EGRESS_PROCTOR_TAG}")" ]; then
  echo "error: tag ${EGRESS_PROCTOR_TAG} already exists on ${REMOTE}" >&2
  exit 1
fi

WORKTREE_DIR=$(mktemp -d)
cleanup() {
  if git worktree list --porcelain | grep -Fq "worktree ${WORKTREE_DIR}"; then
    git worktree remove --force "$WORKTREE_DIR" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORKTREE_DIR"
}
trap cleanup EXIT

echo "==> Creating detached worktree at ${BASE} (${BASE_SHA:0:12})..."
git worktree add --detach "$WORKTREE_DIR" "$BASE_SHA" >/dev/null

echo "==> Pinning reusable-workflow refs to ${VERSION}..."
python3 - "$WORKTREE_DIR" "$VERSION" <<'PY'
import glob
import os
import re
import sys

worktree_dir, version = sys.argv[1], sys.argv[2]
pattern = re.compile(
    r"""(wrossmorrow/github-agent-runner/(?:action|actions/workflow-helper|actions/testproof))@main(?=$|[\s"'#])"""
)

files = sorted(glob.glob(os.path.join(worktree_dir, ".github/workflows/reusable-*.yml")))
if not files:
    sys.stderr.write("error: no .github/workflows/reusable-*.yml files found\n")
    sys.exit(1)

total_replacements = 0
for path in files:
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    updated, count = pattern.subn(rf"\1@{version}", content)
    if "@main" in updated:
        sys.stderr.write(f"error: @main ref still present in {os.path.relpath(path, worktree_dir)}\n")
        sys.exit(1)
    if count > 0:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(updated)
        total_replacements += count

if total_replacements < 1:
    sys.stderr.write("error: expected at least 1 @main ref in reusable-*.yml, found 0\n")
    sys.exit(1)

print(f"Pinned {total_replacements} reference(s) across {len(files)} reusable workflow(s).")
PY

# Verify only reusable workflow files were modified.
while IFS= read -r changed_file; do
  [ -z "$changed_file" ] && continue
  if [[ "$changed_file" != .github/workflows/reusable-*.yml ]]; then
    echo "error: unexpected modified file in release worktree: ${changed_file}" >&2
    exit 1
  fi
done < <(git -C "$WORKTREE_DIR" diff --name-only)

if command -v actionlint >/dev/null 2>&1; then
  echo "==> Running actionlint on detached release worktree..."
  (cd "$WORKTREE_DIR" && actionlint)
else
  echo "==> Skipping actionlint (not installed locally)"
fi

echo
echo "==> Release diff (detached off ${BASE}):"
git -C "$WORKTREE_DIR" diff
echo

if [ "$PUSH" != "true" ]; then
  echo "=== DRY RUN (no tags created, nothing pushed) ==="
  echo "Base commit:       ${BASE} (${BASE_SHA})"
  echo "Release commit:    release: pin reusable workflow refs to ${VERSION} (detached)"
  echo "Immutable tag:     ${VERSION}"
  echo "Egresswire tag:    ${EGRESSWIRE_TAG}"
  echo "Egress-proctor tag:${EGRESS_PROCTOR_TAG}"
  if [ "$UPDATE_MAJOR" = "true" ]; then
    echo "Floating major:    ${MAJOR} -> ${VERSION}"
  elif [ "$IS_PRERELEASE" = "true" ]; then
    echo "Floating major:    (skipped for prerelease)"
  else
    echo "Floating major:    (skipped via --no-major-tag)"
  fi
  echo
  echo "Commands that --push will run:"
  echo "  git tag -a \"${VERSION}\" <detached-release-sha> -m \"Release ${VERSION}\""
  echo "  git push \"${REMOTE}\" \"refs/tags/${VERSION}\""
  echo "  git tag -a \"${EGRESSWIRE_TAG}\" <detached-release-sha> -m \"Release ${EGRESSWIRE_TAG}\""
  echo "  git push \"${REMOTE}\" \"refs/tags/${EGRESSWIRE_TAG}\""
  echo "  git tag -a \"${EGRESS_PROCTOR_TAG}\" <detached-release-sha> -m \"Release ${EGRESS_PROCTOR_TAG}\""
  echo "  git push \"${REMOTE}\" \"refs/tags/${EGRESS_PROCTOR_TAG}\""
  if [ "$UPDATE_MAJOR" = "true" ]; then
    echo "  git tag -f -a \"${MAJOR}\" <detached-release-sha> -m \"Floating major tag ${MAJOR} -> ${VERSION}\""
    echo "  git push -f \"${REMOTE}\" \"refs/tags/${MAJOR}\""
  fi
  echo
  echo "To execute this release, run:"
  echo "  just release ${VERSION} --push"
  exit 0
fi

echo "==> Committing detached release state..."
git -C "$WORKTREE_DIR" commit -am "release: pin reusable workflow refs to ${VERSION}" >/dev/null
RELEASE_SHA=$(git -C "$WORKTREE_DIR" rev-parse HEAD)

echo "==> Creating and pushing ${VERSION} (${RELEASE_SHA:0:12})..."
git tag -a "$VERSION" "$RELEASE_SHA" -m "Release ${VERSION}"
if ! git push "$REMOTE" "refs/tags/${VERSION}"; then
  git tag -d "$VERSION" >/dev/null 2>&1 || true
  echo "error: failed to push ${VERSION}; removed local tag ${VERSION} so you can retry cleanly" >&2
  exit 1
fi

echo "==> Creating and pushing ${EGRESSWIRE_TAG} (${RELEASE_SHA:0:12})..."
git tag -a "$EGRESSWIRE_TAG" "$RELEASE_SHA" -m "Release ${EGRESSWIRE_TAG}"
if ! git push "$REMOTE" "refs/tags/${EGRESSWIRE_TAG}"; then
  git tag -d "$EGRESSWIRE_TAG" >/dev/null 2>&1 || true
  echo "error: ${VERSION} is already pushed to ${REMOTE}, but pushing ${EGRESSWIRE_TAG} failed (removed local tag ${EGRESSWIRE_TAG})." >&2
  echo "hint: do NOT re-run 'just release ${VERSION} --push'; retry pushing ${EGRESSWIRE_TAG} manually with:" >&2
  echo "  git tag -a \"${EGRESSWIRE_TAG}\" \"${RELEASE_SHA}\" -m \"Release ${EGRESSWIRE_TAG}\"" >&2
  echo "  git push \"${REMOTE}\" \"refs/tags/${EGRESSWIRE_TAG}\"" >&2
  exit 1
fi

echo "==> Creating and pushing ${EGRESS_PROCTOR_TAG} (${RELEASE_SHA:0:12})..."
git tag -a "$EGRESS_PROCTOR_TAG" "$RELEASE_SHA" -m "Release ${EGRESS_PROCTOR_TAG}"
if ! git push "$REMOTE" "refs/tags/${EGRESS_PROCTOR_TAG}"; then
  git tag -d "$EGRESS_PROCTOR_TAG" >/dev/null 2>&1 || true
  echo "error: ${VERSION} is already pushed to ${REMOTE}, but pushing ${EGRESS_PROCTOR_TAG} failed (removed local tag ${EGRESS_PROCTOR_TAG})." >&2
  echo "hint: do NOT re-run 'just release ${VERSION} --push'; retry pushing ${EGRESS_PROCTOR_TAG} manually with:" >&2
  echo "  git tag -a \"${EGRESS_PROCTOR_TAG}\" \"${RELEASE_SHA}\" -m \"Release ${EGRESS_PROCTOR_TAG}\"" >&2
  echo "  git push \"${REMOTE}\" \"refs/tags/${EGRESS_PROCTOR_TAG}\"" >&2
  exit 1
fi

if [ "$UPDATE_MAJOR" = "true" ]; then
  echo "==> Updating floating major tag ${MAJOR} -> ${VERSION}..."
  git tag -f -a "$MAJOR" "$RELEASE_SHA" -m "Floating major tag ${MAJOR} -> ${VERSION}"
  if ! git push -f "$REMOTE" "refs/tags/${MAJOR}"; then
    git tag -d "$MAJOR" >/dev/null 2>&1 || true
    echo "error: ${VERSION} is already pushed to ${REMOTE}, but updating floating major tag ${MAJOR} failed (removed stale local tag ${MAJOR})." >&2
    echo "hint: do NOT re-run 'just release ${VERSION} --push'; retry updating ${MAJOR} manually with:" >&2
    echo "  git tag -f -a \"${MAJOR}\" \"${RELEASE_SHA}\" -m \"Floating major tag ${MAJOR} -> ${VERSION}\"" >&2
    echo "  git push -f \"${REMOTE}\" \"refs/tags/${MAJOR}\"" >&2
    exit 1
  fi
fi

echo
echo "=== Release ${VERSION} pushed (${RELEASE_SHA:0:12}) ==="
echo "- main was NOT modified (still points to ${BASE_SHA:0:12})."
echo "- Triggered by ${VERSION}: images-core.yml, images-addons.yml, images-toolchains.yml, chart.yml, release-binaries.yml, release-notes.yml."
echo "- ${EGRESSWIRE_TAG} pushed to ${RELEASE_SHA:0:12} (Go nested-module tag; does not trigger v*.*.* workflows)."
echo "- ${EGRESS_PROCTOR_TAG} pushed to ${RELEASE_SHA:0:12} (Go nested-module tag; does not trigger v*.*.* workflows)."
if [ "$UPDATE_MAJOR" = "true" ]; then
  echo "- ${MAJOR} moved to ${RELEASE_SHA:0:12} (does not trigger v*.*.* workflows)."
fi
