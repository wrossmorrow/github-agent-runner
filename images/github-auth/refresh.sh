#!/usr/bin/env bash
set -euo pipefail

REPO_ARG="${GITHUB_REPO_NAME:-}"
BROKER_PID=""
SLEEP_PID=""

cleanup() {
    if [ -n "$SLEEP_PID" ]; then
        kill "$SLEEP_PID" 2>/dev/null || true
    fi
    if [ -n "$BROKER_PID" ]; then
        kill "$BROKER_PID" 2>/dev/null || true
    fi
    exit 0
}
trap cleanup TERM INT

while true; do
    /usr/local/bin/github-token.sh "${REPO_ARG}" > /tokens/token.tmp
    chmod 640 /tokens/token.tmp
    mv /tokens/token.tmp /tokens/token

    # Start the loopback GitHub broker (EGR-15b) only when GH_BROKER_MODE is
    # configured (broker-off and org-level deployments without GITHUB_REPO_NAME
    # stay completely unaffected).
    if [ -n "${GH_BROKER_MODE:-}" ] && [ -z "$BROKER_PID" ]; then
        /usr/local/bin/gh-broker &
        BROKER_PID=$!
    fi

    sleep 2700 &
    SLEEP_PID=$!
    if [ -n "$BROKER_PID" ]; then
        # Exit non-zero immediately if gh-broker dies so Kubernetes restarts
        # the sidecar rather than sleeping for 45 minutes with a dead broker.
        wait -n "$SLEEP_PID" "$BROKER_PID" || true
        if ! kill -0 "$BROKER_PID" 2>/dev/null; then
            echo "github-auth: gh-broker exited unexpectedly" >&2
            kill "$SLEEP_PID" 2>/dev/null || true
            exit 1
        fi
    else
        wait "$SLEEP_PID"
    fi
    SLEEP_PID=""
done
