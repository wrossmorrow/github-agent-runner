#!/usr/bin/env bash
set -euo pipefail

GH_REAL=/usr/local/lib/gh/gh

# EGR-15b (issue #352): dual-mode gh shim.
#
# Broker-off (default, AGENTRUNNER_GH_BROKER_URL unset): transparently exec
# the real gh CLI, refreshed from the github-auth sidecar's token file. This
# path is byte-for-byte what the pre-broker shim did.
#
# Broker-on (AGENTRUNNER_GH_BROKER_URL set): thin client for the in-pod
# github-auth broker (cmd/gh-broker, running in the github-auth sidecar).
# The broker pins a single-repo allowlist, enforces endpoint/method
# allowlists and GH_BROKER_MODE gating, and re-sanitizes outbound bodies
# server-side. This shim only translates a bounded `gh` surface into broker
# API calls over plain-HTTP loopback (the pod netns is the trust boundary;
# see docs/SECURITY.md) and rejects everything else without touching the
# network. No client-side token exists in this mode: broker-on renders drop
# the gh-token mount from the agent container.
BROKER_URL="${AGENTRUNNER_GH_BROKER_URL:-}"

if [ -z "$BROKER_URL" ]; then
    # Use the github-auth sidecar's current token when present; otherwise keep GH_TOKEN.
    if [ -r /tokens/token ]; then
        GH_TOKEN="$(cat /tokens/token)"
        export GH_TOKEN
    fi
    exec "$GH_REAL" "$@"
fi

# --------------------------------------------------------------------------
# Broker mode
# --------------------------------------------------------------------------

BROKER_BASE="${BROKER_URL%/}"

die() {
    echo "gh-shim: broker mode: $*" >&2
    exit 1
}

reject() {
    echo "gh-shim: broker mode: unsupported gh invocation: gh $*" >&2
    echo "gh-shim: broker mode allows: gh api <path> [--method M] [-f k=v] [-F k=v] [--input -] [--jq EXPR], gh api graphql, gh pr view|list|create|comment, gh issue view|comment. Everything else is denied by design (EGR-15b, issue #352)." >&2
    exit 1
}

# broker_request METHOD PATH [JSON_BODY] — prints the response body on
# success; prints the broker's denial/error body to stderr and fails on
# non-2xx.
broker_request() {
    local method="$1" path="${2#/}" body="${3:-}"
    local tmp code
    tmp="$(mktemp)"
    local curl_args=(
        --silent --show-error
        --output "$tmp"
        --write-out '%{http_code}'
        --request "$method"
        --header 'Accept: application/json'
        --header 'User-Agent: agentrunner-gh-shim/1.0'
        --max-time 120
    )
    if [ -n "$body" ]; then
        curl_args+=( --header 'Content-Type: application/json' --data-binary "$body" )
    fi
    code="$(curl "${curl_args[@]}" "$BROKER_BASE/$path")" || {
        rm -f "$tmp"
        die "broker request failed for $method $path (connection error)"
    }
    if [ "$code" -ge 200 ] && [ "$code" -lt 300 ]; then
        cat "$tmp"
        rm -f "$tmp"
        return 0
    fi
    echo "gh-shim: broker denied $method $path (HTTP $code): $(head -c 512 "$tmp")" >&2
    rm -f "$tmp"
    return 1
}

# require_number asserts s is a bare decimal integer (never a path segment).
require_number() {
    [[ "$1" =~ ^[0-9]{1,20}$ ]] || die "expected a numeric id, got '$1'"
}

# urlenc percent-encodes a query-value component. Branch/owner values may
# legally contain '+', '&', '%' etc., which the GitHub query parser would
# otherwise form-decode ('+' -> space) or split on ('&' -> extra params).
urlenc() { jq -rn --arg v "$1" '$v|@uri'; }

# resolve_repo picks the target repo: --repo flag value, else GITHUB_REPOSITORY.
resolve_repo() {
    if [ -n "${REPO_FLAG:-}" ]; then
        printf '%s' "$REPO_FLAG"
    elif [ -n "${GITHUB_REPOSITORY:-}" ]; then
        printf '%s' "$GITHUB_REPOSITORY"
    else
        die "no repository: pass --repo owner/repo (or set GITHUB_REPOSITORY)"
    fi
}

# body_from_args reads --body / --body-file into REQ_BODY.
body_from_args() {
    REQ_BODY=""
    local have_body=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --body)
                [ $# -ge 2 ] || die "--body needs a value"
                REQ_BODY="$2"
                have_body=1
                shift 2
                ;;
            --body-file)
                [ $# -ge 2 ] || die "--body-file needs a path"
                REQ_BODY="$(cat "$2")"
                have_body=1
                shift 2
                ;;
            *)
                reject "$@"
                ;;
        esac
    done
    if [ "$have_body" -eq 0 ]; then
        die "a body is required (--body or --body-file)"
    fi
}

cmd="${1:-}"
if [ $# -gt 0 ]; then
    shift
fi

case "$cmd" in
    api)
        path=""
        method=""
        jq_filter=""
        query=""
        have_vars=0
        input_stdin=0
        jq_args=()
        while [ $# -gt 0 ]; do
            case "$1" in
                --method)
                    method="${2:---method needs a value}"
                    shift 2
                    ;;
                -f|--raw-field)
                    kv="${2:--f needs k=v}"
                    k="${kv%%=*}"
                    v="${kv#*=}"
                    if [ "$k" = "query" ]; then
                        if [ "${v#@}" != "$v" ]; then
                            query="$(cat "${v#@}")"
                        else
                            query="$v"
                        fi
                    else
                        if [ "${v#@}" != "$v" ] && [ -f "${v#@}" ]; then
                            jq_args+=( --rawfile "$k" "${v#@}" )
                        else
                            jq_args+=( --arg "$k" "$v" )
                        fi
                        have_vars=1
                    fi
                    shift 2
                    ;;
                -F|--field)
                    kv="${2:--F needs k=v}"
                    k="${kv%%=*}"
                    v="${kv#*=}"
                    case "$v" in
                        true|false|null)
                            jq_args+=( --argjson "$k" "$v" )
                            ;;
                        -*|*[!0-9.eE+-]*)
                            jq_args+=( --arg "$k" "$v" )
                            ;;
                        *)
                            jq_args+=( --argjson "$k" "$v" )
                            ;;
                    esac
                    have_vars=1
                    shift 2
                    ;;
                --input)
                    [ "${2:-}" = "-" ] || reject "$@"
                    input_stdin=1
                    shift 2
                    ;;
                --jq)
                    jq_filter="${2:---jq needs an expression}"
                    shift 2
                    ;;
                --hostname|--header|-H|--include|-i|--silent|-s|--verbose|-v|--paginate|-q|--template|-t)
                    reject "$@"
                    ;;
                -*)
                    reject "$@"
                    ;;
                *)
                    if [ -z "$path" ]; then
                        path="$1"
                    else
                        reject "$@"
                    fi
                    shift
                    ;;
            esac
        done

        # gh api also accepts full URLs; the broker only speaks repo paths.
        path="${path#https://api.github.com/}"
        path="${path#/}"
        [ -n "$path" ] || reject gh api "(missing path)"

        if [ "$path" = "graphql" ]; then
            [ -n "$query" ] || die "gh api graphql requires -f query=<query>"
            vars_json='{}'
            if [ "$have_vars" -eq 1 ]; then
                vars_json="$(jq -cn "${jq_args[@]}" '$ARGS.named')"
            fi
            body="$(jq -cn --arg query "$query" --argjson variables "$vars_json" \
                '{query: $query, variables: $variables}')"
            if resp="$(broker_request POST graphql "$body")"; then
                if [ -n "$jq_filter" ]; then
                    printf '%s' "$resp" | jq -r "$jq_filter"
                else
                    printf '%s\n' "$resp"
                fi
            else
                exit 1
            fi
            exit 0
        fi

        req_body=""
        if [ "$input_stdin" -eq 1 ]; then
            req_body="$(cat)"
        elif [ "${#jq_args[@]}" -gt 0 ]; then
            req_body="$(jq -cn "${jq_args[@]}" '$ARGS.named')"
        fi
        if [ -z "$method" ]; then
            # Match gh's inference: GET without a body, POST with one.
            if [ -n "$req_body" ]; then
                method=POST
            else
                method=GET
            fi
        fi
        if resp="$(broker_request "$method" "$path" "$req_body")"; then
            if [ -n "$jq_filter" ]; then
                printf '%s' "$resp" | jq -r "$jq_filter"
            else
                printf '%s\n' "$resp"
            fi
        else
            exit 1
        fi
        ;;

    pr|issue)
        sub="${1:-}"
        if [ $# -gt 0 ]; then
            shift
        fi
        case "$sub" in
            view|list|create|comment) ;;
            *) reject "$cmd" "$sub" ;;
        esac

        REPO_FLAG=""
        POSITIONAL=()
        BODY_ARGS=()
        JQ_FILTER=""
        JSON_FIELDS=""
        STATE=""
        HEAD_REF=""
        LIMIT=""
        BASE_REF=""
        TITLE=""
        DRAFT=0
        have_title=0
        while [ $# -gt 0 ]; do
            case "$1" in
                --repo)
                    REPO_FLAG="${2:---repo needs a value}"
                    shift 2
                    ;;
                --json)
                    # Accepted for surface compatibility; broker mode always
                    # returns the full object (agents can filter with --jq).
                    # shellcheck disable=SC2034
                    JSON_FIELDS="${2:---json needs a value}"
                    shift 2
                    ;;
                --jq)
                    JQ_FILTER="${2:---jq needs an expression}"
                    shift 2
                    ;;
                --state)
                    STATE="${2:---state needs a value}"
                    shift 2
                    ;;
                --head)
                    HEAD_REF="${2:---head needs a value}"
                    shift 2
                    ;;
                --limit)
                    LIMIT="${2:---limit needs a value}"
                    shift 2
                    ;;
                --base)
                    BASE_REF="${2:---base needs a value}"
                    shift 2
                    ;;
                --title)
                    TITLE="${2:---title needs a value}"
                    have_title=1
                    shift 2
                    ;;
                --draft)
                    DRAFT=1
                    shift
                    ;;
                --body|--body-file)
                    [ $# -ge 2 ] || die "$1 needs a value"
                    BODY_ARGS+=( "$1" "$2" )
                    shift 2
                    ;;
                -*)
                    reject "$cmd" "$sub" "$@"
                    ;;
                *)
                    POSITIONAL+=( "$1" )
                    shift
                    ;;
            esac
        done

        REPO="$(resolve_repo)"
        OWNER="${REPO%%/*}"

        case "$cmd:$sub" in
            pr:view|issue:view)
                if [ "${#POSITIONAL[@]}" -gt 0 ]; then
                    require_number "${POSITIONAL[0]}"
                    NUM="${POSITIONAL[0]}"
                else
                    if [ "$cmd" != "pr" ]; then
                        reject "$cmd" "$sub" "(missing number)"
                    fi
                    # No number: resolve the PR for the current branch.
                    BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
                    if [ -z "$BRANCH" ] || [ "$BRANCH" = "HEAD" ]; then
                        reject "$cmd" "$sub" "(no PR number and not on a branch)"
                    fi
                    if resp="$(broker_request GET "repos/$REPO/pulls?state=open&head=$(urlenc "$OWNER"):$(urlenc "$BRANCH")&per_page=1")"; then
                        NUM="$(printf '%s' "$resp" | jq -r '.[0].number // empty')"
                    else
                        exit 1
                    fi
                    if [ -z "$NUM" ]; then
                        die "no open PR found for branch $BRANCH"
                    fi
                fi
                if [ "$cmd" = "pr" ]; then
                    if resp="$(broker_request GET "repos/$REPO/pulls/$NUM")"; then
                        if [ -n "$JQ_FILTER" ]; then
                            printf '%s' "$resp" | jq -r "$JQ_FILTER"
                        else
                            printf '%s\n' "$resp"
                        fi
                    else
                        exit 1
                    fi
                else
                    if resp="$(broker_request GET "repos/$REPO/issues/$NUM")"; then
                        if [ -n "$JQ_FILTER" ]; then
                            printf '%s' "$resp" | jq -r "$JQ_FILTER"
                        else
                            printf '%s\n' "$resp"
                        fi
                    else
                        exit 1
                    fi
                fi
                ;;
            pr:list)
                QUERY="state=${STATE:-open}&per_page=${LIMIT:-100}"
                if [ -n "$HEAD_REF" ]; then
                    HEAD_OWNER="$OWNER"
                    HEAD_BRANCH="$HEAD_REF"
                    case "$HEAD_REF" in
                        *:*)
                            HEAD_OWNER="${HEAD_REF%%:*}"
                            HEAD_BRANCH="${HEAD_REF#*:}"
                            ;;
                    esac
                    QUERY="$QUERY&head=$(urlenc "$HEAD_OWNER"):$(urlenc "$HEAD_BRANCH")"
                fi
                if resp="$(broker_request GET "repos/$REPO/pulls?$QUERY")"; then
                    printf '%s\n' "$resp"
                else
                    exit 1
                fi
                ;;
            pr:create)
                [ "$have_title" -eq 1 ] || die "gh pr create requires --title"
                if [ -n "$BASE_REF" ]; then
                    BASE="$BASE_REF"
                else
                    BASE="main"
                fi
                body_from_args "${BODY_ARGS[@]}"
                # Default --head to the current branch (like real gh pr create):
                # an empty head makes GitHub reject the PR with a 422.
                PR_HEAD="${HEAD_REF:-${GITHUB_REF_NAME:-}}"
                if [ -z "$PR_HEAD" ]; then
                    PR_HEAD="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
                fi
                if [ -z "$PR_HEAD" ] || [ "$PR_HEAD" = "HEAD" ]; then
                    die "gh pr create: cannot determine --head (not on a named branch); pass --head owner:branch"
                fi
                if [ "$DRAFT" -eq 1 ]; then
                    payload="$(jq -cn --arg title "$TITLE" --arg head "$PR_HEAD" \
                        --arg base "$BASE" --arg body "$REQ_BODY" \
                        '{title: $title, head: $head, base: $base, body: $body, draft: true}')"
                else
                    payload="$(jq -cn --arg title "$TITLE" --arg head "$PR_HEAD" \
                        --arg base "$BASE" --arg body "$REQ_BODY" \
                        '{title: $title, head: $head, base: $base, body: $body}')"
                fi
                if resp="$(broker_request POST "repos/$REPO/pulls" "$payload")"; then
                    printf '%s\n' "$(printf '%s' "$resp" | jq -r '.html_url // empty')"
                else
                    exit 1
                fi
                ;;
            pr:comment|issue:comment)
                [ "${#POSITIONAL[@]}" -gt 0 ] || die "gh $cmd $sub requires a comment number"
                require_number "${POSITIONAL[0]}"
                body_from_args "${BODY_ARGS[@]}"
                payload="$(jq -cn --arg body "$REQ_BODY" '{body: $body}')"
                if resp="$(broker_request POST "repos/$REPO/issues/${POSITIONAL[0]}/comments" "$payload")"; then
                    printf '%s\n' "$(printf '%s' "$resp" | jq -r '.html_url // empty')"
                else
                    exit 1
                fi
                ;;
        esac
        ;;

    *)
        reject "$cmd" "$@"
        ;;
esac