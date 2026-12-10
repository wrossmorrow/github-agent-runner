# Design Notes: Incremental Session Event Deltas (`POST /internal/sessions/{id}/events`)

> Status: **Exploratory notes** (not implemented yet).

## 1. Motivation

Today, `agentrunnerd`'s live streaming loop (`postActive` in `pkg/review/runner.go`) re-reads, re-gzips, and re-POSTs the entire `sessionFile` to `/internal/archive` (`status="active"`) every 5 seconds whenever either the transcript grows or a new telemetry sample arrives. On a 100-turn write-branch run whose JSONL transcript reaches several megabytes, that turns live streaming into $O(N^2)$ network upload and $O(N^2)$ full-file re-parsing/re-broadcasting on `session-hub`.

Switching the 5-second active ticks to send **byte-offset transcript deltas** reduces active updates to $O(\Delta)$ bytes and lets `session-hub` broadcast newly appended JSONL lines directly to live UI watchers.

---

## 2. Optional & Backwards-Compatible Negotiation

Both repositories can adopt this independently with **zero flag-day deploys** or cluster version skew breakage:

1. **In `session-hub` (additive endpoint):**
   Keep `POST /internal/archive` unchanged as the authoritative session-creation (`status="active"`) and session-finalization (`status="closed"`) endpoint, and add `POST /internal/sessions/{id}/events` alongside it.
2. **In `agentrunnerd` (opt-in / auto-negotiated client):**
   - Keep the initial `POST /internal/archive` (`status="active"`) at session start so `session-hub` initializes metadata cleanly and records byte offset `0`.
   - On subsequent 5s active ticks, send delta updates to `POST <hubBase>/internal/sessions/{id}/events` (where `<hubBase>` comes from `hubBaseFromSinkEndpoint(sinkEndpoint)`, matching `liveMetricsUploader`).
   - If the hub responds `404 Not Found` or `405 Method Not Allowed`, latch `eventsUnsupported = true` for the remainder of the run and transparently fall back to `POST /internal/archive` (`status="active"`).
   - Provide an optional client-side kill switch (`AGENTRUNNER_SINK_DELTAS=false`, default `true`) so operators can disable delta calls immediately if needed.
   - Always send the final full `POST /internal/archive` (`status="closed"`) at run completion/error/timeout (carrying final `stats`, `verdict`, `findings`, `resource_summary`, and optional `wip.patch`), which serves as the authoritative immutable archive.

---

## 3. Wire Contract (`POST /internal/sessions/{id}/events`)

### Auth & Addressing

- **URL:** `<hubBase>/internal/sessions/{sessionID}/events` (same path validation regex `[A-Za-z0-9_-]{1,128}` and hub base resolution as `metrics.jsonl.gz` uploads).
- **Headers:**
  - `Authorization: Bearer <SESSION_SINK_TOKEN>` (same bearer token as `/internal/archive`)
  - `Content-Type: application/json` (optionally `Content-Encoding: gzip` when compressed; or plain UTF-8 JSON for small deltas)

### Request Payload

```json
{
  "offset": 4096,
  "turns": 14,
  "resource_summary": {
    "cpu_sec": 31.4,
    "throttled_sec": 0.8,
    "peak_mem_bytes": 524288000,
    "peak_disk_bytes": 1073741824,
    "peak_pids": 18,
    "peak_threads": 24
  },
  "chunk": "{\"type\":\"message\",...}\n{\"type\":\"tool_result\",...}\n"
}
```

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `offset` | `int64` | Uncompressed byte offset in `pi`'s JSONL session file where `chunk` begins (`>= 0`). |
| `turns` | `int` | Current monotonic turn counter for live UI badge updates. |
| `resource_summary` | object (optional) | Latest delta-folded resource roll-up from telemetry samples (may be omitted when telemetry is disabled). |
| `chunk` | `string` (optional) | Newly appended UTF-8 JSONL bytes from `[offset, nextOffset)`. Empty `""` on quiet telemetry-only ticks. |

### Client Line-Boundary & Cursor Rules (`agentrunnerd`)

1. **Line-boundary truncation safety:** When reading new bytes starting at `offset`, read up to at most `len(buf)`, then scan back to the last `\n` (`lastNewline + 1`). Never ship a partial line while `pi` is mid-write; leave trailing partial bytes for the next tick.
2. **Cursor advancement only on `2xx`:** `offset` (or `nextOffset` returned by the hub) only advances when `POST /events` returns HTTP `2xx`. Failures are fail-open (logged once/throttled, never fail the agent run).
3. **Chunk size bounding:** Bound each `POST /events` body (e.g., max `4 MiB` raw chunk per tick) so large burst tool outputs either drain cleanly across sequential chunks or fall back without hitting reverse-proxy limits.
4. **Telemetry-only quiet ticks:** When `size <= lastCompleteOffset` and only `sampleCount > lastSampleCount`, still call `POST /events` with `offset: lastCompleteOffset, chunk: "", turns, resource_summary` + `liveMetricsUploader.Upload(...)` so CPU/memory sparklines update live with zero transcript duplication.

### Hub Response Codes & Resync Semantics

| Status | Response Body | Client (`agentrunnerd`) Behavior |
| :--- | :--- | :--- |
| `200 OK` / `204 No Content` | Optional `{"next_offset": <int64>}` | Advance cursor to `next_offset` (or `offset + len(chunk)`). |
| `404` / `405` | — | Latch `eventsUnsupported = true` for this run and fall back to `POST /internal/archive` (`status="active"`). *(Note: if the hub has not created the session record yet, the initial `POST /internal/archive` must succeed first — or retry `/archive` once if `404` occurs transiently on an active session.)* |
| `409 Conflict` | `{"expected_offset": <int64>}` | Hub's stored transcript size differs from `req.offset` (e.g. hub pod restarted with empty volatile state, or hub already holds more bytes). Rewind `offset` to `expected_offset` when valid `0 <= expected_offset <= fileSize`; otherwise do a one-shot full `POST /internal/archive` (`status="active"`) resync and reset `offset` to the uploaded byte length. |
| `400` / `413` / `5xx` | Error message | Fail-open: log warning, keep `offset` unchanged (on `413`, halve max chunk size or fall back to `/archive`). |

---

## 4. Hub-Side Semantics (`session-hub`)

When designing `POST /internal/sessions/{id}/events` in `interactive-coding-kubernetes` (`pkg/hub`), key invariants to preserve:

1. **Auth & validation:** Reuse exact bearer-token check (`SESSION_SINK_TOKEN`), `sessionID` validation, and bounded body reader (`http.MaxBytesReader`, e.g. `8 MiB`).
2. **Per-session serialization:** Acquire a per-session lock/mutex before reading `currentSize` and appending `chunk` so two overlapping requests never interleave lines or race the cursor.
3. **Idempotency & offset verification:**
   - If `chunk == ""`: update live `turns` and `resource_summary` in memory/store regardless of `offset` (as long as the session is active) and emit a metadata/metrics update event to UI subscribers; return `200 {"next_offset": currentSize}`.
   - If `req.offset == currentSize`: validate `chunk` (valid UTF-8 / ends with `\n` or valid JSONL), append to the session's live buffer/store, update `turns` + `resource_summary`, broadcast the new lines to active UI SSE/WebSocket watchers, and return `200 {"next_offset": currentSize + len(chunk)}`.
   - If `req.offset + len(chunk) == currentSize` (network retry of an already-applied chunk): treat as idempotent no-op and return `200 {"next_offset": currentSize}`.
   - Otherwise: return `409 Conflict` with `{"expected_offset": currentSize}`.
4. **Ignore post-close races cleanly:** If final `POST /internal/archive` (`status="closed"`) has already marked the session closed before a late active `/events` arrives, return `409` or `200` no-op without mutating or reopening the closed archive.
5. **Reconciliation on `status="closed"`:** Final `POST /internal/archive` overwrites the transcript with the authoritative complete gzip archive (`transcript.jsonl.gz`) and final metadata (`stats`, `verdict`, `resource_summary`).

---

## 5. Rollout Order

1. **PR 1 (`interactive-coding-kubernetes` / `session-hub`):** Add `POST /internal/sessions/{id}/events` (backwards-compatible alongside `/internal/archive`), unit tests (append, empty-chunk metadata tick, duplicate idempotency, `409 expected_offset`, concurrency lock, live SSE subscriber broadcast, closed-session guard).
2. **PR 2 (`github-agent-runner`):** Update `agentrunnerd`'s 5s active loop (`pkg/review`) to send byte-offset deltas to `/internal/sessions/{id}/events` with `\n`-aligned reads, `404/405` fallback to `/internal/archive`, `409` resync, and `AGENTRUNNER_SINK_DELTAS` kill switch.
