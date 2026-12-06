package sessionhub

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// handleEvents implements POST /internal/sessions/{sessionID}/events, the
// optional incremental transcript delta endpoint (issue #154):
//
//   - auth: same bearer token as /internal/archive (401 otherwise).
//   - 404 when the session was never initialized by an active archive (or
//     its closed record has aged out of the store's retention window), so
//     clients fall back to POST /internal/archive.
//   - quiet tick (chunk == ""): update turns/resource_summary, notify live
//     watchers of the metadata change, return 200 {"next_offset": size}.
//   - matching offset (req.offset == size): validate the chunk is well-formed
//     JSONL/UTF-8, append it, update metadata, broadcast only the new lines
//     to live watchers, return 200 {"next_offset": size+len(chunk)}.
//   - idempotent retry (req.offset+len(chunk) == size): 200 {"next_offset":
//     size} without duplicating lines.
//   - any other offset: 409 {"expected_offset": size}.
//   - cap exceeded: an append that would push the stored transcript past the
//     cumulative per-session cap (Server.MaxSessionTranscriptBytes, default
//     MaxArchiveTranscriptBytes) is rejected with 413 so the client falls
//     back to POST /internal/archive full-resync semantics.
//   - closed sessions: clean no-op success; never reopen or modify a closed
//     archive.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !authorizeInternal(w, r, s.Token) {
		return
	}
	sessionID := r.PathValue("sessionID")
	if !validSessionID(sessionID) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid session id %q: must match [A-Za-z0-9_-]{1,128}", sessionID))
		return
	}

	var req EventsRequest
	if err := s.decodeEventsBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Offset < 0 {
		writeError(w, http.StatusBadRequest, "offset must be non-negative")
		return
	}
	if req.Chunk != "" {
		if !utf8.ValidString(req.Chunk) {
			writeError(w, http.StatusBadRequest, "chunk is not valid UTF-8")
			return
		}
		if err := validateJSONL(req.Chunk); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("chunk is not valid JSONL: %v", err))
			return
		}
	}

	sess, ok := s.Store.lookup(sessionID)
	if !ok {
		writeError(w, http.StatusNotFound, "session not initialized: post an initial status=\"active\" archive to POST /internal/archive first")
		return
	}
	sess.mu.Lock()
	initialized := sess.initialized
	sess.mu.Unlock()
	if !initialized {
		writeError(w, http.StatusNotFound, "session not initialized: post an initial status=\"active\" archive to POST /internal/archive first")
		return
	}

	// Per-session serialization: all state reads/mutations below happen under
	// the session lock so overlapping delta ticks never interleave bytes.
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.closed {
		// Closed sessions are immutable: clean no-op success.
		writeJSON(w, http.StatusOK, EventsResponse{NextOffset: int64(len(sess.transcript))})
		return
	}

	size := int64(len(sess.transcript))
	chunkLen := int64(len(req.Chunk))

	if req.Chunk == "" && req.Offset == size {
		// Quiet telemetry tick: metadata-only update + watcher notify.
		sess.applyMetaUpdate(&req)
		sess.broadcast(Event{Kind: EventMetadata, Metadata: sess.meta})
		writeJSON(w, http.StatusOK, EventsResponse{NextOffset: size})
		return
	}

	if req.Offset == size {
		// Cumulative per-session cap: reject appends that would grow the
		// stored transcript past the cap (issue #162) so hub memory stays
		// bounded; the client should fall back to POST /internal/archive.
		if chunkLen > 0 {
			if limit := s.sessionTranscriptLimit(); size+chunkLen > limit {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf(
					"append of %d bytes would exceed the %d byte per-session transcript cap; resync via POST /internal/archive", chunkLen, limit))
				return
			}
		}
		// Fresh append.
		sess.transcript = append(sess.transcript, req.Chunk...)
		sess.applyMetaUpdate(&req)
		sess.broadcast(Event{Kind: EventTranscript, Lines: splitLines(req.Chunk)})
		writeJSON(w, http.StatusOK, EventsResponse{NextOffset: int64(len(sess.transcript))})
		return
	}

	if chunkLen > 0 && req.Offset+chunkLen == size && bytes.HasSuffix(sess.transcript, []byte(req.Chunk)) {
		// Idempotent retry: the chunk is already stored; do not duplicate.
		writeJSON(w, http.StatusOK, EventsResponse{NextOffset: size})
		return
	}

	writeJSON(w, http.StatusConflict, conflictResponse{ExpectedOffset: size})
}

// applyMetaUpdate folds a delta request's optional turns/resource_summary
// into the stored metadata. The caller must hold sess.mu.
func (sess *session) applyMetaUpdate(req *EventsRequest) {
	if req.Turns != nil {
		sess.meta.Turns = *req.Turns
	}
	if req.ResourceSummary != nil {
		sess.meta.ResourceSummary = req.ResourceSummary
	}
}

// decodeEventsBody reads the delta request body, transparently decompressing
// Content-Encoding: gzip, bounded by http.MaxBytesReader (8 MiB), and decodes
// strict JSON.
func (s *Server) decodeEventsBody(r *http.Request, req *EventsRequest) error {
	body := io.Reader(http.MaxBytesReader(nil, r.Body, MaxEventsBodyBytes))
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return fmt.Errorf("invalid gzip body: %w", err)
		}
		defer func() { _ = zr.Close() }()
		body = zr
	}
	dec := json.NewDecoder(io.LimitReader(body, MaxEventsBodyBytes))
	if err := dec.Decode(req); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("empty request body")
		}
		return fmt.Errorf("decode JSON body: %w", err)
	}
	return nil
}

// validateJSONL checks that s is well-formed JSONL: every non-empty line must
// parse as a JSON value.
func validateJSONL(s string) error {
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	return nil
}

// splitLines returns the non-empty lines of a transcript chunk, in order.
func splitLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}
