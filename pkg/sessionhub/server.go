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
)

// MaxArchiveTranscriptBytes caps the transcript part of a POST
// /internal/archive upload (raw part size and post-decompression size), so a
// single oversized snapshot or a gzip bomb cannot exhaust hub memory. It is
// the archive-path analogue of MaxEventsBodyBytes.
const MaxArchiveTranscriptBytes = 64 << 20 // 64 MiB

// errTooLarge is returned by readCapped when the reader exceeds its cap.
var errTooLarge = errors.New("read exceeds cap")

// readCapped reads from r, failing with errTooLarge if more than cap bytes
// are available.
func readCapped(r io.Reader, cap int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, cap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > cap {
		return nil, errTooLarge
	}
	return b, nil
}

// Server exposes the session-hub internal API.
type Server struct {
	// Token is the shared bearer secret (SESSION_SINK_TOKEN) required on all
	// internal routes.
	Token string
	// Store holds per-session transcript state.
	Store *Store
	// MaxTranscriptBytes caps the transcript part of a POST /internal/archive
	// upload, both raw and post-decompression. Zero means
	// MaxArchiveTranscriptBytes.
	MaxTranscriptBytes int
	// MaxSessionTranscriptBytes caps the cumulative per-session transcript
	// size for delta appends via POST /internal/sessions/{sessionID}/events,
	// so a chatty or long-running session cannot grow hub memory without
	// bound. Zero means MaxArchiveTranscriptBytes. Delta appends that would
	// exceed the cap are rejected with 413 so the client can fall back to a
	// full POST /internal/archive resync.
	MaxSessionTranscriptBytes int
}

// transcriptLimit returns the effective transcript size cap for archive
// uploads.
func (s *Server) transcriptLimit() int64 {
	if s.MaxTranscriptBytes > 0 {
		return int64(s.MaxTranscriptBytes)
	}
	return MaxArchiveTranscriptBytes
}

// sessionTranscriptLimit returns the effective cumulative per-session
// transcript cap for delta appends.
func (s *Server) sessionTranscriptLimit() int64 {
	if s.MaxSessionTranscriptBytes > 0 {
		return int64(s.MaxSessionTranscriptBytes)
	}
	return MaxArchiveTranscriptBytes
}

// Handler builds the internal API mux:
//
//	POST /internal/archive                        whole-archive upload
//	POST /internal/sessions/{sessionID}/events    incremental delta endpoint
//
// All routes require Authorization: Bearer $Token.
func (s *Server) Handler() http.Handler {
	if s.Store == nil {
		s.Store = NewStore()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/archive", s.handleArchive)
	mux.HandleFunc("POST /internal/sessions/{sessionID}/events", s.handleEvents)
	return mux
}

// handleArchive accepts the multipart/form-data archive upload shipped by the
// runner client: a metadata part (metadata.json), an optional gzipped
// transcript part (transcript.jsonl.gz), and an optional patch part. The
// session ID comes from the metadata (falling back to the X-Session-Id
// header). Repeated status="active" uploads replace the stored snapshot; the
// final status="closed" upload is authoritative.
func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	if !authorizeInternal(w, r, s.Token) {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("parse multipart form: %v", err))
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()

	metaFile, _, err := r.FormFile("metadata")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing metadata part")
		return
	}
	defer func() { _ = metaFile.Close() }()
	metaBytes, err := io.ReadAll(io.LimitReader(metaFile, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read metadata part")
		return
	}
	var meta ArchiveMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("parse metadata JSON: %v", err))
		return
	}
	sessionID := strings.TrimSpace(meta.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(r.Header.Get("X-Session-Id"))
	}
	if !validSessionID(sessionID) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid session id %q: must match [A-Za-z0-9_-]{1,128}", sessionID))
		return
	}

	var transcript []byte
	if tf, tfHeader, err := r.FormFile("transcript"); err == nil {
		defer func() { _ = tf.Close() }()
		ct := ""
		if tfHeader != nil {
			ct = tfHeader.Header.Get("Content-Type")
		}
		limit := s.transcriptLimit()
		raw, rerr := readCapped(tf, limit)
		if rerr != nil {
			if errors.Is(rerr, errTooLarge) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("transcript part exceeds %d byte limit", limit))
				return
			}
			writeError(w, http.StatusBadRequest, "read transcript part")
			return
		}
		if isGzip(ct, raw) {
			zr, zerr := gzip.NewReader(bytes.NewReader(raw))
			if zerr != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("gunzip transcript: %v", zerr))
				return
			}
			defer func() { _ = zr.Close() }()
			transcript, rerr = readCapped(zr, limit)
			if rerr != nil {
				if errors.Is(rerr, errTooLarge) {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("decompressed transcript exceeds %d byte limit", limit))
					return
				}
				writeError(w, http.StatusBadRequest, "decompress transcript")
				return
			}
		} else {
			transcript = raw
		}
	}

	s.Store.applyArchive(sessionID, meta, transcript)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": sessionID, "size": len(transcript)})
}

// isGzip reports whether a part should be gunzipped based on its content type
// and magic bytes.
func isGzip(contentType string, raw []byte) bool {
	if strings.Contains(strings.ToLower(contentType), "gzip") {
		return true
	}
	return len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b
}
