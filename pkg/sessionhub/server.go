package sessionhub

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Server exposes the session-hub internal API.
type Server struct {
	// Token is the shared bearer secret (SESSION_SINK_TOKEN) required on all
	// internal routes.
	Token string
	// Store holds per-session transcript state.
	Store *Store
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
	defer func() { r.MultipartForm.RemoveAll() }()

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
		raw, rerr := io.ReadAll(tf)
		if rerr != nil {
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
			transcript, rerr = io.ReadAll(zr)
			if rerr != nil {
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
