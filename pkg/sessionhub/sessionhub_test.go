package sessionhub

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "test-sink-token"

type testServer struct {
	t    *testing.T
	srv  *httptest.Server
	sink *Server
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	sink := &Server{Token: testToken, Store: NewStore()}
	ts := httptest.NewServer(sink.Handler())
	t.Cleanup(ts.Close)
	return &testServer{t: t, srv: ts, sink: sink}
}

func textprotoHeader(disposition, contentType string) textproto.MIMEHeader {
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", disposition)
	h.Set("Content-Type", contentType)
	return h
}

// postArchive uploads a multipart archive like the runner client's
// uploadSessionArchive: metadata.json plus an optional (gzipped) transcript.
func (ts *testServer) postArchive(t *testing.T, token string, meta ArchiveMetadata, transcript string, gzipTranscript bool) *http.Response {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("marshal metadata: %v", err)
	}
	part, err := mw.CreatePart(textprotoHeader(`form-data; name="metadata"; filename="metadata.json"`, "application/json"))
	if err != nil {
		t.Fatalf("create metadata part: %v", err)
	}
	if _, err := part.Write(metaBytes); err != nil {
		t.Fatalf("write metadata part: %v", err)
	}
	if transcript != "" {
		payload := []byte(transcript)
		if gzipTranscript {
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			if _, err := gz.Write(payload); err != nil {
				t.Fatalf("gzip transcript: %v", err)
			}
			if err := gz.Close(); err != nil {
				t.Fatalf("close gzip: %v", err)
			}
			payload = gzBuf.Bytes()
		}
		trPart, err := mw.CreatePart(textprotoHeader(`form-data; name="transcript"; filename="transcript.jsonl.gz"`, "application/gzip"))
		if err != nil {
			t.Fatalf("create transcript part: %v", err)
		}
		if _, err := trPart.Write(payload); err != nil {
			t.Fatalf("write transcript part: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.srv.URL+"/internal/archive", &body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if meta.SessionID != "" {
		req.Header.Set("X-Session-Id", meta.SessionID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("post archive: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (ts *testServer) postEvents(t *testing.T, sessionID, token string, body []byte) *http.Response {
	t.Helper()
	return ts.doEvents(t, sessionID, token, body, false)
}

// postEventsGzip posts a delta request with Content-Encoding: gzip.
func (ts *testServer) postEventsGzip(t *testing.T, sessionID, token string, body []byte) *http.Response {
	t.Helper()
	return ts.doEvents(t, sessionID, token, body, true)
}

func (ts *testServer) doEvents(t *testing.T, sessionID, token string, body []byte, gzipBody bool) *http.Response {
	t.Helper()
	payload := io.Reader(bytes.NewReader(body))
	if gzipBody {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(body); err != nil {
			t.Fatalf("gzip body: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("close gzip: %v", err)
		}
		payload = &gzBuf
	}
	req, err := http.NewRequest(http.MethodPost, ts.srv.URL+"/internal/sessions/"+sessionID+"/events", payload)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if gzipBody {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("post events: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// postEventsRaw posts an events request with a raw Authorization header value.
func (ts *testServer) postEventsRaw(t *testing.T, sessionID, authHeader string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.srv.URL+"/internal/sessions/"+sessionID+"/events", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", authHeader)
	resp, err := ts.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("post events: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func eventsBody(t *testing.T, req EventsRequest) []byte {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal events request: %v", err)
	}
	return b
}

func decodeEventsResponse(t *testing.T, resp *http.Response) EventsResponse {
	t.Helper()
	var out EventsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode events response: %v", err)
	}
	return out
}

func intPtr(v int) *int { return &v }

func seedActiveArchive(t *testing.T, ts *testServer, sessionID, transcript string) {
	t.Helper()
	resp := ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "active",
		SessionID: sessionID,
		Turns:     1,
	}, transcript, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seed archive: got status %d", resp.StatusCode)
	}
}

// --- Auth -------------------------------------------------------------------

func TestEventsAuth(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-auth", "")

	// Missing token.
	resp := ts.postEvents(t, "sess-auth", "", eventsBody(t, EventsRequest{Offset: 0}))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token: got %d, want 401", resp.StatusCode)
	}
	// Invalid token.
	resp = ts.postEvents(t, "sess-auth", "wrong-token", eventsBody(t, EventsRequest{Offset: 0}))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token: got %d, want 401", resp.StatusCode)
	}
	// Malformed Authorization header.
	resp = ts.postEventsRaw(t, "sess-auth", "Token "+testToken)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("malformed header: got %d, want 401", resp.StatusCode)
	}
	// Valid token reaches the handler (session seeded → 200).
	resp = ts.postEvents(t, "sess-auth", testToken, eventsBody(t, EventsRequest{Offset: 0}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid token: got %d, want 200", resp.StatusCode)
	}
}

func TestArchiveAuth(t *testing.T) {
	ts := newTestServer(t)
	meta := ArchiveMetadata{Status: "active", SessionID: "sess-arch-auth"}
	if resp := ts.postArchive(t, "", meta, "", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token: got %d, want 401", resp.StatusCode)
	}
	if resp := ts.postArchive(t, "nope", meta, "", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token: got %d, want 401", resp.StatusCode)
	}
	if resp := ts.postArchive(t, testToken, meta, "", false); resp.StatusCode != http.StatusOK {
		t.Fatalf("valid token: got %d, want 200", resp.StatusCode)
	}
}

// --- Session ID validation ---------------------------------------------------

func TestEventsInvalidSessionID(t *testing.T) {
	ts := newTestServer(t)
	for _, id := range []string{"bad id", strings.Repeat("x", 129), "semi;colon"} {
		path := ts.srv.URL + "/internal/sessions/" + id + "/events"
		req, err := http.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := ts.srv.Client().Do(req)
		if err != nil {
			t.Fatalf("post events: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("session id %q: got %d, want 400", id, resp.StatusCode)
		}
	}
}

// --- 404 for uninitialized session ------------------------------------------

func TestEventsUninitializedSession404(t *testing.T) {
	ts := newTestServer(t)
	resp := ts.postEvents(t, "never-seen", testToken, eventsBody(t, EventsRequest{Offset: 0, Chunk: "{\"a\":1}\n"}))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("got %d, want 404", resp.StatusCode)
	}
	if st := ts.sink.Store.State("never-seen"); st.Initialized {
		t.Fatalf("uninitialized session must not report Initialized")
	}
	// The 404 path must not leave a stub record behind.
	if _, ok := ts.sink.Store.lookup("never-seen"); ok {
		t.Fatal("404 path must not create a session record")
	}
}

// --- Body validation ----------------------------------------------------------

func TestEventsBadRequests(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-bad", "")

	cases := []struct {
		name string
		body string
	}{
		{"malformed json", "{not json"},
		{"empty body", ""},
		{"negative offset", `{"offset":-1,"chunk":""}`},
		{"type error offset", `{"offset":"5","chunk":""}`},
		{"type error chunk", `{"offset":0,"chunk":42}`},
		{"not jsonl chunk", "{\"offset\":0,\"chunk\":\"not json\\n\"}"},
		{"invalid utf8 chunk", `{"offset":0,"chunk":"` + string([]byte{0xff, 0xfe}) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ts.postEvents(t, "sess-bad", testToken, []byte(tc.body))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("got %d, want 400", resp.StatusCode)
			}
		})
	}

	// Oversized body (> 8 MiB) is rejected.
	huge := strings.Repeat("x", MaxEventsBodyBytes+1)
	resp := ts.postEvents(t, "sess-bad", testToken, []byte(`{"offset":0,"chunk":"`+huge+`"}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body: got %d, want 400", resp.StatusCode)
	}

	// State unchanged after all failures.
	if st := ts.sink.Store.State("sess-bad"); len(st.Transcript) != 0 {
		t.Fatalf("failed requests must not mutate transcript, got %d bytes", len(st.Transcript))
	}
}

func TestEventsGzipBody(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-gz", "")
	chunk := "{\"type\":\"message\",\"n\":1}\n"
	resp := ts.postEventsGzip(t, "sess-gz", testToken,
		eventsBody(t, EventsRequest{Offset: 0, Turns: intPtr(2), Chunk: chunk}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gzip body: got %d, want 200", resp.StatusCode)
	}
	got := decodeEventsResponse(t, resp)
	if got.NextOffset != int64(len(chunk)) {
		t.Fatalf("next_offset = %d, want %d", got.NextOffset, len(chunk))
	}
}

// --- Quiet tick ----------------------------------------------------------------

func TestEventsQuietTick(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-quiet", "{\"a\":1}\n")
	size := int64(len("{\"a\":1}\n"))

	ch, cancel := ts.sink.Store.Subscribe("sess-quiet")
	defer cancel()

	resp := ts.postEvents(t, "sess-quiet", testToken, eventsBody(t, EventsRequest{
		Offset:          size,
		Turns:           intPtr(7),
		ResourceSummary: &ResourceSummary{CPUSec: 1.5, PeakMemBytes: 1024},
		Chunk:           "",
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quiet tick: got %d, want 200", resp.StatusCode)
	}
	got := decodeEventsResponse(t, resp)
	if got.NextOffset != size {
		t.Fatalf("next_offset = %d, want unchanged size %d", got.NextOffset, size)
	}

	st := ts.sink.Store.State("sess-quiet")
	if string(st.Transcript) != "{\"a\":1}\n" {
		t.Fatalf("transcript changed on quiet tick: %q", st.Transcript)
	}
	if st.Metadata.Turns != 7 {
		t.Fatalf("turns = %d, want 7", st.Metadata.Turns)
	}
	if st.Metadata.ResourceSummary == nil || st.Metadata.ResourceSummary.PeakMemBytes != 1024 {
		t.Fatalf("resource_summary not updated: %+v", st.Metadata.ResourceSummary)
	}

	select {
	case ev := <-ch:
		if ev.Kind != EventMetadata {
			t.Fatalf("watcher event kind = %q, want %q", ev.Kind, EventMetadata)
		}
		if ev.Metadata.Turns != 7 {
			t.Fatalf("watcher metadata turns = %d, want 7", ev.Metadata.Turns)
		}
	default:
		t.Fatal("quiet tick did not notify watchers")
	}
}

// --- Sequential appends ----------------------------------------------------------

func TestEventsSequentialAppends(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-seq", "{\"line\":0}\n")
	offset := int64(len("{\"line\":0}\n"))

	var want strings.Builder
	want.WriteString("{\"line\":0}\n")
	for i := 1; i <= 5; i++ {
		chunk := fmt.Sprintf("{\"line\":%d}\n{\"line\":%d}\n", i, i)
		resp := ts.postEvents(t, "sess-seq", testToken, eventsBody(t, EventsRequest{
			Offset: offset,
			Turns:  intPtr(i),
			Chunk:  chunk,
		}))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("append %d: got %d, want 200", i, resp.StatusCode)
		}
		got := decodeEventsResponse(t, resp)
		offset += int64(len(chunk))
		if got.NextOffset != offset {
			t.Fatalf("append %d: next_offset = %d, want %d", i, got.NextOffset, offset)
		}
		want.WriteString(chunk)
	}

	st := ts.sink.Store.State("sess-seq")
	if string(st.Transcript) != want.String() {
		t.Fatalf("stored transcript mismatch:\ngot:  %q\nwant: %q", st.Transcript, want.String())
	}
	if st.Metadata.Turns != 5 {
		t.Fatalf("turns = %d, want 5", st.Metadata.Turns)
	}
}

// --- Idempotent retry -------------------------------------------------------------

func TestEventsIdempotentRetry(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-retry", "")
	chunk := "{\"a\":1}\n{\"b\":2}\n"

	resp := ts.postEvents(t, "sess-retry", testToken, eventsBody(t, EventsRequest{Offset: 0, Chunk: chunk}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first append: got %d", resp.StatusCode)
	}
	size := int64(len(chunk))

	// Replay the same delta.
	ch, cancel := ts.sink.Store.Subscribe("sess-retry")
	defer cancel()
	resp = ts.postEvents(t, "sess-retry", testToken, eventsBody(t, EventsRequest{Offset: 0, Chunk: chunk}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry: got %d, want 200", resp.StatusCode)
	}
	got := decodeEventsResponse(t, resp)
	if got.NextOffset != size {
		t.Fatalf("retry next_offset = %d, want %d", got.NextOffset, size)
	}
	st := ts.sink.Store.State("sess-retry")
	if string(st.Transcript) != chunk {
		t.Fatalf("retry duplicated lines: %q", st.Transcript)
	}
	select {
	case ev := <-ch:
		t.Fatalf("retry must not broadcast, got %+v", ev)
	default:
	}
}

// --- Offset mismatch --------------------------------------------------------------

func TestEventsOffsetMismatch(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-conflict", "{\"a\":1}\n")
	size := int64(len("{\"a\":1}\n"))

	for _, tc := range []struct {
		name   string
		offset int64
	}{
		{"stale offset", 0},
		{"future offset", size + 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := ts.postEvents(t, "sess-conflict", testToken, eventsBody(t, EventsRequest{
				Offset: tc.offset,
				Chunk:  "{\"b\":2}\n",
			}))
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("got %d, want 409", resp.StatusCode)
			}
			var cr conflictResponse
			if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
				t.Fatalf("decode conflict: %v", err)
			}
			if cr.ExpectedOffset != size {
				t.Fatalf("expected_offset = %d, want %d", cr.ExpectedOffset, size)
			}
		})
	}
	st := ts.sink.Store.State("sess-conflict")
	if string(st.Transcript) != "{\"a\":1}\n" {
		t.Fatalf("conflict mutated state: %q", st.Transcript)
	}
}

// --- Concurrent ticks ----------------------------------------------------------------

func TestEventsConcurrentTicks(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-conc", "")

	const workers = 16
	var wg sync.WaitGroup
	accepted := make([]string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			chunk := fmt.Sprintf("{\"worker\":%d,\"payload\":\"%s\"}\n", i, strings.Repeat("p", 64))
			var offset int64
			for attempt := 0; attempt < 100; attempt++ {
				resp := ts.postEvents(t, "sess-conc", testToken, eventsBody(t, EventsRequest{Offset: offset, Chunk: chunk}))
				if resp.StatusCode == http.StatusOK {
					got := decodeEventsResponse(t, resp)
					if got.NextOffset < offset+int64(len(chunk)) {
						t.Errorf("worker %d: next_offset %d < %d", i, got.NextOffset, offset+int64(len(chunk)))
					}
					accepted[i] = chunk
					return
				}
				if resp.StatusCode == http.StatusConflict {
					var cr conflictResponse
					if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
						t.Errorf("worker %d: decode conflict: %v", i, err)
						return
					}
					offset = cr.ExpectedOffset
					continue
				}
				t.Errorf("worker %d: unexpected status %d", i, resp.StatusCode)
				return
			}
			t.Errorf("worker %d: never accepted after 100 attempts", i)
		}(i)
	}
	wg.Wait()

	for _, c := range accepted {
		if c == "" {
			t.Fatal("a worker never had its chunk accepted")
		}
	}
	st := ts.sink.Store.State("sess-conc")
	got := string(st.Transcript)
	// The stored transcript must be exactly the union of accepted chunks, in
	// acceptance order, with no interleaved or corrupted bytes.
	seen := map[string]bool{}
	for got != "" {
		matched := false
		for _, c := range accepted {
			if strings.HasPrefix(got, c) {
				if seen[c] {
					t.Fatalf("duplicate chunk in stored transcript: %q", c)
				}
				seen[c] = true
				got = strings.TrimPrefix(got, c)
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("stored transcript contains interleaved/corrupted bytes near %q", got[:min(80, len(got))])
		}
	}
	if len(seen) != workers {
		t.Fatalf("accepted chunks = %d, want %d", len(seen), workers)
	}
}

// --- Closed-session guard ------------------------------------------------------------

func TestEventsClosedSessionGuard(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-closed", "{\"a\":1}\n")
	// Delta-append past the archive.
	resp := ts.postEvents(t, "sess-closed", testToken, eventsBody(t, EventsRequest{
		Offset: int64(len("{\"a\":1}\n")),
		Chunk:  "{\"b\":2}\n",
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delta append: got %d", resp.StatusCode)
	}

	authoritative := "{\"line\":1}\n{\"line\":2}\n{\"line\":3}\n"
	resp = ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "closed",
		SessionID: "sess-closed",
		Turns:     3,
		EndReason: "closed",
	}, authoritative, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("closed archive: got %d", resp.StatusCode)
	}
	st := ts.sink.Store.State("sess-closed")
	if !st.Closed || string(st.Transcript) != authoritative {
		t.Fatalf("closed archive did not supplant deltas: closed=%v transcript=%q", st.Closed, st.Transcript)
	}

	// Delta POSTs after close are clean no-ops.
	for _, req := range []EventsRequest{
		{Offset: 0, Chunk: "{\"x\":1}\n"},
		{Offset: int64(len(authoritative)), Turns: intPtr(99), Chunk: "{\"y\":1}\n"},
		{Offset: 0, Turns: intPtr(99)},
	} {
		resp = ts.postEvents(t, "sess-closed", testToken, eventsBody(t, req))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("post-close delta: got %d, want 200", resp.StatusCode)
		}
		got := decodeEventsResponse(t, resp)
		if got.NextOffset != int64(len(authoritative)) {
			t.Fatalf("post-close next_offset = %d, want %d", got.NextOffset, len(authoritative))
		}
	}
	st = ts.sink.Store.State("sess-closed")
	if string(st.Transcript) != authoritative {
		t.Fatalf("closed transcript changed: %q", st.Transcript)
	}
	if st.Metadata.Turns != 3 {
		t.Fatalf("closed metadata changed: turns = %d, want 3", st.Metadata.Turns)
	}
}

// --- Live watcher broadcast ------------------------------------------------------------

func TestEventsWatcherBroadcast(t *testing.T) {
	ts := newTestServer(t)
	seedActiveArchive(t, ts, "sess-watch", "{\"old\":1}\n")

	ch, cancel := ts.sink.Store.Subscribe("sess-watch")
	defer cancel()

	// Pre-existing content must not be replayed to a mid-run watcher.
	chunk1 := "{\"new\":1}\n{\"new\":2}\n"
	resp := ts.postEvents(t, "sess-watch", testToken, eventsBody(t, EventsRequest{
		Offset: int64(len("{\"old\":1}\n")),
		Chunk:  chunk1,
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("append: got %d", resp.StatusCode)
	}
	select {
	case ev := <-ch:
		if ev.Kind != EventTranscript {
			t.Fatalf("kind = %q, want %q", ev.Kind, EventTranscript)
		}
		wantLines := []string{"{\"new\":1}", "{\"new\":2}"}
		if len(ev.Lines) != len(wantLines) {
			t.Fatalf("lines = %v, want %v", ev.Lines, wantLines)
		}
		for i := range wantLines {
			if ev.Lines[i] != wantLines[i] {
				t.Fatalf("lines[%d] = %q, want %q", i, ev.Lines[i], wantLines[i])
			}
		}
	default:
		t.Fatal("watcher received no transcript event")
	}

	// A subsequent delta delivers only its own lines.
	chunk2 := "{\"new\":3}\n"
	resp = ts.postEvents(t, "sess-watch", testToken, eventsBody(t, EventsRequest{
		Offset: int64(len("{\"old\":1}\n") + len(chunk1)),
		Chunk:  chunk2,
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("append 2: got %d", resp.StatusCode)
	}
	select {
	case ev := <-ch:
		if len(ev.Lines) != 1 || ev.Lines[0] != "{\"new\":3}" {
			t.Fatalf("second broadcast = %v, want only {\"new\":3}", ev.Lines)
		}
	default:
		t.Fatal("watcher received no second transcript event")
	}

	// Quiet tick notifies a metadata event.
	resp = ts.postEvents(t, "sess-watch", testToken, eventsBody(t, EventsRequest{
		Offset: int64(len("{\"old\":1}\n") + len(chunk1) + len(chunk2)),
		Turns:  intPtr(9),
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quiet tick: got %d", resp.StatusCode)
	}
	select {
	case ev := <-ch:
		if ev.Kind != EventMetadata || ev.Metadata.Turns != 9 {
			t.Fatalf("metadata event = %+v", ev)
		}
	default:
		t.Fatal("watcher received no metadata event")
	}
}

// --- Backwards compatibility: /internal/archive ------------------------------------------

func TestArchiveBackwardsCompat(t *testing.T) {
	ts := newTestServer(t)

	// Initial status="active" snapshot (gzipped transcript).
	resp := ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "active",
		SessionID: "sess-compat",
		Turns:     2,
	}, "{\"l\":1}\n{\"l\":2}\n", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initial active: got %d", resp.StatusCode)
	}
	st := ts.sink.Store.State("sess-compat")
	if st.Closed || string(st.Transcript) != "{\"l\":1}\n{\"l\":2}\n" {
		t.Fatalf("initial active state: closed=%v transcript=%q", st.Closed, st.Transcript)
	}
	if st.Metadata.Status != "active" || st.Metadata.Turns != 2 {
		t.Fatalf("initial active metadata: %+v", st.Metadata)
	}

	// Repeated full active snapshot from an older client: replace semantics.
	resp = ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "active",
		SessionID: "sess-compat",
		Turns:     4,
	}, "{\"l\":1}\n{\"l\":2}\n{\"l\":3}\n{\"l\":4}\n", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("repeat active: got %d", resp.StatusCode)
	}
	st = ts.sink.Store.State("sess-compat")
	if string(st.Transcript) != "{\"l\":1}\n{\"l\":2}\n{\"l\":3}\n{\"l\":4}\n" || st.Metadata.Turns != 4 {
		t.Fatalf("repeat active state: transcript=%q turns=%d", st.Transcript, st.Metadata.Turns)
	}

	// Deltas land on the active session.
	resp = ts.postEvents(t, "sess-compat", testToken, eventsBody(t, EventsRequest{
		Offset: int64(len("{\"l\":1}\n{\"l\":2}\n{\"l\":3}\n{\"l\":4}\n")),
		Chunk:  "{\"l\":5}\n",
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delta after active: got %d", resp.StatusCode)
	}

	// Final authoritative closed archive supplants the delta content.
	resp = ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "closed",
		SessionID: "sess-compat",
		Turns:     5,
		EndReason: "closed",
	}, "{\"l\":1}\n{\"l\":2}\n{\"l\":3}\n{\"l\":4}\n{\"l\":5}\n", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("closed: got %d", resp.StatusCode)
	}
	st = ts.sink.Store.State("sess-compat")
	if !st.Closed || st.Metadata.EndReason != "closed" || st.Metadata.Turns != 5 {
		t.Fatalf("closed state: %+v", st)
	}

	// A late repeated full active archive after close must not reopen the
	// session or replace the authoritative transcript.
	resp = ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "active",
		SessionID: "sess-compat",
	}, "{\"stale\":true}\n", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-close active: got %d", resp.StatusCode)
	}
	st = ts.sink.Store.State("sess-compat")
	if !st.Closed || string(st.Transcript) != "{\"l\":1}\n{\"l\":2}\n{\"l\":3}\n{\"l\":4}\n{\"l\":5}\n" {
		t.Fatalf("closed session mutated by later active archive: closed=%v transcript=%q", st.Closed, st.Transcript)
	}

	// Invalid session id in metadata is rejected.
	resp = ts.postArchive(t, testToken, ArchiveMetadata{Status: "active", SessionID: "bad id"}, "", false)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid session id: got %d, want 400", resp.StatusCode)
	}
}

// --- Archive metadata completeness ----------------------------------------------

func TestArchiveMetadataFullFieldRoundTrip(t *testing.T) {
	ts := newTestServer(t)
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ended := started.Add(90 * time.Minute)
	exitCode := 1
	meta := ArchiveMetadata{
		Status:          "closed",
		SessionID:       "sess-meta-full",
		SessionKind:     "write-branch",
		SessionName:     "owner/repo#158",
		Repo:            "owner/repo",
		PRNumber:        158,
		RunID:           "run-1",
		HeadSHA:         "deadbeef",
		BaseRef:         "main",
		Tag:             "v1.2.3",
		Provider:        "anthropic",
		Model:           "claude-test",
		Mode:            "write",
		Output:          "write-branch",
		Verdict:         "APPROVE",
		Findings:        0,
		Turns:           12,
		EndReason:       "error",
		Error:           "maxTurns exceeded",
		ExitCode:        &exitCode,
		StartedAt:       started,
		EndedAt:         ended,
		HasWIPPatch:     true,
		WIPPatchBaseSHA: "cafebabe",
		ResourceSummary: &ResourceSummary{CPUSec: 3.5, PeakMemBytes: 4096},
		Stats:           map[string]any{"k": "v"},
	}
	if resp := ts.postArchive(t, testToken, meta, "{\"l\":1}\n", true); resp.StatusCode != http.StatusOK {
		t.Fatalf("archive: got %d, want 200", resp.StatusCode)
	}
	got := ts.sink.Store.State("sess-meta-full").Metadata
	if got.Error != "maxTurns exceeded" {
		t.Fatalf("error = %q, want terminal failure detail", got.Error)
	}
	if got.ExitCode == nil || *got.ExitCode != 1 {
		t.Fatalf("exit_code = %v, want 1", got.ExitCode)
	}
	if got.Tag != "v1.2.3" || got.Mode != "write" {
		t.Fatalf("tag/mode dropped: %+v", got)
	}
	if !got.StartedAt.Equal(started) || !got.EndedAt.Equal(ended) {
		t.Fatalf("timestamps dropped: started=%v ended=%v", got.StartedAt, got.EndedAt)
	}
	if !got.HasWIPPatch || got.WIPPatchBaseSHA != "cafebabe" {
		t.Fatalf("wip-patch fields dropped: %+v", got)
	}
	if got.Provider != "anthropic" || got.Model != "claude-test" || got.SessionKind != "write-branch" {
		t.Fatalf("identity fields dropped: %+v", got)
	}
	if got.ResourceSummary == nil || got.ResourceSummary.CPUSec != 3.5 {
		t.Fatalf("resource_summary dropped: %+v", got.ResourceSummary)
	}
	if got.Stats["k"] != "v" {
		t.Fatalf("stats dropped: %+v", got.Stats)
	}
}

// TestArchiveMetadataPodRequestsRoundTrip pins the issue #498 pod_requests
// mirror: the hub stores/serves the runner client's pod_requests record
// instead of silently dropping it, so sinks watching the reference hub see
// the requested cpu/mem/ephemeral totals.
func TestArchiveMetadataPodRequestsRoundTrip(t *testing.T) {
	ts := newTestServer(t)
	meta := ArchiveMetadata{
		Status:          "active",
		SessionID:       "sess-podreq",
		SessionKind:     "write-branch",
		StartedAt:       time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		PodRequests:     &PodResourceRequests{CPUMillis: 2500, MemBytes: 5368709120, EphemeralBytes: 10737418240},
		Turns:           1,
		ResourceSummary: &ResourceSummary{CPUSec: 1.5, PeakMemBytes: 1024},
	}
	if resp := ts.postArchive(t, testToken, meta, "{\"l\":1}\n", true); resp.StatusCode != http.StatusOK {
		t.Fatalf("archive: got %d, want 200", resp.StatusCode)
	}
	got := ts.sink.Store.State("sess-podreq").Metadata
	if got.PodRequests == nil {
		t.Fatal("pod_requests dropped by hub")
	}
	if got.PodRequests.CPUMillis != 2500 || got.PodRequests.MemBytes != 5368709120 || got.PodRequests.EphemeralBytes != 10737418240 {
		t.Fatalf("pod_requests fields = %+v", got.PodRequests)
	}

	// Nil PodRequests: no pod_requests key on the wire (omitempty), and
	// the stored snapshot stays nil rather than zero-filled.
	if resp := ts.postArchive(t, testToken, ArchiveMetadata{
		Status:    "closed",
		SessionID: "sess-podreq-nil",
		StartedAt: meta.StartedAt,
		EndedAt:   meta.StartedAt.Add(time.Minute),
	}, "", false); resp.StatusCode != http.StatusOK {
		t.Fatalf("archive: got %d, want 200", resp.StatusCode)
	}
	gotNil := ts.sink.Store.State("sess-podreq-nil").Metadata
	if gotNil.PodRequests != nil {
		t.Fatalf("nil pod_requests must stay nil, got %+v", gotNil.PodRequests)
	}
}

// TestArchiveMetadataPodRequestsUnknownKeyTolerance mirrors the runner
// client's TestSessionArchiveMetadataUnknownKeyTolerance: metadata.json
// carrying future/unknown keys (including pod_requests shape drift) decodes
// without error and the known pod_requests fields survive, so the hub keeps
// working as the contract grows additively.
func TestArchiveMetadataPodRequestsUnknownKeyTolerance(t *testing.T) {
	payload := `{
		"session_id": "uuid-1",
		"session_kind": "review",
		"session_name": "org/repo",
		"started_at": "2026-01-01T00:00:00Z",
		"future_field": {"nested": true},
		"pod_requests": {"cpu_millis": 2500, "mem_bytes": 5368709120, "ephemeral_bytes": 10737418240, "future_field": 1}
	}`
	var meta ArchiveMetadata
	if err := json.Unmarshal([]byte(payload), &meta); err != nil {
		t.Fatalf("unknown-key metadata must decode: %v", err)
	}
	if meta.PodRequests == nil || meta.PodRequests.CPUMillis != 2500 || meta.PodRequests.MemBytes != 5368709120 || meta.PodRequests.EphemeralBytes != 10737418240 {
		t.Fatalf("pod_requests did not round-trip: %+v", meta.PodRequests)
	}
}

// --- Closed-session retention/eviction -------------------------------------------

func TestStoreClosedRetentionEviction(t *testing.T) {
	ts := newTestServer(t)
	ts.sink.Store.ClosedRetention = 20 * time.Millisecond

	seedActiveArchive(t, ts, "sess-evict", "{\"a\":1}\n")
	resp := ts.postArchive(t, testToken, ArchiveMetadata{Status: "closed", SessionID: "sess-evict", Turns: 1}, "{\"a\":1}\n", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("closed archive: got %d, want 200", resp.StatusCode)
	}

	// Within retention: the closed session still answers delta POSTs with the
	// clean no-op success.
	resp = ts.postEvents(t, "sess-evict", testToken, eventsBody(t, EventsRequest{Offset: 0, Chunk: "{\"x\":1}\n"}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("within retention: got %d, want 200", resp.StatusCode)
	}

	// After the retention window: the record is evicted, so delta POSTs fall
	// back to the 404 → archive path, and no stale state is served.
	time.Sleep(40 * time.Millisecond)
	resp = ts.postEvents(t, "sess-evict", testToken, eventsBody(t, EventsRequest{Offset: 0, Chunk: "{\"x\":1}\n"}))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("after retention: got %d, want 404", resp.StatusCode)
	}
	if _, ok := ts.sink.Store.lookup("sess-evict"); ok {
		t.Fatal("expired closed session must be evicted")
	}
}

func TestStoreActiveSessionsNotEvicted(t *testing.T) {
	ts := newTestServer(t)
	ts.sink.Store.ClosedRetention = time.Nanosecond // retention irrelevant while open

	seedActiveArchive(t, ts, "sess-active-keep", "{\"a\":1}\n")
	time.Sleep(5 * time.Millisecond)
	resp := ts.postEvents(t, "sess-active-keep", testToken, eventsBody(t, EventsRequest{Offset: int64(len("{\"a\":1}\n")), Chunk: "{\"b\":2}\n"}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("active append: got %d, want 200", resp.StatusCode)
	}
	st := ts.sink.Store.State("sess-active-keep")
	if !st.Initialized || string(st.Transcript) != "{\"a\":1}\n{\"b\":2}\n" {
		t.Fatalf("active session state changed: %+v", st)
	}
}

// --- Cumulative per-session transcript cap (issue #162) --------------------------

func TestEventsSessionTranscriptCap(t *testing.T) {
	ts := newTestServer(t)
	ts.sink.MaxSessionTranscriptBytes = 64
	initial := "{\"seed\":true}\n"
	seedActiveArchive(t, ts, "sess-cap-delta", initial)

	// Appends under the cap are accepted with monotonically increasing
	// next_offset and never push the stored transcript past the cap.
	offset := int64(len(initial))
	var lastOffset int64
	for i := 0; i < 5; i++ {
		chunk := fmt.Sprintf("{\"i\":%d}\n", i)
		resp := ts.postEvents(t, "sess-cap-delta", testToken, eventsBody(t, EventsRequest{Offset: offset, Chunk: chunk}))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("append %d: got %d, want 200", i, resp.StatusCode)
		}
		got := decodeEventsResponse(t, resp)
		offset += int64(len(chunk))
		if got.NextOffset != offset {
			t.Fatalf("append %d: next_offset = %d, want %d", i, got.NextOffset, offset)
		}
		if got.NextOffset <= lastOffset {
			t.Fatalf("append %d: next_offset %d not monotonic (prev %d)", i, got.NextOffset, lastOffset)
		}
		lastOffset = got.NextOffset
		if st := ts.sink.Store.State("sess-cap-delta"); int64(len(st.Transcript)) > 64 {
			t.Fatalf("stored transcript %d bytes exceeds cap after accepted append", len(st.Transcript))
		}
	}

	// An append that would push the transcript past the cap is rejected with
	// 413 and leaves the stored state untouched.
	oversized := strings.Repeat("{\"x\":1}\n", 64) // 512 bytes
	resp := ts.postEvents(t, "sess-cap-delta", testToken, eventsBody(t, EventsRequest{Offset: offset, Chunk: oversized}))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-cap append: got %d, want 413", resp.StatusCode)
	}
	var errBody map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&errBody); err != nil {
		t.Fatalf("decode 413 body: %v", err)
	}
	if !strings.Contains(errBody["error"], "/internal/archive") {
		t.Fatalf("413 error should point at the archive fallback: %q", errBody["error"])
	}
	st := ts.sink.Store.State("sess-cap-delta")
	if int64(len(st.Transcript)) != offset {
		t.Fatalf("rejected append mutated transcript: %d bytes, want %d", len(st.Transcript), offset)
	}

	// Repeated over-cap attempts keep failing without growing the transcript.
	for i := 0; i < 3; i++ {
		resp = ts.postEvents(t, "sess-cap-delta", testToken, eventsBody(t, EventsRequest{Offset: offset, Chunk: oversized}))
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("retry %d: got %d, want 413", i, resp.StatusCode)
		}
	}
	if st := ts.sink.Store.State("sess-cap-delta"); int64(len(st.Transcript)) > 64 {
		t.Fatalf("transcript grew past cap after rejected appends: %d bytes", len(st.Transcript))
	}

	// An idempotent replay of an already-stored chunk still succeeds even
	// though no growth is involved.
	lastChunk := fmt.Sprintf("{\"i\":%d}\n", 4)
	resp = ts.postEvents(t, "sess-cap-delta", testToken, eventsBody(t, EventsRequest{Offset: offset - int64(len(lastChunk)), Chunk: lastChunk}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent replay at cap: got %d, want 200", resp.StatusCode)
	}

	// Quiet ticks (empty chunk) are unaffected by the cap.
	resp = ts.postEvents(t, "sess-cap-delta", testToken, eventsBody(t, EventsRequest{Offset: offset, Turns: intPtr(9)}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quiet tick at cap: got %d, want 200", resp.StatusCode)
	}
}

func TestEventsSessionTranscriptCapDefault(t *testing.T) {
	ts := newTestServer(t)
	// Zero (unset) means the MaxArchiveTranscriptBytes default.
	if got := ts.sink.sessionTranscriptLimit(); got != int64(MaxArchiveTranscriptBytes) {
		t.Fatalf("default session cap = %d, want %d", got, MaxArchiveTranscriptBytes)
	}
}

// --- Archive transcript size bound ----------------------------------------------

func TestArchiveTranscriptSizeLimit(t *testing.T) {
	ts := newTestServer(t)
	ts.sink.MaxTranscriptBytes = 1024

	// Oversized (decompressed) transcript is rejected without storing state.
	resp := ts.postArchive(t, testToken, ArchiveMetadata{Status: "active", SessionID: "sess-cap"},
		strings.Repeat("{\"l\":1}\n", 512), true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized transcript: got %d, want 400", resp.StatusCode)
	}
	if _, ok := ts.sink.Store.lookup("sess-cap"); ok {
		t.Fatal("oversized transcript must not create session state")
	}

	// Raw (non-gzipped) transcript over the cap is rejected too.
	resp = ts.postArchive(t, testToken, ArchiveMetadata{Status: "active", SessionID: "sess-cap-raw"},
		strings.Repeat("{\"l\":1}\n", 512), false)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized raw transcript: got %d, want 400", resp.StatusCode)
	}

	// Within the cap: accepted.
	resp = ts.postArchive(t, testToken, ArchiveMetadata{Status: "active", SessionID: "sess-cap"},
		"{\"l\":1}\n", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("within cap: got %d, want 200", resp.StatusCode)
	}
	st := ts.sink.Store.State("sess-cap")
	if string(st.Transcript) != "{\"l\":1}\n" {
		t.Fatalf("transcript mismatch: %q", st.Transcript)
	}
}
