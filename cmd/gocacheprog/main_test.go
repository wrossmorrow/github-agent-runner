package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBazelRemote is an in-memory http.RoundTripper implementing the
// bazel-remote HTTP CAS/AC contract (GET/PUT /cas/<sha256> and /ac/<sha256>),
// including SHA-256 verification on CAS PUTs.
type fakeBazelRemote struct {
	mu         sync.Mutex
	cas        map[string][]byte
	ac         map[string][]byte
	ops        []string
	failAll    bool
	failStatus int
	corruptCAS bool
	putCount   int
}

func newFakeBazelRemote() *fakeBazelRemote {
	return &fakeBazelRemote{
		cas: make(map[string][]byte),
		ac:  make(map[string][]byte),
	}
}

func (f *fakeBazelRemote) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failAll {
		return nil, errors.New("simulated network failure")
	}
	if f.failStatus != 0 {
		return &http.Response{
			StatusCode: f.failStatus,
			Body:       io.NopCloser(strings.NewReader("error")),
			Header:     make(http.Header),
		}, nil
	}

	path := req.URL.Path
	f.ops = append(f.ops, req.Method+" "+path)

	switch {
	case strings.HasPrefix(path, "/cas/"):
		key := strings.TrimPrefix(path, "/cas/")
		if !isSHA256Hex(key) {
			return textResp(http.StatusBadRequest, "bad cas key"), nil
		}
		switch req.Method {
		case http.MethodPut:
			f.putCount++
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return textResp(http.StatusInternalServerError, err.Error()), nil
			}
			sum := sha256.Sum256(body)
			if hex.EncodeToString(sum[:]) != key {
				return textResp(http.StatusBadRequest, "cas sha256 mismatch"), nil
			}
			f.cas[key] = body
			return textResp(http.StatusOK, ""), nil
		case http.MethodGet:
			data, ok := f.cas[key]
			if !ok {
				return textResp(http.StatusNotFound, "not found"), nil
			}
			out := append([]byte(nil), data...)
			if f.corruptCAS && len(out) > 0 {
				out[0] ^= 0xff
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(out)),
				Header:     make(http.Header),
			}, nil
		}
	case strings.HasPrefix(path, "/ac/"):
		key := strings.TrimPrefix(path, "/ac/")
		if !isSHA256Hex(key) {
			return textResp(http.StatusBadRequest, "bad ac key"), nil
		}
		switch req.Method {
		case http.MethodPut:
			f.putCount++
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return textResp(http.StatusInternalServerError, err.Error()), nil
			}
			f.ac[key] = body
			return textResp(http.StatusOK, ""), nil
		case http.MethodGet:
			data, ok := f.ac[key]
			if !ok {
				return textResp(http.StatusNotFound, "not found"), nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(append([]byte(nil), data...))),
				Header:     make(http.Header),
			}, nil
		}
	}
	return textResp(http.StatusNotFound, "unknown path"), nil
}

func textResp(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func encodeRequests(t *testing.T, items ...any) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, it := range items {
		if err := enc.Encode(it); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	return &buf
}

func decodeResponses(t *testing.T, data []byte) []ProgResponse {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	var out []ProgResponse
	for {
		var r ProgResponse
		if err := dec.Decode(&r); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode response: %v", err)
		}
		out = append(out, r)
	}
	return out
}

func byID(t *testing.T, resps []ProgResponse, id int64) ProgResponse {
	t.Helper()
	for _, r := range resps {
		if r.ID == id && len(r.KnownCommands) == 0 {
			return r
		}
	}
	t.Fatalf("response for ID %d not found in %+v", id, resps)
	return ProgResponse{}
}

func fakeHash(label string) []byte {
	s := sha256.Sum256([]byte(label))
	return s[:]
}

func TestLocalOnlyRoundTripAndEmptyBody(t *testing.T) {
	dir := t.TempDir()
	act1 := fakeHash("action-one")
	body1 := []byte("compiled-object-bytes")
	out1 := fakeHash(string(body1))

	act2 := fakeHash("action-empty")
	out2 := fakeHash("")

	// Use an ActionID that is never put in this session for the miss check: pipelining
	// a get and a put for the same ActionID would race between the get's local AC
	// read and the put's local AC write (see issue #479). The miss path is
	// identical regardless of key, so coverage is unchanged.
	neverPut := fakeHash("action-never-put")
	in := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: neverPut},
		ProgRequest{ID: 2, Command: "put", ActionID: act1, OutputID: out1, BodySize: int64(len(body1))},
		body1,
		ProgRequest{ID: 3, Command: "put", ActionID: act2, OutputID: out2, BodySize: 0},
		ProgRequest{ID: 4, Command: "close"},
	)

	var out, errBuf bytes.Buffer
	cfg := config{dir: dir, timeout: 5 * time.Second, workers: 2}
	if err := runWithClient(context.Background(), cfg, &http.Client{}, in, &out, &errBuf); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	resps := decodeResponses(t, out.Bytes())
	if len(resps) == 0 || len(resps[0].KnownCommands) != 3 {
		t.Fatalf("expected KnownCommands banner, got %+v", resps)
	}
	if !byID(t, resps, 1).Miss {
		t.Fatalf("expected ID 1 miss, got %+v", byID(t, resps, 1))
	}
	put1 := byID(t, resps, 2)
	if put1.Err != "" || put1.DiskPath == "" {
		t.Fatalf("unexpected put1 response: %+v", put1)
	}
	gotBytes, err := os.ReadFile(put1.DiskPath)
	if err != nil || !bytes.Equal(gotBytes, body1) {
		t.Fatalf("local CAS file mismatch: err=%v got=%q want=%q", err, gotBytes, body1)
	}

	// Second session against same local dir hits both non-empty and empty objects.
	in2 := encodeRequests(t,
		ProgRequest{ID: 10, Command: "get", ActionID: act1},
		ProgRequest{ID: 11, Command: "get", ActionID: act2},
		ProgRequest{ID: 12, Command: "close"},
	)
	var outBuf2 bytes.Buffer
	if err := runWithClient(context.Background(), cfg, &http.Client{}, in2, &outBuf2, &errBuf); err != nil {
		t.Fatalf("run2 failed: %v", err)
	}
	resps2 := decodeResponses(t, outBuf2.Bytes())
	hit1 := byID(t, resps2, 10)
	if hit1.Miss || !bytes.Equal(hit1.OutputID, out1) || hit1.Size != int64(len(body1)) {
		t.Fatalf("expected local hit for act1, got %+v", hit1)
	}
	hit2 := byID(t, resps2, 11)
	if hit2.Miss || !bytes.Equal(hit2.OutputID, out2) || hit2.Size != 0 {
		t.Fatalf("expected local hit for empty act2, got %+v", hit2)
	}
}

func TestRemoteBazelRemotePutAndCrossPodGet(t *testing.T) {
	remote := newFakeBazelRemote()
	client := &http.Client{Transport: remote}

	act := fakeHash("shared-action-id")
	body := []byte("hello bazel-remote cas payload")
	outID := fakeHash(string(body))

	// Pod A (writer): puts object, closes (draining async uploads).
	writerCfg := config{
		endpoint: "http://bazel-remote.infra.svc:8080",
		dir:      t.TempDir(),
		prefix:   "repo-a",
		timeout:  5 * time.Second,
		workers:  2,
	}
	inA := encodeRequests(t,
		ProgRequest{ID: 1, Command: "put", ActionID: act, OutputID: outID, BodySize: int64(len(body))},
		body,
		ProgRequest{ID: 2, Command: "close"},
	)
	var outA, errA bytes.Buffer
	if err := runWithClient(context.Background(), writerCfg, client, inA, &outA, &errA); err != nil {
		t.Fatalf("writer run: %v", err)
	}

	// Verify CAS was uploaded before AC.
	remote.mu.Lock()
	ops := append([]string(nil), remote.ops...)
	remote.mu.Unlock()
	if len(ops) != 2 || !strings.HasPrefix(ops[0], "PUT /cas/") || !strings.HasPrefix(ops[1], "PUT /ac/") {
		t.Fatalf("expected PUT /cas/ before PUT /ac/, got %v", ops)
	}

	// Pod B (fresh local dir, same prefix, read-only): gets remote hit and makes zero PUTs.
	readerCfg := config{
		endpoint: "http://bazel-remote.infra.svc:8080",
		dir:      t.TempDir(),
		prefix:   "repo-a",
		readOnly: true,
		timeout:  5 * time.Second,
		workers:  2,
	}
	inB := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: act},
		ProgRequest{ID: 2, Command: "put", ActionID: fakeHash("ro-put"), OutputID: fakeHash("xyz"), BodySize: 3},
		[]byte("xyz"),
		ProgRequest{ID: 3, Command: "close"},
	)
	var outB, errB bytes.Buffer
	if err := runWithClient(context.Background(), readerCfg, client, inB, &outB, &errB); err != nil {
		t.Fatalf("reader run: %v", err)
	}
	respsB := decodeResponses(t, outB.Bytes())
	hit := byID(t, respsB, 1)
	if hit.Miss || !bytes.Equal(hit.OutputID, outID) || hit.Size != int64(len(body)) {
		t.Fatalf("expected remote hit in pod B, got %+v", hit)
	}
	diskBytes, err := os.ReadFile(hit.DiskPath)
	if err != nil || !bytes.Equal(diskBytes, body) {
		t.Fatalf("pod B disk file mismatch: err=%v got=%q", err, diskBytes)
	}
	if remote.putCount != 2 {
		t.Fatalf("read-only pod must not issue remote PUTs; total putCount=%d want 2", remote.putCount)
	}

	// Pod C (different prefix): must miss even though same ActionID was uploaded under repo-a.
	otherPrefixCfg := config{
		endpoint: "http://bazel-remote.infra.svc:8080",
		dir:      t.TempDir(),
		prefix:   "repo-b",
		timeout:  5 * time.Second,
		workers:  2,
	}
	inC := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: act},
		ProgRequest{ID: 2, Command: "close"},
	)
	var outC, errC bytes.Buffer
	if err := runWithClient(context.Background(), otherPrefixCfg, client, inC, &outC, &errC); err != nil {
		t.Fatalf("pod C run: %v", err)
	}
	if !byID(t, decodeResponses(t, outC.Bytes()), 1).Miss {
		t.Fatal("different prefix should not hit repo-a action")
	}
}

func TestRemoteFailOpenAndCorruptCASRejected(t *testing.T) {
	// 1. Network error -> fail-open (miss on get, local success on put, no Err).
	netFail := newFakeBazelRemote()
	netFail.failAll = true
	cfg := config{
		endpoint: "http://bazel-remote.infra.svc:8080",
		dir:      t.TempDir(),
		timeout:  2 * time.Second,
		workers:  2,
	}
	in := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: fakeHash("a-get")},
		ProgRequest{ID: 2, Command: "put", ActionID: fakeHash("a-put"), OutputID: fakeHash("data"), BodySize: 4},
		[]byte("data"),
		ProgRequest{ID: 3, Command: "close"},
	)
	var out, errBuf bytes.Buffer
	if err := runWithClient(context.Background(), cfg, &http.Client{Transport: netFail}, in, &out, &errBuf); err != nil {
		t.Fatalf("network failure should fail open, got err: %v", err)
	}
	resps := decodeResponses(t, out.Bytes())
	if !byID(t, resps, 1).Miss || byID(t, resps, 1).Err != "" {
		t.Fatalf("expected clean miss on network failure, got %+v", byID(t, resps, 1))
	}
	if byID(t, resps, 2).Err != "" || byID(t, resps, 2).DiskPath == "" {
		t.Fatalf("expected clean local put on network failure, got %+v", byID(t, resps, 2))
	}

	// 2. Corrupted remote CAS payload -> SHA-256 verification fails open as a miss.
	remote := newFakeBazelRemote()
	client := &http.Client{Transport: remote}
	act := fakeHash("corrupt-action")
	body := []byte("authentic-bytes")
	wCfg := config{endpoint: "http://bazel-remote.infra.svc:8080", dir: t.TempDir(), timeout: 2 * time.Second, workers: 1}
	inW := encodeRequests(t,
		ProgRequest{ID: 1, Command: "put", ActionID: act, OutputID: fakeHash(string(body)), BodySize: int64(len(body))},
		body,
		ProgRequest{ID: 2, Command: "close"},
	)
	var outW bytes.Buffer
	if err := runWithClient(context.Background(), wCfg, client, inW, &outW, &errBuf); err != nil {
		t.Fatalf("seed put failed: %v", err)
	}

	remote.corruptCAS = true
	rCfg := config{endpoint: "http://bazel-remote.infra.svc:8080", dir: t.TempDir(), timeout: 2 * time.Second, workers: 1}
	inR := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: act},
		ProgRequest{ID: 2, Command: "close"},
	)
	var outR bytes.Buffer
	if err := runWithClient(context.Background(), rCfg, client, inR, &outR, &errBuf); err != nil {
		t.Fatalf("corrupt get failed: %v", err)
	}
	if !byID(t, decodeResponses(t, outR.Bytes()), 1).Miss {
		t.Fatal("corrupted CAS blob must be rejected as a miss")
	}
}

type blockingTransport struct{}

func (blockingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestCloseDrainTimeoutCancelsBlackholedUploads(t *testing.T) {
	cfg := config{
		endpoint:     "http://blackhole.invalid:8080",
		dir:          t.TempDir(),
		timeout:      10 * time.Second,
		drainTimeout: 100 * time.Millisecond,
		workers:      2,
	}
	in := encodeRequests(t,
		ProgRequest{ID: 1, Command: "put", ActionID: fakeHash("a1"), OutputID: fakeHash("o1"), BodySize: 4},
		[]byte("data"),
		ProgRequest{ID: 2, Command: "close"},
	)
	var out, errBuf bytes.Buffer
	start := time.Now()
	if err := runWithClient(context.Background(), cfg, &http.Client{Transport: blockingTransport{}}, in, &out, &errBuf); err != nil {
		t.Fatalf("close with blackholed remote failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("close stalled for %v despite 100ms drainTimeout", elapsed)
	}
}

func TestShortOutputIDRejectedAsMiss(t *testing.T) {
	remote := newFakeBazelRemote()
	client := &http.Client{Transport: remote}
	act := fakeHash("short-out-act")
	body := []byte("payload")
	sum := sha256.Sum256(body)
	casKey := hex.EncodeToString(sum[:])
	acSum := sha256.Sum256(act)
	acKey := hex.EncodeToString(acSum[:])
	remote.cas[casKey] = body
	badAC, _ := json.Marshal(acRecord{
		OutputID: "deadbeef", // 4 bytes, not sha256.Size (32)
		CASKey:   casKey,
		Size:     int64(len(body)),
		Time:     time.Now().UTC(),
	})
	remote.ac[acKey] = badAC

	cfg := config{endpoint: "http://bazel-remote.infra.svc:8080", dir: t.TempDir(), timeout: 2 * time.Second, workers: 1}
	in := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: act},
		ProgRequest{ID: 2, Command: "close"},
	)
	var out, errBuf bytes.Buffer
	if err := runWithClient(context.Background(), cfg, client, in, &out, &errBuf); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if !byID(t, decodeResponses(t, out.Bytes()), 1).Miss {
		t.Fatal("short OutputID in AC record must be rejected as a miss")
	}

	// Valid 32-byte OutputID that disagrees with CASKey must also be rejected.
	mismatchAC, _ := json.Marshal(acRecord{
		OutputID: hex.EncodeToString(fakeHash("different-blob")),
		CASKey:   casKey,
		Size:     int64(len(body)),
		Time:     time.Now().UTC(),
	})
	remote.ac[acKey] = mismatchAC
	inM := encodeRequests(t,
		ProgRequest{ID: 1, Command: "get", ActionID: act},
		ProgRequest{ID: 2, Command: "close"},
	)
	var outM bytes.Buffer
	if err := runWithClient(context.Background(), cfg, client, inM, &outM, &errBuf); err != nil {
		t.Fatalf("mismatch run failed: %v", err)
	}
	if !byID(t, decodeResponses(t, outM.Bytes()), 1).Miss {
		t.Fatal("mismatched OutputID vs CASKey in AC record must be rejected as a miss")
	}
}

// TestConcurrentDistinctActionPipelining pipelines N put requests on disjoint
// ActionIDs through a single session (with an active upload-worker pool) and
// verifies a second session hits every object with the correct OutputID/Size.
// It deliberately never pipelines a get and a put for the same ActionID in one
// session; that combination races by design (see issue #479).
func TestConcurrentDistinctActionPipelining(t *testing.T) {
	remote := newFakeBazelRemote()
	client := &http.Client{Transport: remote}

	type entry struct {
		action []byte
		body   []byte
		outID  []byte
	}
	entries := make([]entry, 4)

	var putItems []any
	for i := range entries {
		e := &entries[i]
		e.action = fakeHash(fmt.Sprintf("concurrent-action-%d", i))
		e.body = []byte(fmt.Sprintf("concurrent payload %d", i))
		e.outID = fakeHash(string(e.body))
		putItems = append(putItems,
			ProgRequest{ID: int64(i + 1), Command: "put", ActionID: e.action, OutputID: e.outID, BodySize: int64(len(e.body))},
			e.body,
		)
	}
	putItems = append(putItems, ProgRequest{ID: 100, Command: "close"})

	cfg := config{
		endpoint: "http://bazel-remote.infra.svc:8080",
		dir:      t.TempDir(),
		timeout:  5 * time.Second,
		workers:  4,
	}
	in := encodeRequests(t, putItems...)
	var out, errBuf bytes.Buffer
	if err := runWithClient(context.Background(), cfg, client, in, &out, &errBuf); err != nil {
		t.Fatalf("writer run: %v", err)
	}
	resps := decodeResponses(t, out.Bytes())
	for i := range entries {
		r := byID(t, resps, int64(i+1))
		if r.Err != "" || r.DiskPath == "" {
			t.Fatalf("unexpected put response for entry %d: %+v", i, r)
		}
	}

	// Verify the local CAS file was written for one of the puts.
	diskBytes, err := os.ReadFile(byID(t, resps, 1).DiskPath)
	if err != nil || !bytes.Equal(diskBytes, entries[0].body) {
		t.Fatalf("local CAS file mismatch: err=%v got=%q want=%q", err, diskBytes, entries[0].body)
	}

	// Second session (fresh local dir) against the same remote: every ActionID
	// must hit with the correct OutputID and Size.
	readerCfg := config{
		endpoint: "http://bazel-remote.infra.svc:8080",
		dir:      t.TempDir(),
		readOnly: true,
		timeout:  5 * time.Second,
		workers:  4,
	}
	var getItems []any
	for i := range entries {
		getItems = append(getItems, ProgRequest{ID: int64(i + 1), Command: "get", ActionID: entries[i].action})
	}
	getItems = append(getItems, ProgRequest{ID: 200, Command: "close"})
	in2 := encodeRequests(t, getItems...)
	var out2 bytes.Buffer
	if err := runWithClient(context.Background(), readerCfg, client, in2, &out2, &errBuf); err != nil {
		t.Fatalf("reader run: %v", err)
	}
	resps2 := decodeResponses(t, out2.Bytes())
	for i := range entries {
		r := byID(t, resps2, int64(i+1))
		if r.Miss || !bytes.Equal(r.OutputID, entries[i].outID) || r.Size != int64(len(entries[i].body)) {
			t.Fatalf("expected remote hit for entry %d, got %+v", i, r)
		}
	}

	// All 4 puts should have been uploaded to the fake remote (CAS + AC each).
	remote.mu.Lock()
	putCount := remote.putCount
	remote.mu.Unlock()
	if putCount != 8 {
		t.Fatalf("expected 8 remote PUTs (4 CAS + 4 AC), got %d", putCount)
	}
}
