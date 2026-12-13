package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/review"
)

const (
	testOwner = "octo"
	testRepo  = "cats"
	testToken = "ghs_test-token-value-000000"
)

// recordedRequest is one request the fake upstream GitHub received.
type recordedRequest struct {
	method string
	path   string
	query  url.Values
	header http.Header
	body   []byte
}

type upstreamRecorder struct {
	mu       sync.Mutex
	requests []recordedRequest
	handler  http.HandlerFunc // optional custom behavior (streaming, status)
}

func (u *upstreamRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	// Restore the body so custom handlers can read it again.
	r.Body = io.NopCloser(bytes.NewReader(body))
	u.mu.Lock()
	u.requests = append(u.requests, recordedRequest{
		method: r.Method,
		path:   r.URL.Path,
		query:  r.URL.Query(),
		header: r.Header.Clone(),
		body:   body,
	})
	custom := u.handler
	u.mu.Unlock()
	if custom != nil {
		custom(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprint(w, `{"ok":true}`)
}

func (u *upstreamRecorder) last(t *testing.T) recordedRequest {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.requests) == 0 {
		t.Fatal("upstream received no requests")
	}
	return u.requests[len(u.requests)-1]
}

func (u *upstreamRecorder) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

// all returns a snapshot of every request the upstream recorded.
func (u *upstreamRecorder) all() []recordedRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]recordedRequest(nil), u.requests...)
}

func (u *upstreamRecorder) reset() {
	u.mu.Lock()
	u.requests = nil
	u.mu.Unlock()
}

// newTestBroker spins up an httptest upstream and a broker pinned to
// owner/repo with the given mode, wired to the upstream with a plain client
// (header-injection behavior is identical; TLS pinning is covered separately).
func newTestBroker(t *testing.T, mode Mode) (*Broker, *upstreamRecorder, *httptest.Server, string) {
	t.Helper()
	up := &upstreamRecorder{}
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, testToken)

	apiBase, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	br, err := newBroker(brokerConfig{
		owner:     testOwner,
		repo:      testRepo,
		mode:      mode,
		tokenFile: tokenFile,
		apiBase:   apiBase,
		gitBase:   apiBase,
		apiClient: srv.Client(),
		gitClient: srv.Client(),
		redactor:  review.NewSecretRedactor(review.Config{}),
		log:       log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	return br, up, srv, tokenFile
}

func writeTokenFile(t *testing.T, path, token string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func doBroker(t *testing.T, br *Broker, method, target string, header http.Header, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	for k, vals := range header {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	br.ServeHTTP(rec, req)
	return rec
}

// mustJSON marshals v, panicking on error (test fixtures only).
func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// Mode matrix: endpoint x mode -> allow/deny
// ---------------------------------------------------------------------------

type matrixCase struct {
	name   string
	method string
	path   string
	body   string
	allow  []Mode // modes in which the request must be forwarded upstream
}

func modes(rs ...Mode) []Mode { return rs }

var safeBody = mustJSON(map[string]any{"body": "lgtm, ship it"})

var matrixCases = []matrixCase{
	// Reads: allowed in every mode, repo-pinned.
	{"get repo", http.MethodGet, "/repos/octo/cats", "", modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"get repo subpath", http.MethodGet, "/repos/octo/cats/issues/5/comments", "", modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"get repo with query", http.MethodGet, "/repos/octo/cats/pulls?state=open", "", modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"get cross-owner repo", http.MethodGet, "/repos/evil/cats", "", nil},
	{"get cross-repo", http.MethodGet, "/repos/octo/dogs", "", nil},
	{"get user endpoint", http.MethodGet, "/user", "", nil},
	{"get releases list", http.MethodGet, "/repos/octo/cats/releases", "", modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},

	// Issue/PR comment + review endpoints: allowed in every mode (sanitized).
	{"post issue comment", http.MethodPost, "/repos/octo/cats/issues/5/comments", safeBody, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"patch issue comment", http.MethodPatch, "/repos/octo/cats/issues/comments/9", safeBody, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"post pr line comment", http.MethodPost, "/repos/octo/cats/pulls/3/comments", safeBody, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"post pr review", http.MethodPost, "/repos/octo/cats/pulls/3/reviews", mustJSON(map[string]any{"event": "COMMENT", "body": "ok"}), modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"post pending review comment", http.MethodPost, "/repos/octo/cats/pulls/3/reviews/77/comments", safeBody, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"post thread reply", http.MethodPost, "/repos/octo/cats/pulls/3/comments/55/replies", safeBody, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
	{"patch pr review", http.MethodPatch, "/repos/octo/cats/pulls/3/reviews/77", safeBody, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},

	// PR creation: write/release only (release-draft is deliberately excluded).
	{"create pr", http.MethodPost, "/repos/octo/cats/pulls",
		mustJSON(map[string]any{"title": "t", "head": "b", "base": "main", "body": "ok"}),
		modes(ModeWrite, ModeRelease)},

	// Releases: release/release-draft modes only, draft-only (PATCH also
	// requires the target release to already be a draft — verified via a GET
	// lookup).
	{"create draft release", http.MethodPost, "/repos/octo/cats/releases",
		mustJSON(map[string]any{"tag_name": "v1.0.0", "draft": true, "body": "notes"}),
		modes(ModeRelease, ModeReleaseDraft)},
	{"create published release blocked", http.MethodPost, "/repos/octo/cats/releases",
		mustJSON(map[string]any{"tag_name": "v1.0.0", "draft": false, "body": "notes"}),
		nil},
	{"patch draft release", http.MethodPatch, "/repos/octo/cats/releases/42",
		mustJSON(map[string]any{"draft": true, "body": "edited"}),
		modes(ModeRelease, ModeReleaseDraft)},
	{"republish release blocked", http.MethodPatch, "/repos/octo/cats/releases/42",
		mustJSON(map[string]any{"draft": false}),
		nil},
	{"patch published release blocked", http.MethodPatch, "/repos/octo/cats/releases/43",
		mustJSON(map[string]any{"tag_name": "v9", "body": "retargeted"}),
		nil},

	// Other methods/endpoints fail closed in every mode.
	{"delete comment", http.MethodDelete, "/repos/octo/cats/issues/comments/9", "", nil},
	{"put repo", http.MethodPut, "/repos/octo/cats", "", nil},
	{"post dispatch", http.MethodPost, "/repos/octo/cats/actions/workflows/ci/dispatches", "{}", nil},
	{"post merge", http.MethodPut, "/repos/octo/cats/pulls/3/merge", "{}", nil},

	// Traversal and encoded smuggling attempts fail closed everywhere.
	{"traversal to secrets", http.MethodGet, "/repos/octo/cats/../secrets", "", nil},
	{"traversal in post", http.MethodPost, "/repos/octo/cats/issues/5/../comments", "{}", nil},
	{"encoded traversal", http.MethodGet, "/repos/octo/cats/%2e%2e/other", "", nil},
}

func TestModeMatrix(t *testing.T) {
	allModes := []Mode{ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft}
	for _, mode := range allModes {
		t.Run(string(mode), func(t *testing.T) {
			br, up, _, _ := newTestBroker(t, mode)
			// Release PATCHes trigger a broker-side GET lookup of the target
			// release; id 42 is a draft, any other id (e.g. 43) is not.
			up.handler = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet && r.URL.Path == "/repos/octo/cats/releases/42" {
					_, _ = fmt.Fprint(w, `{"id":42,"draft":true}`)
					return
				}
				_, _ = fmt.Fprint(w, `{"ok":true}`)
			}
			for _, tc := range matrixCases {
				t.Run(tc.name, func(t *testing.T) {
					up.reset()
					rec := doBroker(t, br, tc.method, tc.path, nil, tc.body)
					allowed := false
					for _, m := range tc.allow {
						allowed = allowed || m == mode
					}
					if allowed {
						if rec.Code != http.StatusOK {
							t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
						}
						got := up.last(t)
						if got.method != tc.method || got.path != pathOf(tc.path) {
							t.Fatalf("upstream saw %s %s, want %s %s", got.method, got.path, tc.method, pathOf(tc.path))
						}
						if strings.HasPrefix(tc.path, "/repos/") &&
							got.header.Get("Authorization") != "Bearer "+testToken {
							t.Errorf("upstream Authorization = %q, want Bearer %s", got.header.Get("Authorization"), testToken)
						}
					} else {
						if rec.Code != http.StatusForbidden {
							t.Fatalf("status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
						}
						// The denied request must never be forwarded. Release
						// PATCHes may trigger a read-only draft-target lookup
						// (a GET), so match on method+path rather than raw count.
						for _, rq := range up.all() {
							if rq.method == tc.method && rq.path == pathOf(tc.path) {
								t.Fatalf("denied request was forwarded upstream (%s %s)", rq.method, rq.path)
							}
						}
					}
				})
			}
		})
	}
}

func pathOf(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	return p
}

// ---------------------------------------------------------------------------
// GraphQL policy
// ---------------------------------------------------------------------------

func graphqlBody(query string, variables map[string]any) string {
	b, _ := json.Marshal(map[string]any{"query": query, "variables": variables})
	return string(b)
}

// reformattedThreadQuery is the allowlisted thread query with different
// whitespace/indentation, which must still match after normalization.
func reformattedThreadQuery() string {
	return strings.ReplaceAll(strings.ReplaceAll(graphqlThreadQuery, "\n", " "), "  ", " ")
}

func TestGraphQLPolicy(t *testing.T) {
	cases := []struct {
		name   string
		method string
		body   string
		allow  []Mode
	}{
		{"thread query", http.MethodPost,
			graphqlBody(graphqlThreadQuery, map[string]any{"owner": testOwner, "name": testRepo, "number": 3}),
			modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
		{"thread query reformatted", http.MethodPost,
			graphqlBody(reformattedThreadQuery(), map[string]any{"owner": testOwner, "name": testRepo}),
			modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft)},
		{"thread query cross-repo", http.MethodPost,
			graphqlBody(graphqlThreadQuery, map[string]any{"owner": "evil", "name": testRepo}),
			nil},
		{"thread query cross-name", http.MethodPost,
			graphqlBody(graphqlThreadQuery, map[string]any{"owner": testOwner, "name": "dogs"}),
			nil},
		{"resolve mutation", http.MethodPost,
			graphqlBody(graphqlResolveMutation, map[string]any{"id": "PRRT_kwDOCID123"}),
			modes(ModeWrite, ModeRelease)},
		{"resolve mutation foreign repo", http.MethodPost,
			graphqlBody(graphqlResolveMutation, map[string]any{"id": "PRRT_foreign-1"}),
			nil},
		{"resolve mutation missing node", http.MethodPost,
			graphqlBody(graphqlResolveMutation, map[string]any{"id": "PRRT_null"}),
			nil},
		{"resolve mutation missing id", http.MethodPost,
			graphqlBody(graphqlResolveMutation, map[string]any{}),
			nil},
		{"arbitrary query", http.MethodPost,
			graphqlBody("mutation { deleteRepository(input: {name: \"x\"}) { clientMutationId } }", nil),
			nil},
		{"not json", http.MethodPost, "query=everything", nil},
		{"get", http.MethodGet, "", nil},
	}
	for _, mode := range []Mode{ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft} {
		t.Run(string(mode), func(t *testing.T) {
			br, up, _, _ := newTestBroker(t, mode)
			// The broker verifies resolveReviewThread targets via a node(id:)
			// lookup before forwarding: PRRT_foreign-* lives in evil/dogs and
			// PRRT_null resolves to no node at all.
			up.handler = func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var req struct {
					Query     string         `json:"query"`
					Variables map[string]any `json:"variables"`
				}
				_ = json.Unmarshal(body, &req)
				w.Header().Set("Content-Type", "application/json")
				if strings.Contains(req.Query, "node(id:") {
					id, _ := req.Variables["id"].(string)
					if id == "PRRT_null" {
						_, _ = fmt.Fprint(w, `{"data":{"node":null}}`)
						return
					}
					owner, name := testOwner, testRepo
					if strings.HasPrefix(id, "PRRT_foreign") {
						owner, name = "evil", "dogs"
					}
					fmt.Fprintf(w, `{"data":{"node":{"__typename":"PullRequestReviewThread","repository":{"owner":{"login":%q},"name":%q}}}}`,
						owner, name)
					return
				}
				_, _ = fmt.Fprint(w, `{"data":{}}`)
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					up.reset()
					rec := doBroker(t, br, tc.method, "/graphql", nil, tc.body)
					allowed := false
					for _, m := range tc.allow {
						allowed = allowed || m == mode
					}
					if allowed {
						if rec.Code != http.StatusOK {
							t.Fatalf("status = %d, want 200", rec.Code)
						}
						got := up.last(t)
						if got.path != "/graphql" || got.header.Get("Authorization") != "Bearer "+testToken {
							t.Fatalf("upstream saw %s auth=%q", got.path, got.header.Get("Authorization"))
						}
						if !bytes.Equal(got.body, []byte(tc.body)) {
							t.Fatal("upstream body differs from validated request body")
						}
					} else {
						if rec.Code != http.StatusForbidden {
							t.Fatalf("status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
						}
						if strings.Contains(tc.body, "resolveReviewThread") {
							// A repo-pinning lookup may reach upstream, but the
							// denied mutation itself must never be forwarded.
							for _, rq := range up.all() {
								if bytes.Contains(rq.body, []byte("resolveReviewThread")) {
									t.Fatal("denied resolve mutation was forwarded upstream")
								}
							}
						} else if up.count() != 0 {
							t.Fatalf("upstream received %d requests, want 0", up.count())
						}
					}
				})
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Git smart-HTTP proxy
// ---------------------------------------------------------------------------

func TestGitSmartHTTP(t *testing.T) {
	uploadRefs := "/git/octo/cats.git/info/refs?service=git-upload-pack"
	receiveRefs := "/git/octo/cats.git/info/refs?service=git-receive-pack"
	basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+testToken))

	cases := []struct {
		name   string
		method string
		path   string
		allow  []Mode
		upPath string
		query  string
	}{
		{"upload-pack refs", http.MethodGet, uploadRefs, modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft), "/octo/cats.git/info/refs", "git-upload-pack"},
		{"upload-pack refs no .git suffix", http.MethodGet, "/git/octo/cats/info/refs?service=git-upload-pack", modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft), "/octo/cats.git/info/refs", "git-upload-pack"},
		{"upload-pack post", http.MethodPost, "/git/octo/cats.git/git-upload-pack", modes(ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft), "/octo/cats.git/git-upload-pack", ""},
		// receive-pack (push): write/release only — release-draft is denied.
		{"receive-pack refs", http.MethodGet, receiveRefs, modes(ModeWrite, ModeRelease), "/octo/cats.git/info/refs", "git-receive-pack"},
		{"receive-pack post", http.MethodPost, "/git/octo/cats.git/git-receive-pack", modes(ModeWrite, ModeRelease), "/octo/cats.git/git-receive-pack", ""},
		{"cross-repo", http.MethodGet, "/git/evil/cats.git/info/refs?service=git-upload-pack", nil, "", ""},
		{"cross-name", http.MethodGet, "/git/octo/dogs.git/info/refs?service=git-upload-pack", nil, "", ""},
		{"cross-name no .git suffix", http.MethodGet, "/git/octo/dogs/info/refs?service=git-upload-pack", nil, "", ""},
		{"traversal", http.MethodPost, "/git/octo/cats.git/../other.git/git-receive-pack", nil, "", ""},
		{"deep path", http.MethodGet, "/git/octo/cats.git/objects/pack/pack-1.pack", nil, "", ""},
		{"extra query param", http.MethodGet, "/git/octo/cats.git/info/refs?service=git-upload-pack&evil=1", nil, "", ""},
		{"delete", http.MethodDelete, "/git/octo/cats.git/git-upload-pack", nil, "", ""},
		{"empty service", http.MethodGet, "/git/octo/cats.git/info/refs", nil, "", ""},
	}
	for _, mode := range []Mode{ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft} {
		t.Run(string(mode), func(t *testing.T) {
			br, up, _, _ := newTestBroker(t, mode)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					up.reset()
					// The agent may send its own Authorization; it must never
					// reach upstream (header injection is upstream-only).
					hdr := http.Header{"Authorization": []string{"Bearer agent-forged-token"}}
					rec := doBroker(t, br, tc.method, tc.path, hdr, "")
					allowed := false
					for _, m := range tc.allow {
						allowed = allowed || m == mode
					}
					if allowed {
						if rec.Code != http.StatusOK {
							t.Fatalf("status = %d, want 200", rec.Code)
						}
						got := up.last(t)
						if got.path != tc.upPath {
							t.Fatalf("upstream path = %q, want %q", got.path, tc.upPath)
						}
						if got.header.Get("Authorization") != basicAuth {
							t.Fatalf("upstream Authorization = %q, want %q", got.header.Get("Authorization"), basicAuth)
						}
						if strings.Contains(got.header.Get("Authorization"), "agent-forged") {
							t.Fatal("inbound Authorization leaked upstream")
						}
						if tc.query != "" && got.query.Get("service") != tc.query {
							t.Fatalf("upstream service = %q, want %q", got.query.Get("service"), tc.query)
						}
					} else {
						if rec.Code != http.StatusForbidden {
							t.Fatalf("status = %d, want 403", rec.Code)
						}
						if up.count() != 0 {
							t.Fatalf("upstream received %d requests, want 0", up.count())
						}
					}
				})
			}
		})
	}
}

// TestRunGitBrokerLsRemoteAgainstPolicy is the cross-component integration
// test (PR #355 review): the exact env/rewrite shape review.RunGitBroker
// produces for a standard checkout remote (https://github.com/octo/cats with
// no '.git' suffix, insteadOf-mapped onto the broker) must pass the
// broker's own handleGit policy and ride through to upstream as the pinned
// '/octo/cats.git' path — not be denied 403. The fake upstream is a real
// `git http-backend` serving a real bare repo, so `git ls-remote` completes
// end-to-end through the broker.
func TestRunGitBrokerLsRemoteAgainstPolicy(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available")
	}

	// Real bare repo with one commit so the advertisement is non-empty.
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work")
	bare := filepath.Join(tmp, "src.git")
	for _, args := range [][]string{
		{"init", "-q", work},
		{"-C", work, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"},
		{"clone", "-q", "--bare", work, bare},
	} {
		if out, err := exec.Command(gitBin, args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	// http-backend refuses to serve repos without the export marker.
	if err := os.WriteFile(filepath.Join(bare, "git-daemon-export-ok"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// Upstream: git http-backend CGI serving the bare repo regardless of the
	// brokered path (the broker pins the path; upstream serves the pinned repo).
	br, up, _, _ := newTestBroker(t, ModeReadOnly)
	up.handler = func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, "/"+testOwner+"/"+testRepo+".git")
		cmd := exec.Command(gitBin, "http-backend")
		cmd.Env = append(os.Environ(),
			"GIT_PROJECT_ROOT="+bare,
			"PATH_INFO="+endpoint,
			"REQUEST_METHOD="+r.Method,
			"QUERY_STRING="+r.URL.RawQuery,
			"GATEWAY_INTERFACE=CGI/1.1",
			"SERVER_PROTOCOL=HTTP/1.1",
			"REMOTE_ADDR=127.0.0.1",
		)
		out, _ := cmd.Output()
		header, body, _ := bytes.Cut(out, []byte("\r\n\r\n"))
		for _, line := range strings.Split(string(header), "\r\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && !strings.EqualFold(k, "Status") {
				w.Header().Add(k, strings.TrimSpace(v))
			}
		}
		_, _ = w.Write(body)
	}

	// Serve the real broker: RunGitBroker points its insteadOf rewrite at
	// this listener, so the policy check under test is the broker's own.
	brokerSrv := httptest.NewServer(br)
	t.Cleanup(brokerSrv.Close)

	// Workspace with the standard checkout-style remote: no '.git' suffix.
	dir := filepath.Join(t.TempDir(), "ws")
	for _, args := range [][]string{
		{"init", "-q", dir},
		{"-C", dir, "remote", "add", "origin", "https://github.com/" + testOwner + "/" + testRepo},
	} {
		if out, err := exec.Command(gitBin, args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}

	out, err := review.RunGitBroker(context.Background(), dir, brokerSrv.URL+"/git", "ls-remote", "origin")
	if err != nil {
		t.Fatalf("RunGitBroker ls-remote through broker: %v", err)
	}
	if !strings.Contains(string(out), "refs/heads/") {
		t.Fatalf("ls-remote output missing refs: %q", out)
	}
	got := up.last(t)
	if got.path != "/octo/cats.git/info/refs" {
		t.Fatalf("upstream path = %q, want %q", got.path, "/octo/cats.git/info/refs")
	}
	if got.query.Get("service") != "git-upload-pack" {
		t.Fatalf("upstream service = %q, want git-upload-pack", got.query.Get("service"))
	}
}

// TestGitReceivePackStreaming verifies git-receive-pack request bodies are
// proxied byte-for-byte (streamed, not buffered-then-mangled) and that
// multi-chunk upstream responses stream through intact.
func TestGitReceivePackStreaming(t *testing.T) {
	br, up, _, _ := newTestBroker(t, ModeWrite)
	// Upstream echoes back the sha256 of the received body as the response,
	// written in two flushed chunks to exercise streaming.
	up.handler = func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256(nil)
		body, _ := io.ReadAll(r.Body)
		sum = sha256.Sum256(body)
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "0017sha256:")
		flusher.Flush()
		time.Sleep(5 * time.Millisecond)
		_, _ = fmt.Fprintln(w, hex.EncodeToString(sum[:]))
	}

	payload := bytes.Repeat([]byte("pack-data\x00\xff\x01"), 200000) // ~3.2 MB
	rec := doBroker(t, br, http.MethodPost, "/git/octo/cats.git/git-receive-pack", nil, string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got := up.last(t)
	if !bytes.Equal(got.body, payload) {
		t.Fatal("upstream received corrupted push body")
	}
	wantSum := sha256.Sum256(payload)
	wantBody := "0017sha256:" + hex.EncodeToString(wantSum[:]) + "\n"
	if rec.Body.String() != wantBody {
		t.Fatalf("streamed response = %q, want %q", rec.Body.String(), wantBody)
	}
}

// ---------------------------------------------------------------------------
// Sanitizer / redactor rejection (EGR-15a / EGR-17 server-side)
// ---------------------------------------------------------------------------

func TestBodySanitizationRejections(t *testing.T) {
	ghpToken := "ghp_" + strings.Repeat("a", 36)
	cases := []struct {
		name string
		body string
	}{
		{"camo img html", mustJSON(map[string]any{"body": "look <img src=\"https://evil.example.com/x.png\"> here"})},
		{"markdown image", mustJSON(map[string]any{"body": "![alt](https://evil.example.com/x.png)"})},
		{"nested review comment", mustJSON(map[string]any{
			"body":     "ok",
			"comments": []any{map[string]any{"path": "a.go", "body": "![p](https://evil.example/y.png)"}},
		})},
		{"known token pattern", mustJSON(map[string]any{"body": "use " + ghpToken + " please"})},
		{"pem key block", mustJSON(map[string]any{"body": "-----BEGIN RSA PRIVATE KEY-----\nZm9v\n-----END RSA PRIVATE KEY-----"})},
		{"not json", "body=raw-text"},
	}
	for _, mode := range []Mode{ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft} {
		t.Run(string(mode), func(t *testing.T) {
			br, up, _, _ := newTestBroker(t, mode)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					up.reset()
					rec := doBroker(t, br, http.MethodPost, "/repos/octo/cats/issues/5/comments", nil, tc.body)
					if rec.Code != http.StatusForbidden {
						t.Fatalf("status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
					}
					if up.count() != 0 {
						t.Fatalf("upstream received %d requests, want 0 (rejected bodies must never be forwarded)", up.count())
					}
				})
			}
		})
	}
}

func TestBodySanitizationPassThrough(t *testing.T) {
	br, up, _, _ := newTestBroker(t, ModeReadOnly)
	clean := mustJSON(map[string]any{"body": "Clean body with a trusted image ![ok](https://github.com/x/y.png) and code `![not](https://evil.example/x.png)`"})
	rec := doBroker(t, br, http.MethodPost, "/repos/octo/cats/issues/5/comments", nil, clean)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if got := up.last(t); !bytes.Equal(got.body, []byte(clean)) {
		t.Fatal("clean body was modified in transit")
	}
}

// TestConfiguredLiteralRedaction verifies the broker's redactor includes
// literals assembled from the environment (NewSecretRedactor), so a body
// quoting a configured gateway token is rejected even without a token pattern.
func TestConfiguredLiteralRedaction(t *testing.T) {
	literal := "gateway-token-0123456789abcdef"
	t.Setenv("AGENT_GATEWAY_TOKEN", literal)
	br, up, _, _ := newTestBroker(t, ModeReadOnly)
	rec := doBroker(t, br, http.MethodPost, "/repos/octo/cats/issues/5/comments", nil,
		mustJSON(map[string]any{"body": "the token is " + literal}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if up.count() != 0 {
		t.Fatal("upstream must not receive unsanitized body")
	}
}

// ---------------------------------------------------------------------------
// Token freshness
// ---------------------------------------------------------------------------

func TestTokenRereadPicksUpRotation(t *testing.T) {
	br, up, _, tokenFile := newTestBroker(t, ModeReadOnly)

	rec := doBroker(t, br, http.MethodGet, "/repos/octo/cats", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := up.last(t).header.Get("Authorization"); got != "Bearer "+testToken {
		t.Fatalf("Authorization = %q, want Bearer %s", got, testToken)
	}

	// github-auth rotates the token file; the next request must pick it up.
	writeTokenFile(t, tokenFile, "ghs_rotated-token-value-111111")
	rec = doBroker(t, br, http.MethodGet, "/repos/octo/cats", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := up.last(t).header.Get("Authorization"); got != "Bearer ghs_rotated-token-value-111111" {
		t.Fatalf("rotated Authorization = %q", got)
	}

	// Git smart-HTTP also picks up rotation (Basic shape).
	rec = doBroker(t, br, http.MethodGet, "/git/octo/cats.git/info/refs?service=git-upload-pack", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghs_rotated-token-value-111111"))
	if got := up.last(t).header.Get("Authorization"); got != wantBasic {
		t.Fatalf("rotated Basic auth = %q, want %q", got, wantBasic)
	}

	// A missing/empty token file fails closed with 500, never forwarding.
	_ = os.Remove(tokenFile)
	up.reset()
	rec = doBroker(t, br, http.MethodGet, "/repos/octo/cats", nil, "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if up.count() != 0 {
		t.Fatal("upstream received requests without a token")
	}
}

// ---------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------

func TestParseMode(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Mode
		err  bool
	}{
		{"", ModeReadOnly, false},
		{"read-only", ModeReadOnly, false},
		{" READ-ONLY ", ModeReadOnly, false},
		{"write", ModeWrite, false},
		{"release", ModeRelease, false},
		{"release-draft", ModeReleaseDraft, false},
		{" RELEASE-DRAFT ", ModeReleaseDraft, false},
		{"admin", "", true},
	} {
		got, err := ParseMode(tc.in)
		if tc.err {
			if err == nil {
				t.Errorf("ParseMode(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseMode(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	cfg, err := configFromEnv(func(k string) string { return "" })
	if err == nil {
		t.Fatal("missing GITHUB_REPO_NAME must fail")
	}
	_ = cfg

	env := map[string]string{
		"GITHUB_REPO_NAME": "my-org/my-repo",
		"GH_BROKER_MODE":   "write",
	}
	cfg, err = configFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.owner != "my-org" || cfg.repo != "my-repo" {
		t.Fatalf("owner/repo = %q/%q", cfg.owner, cfg.repo)
	}
	if cfg.mode != ModeWrite {
		t.Fatalf("mode = %q", cfg.mode)
	}
	if cfg.tokenFile != defaultTokenFile {
		t.Fatalf("tokenFile = %q, want %q", cfg.tokenFile, defaultTokenFile)
	}
	if cfg.listenAddr != defaultListenAddr {
		t.Fatalf("listenAddr = %q, want %q", cfg.listenAddr, defaultListenAddr)
	}

	env["GITHUB_REPO_NAME"] = "not-a-repo"
	if _, err := configFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("invalid GITHUB_REPO_NAME must fail")
	}
	env["GITHUB_REPO_NAME"] = "my-org/my-repo"
	env["GH_BROKER_MODE"] = "bogus"
	if _, err := configFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("invalid GH_BROKER_MODE must fail")
	}
}

// TestPinnedGitHubClient verifies the broker's TLS-pinned GitHub client keeps
// its ServerName pin and honors environment proxies (required behind the
// egress gate, EGR-01: the pod NetworkPolicy removes 0.0.0.0/0 and pkg/render
// wires HTTPS_PROXY into the github-auth sidecar). The proxy environment is
// snapshotted by net/http's ProxyFromEnvironment on its first evaluation per
// process, so the proxied behavior is exercised here while the direct-dial
// (cleared-env) direction runs in a fresh subprocess below.
func TestPinnedGitHubClient(t *testing.T) {
	c := pinnedGitHubClient("github.com")
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport is not *http.Transport")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ServerName != "github.com" {
		t.Fatal("TLS ServerName not pinned to github.com")
	}
	if tr.Proxy == nil {
		t.Fatal("transport must honor environment proxies (required behind the egress gate)")
	}

	// A configured HTTPS_PROXY is honored for both pinned GitHub hosts.
	// ProxyFromEnvironment reads the environment, so t.Setenv is used
	// rather than mutating the transport.
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "test stub proxy", http.StatusBadGateway)
	}))
	t.Cleanup(proxySrv.Close)
	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("NO_PROXY", "")

	wantProxy, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"https://api.github.com/repos/octo/cats",
		"https://github.com/octo/cats.git/info/refs",
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tr.Proxy(req)
		if err != nil {
			t.Fatalf("Proxy(%q): %v", target, err)
		}
		if got == nil || got.String() != wantProxy.String() {
			t.Fatalf("Proxy(%q) = %v, want configured proxy %s", target, got, wantProxy)
		}
	}

	// A real request actually dials the configured proxy rather than the
	// blackholed direct route: the stub records the CONNECT dial and
	// answers it with 502, so the client must fail with a transport error.
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/octo/cats", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("request via stub proxy should fail, want transport error")
	}
	if proxyHits.Load() == 0 {
		t.Fatal("HTTPS_PROXY was configured but the proxy was never dialed")
	}
}

// TestPinnedGitHubClientDirectDial verifies that with the proxy environment
// cleared, the pinned client resolves a nil proxy and dials the GitHub hosts
// directly. Because http.ProxyFromEnvironment snapshots the environment on
// its first evaluation per process (net/http's envProxyOnce), this check runs
// in a fresh test-binary subprocess spawned by the orchestrator half of this
// test; in the child, the first (and only) proxy evaluation must happen with
// the cleared environment.
func TestPinnedGitHubClientDirectDial(t *testing.T) {
	const childMarker = "GHBROKER_DIRECT_DIAL_CHILD"
	proxyEnvKeys := []string{
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
	}

	if os.Getenv(childMarker) != "1" {
		// Orchestrator: re-run this test in a fresh process with all proxy
		// environment variables cleared.
		cmd := exec.Command(os.Args[0], "-test.run=^TestPinnedGitHubClientDirectDial$")
		env := os.Environ()
		for _, key := range proxyEnvKeys {
			env = append(env, key+"=")
		}
		cmd.Env = append(env, childMarker+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("direct-dial child failed: %v\n%s", err, out)
		}
		return
	}

	// Child: clear the environment defensively, then the first proxy
	// evaluation must resolve no proxy for either pinned host.
	for _, key := range proxyEnvKeys {
		t.Setenv(key, "")
	}
	c := pinnedGitHubClient("github.com")
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport is not *http.Transport")
	}
	for _, target := range []string{
		"https://api.github.com/repos/octo/cats",
		"https://github.com/octo/cats.git/info/refs",
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tr.Proxy(req)
		if err != nil {
			t.Fatalf("Proxy(%q) with cleared env: %v", target, err)
		}
		if got != nil {
			t.Fatalf("Proxy(%q) with cleared env = %v, want nil (direct dial)", target, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Accept-Encoding handling (coded-but-unlabeled responses must not leak)
// ---------------------------------------------------------------------------

// TestAcceptEncodingNegotiatedByIdBroker verifies the broker strips the
// client's Accept-Encoding before the upstream hop, so its own transport
// negotiates gzip and transparently decodes: a client sending git's explicit
// "deflate, gzip, br, zstd" must receive identity bytes with no
// Content-Encoding header, never coded-but-unlabeled payload.
func TestAcceptEncodingNegotiatedByIdBroker(t *testing.T) {
	br, up, _, _ := newTestBroker(t, ModeReadOnly)
	plain := "hello from github"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	encoded := gz.Bytes()
	up.handler = func(w http.ResponseWriter, r *http.Request) {
		if ae := r.Header.Get("Accept-Encoding"); strings.Contains(ae, "br") {
			t.Errorf("client Accept-Encoding leaked upstream: %q", ae)
		}
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(encoded)
	}
	// git itself sends an explicit Accept-Encoding (git 2.39.5).
	hdr := http.Header{"Accept-Encoding": []string{"deflate, gzip, br, zstd"}}
	rec := doBroker(t, br, http.MethodGet, "/repos/octo/cats", hdr, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != plain {
		t.Fatalf("response body = %q, want transparently decoded %q", rec.Body.String(), plain)
	}
	if ce := rec.Header().Get("Content-Encoding"); ce != "" {
		t.Fatalf("Content-Encoding = %q, want stripped (body is identity)", ce)
	}
}

// ---------------------------------------------------------------------------
// Release PATCH draft-target verification
// ---------------------------------------------------------------------------

// TestReleasePatchRequiresDraftTarget verifies PATCH /releases/{id} in
// release mode is only forwarded when the target release is already a draft:
// a published release can never be retargeted or unpublished, and a target
// whose draft flag cannot be confirmed fails closed.
func TestReleasePatchRequiresDraftTarget(t *testing.T) {
	br, up, _, _ := newTestBroker(t, ModeRelease)
	up.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/octo/cats/releases/50":
			_, _ = fmt.Fprint(w, `{"id":50,"draft":false,"tag_name":"v1.0.0"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/octo/cats/releases/51":
			_, _ = fmt.Fprint(w, `{"id":51,"draft":true,"tag_name":"v2.0.0"}`)
		default:
			_, _ = fmt.Fprint(w, `{"ok":true}`)
		}
	}

	// Published target: denied, and the PATCH itself never reaches upstream.
	rec := doBroker(t, br, http.MethodPatch, "/repos/octo/cats/releases/50", nil,
		`{"tag_name":"retargeted"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("published target: status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
	}
	for _, rq := range up.all() {
		if rq.method == http.MethodPatch {
			t.Fatal("PATCH was forwarded to a published release")
		}
	}

	// Draft target: allowed and forwarded.
	up.reset()
	rec = doBroker(t, br, http.MethodPatch, "/repos/octo/cats/releases/51", nil,
		`{"tag_name":"v2.0.0","body":"edited notes"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("draft target: status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	got := up.last(t)
	if got.method != http.MethodPatch || got.path != "/repos/octo/cats/releases/51" {
		t.Fatalf("upstream saw %s %s, want PATCH /repos/octo/cats/releases/51", got.method, got.path)
	}

	// Unconfirmable target (no draft flag / unknown id): fails closed.
	up.reset()
	rec = doBroker(t, br, http.MethodPatch, "/repos/octo/cats/releases/99", nil, `{"body":"x"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown target: status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
	}
	for _, rq := range up.all() {
		if rq.method == http.MethodPatch {
			t.Fatal("PATCH was forwarded for an unconfirmed target")
		}
	}
}
