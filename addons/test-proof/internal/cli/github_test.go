package cli_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/cli"
)

// The github backend (#461) is exercised against a fake GitHub REST API
// (httptest): the attestations API for proofs and the Check Runs API for
// in-flight detection (§4 backend mapping).

const ghTestRef = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

// ---------- fake GitHub API ----------

type postedAttestation struct {
	path  string
	authz string
	body  map[string]any
}

type fakeGitHubAPI struct {
	t *testing.T

	mu           sync.Mutex
	posts        []postedAttestation
	checkRuns    []map[string]any // served for check-runs; nil → empty list
	attestStatus int              // status for POST attestations (default 201)
	checkErr     int              // status for check-runs (default 200)
	failAll      int              // non-zero: fail every request with this status

	// attestItems, when non-nil, is served verbatim for attestation
	// listings (bypassing attestations, e.g. to serve a bogus bundle).
	attestItems []map[string]any
	// checkRunsFor scripts check-run responses per probe (1-based); nil
	// falls back to checkRuns.
	checkRunsFor func(probe int) []map[string]any
	probes       int

	// attestations is swapped by tests to script pending→attested polling.
	attestations func() []map[string]any
}

func newFakeGitHubAPI(t *testing.T) (*fakeGitHubAPI, *httptest.Server) {
	t.Helper()
	f := &fakeGitHubAPI{t: t, attestStatus: http.StatusCreated}
	f.attestations = func() []map[string]any { return nil }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failAll != 0 {
			w.WriteHeader(f.failAll)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		base := "/repos/" + testRepo
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, base+"/attestations/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.posts = append(f.posts, postedAttestation{
				path: r.URL.Path, authz: r.Header.Get("Authorization"), body: body,
			})
			w.WriteHeader(f.attestStatus)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/attestations/"):
			var items []map[string]any
			if f.attestItems != nil {
				items = f.attestItems
			} else {
				items = f.attestations()
			}
			if items == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(items)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/commits/"):
			if f.checkErr != 0 {
				w.WriteHeader(f.checkErr)
				return
			}
			f.probes++
			runs := f.checkRuns
			if f.checkRunsFor != nil {
				runs = f.checkRunsFor(f.probes)
			}
			if runs == nil {
				runs = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"check_runs": runs})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeGitHubAPI) setAttestations(payloads ...claims.ClaimPayload) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]map[string]any, 0, len(payloads))
	for _, p := range payloads {
		items = append(items, map[string]any{"bundle": sigstoreBundleB64(f.t, p)})
	}
	f.attestations = func() []map[string]any { return items }
}

func (f *fakeGitHubAPI) setAttestItems(items []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attestItems = items
}

// sigstoreBundleB64 builds a base64 Sigstore-bundle-shaped object carrying
// the payload in a top-level dsseEnvelope, like the attestations API returns.
func sigstoreBundleB64(t *testing.T, payload claims.ClaimPayload) string {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	bundle := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": map[string]any{
			"payloadType": claims.PayloadType,
			"payload":     base64.StdEncoding.EncodeToString(body),
			"signatures": []map[string]string{{
				"keyid": "ed25519:" + strings.Repeat("ab", 16),
				"sig":   base64.StdEncoding.EncodeToString([]byte("sigstore-bundle-signature")),
			}},
		},
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func newGitHubTestBackend(t *testing.T, apiURL string) *cli.GitHubBackend {
	t.Helper()
	b, err := cli.NewGitHubBackend(cli.GitHubOptions{
		Repo: testRepo, APIURL: apiURL, Token: "read-token", Ref: ghTestRef,
	})
	if err != nil {
		t.Fatalf("new github backend: %v", err)
	}
	return b
}

func githubVerifyOpts(backend *cli.GitHubBackend, mutate func(*cli.VerifyOptions)) cli.VerifyOptions {
	opts := cli.VerifyOptions{
		Repo: testRepo, GitTree: testTree, Kind: testKind, Command: testCmd,
		Backend: backend, PollInterval: 5 * time.Millisecond,
	}
	if mutate != nil {
		mutate(&opts)
	}
	return opts
}

// ---------- subject digest ----------

func TestSubjectDigestShape(t *testing.T) {
	d := cli.SubjectDigest(testTree)
	if !strings.HasPrefix(d, "sha256:") || len(d) != len("sha256:")+64 {
		t.Fatalf("SubjectDigest = %q, want sha256:<64 hex>", d)
	}
	if again := cli.SubjectDigest(" " + testTree + " "); again != d {
		t.Fatal("SubjectDigest is not stable under trimming")
	}
	if cli.SubjectDigest(testTree+"x") == d {
		t.Fatal("SubjectDigest collided across trees")
	}
}

// ---------- attest ----------

func TestGitHubAttestPostsPredicateWithSubjectDigest(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	opts := cli.AttestOptions{
		Repo: testRepo, GitTree: testTree, Kind: testKind, Command: testCmd,
		Toolchain: testToolcha, Egress: "blocked", Backend: backend, Token: "oidc-jwt",
	}
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("attest failed (exit %d): %s", code, stderr.String())
	}

	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.posts) != 1 {
		t.Fatalf("expected 1 attestation POST, got %d", len(api.posts))
	}
	p := api.posts[0]
	wantPath := "/repos/" + testRepo + "/attestations/" + strings.TrimPrefix(cli.SubjectDigest(testTree), "sha256:")
	if p.path != wantPath {
		t.Fatalf("POST path = %q, want %q", p.path, wantPath)
	}
	if p.authz != "Bearer oidc-jwt" {
		t.Fatalf("POST Authorization = %q, want the ambient OIDC bearer", p.authz)
	}
	if p.body["predicate_type"] != claims.PayloadType {
		t.Fatalf("predicate_type = %v, want %q", p.body["predicate_type"], claims.PayloadType)
	}
	predB64, _ := p.body["predicate"].(string)
	raw, err := base64.StdEncoding.DecodeString(predB64)
	if err != nil {
		t.Fatalf("predicate is not valid base64: %v", err)
	}
	var got claims.ClaimPayload
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("predicate is not ClaimPayload JSON: %v", err)
	}
	if got.Subject.Repo != testRepo || got.Subject.GitTree != testTree {
		t.Fatalf("unexpected subject: %+v", got.Subject)
	}
	if got.Claim.Kind != testKind || got.Claim.CommandHash != cli.CommandHash(testCmd) ||
		got.Claim.Toolchain != testToolcha || got.Claim.Egress != "blocked" {
		t.Fatalf("unexpected claim: %+v", got.Claim)
	}
	if !strings.Contains(stdout.String(), "subject=sha256:") {
		t.Fatalf("stdout missing subject digest: %q", stdout.String())
	}
}

func TestGitHubAttestRequiresToken(t *testing.T) {
	_, srv := newFakeGitHubAPI(t)
	backend := newGitHubTestBackend(t, srv.URL)
	_, err := backend.Attest(context.Background(), "  ", claims.ClaimPayload{})
	if err == nil || !strings.Contains(err.Error(), "OIDC") {
		t.Fatalf("Attest without a token = %v, want a clear error", err)
	}
}

func TestGitHubAttestServer500Fails(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.attestStatus = http.StatusInternalServerError
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	opts := cli.AttestOptions{
		Repo: testRepo, GitTree: testTree, Kind: testKind, Command: testCmd,
		Backend: backend, Token: "oidc-jwt",
	}
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("attest against a failing API must exit non-zero")
	}
	if !strings.Contains(stderr.String(), "attest failed") {
		t.Fatalf("stderr missing failure reason: %q", stderr.String())
	}
}

// ---------- verify ----------

func TestRunVerifyGitHubBackendHit(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("well-formed attestation must hit, got exit %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "verified proof hit") {
		t.Fatalf("stderr missing hit reason: %q", stderr.String())
	}
}

func TestRunVerifyGitHubBackendCommandHashMismatchIsMiss(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	o := defaultClaimOpts()
	o.cmd = "some other command"
	api.setAttestations(claimPayloadFor(nil, o))
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("mismatched command_hash must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "no verified claim") {
		t.Fatalf("stderr missing miss reason: %q", stderr.String())
	}
}

func TestRunVerifyGitHubBackendExpiredIsMiss(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	o := defaultClaimOpts()
	o.issuedAt = time.Now().Add(-2 * time.Hour)
	o.expiresAt = time.Now().Add(-time.Hour)
	api.setAttestations(claimPayloadFor(nil, o))
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("expired attestation predicate must be a miss, got exit %d", code)
	}
}

func TestRunVerifyGitHubBackendEgressAllowedIsMiss(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	o := defaultClaimOpts()
	o.egress = "allowed"
	api.setAttestations(claimPayloadFor(nil, o))
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("egress=allowed attestation must not be a hit, got exit %d", code)
	}
}

func TestRunVerifyGitHubBackendNoAttestationsIsMiss(t *testing.T) {
	_, srv := newFakeGitHubAPI(t) // 404 on attestations, no check runs
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("missing attestation must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "no verified claim") {
		t.Fatalf("stderr missing miss reason: %q", stderr.String())
	}
}

func TestRunVerifyGitHubBackendServerErrorIsMiss(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	// 500 on every request: fail open (§3.5), exit 1 with reason.
	api.failAll = http.StatusInternalServerError
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("API error must fail open to a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "fail open") {
		t.Fatalf("stderr missing fail-open reason: %q", stderr.String())
	}
}

func TestRunVerifyGitHubBackendUndecodableEntryIsSkipped(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	// A bundle whose DSSE payload does not decode to a ClaimPayload must be
	// skipped (storage is untrusted, §3 invariant 4), reading as a miss.
	bogusBundle := base64.StdEncoding.EncodeToString([]byte(`{"dsseEnvelope":{"payloadType":"x","payload":"not-json"}}`))
	api.setAttestItems([]map[string]any{{"bundle": bogusBundle}})
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("undecodable attestation must be a clean miss, got exit %d", code)
	}
}

// ---------- in-flight detection via Check Runs (§4 backend mapping) ----------

func checkRunStatuses(t *testing.T, backend *cli.GitHubBackend) []string {
	t.Helper()
	res, err := backend.Lookup(context.Background(), cli.Query{Repo: testRepo, GitTree: testTree})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	var out []string
	for _, p := range res.Pending {
		out = append(out, p.Status)
	}
	return out
}

func TestRunVerifyGitHubCheckRunInProgressIsPending(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.checkRuns = []map[string]any{
		{"name": "testproof attest", "status": "in_progress", "html_url": "https://github.example/runs/1"},
		{"name": "ci / unit", "status": "in_progress", "html_url": "https://github.example/runs/2"},
	}
	backend := newGitHubTestBackend(t, srv.URL)

	if got := checkRunStatuses(t, backend); len(got) != 1 || got[0] != "pending" {
		t.Fatalf("in_progress attesting check run must map to one pending lease, got %v", got)
	}

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("in-flight verification must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "in progress") || !strings.Contains(stderr.String(), "--wait") {
		t.Fatalf("stderr missing in-flight reason: %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	pendingOpts := cli.PendingOptions{Repo: testRepo, GitTree: testTree, Backend: backend}
	if code := cli.RunPending(context.Background(), &stdout, &stderr, pendingOpts); code != 0 {
		t.Fatalf("pending listing failed: %s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "https://github.example/runs/1") {
		t.Fatalf("pending listing missing the check-run lease: %q", stdout.String())
	}
}

func TestRunVerifyGitHubCheckRunQueuedIsPending(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.checkRuns = []map[string]any{
		{"name": "TestProof attest", "status": "queued", "html_url": "https://github.example/runs/3"},
	}
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("queued attestation run must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "in progress") {
		t.Fatalf("stderr missing in-flight reason: %q", stderr.String())
	}
}

func TestRunVerifyGitHubCompletedWithoutAttestationIsMiss(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.checkRuns = []map[string]any{
		{"name": "testproof attest", "status": "completed", "conclusion": "failure", "html_url": "https://github.example/runs/4"},
	}
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("completed run without attestation must be a miss, got exit %d", code)
	}
	if strings.Contains(stderr.String(), "in progress") {
		t.Fatalf("completed runs must not read as in-flight: %q", stderr.String())
	}
}

func TestRunVerifyGitHubWaitPollsUntilAttestationAppears(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	// Scripted flip: the attestation listing 404s while the attesting check
	// run is in flight; once the run "completes" (probe 2) the attestation
	// exists.
	var flipped atomic.Bool
	good := sigstoreBundleB64(t, claimPayloadFor(nil, defaultClaimOpts()))
	api.checkRunsFor = func(probe int) []map[string]any {
		// The attestation lands while the first (in_progress) probe is being
		// served: subsequent listings serve the attested bundle.
		flipped.Store(true)
		if probe == 1 {
			return []map[string]any{
				{"name": "testproof attest", "status": "in_progress", "html_url": "https://github.example/runs/5"},
			}
		}
		return nil
	}
	api.attestations = func() []map[string]any {
		if !flipped.Load() {
			return nil
		}
		return []map[string]any{{"bundle": good}}
	}
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	opts := githubVerifyOpts(backend, func(o *cli.VerifyOptions) { o.Wait = 5 * time.Second })
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, opts); code != cli.ExitHit {
		t.Fatalf("--wait must poll until the attestation appears, got exit %d (stderr: %s)", code, stderr.String())
	}
}

func TestRunVerifyGitHubCheckRunsErrorIsFailOpen(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	api.checkErr = http.StatusInternalServerError
	backend := newGitHubTestBackend(t, srv.URL)

	// A failed check-run probe must not discard a successfully fetched
	// attestation (fail open toward hits).
	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("attestation must still hit despite a failed check-run probe, got exit %d (stderr: %s)", code, stderr.String())
	}
}

// ---------- constructor / env wiring ----------

func TestGitHubBackendOptionValidation(t *testing.T) {
	for _, bad := range []cli.GitHubOptions{{Repo: ""}, {Repo: "owner"}, {Repo: "a/b/c"}, {Repo: testRepo, APIURL: "not a url"}, {Repo: testRepo, APIURL: "gopher://x"}} {
		if _, err := cli.NewGitHubBackend(bad); err == nil {
			t.Fatalf("NewGitHubBackend(%+v) accepted bad options", bad)
		}
	}
	if _, err := cli.NewGitHubBackend(cli.GitHubOptions{Repo: testRepo}); err != nil {
		t.Fatalf("NewGitHubBackend with defaults failed: %v", err)
	}
}

func TestNewGitHubBackendFromEnv(t *testing.T) {
	env := map[string]string{
		"GITHUB_TOKEN":   "tok",
		"GITHUB_SHA":     ghTestRef,
		"GITHUB_API_URL": "https://ghe.example.test/api/v3",
	}
	b, err := cli.NewGitHubBackendFromEnv(testRepo, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("NewGitHubBackendFromEnv: %v", err)
	}
	if b == nil {
		t.Fatal("nil backend")
	}
	// GH_TOKEN fallback when GITHUB_TOKEN is unset.
	b2, err := cli.NewGitHubBackendFromEnv(testRepo, func(k string) string {
		if k == "GH_TOKEN" {
			return "gh-tok"
		}
		return ""
	})
	if err != nil || b2 == nil {
		t.Fatalf("NewGitHubBackendFromEnv (GH_TOKEN fallback): %v", err)
	}
}
