package cli_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

type fakeGitHubAPI struct {
	t *testing.T

	mu        sync.Mutex
	requests  []string         // every request served, "METHOD path" (write-path assertions)
	checkRuns []map[string]any // served for check-runs; nil → empty list
	checkErr  int              // status for check-runs (default 200)
	failAll   int              // non-zero: fail every request with this status

	// attestItems, when non-nil, is served verbatim inside the real
	// {"attestations": [...]} listing envelope (bypassing attestations,
	// e.g. to serve a bogus bundle or a bundle_url-only row).
	attestItems []map[string]any
	// rawListingResponse, when non-empty, is served verbatim for attestation
	// listings instead of encoding items (e.g. to serve a wrong-shape body).
	rawListingResponse string
	// bundles serves the bodies behind bundle_url rows: GET /bundles/<id>
	// returns bundles["<id>"].
	bundles map[string]any
	// bundleURLAuthz records the Authorization header of every bundle_url
	// fetch (the token must never ride there).
	bundleURLAuthz []string
	// checkRunsFor scripts check-run responses per probe (1-based); nil
	// falls back to checkRuns.
	checkRunsFor func(probe int) []map[string]any
	probes       int

	// attestations is swapped by tests to script pending→attested polling.
	attestations func() []map[string]any
}

func newFakeGitHubAPI(t *testing.T) (*fakeGitHubAPI, *httptest.Server) {
	t.Helper()
	f := &fakeGitHubAPI{t: t}
	f.attestations = func() []map[string]any { return nil }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		if f.failAll != 0 {
			w.WriteHeader(f.failAll)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		base := "/repos/" + testRepo
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/attestations/"):
			if f.rawListingResponse != "" {
				_, _ = io.WriteString(w, f.rawListingResponse)
				return
			}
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
			// The real API returns a {"attestations": [...]} envelope, never a
			// bare top-level array.
			_ = json.NewEncoder(w).Encode(map[string]any{"attestations": items})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/bundles/"):
			f.bundleURLAuthz = append(f.bundleURLAuthz, r.Header.Get("Authorization"))
			id := strings.TrimPrefix(r.URL.Path, "/bundles/")
			bundle, ok := f.bundles[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(bundle)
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
		items = append(items, attestationItem(f.t, p))
	}
	f.attestations = func() []map[string]any { return items }
}

func (f *fakeGitHubAPI) setAttestItems(items []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attestItems = items
}

// sigstoreBundleObj builds a Sigstore-bundle-shaped object carrying the
// payload in a top-level dsseEnvelope — the shape the real attestations API
// embeds in a listing row (a nested JSON object, never a base64 string).
func sigstoreBundleObj(t *testing.T, payload claims.ClaimPayload) map[string]any {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return map[string]any{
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
}

// attestationItem builds a real-shaped listing row: {"attestations": [...]}
// rows carry an inline bundle object plus repository metadata, mirroring the
// published GitHub REST response schema.
func attestationItem(t *testing.T, payload claims.ClaimPayload) map[string]any {
	t.Helper()
	return map[string]any{
		"bundle":        sigstoreBundleObj(t, payload),
		"repository_id": 1,
		"bundle_url":    "https://example.test/bundle-url-placeholder",
		"initiator":     "octocat",
	}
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

// stubVerifier is a test BundleVerifier: it records every bundle (raw JSON
// bytes) it is asked to verify and returns the scripted error (nil = accept).
type stubVerifier struct {
	err       error
	seenBytes [][]byte
}

func (v *stubVerifier) VerifyBundle(_ context.Context, bundleJSON []byte) error {
	v.seenBytes = append(v.seenBytes, bundleJSON)
	return v.err
}

// newGitHubVerifiedTestBackend builds a github backend with a scripted
// BundleVerifier — the only way attestation candidates can become
// candidates on the verify path (fail closed without a verifier).
func newGitHubVerifiedTestBackend(t *testing.T, apiURL string, verifier cli.BundleVerifier) *cli.GitHubBackend {
	t.Helper()
	b, err := cli.NewGitHubBackend(cli.GitHubOptions{
		Repo: testRepo, APIURL: apiURL, Token: "read-token", Ref: ghTestRef,
		BundleVerifier: verifier,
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

func TestGitHubAttestIsNotImplementedAndNeverTouchesTheAPI(t *testing.T) {
	// GitHub's attestations API (POST /repos/{owner}/{repo}/attestations)
	// requires a fully-formed Sigstore bundle from the Fulcio/Rekor signing
	// flow; until that lands, Attest must fail closed with an explicit
	// not-implemented error and must not send any request at all (an
	// invented route/body can only 404/422 against the real API).
	api, srv := newFakeGitHubAPI(t)
	backend := newGitHubTestBackend(t, srv.URL)

	_, err := backend.Attest(context.Background(), "tok", claims.ClaimPayload{})
	if err == nil || !strings.Contains(err.Error(), "not implemented") || !strings.Contains(err.Error(), "POST /repos/"+testRepo+"/attestations") {
		t.Fatalf("Attest = %v, want an explicit not-implemented error naming the real mint route", err)
	}

	var stdout, stderr bytes.Buffer
	opts := cli.AttestOptions{
		Repo: testRepo, GitTree: testTree, Kind: testKind, Command: testCmd,
		Backend: backend, Token: "oidc-jwt",
	}
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("attest --backend github must exit non-zero until the bundle flow lands")
	}
	if !strings.Contains(stderr.String(), "not implemented") {
		t.Fatalf("stderr missing not-implemented reason: %q", stderr.String())
	}

	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.requests) != 0 {
		t.Fatalf("attest must not reach the network while unimplemented, got requests %v", api.requests)
	}
}

// ---------- verify ----------

func TestRunVerifyGitHubBackendHit(t *testing.T) {
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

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
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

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
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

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
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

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
	bogusBundle := map[string]any{"dsseEnvelope": map[string]any{"payloadType": "x", "payload": "not-json"}}
	api.setAttestItems([]map[string]any{{"bundle": bogusBundle}})
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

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
	// Check-run-derived leases carry no expiry: the zero time must never be
	// printed as lease_expires_at=0001-01-01T00:00:00Z.
	if strings.Contains(stdout.String(), "0001-01-01") {
		t.Fatalf("pending listing must not print a zero lease expiry: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "lease_expires_at=-") {
		t.Fatalf("pending listing missing the no-expiry marker: %q", stdout.String())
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
	good := sigstoreBundleObj(t, claimPayloadFor(nil, defaultClaimOpts()))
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
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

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
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

	// A failed check-run probe must not discard a successfully fetched
	// attestation (fail open toward hits).
	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("attestation must still hit despite a failed check-run probe, got exit %d (stderr: %s)", code, stderr.String())
	}
}

// ---------- listing contract (real GitHub REST shapes) ----------

func TestRunVerifyGitHubListingUsesPrefixedSubjectDigest(t *testing.T) {
	// The real API requires the sha256_subject path parameter to carry the
	// full "sha256:<hex>" digest (URL-escaped).
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("well-formed attestation must hit, got exit %d (stderr: %s)", code, stderr.String())
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	wantPath := "/repos/" + testRepo + "/attestations/" + url.PathEscape(cli.SubjectDigest(testTree))
	var found bool
	for _, r := range api.requests {
		if r == "GET "+wantPath {
			found = true
		}
	}
	if !found {
		t.Fatalf("listing request %q (with the sha256: prefix) was never served; requests: %v", wantPath, api.requests)
	}
}

func TestRunVerifyGitHubBareArrayListingIsRejected(t *testing.T) {
	// A bare top-level array is not the real response shape
	// ({"attestations": [...]}): decoding it must fail closed to a miss,
	// never be trusted.
	api, srv := newFakeGitHubAPI(t)
	api.rawListingResponse = `[{"bundle": {"dsseEnvelope": {"payloadType": "x", "payload": "e30="}}}]`
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("wrong-shape listing must be a clean miss, got exit %d", code)
	}
}

func TestRunVerifyGitHubBundleURLRowIsFollowed(t *testing.T) {
	// Listing rows may carry only a signed bundle_url instead of an inline
	// bundle: the backend must fetch it (without the API token) and verify it.
	api, srv := newFakeGitHubAPI(t)
	good := sigstoreBundleObj(t, claimPayloadFor(nil, defaultClaimOpts()))
	api.bundles = map[string]any{"42": good}
	api.attestItems = []map[string]any{{
		"bundle_url": srv.URL + "/bundles/42",
		"initiator":  "octocat",
	}}
	v := &stubVerifier{}
	backend := newGitHubVerifiedTestBackend(t, srv.URL, v)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("bundle_url row must hit after fetching, got exit %d (stderr: %s)", code, stderr.String())
	}
	if len(v.seenBytes) == 0 {
		t.Fatal("verifier was never consulted for the fetched bundle")
	}
}

func TestRunVerifyGitHubBundleURLFetchOmitsAuthHeader(t *testing.T) {
	// The signed bundle_url is fetched without the backend's Authorization
	// header: $GITHUB_TOKEN must never ride to a non-API host.
	api, srv := newFakeGitHubAPI(t)
	good := sigstoreBundleObj(t, claimPayloadFor(nil, defaultClaimOpts()))
	api.bundles = map[string]any{"43": good}
	api.attestItems = []map[string]any{{"bundle_url": srv.URL + "/bundles/43"}}
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{})

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("bundle_url row must hit, got exit %d (stderr: %s)", code, stderr.String())
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.bundleURLAuthz) == 0 {
		t.Fatal("bundle_url was never fetched")
	}
	for _, authz := range api.bundleURLAuthz {
		if authz != "" {
			t.Fatalf("bundle_url fetch leaked an Authorization header: %q", authz)
		}
	}
}

// ---------- verification gate (§3 invariant 4) ----------

func TestRunVerifyGitHubFailClosedWithoutVerifier(t *testing.T) {
	// No BundleVerifier configured: attestation candidates are unverified,
	// so they are never trusted and verify reads as a clean miss even for a
	// perfectly well-formed predicate.
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	backend := newGitHubTestBackend(t, srv.URL)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("unverified attestation must fail closed to a miss, got exit %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no verified claim") {
		t.Fatalf("stderr missing miss reason: %q", stderr.String())
	}
}

func TestRunVerifyGitHubVerifierErrorIsMiss(t *testing.T) {
	// A bundle that fails cryptographic verification is dropped, never
	// trusted: a well-formed predicate with a rejected bundle must miss.
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	backend := newGitHubVerifiedTestBackend(t, srv.URL, &stubVerifier{err: errors.New("bad signature")})

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitMiss {
		t.Fatalf("bundle verification failure must be a miss, got exit %d", code)
	}
}

func TestRunVerifyGitHubVerifierReceivesListedBundles(t *testing.T) {
	// The gate runs per listed bundle: every bundle served by the listing is
	// passed to the verifier before its predicate can be trusted.
	api, srv := newFakeGitHubAPI(t)
	api.setAttestations(claimPayloadFor(nil, defaultClaimOpts()))
	v := &stubVerifier{}
	backend := newGitHubVerifiedTestBackend(t, srv.URL, v)

	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, githubVerifyOpts(backend, nil)); code != cli.ExitHit {
		t.Fatalf("verified attestation must hit, got exit %d (stderr: %s)", code, stderr.String())
	}
	if len(v.seenBytes) == 0 {
		t.Fatal("verifier was never consulted for the listed bundle")
	}
	var bundle map[string]any
	if err := json.Unmarshal(v.seenBytes[0], &bundle); err != nil {
		t.Fatalf("verifier received non-JSON bundle bytes %q", v.seenBytes[0])
	}
	if _, ok := bundle["dsseEnvelope"]; !ok {
		t.Fatalf("verifier received bytes without the Sigstore bundle object: %q", v.seenBytes[0])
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

func TestNewGitHubBackendPlainHTTPWarning(t *testing.T) {
	// A plain http:// $GITHUB_API_URL on a non-loopback host must print the
	// same class of warning the http backend prints: attestation listings
	// and Check Run state ride the unauthenticated channel.
	var buf bytes.Buffer
	if _, err := cli.NewGitHubBackendWithWarn(cli.GitHubOptions{
		Repo: testRepo, APIURL: "http://ghe.example.test/api/v3",
	}, &buf); err != nil {
		t.Fatalf("NewGitHubBackendWithWarn: %v", err)
	}
	if !strings.Contains(buf.String(), "WARNING") || !strings.Contains(buf.String(), "plain http") {
		t.Fatalf("non-loopback plain http API URL must warn, got %q", buf.String())
	}

	// Loopback http (local dev / GHE on localhost) and https are not warned.
	buf.Reset()
	if _, err := cli.NewGitHubBackendWithWarn(cli.GitHubOptions{
		Repo: testRepo, APIURL: "http://127.0.0.1:8080/api/v3",
	}, &buf); err != nil {
		t.Fatalf("NewGitHubBackendWithWarn: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("loopback http must not warn, got %q", buf.String())
	}
	buf.Reset()
	if _, err := cli.NewGitHubBackendWithWarn(cli.GitHubOptions{
		Repo: testRepo, APIURL: "https://api.github.com",
	}, &buf); err != nil {
		t.Fatalf("NewGitHubBackendWithWarn: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("https must not warn, got %q", buf.String())
	}
}
