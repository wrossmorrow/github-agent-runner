package cli_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/cli"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/httpapi"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

const (
	testRepo    = "wrossmorrow/github-agent-runner"
	testTree    = "9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a"
	testKind    = "test-pass"
	testCmd     = "just check"
	testToolcha = "go1.26.0/linux-amd64"
)

// quietLogger discards server logs in tests.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func envMap(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

// fakeService is an httptest-backed v1/claims service (store + httpapi) with
// an optional published Ed25519 key.
type fakeService struct {
	t      *testing.T
	srv    *httptest.Server
	st     *store.Store
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	keyID  string
	trust  bool // whether the key is in the trusted/published set
	server string
}

func newFakeService(t *testing.T, trust bool) *fakeService {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	st, err := store.Open("", store.DefaultTTL)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var keys map[string]ed25519.PublicKey
	if trust {
		keys = map[string]ed25519.PublicKey{keyID: pub}
	}
	srv := httptest.NewServer(httpapi.NewServer(httpapi.Options{
		Store:       st,
		TrustedKeys: keys,
		Logger:      quietLogger(),
	}).Handler())
	t.Cleanup(srv.Close)
	return &fakeService{t: t, srv: srv, st: st, priv: priv, pub: pub, keyID: keyID, trust: trust, server: srv.URL}
}

// putClaim seals a payload with the service key and stores it directly (the
// store accepts any well-formed envelope; signature verification is a
// consumer-side responsibility).
func (f *fakeService) putClaim(t *testing.T, opts claimOpts) claims.Envelope {
	t.Helper()
	env := sealClaim(t, f.priv, opts)
	if _, err := f.st.Put(context.Background(), env, claimPayloadFor(f.priv, opts)); err != nil {
		t.Fatalf("put claim: %v", err)
	}
	return env
}

type claimOpts struct {
	repo, tree, kind, cmd, toolchain, egress string
	issuedAt, expiresAt                      time.Time
	runURL                                   string
	exitCode                                 int
}

func defaultClaimOpts() claimOpts {
	return claimOpts{repo: testRepo, tree: testTree, kind: testKind, cmd: testCmd, egress: "blocked", issuedAt: time.Now().UTC()}
}

func claimPayloadFor(_ ed25519.PrivateKey, o claimOpts) claims.ClaimPayload {
	return claims.ClaimPayload{
		Subject: claims.Subject{Repo: o.repo, GitTree: o.tree, Commit: "44ef213"},
		Claim: claims.Claim{
			Kind: o.kind, Command: o.cmd, CommandHash: cli.CommandHash(o.cmd),
			Toolchain: o.toolchain, Egress: o.egress, ExitCode: o.exitCode,
		},
		Issuer:   claims.Issuer{WorkflowRef: testRepo + "/.github/workflows/ci.yml@refs/heads/main", RunID: "1", RunURL: o.runURL},
		IssuedAt: o.issuedAt, ExpiresAt: o.expiresAt,
	}
}

func sealClaim(t *testing.T, priv ed25519.PrivateKey, o claimOpts) claims.Envelope {
	t.Helper()
	env, err := claims.Seal(claimPayloadFor(priv, o), priv)
	if err != nil {
		t.Fatalf("seal claim: %v", err)
	}
	return env
}

func newHTTPBackend(t *testing.T, serverURL string) *cli.HTTPBackend {
	t.Helper()
	b, err := cli.NewHTTPBackend(serverURL, nil)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	return b
}

// ---------- command_hash (§2) ----------

func TestCommandHashGolden(t *testing.T) {
	// sha256("just check") — golden value pinning the wire format.
	const golden = "sha256:017092419ea31d5de3fd4b6e7a52b2dd239d134f423f81bd0f5c38992c212208"
	got := cli.CommandHash(testCmd)
	if got != golden {
		t.Fatalf("CommandHash(%q) = %q, want %q", testCmd, got, golden)
	}
	if again := cli.CommandHash(testCmd); again != got {
		t.Fatalf("CommandHash is not stable: %q vs %q", got, again)
	}
	if cli.CommandHash("just check ") == got {
		t.Fatal("CommandHash collided across different commands")
	}
}

// ---------- verify: hit / miss / bypass / TTL / egress / toolchain ----------

func verifyOpts(f *fakeService, mutate func(*cli.VerifyOptions)) cli.VerifyOptions {
	opts := cli.VerifyOptions{
		Repo:         testRepo,
		GitTree:      testTree,
		Kind:         testKind,
		Command:      testCmd,
		Backend:      newHTTPBackend(f.t, f.server),
		PollInterval: 5 * time.Millisecond,
	}
	if mutate != nil {
		mutate(&opts)
	}
	return opts
}

func TestRunVerifyHit(t *testing.T) {
	svc := newFakeService(t, true)
	svc.putClaim(t, defaultClaimOpts())

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitHit {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, cli.ExitHit, stderr.String())
	}
	if !strings.Contains(stderr.String(), "verified proof hit") {
		t.Fatalf("stderr missing hit reason: %q", stderr.String())
	}
}

func TestRunVerifyHitJSON(t *testing.T) {
	svc := newFakeService(t, true)
	runURL := "https://github.com/wrossmorrow/github-agent-runner/actions/runs/42"
	svc.putClaim(t, claimOpts{
		repo: testRepo, tree: testTree, kind: testKind, cmd: testCmd, egress: "blocked", runURL: runURL,
		issuedAt: time.Now().UTC(),
	})

	var stdout, stderr bytes.Buffer
	opts := verifyOpts(svc, func(o *cli.VerifyOptions) { o.JSON = true })
	code := cli.RunVerify(context.Background(), &stdout, &stderr, opts)
	if code != cli.ExitHit {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, cli.ExitHit, stderr.String())
	}
	var res cli.VerifyResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("stdout is not valid JSON %q: %v", stdout.String(), err)
	}
	if res.Result != "hit" || res.Repo != testRepo || res.GitTree != testTree ||
		res.Kind != testKind || res.CommandHash != cli.CommandHash(testCmd) || res.RunURL != runURL {
		t.Fatalf("unexpected JSON result: %+v", res)
	}
}

func TestRunVerifyMissNoClaims(t *testing.T) {
	svc := newFakeService(t, true)
	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("exit code = %d, want %d", code, cli.ExitMiss)
	}
	if !strings.Contains(stderr.String(), "no verified claim") {
		t.Fatalf("stderr missing miss reason: %q", stderr.String())
	}
}

func TestRunVerifyInvalidSignatureIsMiss(t *testing.T) {
	// The row is stored, but its signing key is not published: a tampered or
	// forged row must fail open to a miss (§3 invariant 4).
	svc := newFakeService(t, false)
	svc.putClaim(t, defaultClaimOpts())

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("invalid signature must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "no verified claim") {
		t.Fatalf("stderr missing miss reason: %q", stderr.String())
	}
}

func TestRunVerifyExpiredClaimIsMiss(t *testing.T) {
	svc := newFakeService(t, true)
	o := defaultClaimOpts()
	// Store a claim that is already expired at read time (store keeps rows
	// until GC; the CLI must honor the TTL client-side regardless).
	o.issuedAt = time.Now().Add(-2 * time.Hour)
	o.expiresAt = time.Now().Add(-time.Hour)
	svc.putClaim(t, o)

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("expired claim must be a miss, got exit %d", code)
	}
}

func TestRunVerifyEgressAllowedDoesNotHit(t *testing.T) {
	// §7.4: only deterministic egress-blocked checks may skip CI.
	svc := newFakeService(t, true)
	o := defaultClaimOpts()
	o.egress = "allowed"
	svc.putClaim(t, o)

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("egress=allowed claim must not be a hit, got exit %d", code)
	}
}

func TestRunVerifyEgressEmptyDoesNotHit(t *testing.T) {
	// §7.4: a hand-crafted or pre-signed payload that omits the egress tag
	// must not count as a hit — only an explicit egress: "blocked" does.
	svc := newFakeService(t, true)
	o := defaultClaimOpts()
	o.egress = ""
	svc.putClaim(t, o)

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("claim with empty egress must not be a hit, got exit %d", code)
	}
}

func TestRunVerifyNonZeroExitCodeDoesNotHit(t *testing.T) {
	// A signature-valid, egress-blocked claim that records a failed command
	// (exit_code != 0) is self-contradictory evidence of a pass: the notary
	// write path never stores one, but the pre-signed path and foreign v1
	// implementations may, so verify must reject it and run the suite.
	svc := newFakeService(t, true)
	o := defaultClaimOpts()
	o.exitCode = 1
	svc.putClaim(t, o)

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("claim with exit_code=1 must not be a hit, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "no verified claim") {
		t.Fatalf("stderr missing miss reason: %q", stderr.String())
	}
}

func TestRunVerifyTrimsLookupKeys(t *testing.T) {
	// The server trims its query params; the client must trim the lookup key
	// too, or a flag value with stray whitespace (e.g. --tree "abc ") would
	// match server-side rows but fail client-side equality forever.
	svc := newFakeService(t, true)
	o := defaultClaimOpts()
	o.toolchain = testToolcha
	svc.putClaim(t, o)

	var stdout, stderr bytes.Buffer
	opts := verifyOpts(svc, func(o *cli.VerifyOptions) {
		o.GitTree = "\t" + testTree + " \n"
		o.Kind = " " + testKind + " "
		o.Toolchain = " " + testToolcha + " "
	})
	code := cli.RunVerify(context.Background(), &stdout, &stderr, opts)
	if code != cli.ExitHit {
		t.Fatalf("lookup keys with stray whitespace should hit, got exit %d (stderr: %s)", code, stderr.String())
	}
}

func TestRunVerifyToolchainMustMatch(t *testing.T) {
	svc := newFakeService(t, true)
	o := defaultClaimOpts()
	o.toolchain = testToolcha
	svc.putClaim(t, o)

	// Without --toolchain the client-side key match must reject the claim
	// (the server treats an empty toolchain filter as a wildcard).
	var stdout, stderr bytes.Buffer
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil)); code != cli.ExitMiss {
		t.Fatalf("mismatched toolchain must be a miss, got exit %d", code)
	}
	// With the matching fingerprint it is a hit.
	stdout.Reset()
	stderr.Reset()
	opts := verifyOpts(svc, func(o *cli.VerifyOptions) { o.Toolchain = testToolcha })
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, opts); code != cli.ExitHit {
		t.Fatalf("matching toolchain should hit, got exit %d (stderr: %s)", code, stderr.String())
	}
}

func TestRunVerifyUnreachableServerIsMiss(t *testing.T) {
	svc := newFakeService(t, true)
	srv := svc.srv
	srv.Close() // connection refused from here on

	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("unreachable store must fail open to a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "fail open") {
		t.Fatalf("stderr missing unreachable reason: %q", stderr.String())
	}
}

func TestRunVerifyBypassForcesMiss(t *testing.T) {
	svc := newFakeService(t, true)
	svc.putClaim(t, defaultClaimOpts())

	var stdout, stderr bytes.Buffer
	opts := verifyOpts(svc, func(o *cli.VerifyOptions) {
		o.Getenv = envMap(map[string]string{"TESTPROOF_BYPASS": "1"})
	})
	code := cli.RunVerify(context.Background(), &stdout, &stderr, opts)
	if code != cli.ExitMiss {
		t.Fatalf("TESTPROOF_BYPASS=1 must force a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "TESTPROOF_BYPASS") {
		t.Fatalf("stderr missing bypass reason: %q", stderr.String())
	}
}

func TestRunVerifyMissingRequiredArgs(t *testing.T) {
	svc := newFakeService(t, true)
	var stdout, stderr bytes.Buffer
	opts := verifyOpts(svc, func(o *cli.VerifyOptions) { o.GitTree = "" })
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, opts); code != cli.ExitMiss {
		t.Fatalf("missing --tree must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "--tree is required") {
		t.Fatalf("stderr missing required-arg reason: %q", stderr.String())
	}
}

// ---------- verify: pending leases and --wait (§4) ----------

// stagedServer serves a scripted sequence of /v1/claims bodies plus a fixed
// key set, for deterministic pending→verified polling tests.
type stagedServer struct {
	srv       *httptest.Server
	calls     int32
	responses []stagedResponse
}

type stagedResponse struct {
	claims  []claims.Envelope
	pending []cli.PendingLease
}

func newStagedServer(t *testing.T, pub ed25519.PublicKey, keyID string, responses ...stagedResponse) *stagedServer {
	t.Helper()
	keysJSON, err := json.Marshal(map[string]any{
		"keys": map[string]string{keyID: base64.StdEncoding.EncodeToString(pub)},
	})
	if err != nil {
		t.Fatalf("marshal keys: %v", err)
	}
	s := &stagedServer{responses: responses}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/test-proof-keys.json":
			_, _ = w.Write(keysJSON)
		case "/v1/claims":
			n := int(atomic.AddInt32(&s.calls, 1))
			if n > len(s.responses) {
				n = len(s.responses)
			}
			body, err := json.Marshal(map[string]any{
				"claims":  s.responses[n-1].claims,
				"pending": s.responses[n-1].pending,
			})
			if err != nil {
				t.Errorf("marshal staged response: %v", err)
			}
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func TestRunVerifyPendingWithWaitPollsUntilVerified(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	lease := cli.PendingLease{
		ID: 1, Repo: testRepo, GitTree: testTree, Kind: testKind,
		CommandHash: cli.CommandHash(testCmd), Status: "pending",
		RunURL:         "https://github.com/wrossmorrow/github-agent-runner/actions/runs/9",
		LeaseExpiresAt: time.Now().Add(time.Minute).UTC(),
	}
	verified := newStagedServer(t, pub, keyID,
		stagedResponse{pending: []cli.PendingLease{lease}},
		stagedResponse{claims: []claims.Envelope{sealClaim(t, priv, defaultClaimOpts())}},
	)

	backend := newHTTPBackend(t, verified.srv.URL)
	var stdout, stderr bytes.Buffer
	opts := cli.VerifyOptions{
		Repo: testRepo, GitTree: testTree, Kind: testKind, Command: testCmd,
		Wait: 5 * time.Second, Backend: backend, PollInterval: 5 * time.Millisecond,
	}
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, opts); code != cli.ExitHit {
		t.Fatalf("pending lease flipping to verified must hit, got exit %d (stderr: %s)", code, stderr.String())
	}
	if verified.calls < 2 {
		t.Fatalf("expected polling (>= 2 lookups), got %d", verified.calls)
	}
}

func TestRunVerifyPendingTimeoutIsMiss(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	lease := cli.PendingLease{
		ID: 1, Repo: testRepo, GitTree: testTree, Kind: testKind,
		CommandHash: cli.CommandHash(testCmd), Status: "pending",
		LeaseExpiresAt: time.Now().Add(time.Hour).UTC(),
	}
	staged := newStagedServer(t, pub, keyID,
		stagedResponse{pending: []cli.PendingLease{lease}},
		stagedResponse{pending: []cli.PendingLease{lease}},
		stagedResponse{pending: []cli.PendingLease{lease}},
	)
	backend := newHTTPBackend(t, staged.srv.URL)

	var stdout, stderr bytes.Buffer
	opts := cli.VerifyOptions{
		Repo: testRepo, GitTree: testTree, Kind: testKind, Command: testCmd,
		Wait: 50 * time.Millisecond, Backend: backend, PollInterval: 5 * time.Millisecond,
	}
	if code := cli.RunVerify(context.Background(), &stdout, &stderr, opts); code != cli.ExitMiss {
		t.Fatalf("pending timeout must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "--wait") {
		t.Fatalf("stderr missing timeout reason: %q", stderr.String())
	}
}

func TestRunVerifyPendingWithoutWaitIsMiss(t *testing.T) {
	svc := newFakeService(t, true)
	if _, err := svc.st.UpsertLease(context.Background(), store.Filter{
		Repo: testRepo, GitTree: testTree, Kind: testKind, CommandHash: cli.CommandHash(testCmd),
	}, "1", "https://github.com/wrossmorrow/github-agent-runner/actions/runs/7", time.Hour); err != nil {
		t.Fatalf("upsert lease: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := cli.RunVerify(context.Background(), &stdout, &stderr, verifyOpts(svc, nil))
	if code != cli.ExitMiss {
		t.Fatalf("pending lease without --wait must be a miss, got exit %d", code)
	}
	if !strings.Contains(stderr.String(), "in progress") {
		t.Fatalf("stderr missing in-progress reason: %q", stderr.String())
	}
}

// ---------- attest (§3.3 notary mode) ----------

// newFakeNotary returns an httptest notary endpoint that records the request
// and responds with a fixed result.
type recordedAttest struct {
	authz   string
	payload claims.ClaimPayload
	result  cli.AttestResult
	status  int
}

func newFakeNotary(t *testing.T, rec *recordedAttest) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.authz = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&rec.payload); err != nil {
			t.Errorf("decode attested payload: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.status)
		_ = json.NewEncoder(w).Encode(rec.result)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func attestOpts(t *testing.T, serverURL string, env map[string]string, mutate func(*cli.AttestOptions)) cli.AttestOptions {
	backend := newHTTPBackend(t, serverURL)
	opts := cli.AttestOptions{Backend: backend, Getenv: envMap(env)}
	if mutate != nil {
		mutate(&opts)
	}
	return opts
}

func TestRunAttestAssemblesPayloadFromGitHubEnv(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	// Fake ambient-OIDC endpoint: hands out a fixed JWT and records the
	// requested audience.
	var sawAudience string
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAudience = r.URL.Query().Get("audience")
		if got := r.Header.Get("Authorization"); got != "Bearer runner-request-token" {
			t.Errorf("id-token request Authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"ambient-oidc-jwt"}`))
	}))
	t.Cleanup(oidcSrv.Close)

	// Fake notary: records the bearer + payload, responds with a real
	// countersigned envelope so the CLI has something to print.
	var captured claims.ClaimPayload
	var capturedAuthz string
	notary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuthz = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Errorf("decode attested payload: %v", err)
		}
		envRes, err := claims.Seal(claims.ClaimPayload{
			Subject: captured.Subject, Claim: captured.Claim, Issuer: captured.Issuer,
			IssuedAt: captured.IssuedAt, ExpiresAt: captured.ExpiresAt,
		}, priv)
		if err != nil {
			t.Errorf("seal: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cli.AttestResult{ID: 42, Envelope: &envRes, LeaseStatus: "verified"})
	}))
	t.Cleanup(notary.Close)

	env := map[string]string{
		"GITHUB_REPOSITORY":              testRepo,
		"GITHUB_SHA":                     "44ef213abcdef",
		"GITHUB_RUN_ID":                  "50522735003",
		"GITHUB_WORKFLOW_REF":            testRepo + "/.github/workflows/attest.yml@refs/heads/main",
		"GITHUB_SERVER_URL":              "https://github.com",
		"ACTIONS_ID_TOKEN_REQUEST_URL":   oidcSrv.URL,
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-request-token",
	}

	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, env, func(o *cli.AttestOptions) {
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
		o.Egress = "blocked"
		o.SummaryJSON = `{"passed":10,"failed":0,"skipped":1,"duration_ms":4200}`
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("attest failed (exit %d): %s", code, stderr.String())
	}

	if capturedAuthz != "Bearer ambient-oidc-jwt" {
		t.Fatalf("notary Authorization = %q, want ambient JWT", capturedAuthz)
	}
	if sawAudience != "sts.amazonaws.com" {
		t.Fatalf("id-token audience = %q, want sts.amazonaws.com", sawAudience)
	}
	if captured.Subject.Repo != testRepo || captured.Subject.GitTree != testTree || captured.Subject.Commit != "44ef213abcdef" {
		t.Fatalf("unexpected subject: %+v", captured.Subject)
	}
	if captured.Claim.Kind != testKind || captured.Claim.Command != testCmd ||
		captured.Claim.CommandHash != cli.CommandHash(testCmd) || captured.Claim.Egress != "blocked" {
		t.Fatalf("unexpected claim: %+v", captured.Claim)
	}
	if captured.Claim.Summary.Passed != 10 || captured.Claim.Summary.Skipped != 1 || captured.Claim.Summary.DurationMS != 4200 {
		t.Fatalf("unexpected summary: %+v", captured.Claim.Summary)
	}
	if captured.Issuer.RunID != "50522735003" ||
		captured.Issuer.RunURL != "https://github.com/"+testRepo+"/actions/runs/50522735003" {
		t.Fatalf("unexpected issuer: %+v", captured.Issuer)
	}
	if captured.Issuer.WorkflowRef == "" {
		t.Fatal("workflow_ref not propagated from $GITHUB_WORKFLOW_REF")
	}
	out := stdout.String()
	if !strings.Contains(out, "id=42") || !strings.Contains(out, claims.PayloadType) {
		t.Fatalf("stdout missing envelope/id: %q", out)
	}
}

func TestRunAttestExplicitToken(t *testing.T) {
	var capturedAuthz string
	notary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuthz = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cli.AttestResult{ID: 1})
	}))
	t.Cleanup(notary.Close)

	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, nil, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
		o.Token = "local-dev-token"
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("attest failed: %s", stderr.String())
	}
	if capturedAuthz != "Bearer local-dev-token" {
		t.Fatalf("Authorization = %q, want explicit token", capturedAuthz)
	}
}

func TestRunAttestTrimsKindAndToolchain(t *testing.T) {
	// RunVerify/RunPending trim their lookup keys, and the notary trims
	// its query params; attest must trim Kind/Toolchain on store so the
	// attest→verify round-trip still matches.
	rec := &recordedAttest{status: http.StatusCreated, result: cli.AttestResult{ID: 7}}
	notary := newFakeNotary(t, rec)
	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, nil, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = " " + testKind + "\t"
		o.Toolchain = " " + testToolcha + " "
		o.Command = testCmd
		o.Token = "tok"
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("attest failed: %s", stderr.String())
	}
	if rec.payload.Claim.Kind != testKind {
		t.Fatalf("stored kind = %q, want %q", rec.payload.Claim.Kind, testKind)
	}
	if rec.payload.Claim.Toolchain != testToolcha {
		t.Fatalf("stored toolchain = %q, want %q", rec.payload.Claim.Toolchain, testToolcha)
	}
}

func TestRunAttestNoTokenFails(t *testing.T) {
	notary := newFakeNotary(t, &recordedAttest{status: http.StatusCreated, result: cli.AttestResult{ID: 1}})
	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, nil, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("attest without any token must fail")
	}
	if !strings.Contains(stderr.String(), "OIDC") {
		t.Fatalf("stderr missing OIDC guidance: %q", stderr.String())
	}
}

func TestRunAttestTreeRequiredNoCommitFallback(t *testing.T) {
	// Claims are keyed by the git tree SHA; attest must fail rather than
	// silently fall back to $GITHUB_SHA (a commit-SHA-keyed claim would
	// never match a tree-keyed verify).
	notary := newFakeNotary(t, &recordedAttest{status: http.StatusCreated, result: cli.AttestResult{ID: 1}})
	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, map[string]string{"GITHUB_REPOSITORY": testRepo, "GITHUB_SHA": "44ef213abcdef"}, func(o *cli.AttestOptions) {
		o.Kind = testKind
		o.Command = testCmd
		o.Token = "tok"
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("attest without --tree must fail even when $GITHUB_SHA is set")
	}
	if !strings.Contains(stderr.String(), "--tree is required") {
		t.Fatalf("stderr missing required-arg reason: %q", stderr.String())
	}
}

func TestRunAttestTokenFromEnv(t *testing.T) {
	// $TESTPROOF_TOKEN keeps the bearer off argv for local runs.
	var capturedAuthz string
	notary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuthz = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cli.AttestResult{ID: 1})
	}))
	t.Cleanup(notary.Close)

	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, map[string]string{"TESTPROOF_TOKEN": "env-token"}, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("attest failed: %s", stderr.String())
	}
	if capturedAuthz != "Bearer env-token" {
		t.Fatalf("Authorization = %q, want env-provided token", capturedAuthz)
	}
}

func TestRunAttestExplicitTokenBeatsEnv(t *testing.T) {
	var capturedAuthz string
	notary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuthz = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cli.AttestResult{ID: 1})
	}))
	t.Cleanup(notary.Close)

	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, map[string]string{"TESTPROOF_TOKEN": "env-token"}, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
		o.Token = "flag-token"
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("attest failed: %s", stderr.String())
	}
	if capturedAuthz != "Bearer flag-token" {
		t.Fatalf("Authorization = %q, want --token to win over $TESTPROOF_TOKEN", capturedAuthz)
	}
}

func TestRunAttestFailedExitCodeNotStored(t *testing.T) {
	notary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"lease_status":"failed"}`))
	}))
	t.Cleanup(notary.Close)

	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, nil, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
		o.Token = "tok"
		o.ExitCode = 1
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("failed-lease submission must exit non-zero")
	}
	if !strings.Contains(stderr.String(), "failed") {
		t.Fatalf("stderr missing failed-lease reason: %q", stderr.String())
	}
}

func TestRunAttestInvalidSummaryJSON(t *testing.T) {
	notary := newFakeNotary(t, &recordedAttest{status: http.StatusCreated, result: cli.AttestResult{ID: 1}})
	var stdout, stderr bytes.Buffer
	opts := attestOpts(t, notary.URL, nil, func(o *cli.AttestOptions) {
		o.Repo = testRepo
		o.GitTree = testTree
		o.Kind = testKind
		o.Command = testCmd
		o.Token = "tok"
		o.SummaryJSON = "{not json"
	})
	if code := cli.RunAttest(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("invalid --summary-json must fail")
	}
}

// ---------- pending ----------

func TestRunPendingListsActiveLeases(t *testing.T) {
	svc := newFakeService(t, true)
	if _, err := svc.st.UpsertLease(context.Background(), store.Filter{
		Repo: testRepo, GitTree: testTree, Kind: testKind, CommandHash: cli.CommandHash(testCmd),
	}, "50522735003", "https://github.com/wrossmorrow/github-agent-runner/actions/runs/50522735003", 10*time.Minute); err != nil {
		t.Fatalf("upsert lease: %v", err)
	}

	var stdout, stderr bytes.Buffer
	opts := cli.PendingOptions{Repo: testRepo, GitTree: testTree, Kind: testKind, Backend: newHTTPBackend(t, svc.server)}
	if code := cli.RunPending(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("pending failed: %s", stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"pending", "run_url=https://github.com/wrossmorrow/github-agent-runner/actions/runs/50522735003", "lease_expires_at="} {
		if !strings.Contains(out, want) {
			t.Fatalf("pending output missing %q: %q", want, out)
		}
	}
}

func TestRunPendingTrimsLookupKeys(t *testing.T) {
	// pending trims --tree/--kind/--toolchain the way the server trims its
	// query params, so stray whitespace does not silently hide leases.
	svc := newFakeService(t, true)
	if _, err := svc.st.UpsertLease(context.Background(), store.Filter{
		Repo: testRepo, GitTree: testTree, Kind: testKind, CommandHash: cli.CommandHash(testCmd),
	}, "77", "https://github.com/wrossmorrow/github-agent-runner/actions/runs/77", 10*time.Minute); err != nil {
		t.Fatalf("upsert lease: %v", err)
	}

	var stdout, stderr bytes.Buffer
	opts := cli.PendingOptions{
		Repo: testRepo, GitTree: " " + testTree + " ", Kind: " " + testKind + " ",
		Backend: newHTTPBackend(t, svc.server),
	}
	if code := cli.RunPending(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("pending failed: %s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "actions/runs/77") {
		t.Fatalf("pending output missing lease for trimmed tree: %q", stdout.String())
	}
}

func TestPendingLeaseJSONOmitsZeroLeaseExpiry(t *testing.T) {
	// Check-Run-derived leases (github backend §4 mapping) carry no lease
	// expiry: pending --json must omit lease_expires_at rather than serialize
	// the zero time as 0001-01-01T00:00:00Z.
	b, err := json.Marshal(cli.PendingLease{Repo: testRepo, Status: "pending"})
	if err != nil {
		t.Fatalf("marshal pending lease: %v", err)
	}
	if strings.Contains(string(b), "lease_expires_at") || strings.Contains(string(b), "created_at") || strings.Contains(string(b), "0001-01-01") {
		t.Fatalf("zero timestamps must be omitted from JSON: %s", b)
	}
	// Real timestamps still serialize.
	now := time.Now().UTC()
	b, err = json.Marshal(cli.PendingLease{Repo: testRepo, Status: "pending", CreatedAt: now, LeaseExpiresAt: now})
	if err != nil {
		t.Fatalf("marshal pending lease: %v", err)
	}
	if !strings.Contains(string(b), "lease_expires_at") || !strings.Contains(string(b), "created_at") {
		t.Fatalf("non-zero timestamps must serialize: %s", b)
	}
}

func TestRunPendingEmpty(t *testing.T) {
	svc := newFakeService(t, true)
	var stdout, stderr bytes.Buffer
	opts := cli.PendingOptions{Repo: testRepo, GitTree: testTree, Backend: newHTTPBackend(t, svc.server)}
	if code := cli.RunPending(context.Background(), &stdout, &stderr, opts); code != 0 {
		t.Fatalf("empty pending listing should exit 0: %s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "no pending leases") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunPendingStoreErrorIsFailure(t *testing.T) {
	svc := newFakeService(t, true)
	svc.srv.Close()
	var stdout, stderr bytes.Buffer
	opts := cli.PendingOptions{Repo: testRepo, GitTree: testTree, Backend: newHTTPBackend(t, svc.server)}
	if code := cli.RunPending(context.Background(), &stdout, &stderr, opts); code == 0 {
		t.Fatal("pending against an unreachable store must fail")
	}
}

// ---------- backend selection (§7.8) ----------

func TestHTTPBackendRejectsBadURLs(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://example.test", "https://"} {
		if _, err := cli.NewHTTPBackend(bad, nil); err == nil {
			t.Fatalf("NewHTTPBackend(%q) accepted a bad URL", bad)
		}
	}
}

// Plain http:// to a non-loopback host must warn loudly: over plaintext
// HTTP the trusted-key set and the claims ride the same unauthenticated
// channel, so a signature check is vacuous against an on-path attacker.
func TestHTTPBackendWarnsOnNonLoopbackHTTP(t *testing.T) {
	for _, u := range []string{
		"http://example.test",
		"http://example.test:8080/v1",
		"http://10.0.0.5:8080",
		"http://[2001:db8::1]:8080",
	} {
		var warn bytes.Buffer
		if _, err := cli.NewHTTPBackendWithWarn(u, nil, &warn); err != nil {
			t.Fatalf("NewHTTPBackendWithWarn(%q): %v", u, err)
		}
		msg := warn.String()
		if !strings.Contains(msg, "WARNING") || !strings.Contains(msg, "https://") {
			t.Fatalf("NewHTTPBackendWithWarn(%q) should warn on plain http to a non-loopback host, got %q", u, msg)
		}
	}
}

// Loopback http and any https URL must not warn (legitimate dev setups).
func TestHTTPBackendNoWarnForLoopbackHTTPAndHTTPS(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://LOCALHOST:8080",
		"http://[::1]:8080",
		"https://example.test",
	} {
		var warn bytes.Buffer
		if _, err := cli.NewHTTPBackendWithWarn(u, nil, &warn); err != nil {
			t.Fatalf("NewHTTPBackendWithWarn(%q): %v", u, err)
		}
		if warn.Len() != 0 {
			t.Fatalf("NewHTTPBackendWithWarn(%q) should not warn, got %q", u, warn.String())
		}
	}
}
