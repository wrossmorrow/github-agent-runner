package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/pkg/review"
)

// Mode is the per-deployment capability mode of the broker (GH_BROKER_MODE).
// read-only is the default and the most restrictive; write adds branch
// mutation (git-receive-pack, PR creation) and review-thread resolution;
// release adds draft-release endpoints (created releases must be drafts;
// PATCH may only edit releases that are already drafts) on top of the write
// capabilities. release is therefore a legacy write-superset mode kept
// unchanged for existing deployments; release-draft is the least-privilege
// choice for release-notes runners: read-only plus draft-release endpoints,
// with no git-receive-pack pushes, PR creation, or review-thread resolution.
type Mode string

const (
	ModeReadOnly     Mode = "read-only"
	ModeWrite        Mode = "write"
	ModeRelease      Mode = "release"
	ModeReleaseDraft Mode = "release-draft"
)

// ParseMode normalizes a GH_BROKER_MODE value. An empty value selects the
// default read-only mode; anything else must be an exact known mode name.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(ModeReadOnly):
		return ModeReadOnly, nil
	case string(ModeWrite):
		return ModeWrite, nil
	case string(ModeRelease):
		return ModeRelease, nil
	case string(ModeReleaseDraft):
		return ModeReleaseDraft, nil
	default:
		return "", fmt.Errorf("unknown GH_BROKER_MODE %q (want read-only, write, release, or release-draft)", s)
	}
}

// Capability predicates per mode.
func (m Mode) allowsReceivePack() bool    { return m == ModeWrite || m == ModeRelease }
func (m Mode) allowsPullCreation() bool   { return m.allowsReceivePack() }
func (m Mode) allowsResolveThreads() bool { return m.allowsReceivePack() }
func (m Mode) allowsReleases() bool       { return m == ModeRelease || m == ModeReleaseDraft }

// repoNamePattern validates owner/repo strings before they are used to pin
// broker routes (mirrors pkg/review's repo pattern).
var repoNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// Size bounds. REST/GraphQL request bodies are fully read (bounded) so they
// can be sanitized server-side; git smart-HTTP bodies stream through with a
// generous cap. Response streams are bounded so a misbehaving upstream cannot
// pin unbounded memory/disk in the sidecar.
const (
	maxAPIBodyBytes      = 8 << 20
	maxGraphQLBodyBytes  = 1 << 20
	maxAPIResponseBytes  = 64 << 20
	maxGitRequestBytes   = 4 << 30
	maxGitResponseBytes  = 4 << 30
	gitResponseFlushSize = 32 << 10
)

// brokerConfig carries the resolved configuration for a Broker. Zero fields
// are filled with safe defaults by newBroker; upstream bases and clients are
// overridable so unit tests can point the broker at httptest upstreams.
type brokerConfig struct {
	owner      string
	repo       string
	mode       Mode
	tokenFile  string
	listenAddr string
	apiBase    *url.URL
	gitBase    *url.URL
	redactor   *review.SecretRedactor
	apiClient  *http.Client
	gitClient  *http.Client
	log        *log.Logger
}

// Broker is the policy-gated GitHub API + git smart-HTTP broker that lives in
// the github-auth sidecar (EGR-15b). It listens on a plain-HTTP loopback
// address; the agent container's git/gh traffic is routed here and the bearer
// token is attached only on the broker->GitHub hop, so the token never enters
// the agent container. Everything outside the configured policy fails closed
// with a logged denial.
type Broker struct {
	owner     string
	repo      string
	mode      Mode
	tokenFile string
	redactor  *review.SecretRedactor
	apiBase   *url.URL
	gitBase   *url.URL
	apiClient *http.Client
	gitClient *http.Client
	log       *log.Logger
}

func newBroker(cfg brokerConfig) (*Broker, error) {
	if !repoNamePattern.MatchString(cfg.owner + "/" + cfg.repo) {
		return nil, fmt.Errorf("invalid repo %q/%q", cfg.owner, cfg.repo)
	}
	switch cfg.mode {
	case ModeReadOnly, ModeWrite, ModeRelease, ModeReleaseDraft:
	case "":
		cfg.mode = ModeReadOnly
	default:
		return nil, fmt.Errorf("unknown mode %q", cfg.mode)
	}
	if cfg.tokenFile == "" {
		cfg.tokenFile = defaultTokenFile
	}
	if cfg.apiBase == nil {
		cfg.apiBase = &url.URL{Scheme: "https", Host: "api.github.com"}
	}
	if cfg.gitBase == nil {
		cfg.gitBase = &url.URL{Scheme: "https", Host: "github.com"}
	}
	if cfg.redactor == nil {
		// Default: pattern-based redaction plus the AGENT_GATEWAY_TOKEN and
		// SESSION_SINK_TOKEN literals. The EGR-15b wiring PR (github-auth
		// sidecar mount) must pass the same review.Config the runtime uses
		// (MCPServers AuthTokenEnv / inline Authorization headers included)
		// so the broker's defense-in-depth matches the rest of the pipeline.
		cfg.redactor = review.NewSecretRedactor(review.Config{})
	}
	if cfg.apiClient == nil {
		cfg.apiClient = pinnedGitHubClient("api.github.com")
	}
	if cfg.gitClient == nil {
		cfg.gitClient = pinnedGitHubClient("github.com")
	}
	if cfg.log == nil {
		cfg.log = log.Default()
	}
	return &Broker{
		owner:     cfg.owner,
		repo:      cfg.repo,
		mode:      cfg.mode,
		tokenFile: cfg.tokenFile,
		redactor:  cfg.redactor,
		apiBase:   cfg.apiBase,
		gitBase:   cfg.gitBase,
		apiClient: cfg.apiClient,
		gitClient: cfg.gitClient,
		log:       cfg.log,
	}, nil
}

// pinnedGitHubClient returns an HTTP client that talks to host over TLS
// verified against the system CA bundle with the hostname explicitly pinned
// via ServerName (mirroring the trusted_ca/SNI posture of the Envoy egress
// gate: the broker only ever dials the pinned GitHub hosts, never a host the
// agent can choose).
//
// HTTP(S)_PROXY is honored via http.ProxyFromEnvironment so the broker works
// behind the egress gate (--egress-gate-address), where the pod NetworkPolicy
// removes 0.0.0.0/0 and pkg/render wires HTTPS_PROXY=http://127.0.0.1:10000
// into the github-auth sidecar. This is safe because github-auth is a trusted
// sidecar whose environment is controller-rendered (pkg/render proxyEnv) and
// never writable by pi; and for HTTPS targets Go dials the proxy via a
// CONNECT tunnel, so the TLSClientConfig ServerName pin plus system RootCAs
// verification still pin upstream TLS end-to-end — the proxy never sees or
// terminates the GitHub TLS session.
func pinnedGitHubClient(host string) *http.Client {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
		for _, path := range []string{
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/pki/tls/certs/ca-bundle.crt",
		} {
			if pem, readErr := os.ReadFile(path); readErr == nil {
				roots.AppendCertsFromPEM(pem)
			}
		}
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
	}}
}

// readToken re-reads the token file on every request so github-auth's refresh
// rotation is always picked up (same freshness semantics as
// pkg/review.GhPoster.readToken).
func (b *Broker) readToken() (string, error) {
	raw, err := os.ReadFile(b.tokenFile)
	if err != nil {
		return "", fmt.Errorf("reading github token file %s: %w", b.tokenFile, err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("github token file %s is empty", b.tokenFile)
	}
	return token, nil
}

// ServeHTTP routes a broker request. Unknown endpoints, malformed or
// percent-encoded paths, cross-repo targets, and mode violations are denied
// with 403 and a logged reason (fail closed).
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if pathUnsafe(r.URL) {
		b.deny(w, r, "malformed or percent-encoded path")
		return
	}
	segs := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		b.deny(w, r, "empty path")
		return
	}
	switch segs[0] {
	case "repos":
		b.handleREST(w, r, segs)
	case "git":
		b.handleGit(w, r, segs)
	case "graphql":
		b.handleGraphQL(w, r)
	default:
		b.deny(w, r, "unknown endpoint")
	}
}

// pathUnsafe reports whether a request URL smuggles traversal or encoding
// tricks. The broker only serves fixed ASCII path shapes, so any "..",
// backslash, NUL, or percent-encoding in the path is rejected outright.
func pathUnsafe(u *url.URL) bool {
	escaped := u.EscapedPath()
	if strings.Contains(u.Path, "..") || strings.Contains(escaped, "..") {
		return true
	}
	if strings.Contains(escaped, "%") || strings.ContainsAny(escaped, "\\\x00") {
		return true
	}
	return false
}

func (b *Broker) deny(w http.ResponseWriter, r *http.Request, reason string) {
	b.log.Printf("gh-broker: deny mode=%s method=%s path=%q reason=%s",
		b.mode, r.Method, r.URL.Path, reason)
	http.Error(w, "gh-broker: denied: "+reason, http.StatusForbidden)
}

// ---------------------------------------------------------------------------
// REST API policy
// ---------------------------------------------------------------------------

// draftPolicy gates release endpoints: release mode may only create drafts and
// may never flip a release back to published (republish).
type draftPolicy int

const (
	draftNone draftPolicy = iota
	draftRequiredTrue
	draftNeverPublish
)

// restKind describes the body policy for an allowed REST endpoint.
type restKind struct {
	sanitize bool        // re-sanitize + re-redact every "body" field before forwarding
	draft    draftPolicy // release draft constraints
}

// policyREST classifies POST/PATCH/GET requests under /repos/<owner>/<repo>.
// GET is scoped to the configured repo in every mode. Comment and review
// endpoints are allowed in every mode but only after server-side
// sanitization passes (checkBodyPolicy). PR creation, git-receive-pack, and
// release endpoints are mode-gated. Everything else is denied.
func (b *Broker) policyREST(method string, rest []string) (restKind, bool) {
	switch method {
	case http.MethodGet, http.MethodHead:
		// GET/HEAD are scoped to /repos/<owner>/<repo>/** in every mode.
		return restKind{}, true
	case http.MethodPost, http.MethodPatch:
	default:
		return restKind{}, false
	}
	if len(rest) == 0 {
		return restKind{}, false
	}
	if method == http.MethodPost {
		switch {
		case len(rest) == 1 && rest[0] == "pulls":
			// POST /repos/<repo>/pulls — PR creation, write/release only.
			return restKind{sanitize: true}, b.mode.allowsPullCreation()
		case len(rest) == 1 && rest[0] == "releases":
			// POST /repos/<repo>/releases — draft releases, release/release-draft only.
			return restKind{sanitize: true, draft: draftRequiredTrue}, b.mode.allowsReleases()
		case len(rest) == 3 && rest[0] == "issues" && isNumberSegment(rest[1]) && rest[2] == "comments":
			return restKind{sanitize: true}, true
		case len(rest) == 3 && rest[0] == "pulls" && isNumberSegment(rest[1]) && rest[2] == "comments":
			return restKind{sanitize: true}, true
		case len(rest) == 3 && rest[0] == "pulls" && isNumberSegment(rest[1]) && rest[2] == "reviews":
			return restKind{sanitize: true}, true
		case len(rest) == 5 && rest[0] == "pulls" && isNumberSegment(rest[1]) &&
			rest[2] == "reviews" && isNumberSegment(rest[3]) && rest[4] == "comments":
			return restKind{sanitize: true}, true
		case len(rest) == 5 && rest[0] == "pulls" && isNumberSegment(rest[1]) &&
			rest[2] == "comments" && isNumberSegment(rest[3]) && rest[4] == "replies":
			// POST /repos/<repo>/pulls/<n>/comments/<id>/replies — reply into an
			// existing review thread (agentrunnerd postThreadReplies), sanitization
			// only; allowed in every mode like the comment endpoints.
			return restKind{sanitize: true}, true
		}
	}
	if method == http.MethodPatch {
		switch {
		case len(rest) == 3 && rest[0] == "issues" && rest[1] == "comments" && isNumberSegment(rest[2]):
			return restKind{sanitize: true}, true
		case len(rest) == 4 && rest[0] == "pulls" && isNumberSegment(rest[1]) &&
			rest[2] == "reviews" && isNumberSegment(rest[3]):
			return restKind{sanitize: true}, true
		case len(rest) == 2 && rest[0] == "releases" && isNumberSegment(rest[1]):
			// PATCH releases — only when the target release is already a draft
			// (verified by a GET before forwarding); a published release can
			// never be mutated or republished (body must also not set draft:false).
			return restKind{sanitize: true, draft: draftNeverPublish}, b.mode.allowsReleases()
		}
	}
	return restKind{}, false
}

func isNumberSegment(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (b *Broker) handleREST(w http.ResponseWriter, r *http.Request, segs []string) {
	// segs[0] == "repos"; owner/repo must exactly match the configured repo.
	if len(segs) < 3 || segs[1] != b.owner || segs[2] != b.repo {
		b.deny(w, r, "path does not target the configured repository")
		return
	}
	rest := segs[3:]
	kind, ok := b.policyREST(r.Method, rest)
	if !ok {
		b.deny(w, r, fmt.Sprintf("%s /repos/%s not allowed in mode %s",
			r.Method, strings.Join(append([]string{b.owner, b.repo}, rest...), "/"), b.mode))
		return
	}

	var body []byte
	var contentLength int64 = -1
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxAPIBodyBytes))
		if err != nil {
			b.deny(w, r, "request body too large or unreadable")
			return
		}
		contentLength = int64(len(body))
		if err := b.checkBodyPolicy(body, kind); err != nil {
			b.deny(w, r, err.Error())
			return
		}
	}

	token, err := b.readToken()
	if err != nil {
		b.log.Printf("gh-broker: error: %v", err)
		http.Error(w, "gh-broker: token unavailable", http.StatusInternalServerError)
		return
	}

	// draftNeverPublish applies only to PATCH /releases/{id}: the target must
	// itself already be a draft, so a published release can never be edited
	// (e.g. retargeted at a freshly pushed tag) or unpublished.
	if kind.draft == draftNeverPublish && r.Method == http.MethodPatch {
		if !b.releaseIsDraft(r.Context(), token, rest[1]) {
			b.deny(w, r, "release mode only edits existing draft releases (target is published or missing)")
			return
		}
	}

	target := *b.apiBase
	target.Path = "/" + strings.Join(append([]string{"repos", b.owner, b.repo}, rest...), "/")
	target.RawQuery = r.URL.RawQuery
	b.forward(w, r, forwardSpec{
		target:        &target,
		client:        b.apiClient,
		token:         token,
		accept:        "application/vnd.github+json",
		body:          body,
		contentLength: contentLength,
		respMax:       maxAPIResponseBytes,
	})
}

// checkBodyPolicy is the EGR-15a/EGR-17 server-side defense-in-depth: every
// outbound comment/review body is re-sanitized with
// review.SanitizeOutboundMarkdown and re-redacted with the pkg/review secret
// redactor. Because legitimate gh/agentrunnerd output is already sanitized
// and redacted before it is sent, any change under re-processing means the
// body smuggled content past the client — it is rejected, never forwarded.
func (b *Broker) checkBodyPolicy(raw []byte, kind restKind) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var doc any
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return errors.New("request body is not valid JSON")
	}
	var violation string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for key, val := range t {
				if key == "body" {
					if s, isStr := val.(string); isStr {
						sanitized := review.SanitizeOutboundMarkdown(s)
						redacted := b.redactor.Redact(sanitized)
						if redacted != s && violation == "" {
							violation = "body would change under server-side sanitization/redaction " +
								"(external image or secret detected; EGR-15a/EGR-17)"
						}
						continue
					}
				}
				walk(val)
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(doc)
	if violation != "" {
		return errors.New(violation)
	}
	if kind.draft != draftNone {
		obj, isObj := doc.(map[string]any)
		if !isObj {
			return errors.New("release payload must be a JSON object")
		}
		switch kind.draft {
		case draftRequiredTrue:
			if d, ok := obj["draft"].(bool); !ok || !d {
				return errors.New("release mode only creates draft releases (draft must be true)")
			}
		case draftNeverPublish:
			if d, ok := obj["draft"].(bool); ok && !d {
				return errors.New("republishing releases is not allowed (draft must stay true)")
			}
		}
	}
	return nil
}

// releaseIsDraft reports whether GET /repos/<owner>/<repo>/releases/{id}
// returns a currently-draft release. Any upstream error, non-200 status,
// unparseable body, or missing draft flag fails closed (false): the caller
// then denies the PATCH.
func (b *Broker) releaseIsDraft(ctx context.Context, token, id string) bool {
	target := *b.apiBase
	target.Path = "/repos/" + b.owner + "/" + b.repo + "/releases/" + id
	upReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		b.log.Printf("gh-broker: building release lookup: %v", err)
		return false
	}
	upReq.Header.Set("Authorization", "Bearer "+token)
	upReq.Header.Set("Accept", "application/vnd.github+json")
	upReq.Header.Set("User-Agent", "gh-broker/1.0")
	resp, err := b.apiClient.Do(upReq)
	if err != nil {
		b.log.Printf("gh-broker: release lookup failed: %v", err)
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b.log.Printf("gh-broker: release lookup status %d", resp.StatusCode)
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		b.log.Printf("gh-broker: reading release lookup: %v", err)
		return false
	}
	var rel struct {
		Draft bool `json:"draft"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		b.log.Printf("gh-broker: parsing release lookup: %v", err)
		return false
	}
	return rel.Draft
}

// ---------------------------------------------------------------------------
// GraphQL policy
// ---------------------------------------------------------------------------

// The allowlisted GraphQL shapes are the exported constants in pkg/review
// (threads.go) so the client and the broker can never drift; they are
// whitespace-normalized before comparison, so the broker accepts the
// review-thread fetch in every mode and the thread-resolution mutation only
// in write/release.
const graphqlThreadQuery = review.GraphQLReviewThreadsQuery

const graphqlResolveMutation = review.GraphQLResolveThreadMutation

// graphqlThreadRepoQuery is the broker-internal repo-pinning lookup for the
// resolveReviewThread mutation. Thread node IDs are global cross-repo
// identifiers, so the broker resolves the node's repository itself and
// denies mutations of threads outside the configured repo (this query is
// never sent to the agent's client and is not part of the allowlist).
const graphqlThreadRepoQuery = `query($id: ID!) {
  node(id: $id) {
    ... on PullRequestReviewThread {
      repository {
        owner { login }
        name
      }
    }
  }
}`

func normalizeGraphQLQuery(q string) string {
	return strings.Join(strings.Fields(q), " ")
}

var (
	graphqlThreadQueryNorm  = normalizeGraphQLQuery(graphqlThreadQuery)
	graphqlResolveQueryNorm = normalizeGraphQLQuery(graphqlResolveMutation)
)

func (b *Broker) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		b.deny(w, r, "graphql requires POST")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGraphQLBodyBytes))
	if err != nil {
		b.deny(w, r, "graphql request body too large or unreadable")
		return
	}
	token, err := b.readToken()
	if err != nil {
		b.log.Printf("gh-broker: error: %v", err)
		http.Error(w, "gh-broker: token unavailable", http.StatusInternalServerError)
		return
	}
	if err := b.policyGraphQL(r.Context(), body, token); err != nil {
		b.deny(w, r, err.Error())
		return
	}
	target := *b.apiBase
	target.Path = "/graphql"
	b.forward(w, r, forwardSpec{
		target:        &target,
		client:        b.apiClient,
		token:         token,
		accept:        "application/vnd.github+json",
		body:          body,
		contentLength: int64(len(body)),
		respMax:       maxAPIResponseBytes,
	})
}

// policyGraphQL validates a GraphQL request body against the allowlisted
// query shapes. For the review-thread fetch the owner/name variables must
// target the configured repository (cross-repo queries are denied). For the
// resolveReviewThread mutation the target thread's repository is resolved
// server-side and pinned to the configured repo (thread node IDs are global
// cross-repo identifiers).
func (b *Broker) policyGraphQL(ctx context.Context, body []byte, token string) error {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return errors.New("graphql body is not valid JSON")
	}
	switch normalizeGraphQLQuery(req.Query) {
	case graphqlThreadQueryNorm:
		owner, _ := req.Variables["owner"].(string)
		name, _ := req.Variables["name"].(string)
		if !strings.EqualFold(owner, b.owner) || !strings.EqualFold(name, b.repo) {
			return errors.New("graphql variables do not target the configured repository")
		}
		return nil
	case graphqlResolveQueryNorm:
		if !b.mode.allowsResolveThreads() {
			return errors.New("review-thread resolution requires write or release mode")
		}
		id, _ := req.Variables["id"].(string)
		if strings.TrimSpace(id) == "" {
			return errors.New("missing review thread id")
		}
		return b.verifyThreadRepo(ctx, token, id)
	default:
		return errors.New("graphql query not in allowlist")
	}
}

// verifyThreadRepo checks that the review-thread node ID belongs to the
// configured repository before the resolve mutation is forwarded. Any lookup
// failure (transport error, non-200, missing/untypeable node, mismatched
// owner/name) fails closed.
func (b *Broker) verifyThreadRepo(ctx context.Context, token, id string) error {
	payload, err := json.Marshal(map[string]any{
		"query":     graphqlThreadRepoQuery,
		"variables": map[string]any{"id": id},
	})
	if err != nil {
		return fmt.Errorf("building thread repo lookup: %w", err)
	}
	target := *b.apiBase
	target.Path = "/graphql"
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building thread repo lookup: %w", err)
	}
	upReq.Header.Set("Authorization", "Bearer "+token)
	upReq.Header.Set("Accept", "application/vnd.github+json")
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("User-Agent", "gh-broker/1.0")
	resp, err := b.apiClient.Do(upReq)
	if err != nil {
		return fmt.Errorf("thread repo lookup failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("thread repo lookup returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return fmt.Errorf("reading thread repo lookup: %w", err)
	}
	var out struct {
		Data struct {
			Node *struct {
				Repository *struct {
					Owner struct {
						Login string `json:"login"`
					} `json:"owner"`
					Name string `json:"name"`
				} `json:"repository"`
			} `json:"node"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("parsing thread repo lookup: %w", err)
	}
	node := out.Data.Node
	if node == nil || node.Repository == nil {
		return errors.New("review thread not found or not a PullRequestReviewThread; refusing to resolve")
	}
	if !strings.EqualFold(node.Repository.Owner.Login, b.owner) || !strings.EqualFold(node.Repository.Name, b.repo) {
		return fmt.Errorf("review thread belongs to %s/%s, not the configured repository",
			node.Repository.Owner.Login, node.Repository.Name)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Git smart-HTTP policy + reverse proxy
// ---------------------------------------------------------------------------

func (b *Broker) handleGit(w http.ResponseWriter, r *http.Request, segs []string) {
	// segs: ["git", owner, "<repo>[.git]", action...]; repo pinned to the
	// configured repository. Both the bare and '.git'-suffixed forms are
	// accepted: standard checkout remotes (actions/checkout, git clone of
	// https://github.com/<owner>/<repo>) carry no suffix, and RunGitBroker's
	// insteadOf rewrite preserves whatever the remote used. Both forms pin to
	// the same repository and are forwarded to the upstream '<repo>.git' path.
	if len(segs) < 4 || segs[1] != b.owner || (segs[2] != b.repo && segs[2] != b.repo+".git") {
		b.deny(w, r, "git path does not target the configured repository")
		return
	}
	var action string
	switch rest := segs[3:]; len(rest) {
	case 1:
		action = rest[0]
	case 2:
		if rest[0] != "info" || rest[1] != "refs" {
			b.deny(w, r, "unknown git endpoint")
			return
		}
		action = "info/refs"
	default:
		b.deny(w, r, "unknown git endpoint")
		return
	}
	// Only the git protocol's service parameter is allowed; anything else in
	// the query string is a policy violation.
	for key := range r.URL.Query() {
		if key != "service" {
			b.deny(w, r, "unexpected git query parameter")
			return
		}
	}
	service := r.URL.Query().Get("service")

	var allowed bool
	switch action {
	case "info/refs":
		switch service {
		case "git-upload-pack":
			allowed = r.Method == http.MethodGet || r.Method == http.MethodPost
		case "git-receive-pack":
			allowed = b.mode.allowsReceivePack() &&
				(r.Method == http.MethodGet || r.Method == http.MethodPost)
		}
	case "git-upload-pack":
		// Clone/fetch is allowed in every mode.
		allowed = r.Method == http.MethodGet || r.Method == http.MethodPost
	case "git-receive-pack":
		// Push is allowed in write/release modes only.
		allowed = b.mode.allowsReceivePack() && r.Method == http.MethodPost
	}
	if !allowed {
		b.deny(w, r, fmt.Sprintf("git operation %s (service=%q) not allowed in mode %s",
			action, service, b.mode))
		return
	}

	token, err := b.readToken()
	if err != nil {
		b.log.Printf("gh-broker: error: %v", err)
		http.Error(w, "gh-broker: token unavailable", http.StatusInternalServerError)
		return
	}

	// Pack uploads stream through without full buffering; cap the request at
	// a generous bound so a runaway client cannot pin unbounded resources.
	r.Body = http.MaxBytesReader(w, r.Body, maxGitRequestBytes)

	target := *b.gitBase
	target.Path = "/" + b.owner + "/" + b.repo + ".git/" + action
	target.RawQuery = r.URL.RawQuery
	b.forward(w, r, forwardSpec{
		target:        &target,
		client:        b.gitClient,
		token:         token,
		basic:         true,
		body:          nil, // stream r.Body
		contentLength: r.ContentLength,
		respMax:       maxGitResponseBytes,
	})
}

// ---------------------------------------------------------------------------
// Upstream forwarding (streaming)
// ---------------------------------------------------------------------------

// forwardSpec describes one broker->GitHub hop.
type forwardSpec struct {
	target        *url.URL
	client        *http.Client
	token         string
	basic         bool // git smart-HTTP uses Basic x-access-token:<token>; REST uses Bearer
	accept        string
	body          []byte // non-nil: buffered (already sanitized) body; nil: stream r.Body
	contentLength int64
	respMax       int64
}

// hopByHopRequestHeaders are request headers never copied inbound->upstream.
var hopByHopRequestHeaders = map[string]bool{
	"Authorization":       true, // re-injected per route (Bearer vs Basic)
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"User-Agent":          true, // replaced with the broker's own identity
	"Accept-Encoding":     true, // broker transport negotiates + decodes; agent-selected codings (e.g. git's "deflate, gzip, br, zstd") cannot be honored once Content-Encoding is stripped
}

// hopByHopResponseHeaders are response headers never copied upstream->client.
// Content-Length/Content-Encoding are dropped because the inbound
// Accept-Encoding is stripped, so the broker's transport negotiates gzip and
// transparently decodes: the streamed body is always identity.
var hopByHopResponseHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Content-Length":      true,
	"Content-Encoding":    true,
}

// forward proxies r to spec.target with the broker token attached, streaming
// the request and response bodies (bounded by respMax). The inbound token is
// never used: auth headers are injected upstream-only.
func (b *Broker) forward(w http.ResponseWriter, r *http.Request, spec forwardSpec) {
	var bodyReader io.Reader
	if spec.body != nil {
		bodyReader = bytes.NewReader(spec.body)
	} else if r.Body != nil {
		bodyReader = r.Body
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, spec.target.String(), bodyReader)
	if err != nil {
		b.log.Printf("gh-broker: building upstream request: %v", err)
		http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
		return
	}
	if spec.contentLength >= 0 {
		upReq.ContentLength = spec.contentLength
	}
	for key, vals := range r.Header {
		if hopByHopRequestHeaders[key] {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(key, v)
		}
	}
	if spec.basic {
		upReq.Header.Set("Authorization",
			"Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+spec.token)))
	} else {
		upReq.Header.Set("Authorization", "Bearer "+spec.token)
	}
	if spec.accept != "" {
		upReq.Header.Set("Accept", spec.accept)
	}
	upReq.Header.Set("User-Agent", "gh-broker/1.0")

	resp, err := spec.client.Do(upReq)
	if err != nil {
		b.log.Printf("gh-broker: upstream error: %v", err)
		http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	for key, vals := range resp.Header {
		if hopByHopResponseHeaders[key] {
			continue
		}
		w.Header()[key] = vals
	}
	w.WriteHeader(resp.StatusCode)

	rc := http.NewResponseController(w)
	buf := make([]byte, gitResponseFlushSize)
	var total int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			remain := spec.respMax - total
			truncated := false
			if int64(n) > remain {
				n = int(remain)
				truncated = true
			}
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return // client went away
				}
				total += int64(n)
				if ferr := rc.Flush(); ferr != nil {
					return
				}
			}
			if truncated {
				b.log.Printf("gh-broker: truncated upstream response to %d bytes (%s %s)",
					total, r.Method, r.URL.Path)
				return
			}
			if rerr != nil {
				if rerr != io.EOF {
					b.log.Printf("gh-broker: upstream stream error: %v", rerr)
				}
				return
			}
			continue
		}
		if rerr != nil {
			if rerr != io.EOF {
				b.log.Printf("gh-broker: upstream stream error: %v", rerr)
			}
			return
		}
	}
}
