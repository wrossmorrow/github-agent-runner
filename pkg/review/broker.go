package review

// EGR-15b (issue #352): client-side plumbing for the in-pod GitHub broker
// (cmd/gh-broker, shipped in the github-auth sidecar). When agentrunnerd runs
// with AGENTRUNNER_GH_BROKER_URL set, GhPoster and the read-only pre-fetches
// talk to the broker over plain-HTTP loopback instead of the gh CLI with a
// minted token; the agent container never sees the token (the gh-token mount
// is dropped from the render). Client-side SanitizeOutboundMarkdown/redactor
// passes stay in place: the broker re-sanitizes and re-redacts every outbound
// body server-side and rejects anything that changes under re-processing
// (defense in depth, not a replacement for the client-side passes).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// BrokerError is the typed error GHBrokerClient.REST returns on a non-2xx
// broker response (issue #406). It carries the HTTP status code so callers
// can classify retryability by code (BrokerError.Retryable) instead of
// string-matching the message text.
type BrokerError struct {
	Method     string
	Path       string
	StatusCode int
	// Body is the broker/upstream response body, capped at
	// brokerResponseErrorPrefix bytes (matching the pre-#406 error text).
	Body string
}

// Error preserves the pre-#406 message format "gh-broker <method> <path>:
// <status>: <body>" so existing log/error assertions keep matching.
func (e *BrokerError) Error() string {
	status := strconv.Itoa(e.StatusCode)
	if text := http.StatusText(e.StatusCode); text != "" {
		status += " " + text
	}
	return fmt.Sprintf("gh-broker %s %s: %s: %s", e.Method, e.Path, status, e.Body)
}

// Retryable reports whether the non-2xx response was a transient upstream
// failure worth retrying (HTTP 500/502/503). The in-pod broker emits 502 for
// its own upstream-request/transport failures and forwards api.github.com's
// statuses verbatim, so these codes say nothing about the request payload;
// every other status (including 422, which the review poster handles via its
// inline-comment-drop fallback) is permanent for retry purposes.
func (e *BrokerError) Retryable() bool {
	switch e.StatusCode {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

// maxBrokerResponseBytes bounds a broker response read client-side (the
// broker itself caps upstream responses; this mirrors the bound so a
// misbehaving broker cannot pin unbounded agentrunnerd memory).
const maxBrokerResponseBytes = 64 << 20

// brokerResponseErrorPrefix caps the body echoed back in transport errors.
const brokerResponseErrorPrefix = 512

// ghAPI abstracts the bounded GitHub call surface used by GhPoster's outputs
// and the read-only pre-fetches. Two implementations exist: ghCLIAPI (the
// legacy `gh` CLI + GH_TOKEN path) and *GHBrokerClient (the EGR-15b broker).
type ghAPI interface {
	// REST performs one api.github.com REST call. path is the repo-scoped
	// API path (e.g. "repos/o/r/pulls/1/reviews"); body is the JSON request
	// body (nil for GET/DELETE-style calls).
	REST(ctx context.Context, method, path string, body []byte) ([]byte, error)
	// GraphQL performs one GraphQL call with the given query and variables.
	GraphQL(ctx context.Context, query string, variables map[string]any) ([]byte, error)
}

// ghCLIAPI implements ghAPI via the `gh` CLI, reproducing the exact
// argument shapes agentrunnerd has always used (broker-off behavior must
// stay byte-identical).
type ghCLIAPI struct {
	ghBin string
	token string
}

func (g ghCLIAPI) REST(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	args := []string{"api", path}
	if method != "" && !strings.EqualFold(method, http.MethodGet) {
		args = append(args, "--method", method)
	}
	if body != nil {
		args = append(args, "--input", "-")
	}
	return runGH(ctx, g.ghBin, g.token, args, body)
}

func (g ghCLIAPI) GraphQL(ctx context.Context, query string, variables map[string]any) ([]byte, error) {
	args := []string{"api", "graphql", "-f", "query=" + query}
	keys := make([]string, 0, len(variables))
	for k := range variables {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch v := variables[k].(type) {
		case string:
			args = append(args, "-f", k+"="+v)
		case bool:
			args = append(args, "-F", fmt.Sprintf("%s=%t", k, v))
		case int:
			args = append(args, "-F", fmt.Sprintf("%s=%d", k, v))
		case int64:
			args = append(args, "-F", fmt.Sprintf("%s=%d", k, v))
		case float64:
			args = append(args, "-F", fmt.Sprintf("%s=%v", k, v))
		default:
			args = append(args, "-f", fmt.Sprintf("%s=%v", k, v))
		}
	}
	return runGH(ctx, g.ghBin, g.token, args, nil)
}

// GHBrokerClient is the client for the in-pod gh-broker (cmd/gh-broker).
// The broker is reachable at the loopback URL rendered into the agent
// container's AGENTRUNNER_GH_BROKER_URL: every container shares the pod
// network namespace, so plain HTTP on 127.0.0.1 is the ratified transport
// (docs/SECURITY.md decision record, issue #352). Enforcement lives
// server-side (repo pinning, GH_BROKER_MODE gating, endpoint/method
// allowlists, server-side sanitization); this client is a convenience, not
// a security boundary.
type GHBrokerClient struct {
	Base *url.URL
	// HTTP is the transport client. Tests swap it for an httptest server;
	// production uses the default client (loopback: no proxy, no TLS).
	HTTP *http.Client
}

// NewGHBrokerClient parses and validates a broker base URL. Only plain-HTTP
// loopback URLs are accepted: the broker's only listener is 127.0.0.1 inside
// the pod netns, and a non-loopback (or HTTPS) URL would mean a misrendered
// deployment rather than a supported topology.
func NewGHBrokerClient(baseURL string) (*GHBrokerClient, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("parsing github broker URL %q: %w", baseURL, err)
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("github broker URL %q must be plain http:// loopback (got scheme %q)", baseURL, u.Scheme)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("github broker URL %q must target loopback (got host %q)", baseURL, host)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("github broker URL %q must not carry a path", baseURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("github broker URL %q must not carry a query or fragment", baseURL)
	}
	return &GHBrokerClient{
		Base: u,
		HTTP: &http.Client{Timeout: 120 * time.Second},
	}, nil
}

// GitBase returns the broker's smart-HTTP base URL: RunGitBroker maps
// https://github.com/ remotes onto it via url.<base>.insteadOf so
// fetch/push ride the broker with no client-side credentials (the broker
// injects Basic auth upstream-only).
func (c *GHBrokerClient) GitBase() string {
	return strings.TrimRight(c.Base.String(), "/") + "/git"
}

func (c *GHBrokerClient) base() string {
	return strings.TrimRight(c.Base.String(), "/")
}

// REST implements ghAPI against the broker. Non-2xx responses return an
// error carrying the broker's denial/error body (capped) so run-posting
// warnings stay diagnosable.
func (c *GHBrokerClient) REST(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	target := c.base() + "/" + strings.TrimPrefix(path, "/")
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, fmt.Errorf("building broker request %s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "agentrunnerd-gh-broker/1.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gh-broker %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxBrokerResponseBytes))
	if err != nil {
		return out, fmt.Errorf("reading gh-broker response for %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		detail := strings.TrimSpace(string(out))
		if len(detail) > brokerResponseErrorPrefix {
			detail = detail[:brokerResponseErrorPrefix] + "…"
		}
		return out, &BrokerError{Method: method, Path: path, StatusCode: resp.StatusCode, Body: detail}
	}
	return out, nil
}

// GraphQL implements ghAPI against the broker's allowlisted /graphql
// endpoint (thread fetch + resolveReviewThread mutation; anything else is
// denied server-side).
func (c *GHBrokerClient) GraphQL(ctx context.Context, query string, variables map[string]any) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return nil, fmt.Errorf("encoding graphql variables: %w", err)
	}
	return c.REST(ctx, http.MethodPost, "/graphql", payload)
}

// brokerEnabled reports whether the poster runs in EGR-15b broker mode.
func (p *GhPoster) brokerEnabled() bool {
	return p != nil && p.Broker != nil
}

// api returns the ghAPI dispatch for a posting run: the broker client when
// EGR-15b is on, otherwise the legacy gh CLI + token path.
func (p *GhPoster) api(ghBin, token string) ghAPI {
	if p.brokerEnabled() {
		return p.Broker
	}
	return ghCLIAPI{ghBin: ghBin, token: token}
}
