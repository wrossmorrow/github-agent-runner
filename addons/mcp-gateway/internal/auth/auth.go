// Package auth authenticates callers of the MCP gateway: every MCP
// request must carry a projected Kubernetes ServiceAccount token in
// `Authorization: Bearer <token>`, which is verified via a cached
// TokenReview (authentication.k8s.io/v1) scoped to the configured
// audience (default `agentrunner-mcp-gateway`).
//
// Fail closed, always: a missing/empty token, an invalid or expired
// token, a TokenReview API error, or a denial is a 401/503-class
// failure — an unverifiable caller is never an authenticated caller.
//
// Cache discipline: successful verifications and denials are cached in a
// bounded, mutex-guarded cache keyed on the SHA-256 digest of the token
// (raw tokens are never stored or logged), with a TTL well under the
// projected token's ~1h expiry (default 30s, capped at 60s). TokenReview
// API errors are never cached — an apiserver blip must not pin a verdict
// for a TTL.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// DefaultAudience is the TokenReview audience (--auth-audience
	// default): runners mount a projected serviceAccountToken scoped to
	// exactly this audience, so a leaked gateway token cannot
	// authenticate anywhere else.
	DefaultAudience = "agentrunner-mcp-gateway"

	// DefaultCacheTTL is the cache TTL used when none is configured.
	DefaultCacheTTL = 30 * time.Second

	// MaxCacheTTL is the hard cap on cache lifetime, keeping cached
	// verdicts well under the projected token's expiry.
	MaxCacheTTL = 60 * time.Second

	// DefaultMaxCacheEntries caps the number of live cache entries.
	// Without a bound, a caller sending unique bearer tokens would grow
	// the map without limit within the TTL window and force one
	// TokenReview round trip per token against the apiserver
	// (amplification). Per-caller rate limiting at the listener is
	// tracked with the router follow-up; this cap bounds the cache.
	DefaultMaxCacheEntries = 1024

	// podNameExtraClaim is the bound-service-account pod claim the API
	// server populates in UserInfo.Extra for projected SA tokens.
	podNameExtraClaim = "authentication.kubernetes.io/pod-name"

	// serviceAccountUserPrefix is the username prefix for service
	// account tokens: system:serviceaccount:<namespace>:<name>.
	serviceAccountUserPrefix = "system:serviceaccount:"
)

// ErrUnauthenticated marks token-level auth failures (missing, empty,
// invalid, expired, or rejected tokens, and identities that are not
// service accounts). Callers should map it to HTTP 401.
var ErrUnauthenticated = errors.New("unauthenticated")

// ErrUnavailable marks TokenReview API failures (apiserver outage,
// timeouts). Callers should map it to HTTP 503. It is deliberately
// distinguishable from ErrUnauthenticated so callers can tell "your
// token is bad" from "I could not check your token"; both fail closed.
var ErrUnavailable = errors.New("token review unavailable")

// TokenReviewer is the TokenReview surface the Authenticator needs;
// kubernetes.Clientset's AuthenticationV1().TokenReviews() satisfies it.
type TokenReviewer interface {
	Create(ctx context.Context, in *authenticationv1.TokenReview, opts metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}

// Caller is the verified MCP caller identity extracted from a
// TokenReview: the namespace and service account from the token's
// username (system:serviceaccount:<ns>:<sa>) plus the pod name from the
// UserInfo.Extra claims, if present.
type Caller struct {
	Namespace      string
	ServiceAccount string
	// PodName is the bound pod name from the projected token's extra
	// claims (authentication.kubernetes.io/pod-name); empty when the
	// token was not issued with pod binding.
	PodName string
}

// Authenticator verifies bearer tokens via TokenReview, with a bounded
// SHA-256-keyed cache covering both verifications and denials.
type Authenticator struct {
	reviews  TokenReviewer
	audience string
	cache    *ttlCache
}

// NewAuthenticator builds an Authenticator that verifies tokens against
// audience with the given reviewer. ttl is clamped into (0, MaxCacheTTL].
func NewAuthenticator(reviews TokenReviewer, audience string, ttl time.Duration) *Authenticator {
	if audience == "" {
		audience = DefaultAudience
	}
	return &Authenticator{reviews: reviews, audience: audience, cache: newTTLCache(ttl)}
}

// Verify resolves the bearer token to a verified Caller, consulting the
// cache first. Denials are negatively cached (bounded, keyed on the token
// digest); TokenReview API errors are never cached and always fail
// closed.
func (a *Authenticator) Verify(ctx context.Context, token string) (*Caller, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("%w: missing bearer token", ErrUnauthenticated)
	}
	key := tokenCacheKey(token)
	if e, ok := a.cache.get(key); ok {
		if e.denied {
			return nil, e.err
		}
		return e.caller, nil
	}
	review, err := a.reviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     token,
			Audiences: []string{a.audience},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		// Fail closed with 503-class semantics: an apiserver outage is
		// not a pass, and API errors are never cached.
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !review.Status.Authenticated {
		err := fmt.Errorf("%w: bearer token is not authenticated", ErrUnauthenticated)
		// Denials are negatively cached: a token just rotated to a
		// valid one still recovers within one TTL.
		a.cache.set(key, cacheEntry{denied: true, err: err})
		return nil, err
	}
	caller, err := callerFromUserInfo(review.Status.User)
	if err != nil {
		// Authenticated, but not a shape this gateway routes for (only
		// projected service account tokens are accepted). Cache the
		// denial too: the username shape does not change over the TTL.
		a.cache.set(key, cacheEntry{denied: true, err: err})
		return nil, err
	}
	a.cache.set(key, cacheEntry{caller: caller})
	return caller, nil
}

// callerFromUserInfo extracts namespace + serviceAccount from the
// TokenReview username (system:serviceaccount:<ns>:<sa>) and the pod
// name from the extra claims. Anything else fails closed.
func callerFromUserInfo(user authenticationv1.UserInfo) (*Caller, error) {
	rest, ok := strings.CutPrefix(user.Username, serviceAccountUserPrefix)
	if !ok {
		return nil, fmt.Errorf("%w: caller %q is not a service account", ErrUnauthenticated, user.Username)
	}
	namespace, serviceAccount, found := strings.Cut(rest, ":")
	if !found || namespace == "" || serviceAccount == "" {
		return nil, fmt.Errorf("%w: malformed service account username %q", ErrUnauthenticated, user.Username)
	}
	caller := &Caller{Namespace: namespace, ServiceAccount: serviceAccount}
	if v, ok := user.Extra[podNameExtraClaim]; ok && len(v) > 0 {
		caller.PodName = v[0]
	}
	return caller, nil
}

// tokenCacheKey derives the cache key from the SHA-256 digest of the raw
// token: the raw token itself is never stored in memory or logged.
func tokenCacheKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ttlCache is a tiny mutex-guarded, TTL-bounded cache. Expired entries
// are dropped lazily and swept on write, so projected-token rotation
// cannot accumulate dead entries for the process lifetime. The live
// entry count is additionally capped (DefaultMaxCacheEntries): when a
// write would exceed the cap after sweeping, live entries are evicted
// first, so a flood of unique bearer tokens cannot grow the map
// without limit within the TTL window.
type ttlCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	maxEntry int
	now      func() time.Time
	entries  map[string]cacheEntry
}

func newTTLCache(ttl time.Duration) *ttlCache {
	if ttl <= 0 || ttl > MaxCacheTTL {
		// Clamp into (0, MaxCacheTTL]: cached verdicts must stay well
		// under the projected token expiry.
		ttl = DefaultCacheTTL
	}
	return &ttlCache{ttl: ttl, maxEntry: DefaultMaxCacheEntries, now: time.Now, entries: map[string]cacheEntry{}}
}

func (c *ttlCache) get(key string) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return cacheEntry{}, false
	}
	if !c.now().Before(e.expires()) {
		delete(c.entries, key)
		return cacheEntry{}, false
	}
	return e, true
}

func (c *ttlCache) set(key string, value cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if !now.Before(e.expires()) {
			delete(c.entries, k)
		}
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntry {
		// At capacity after sweeping: evict live entries until there
		// is room for this one. Correctness is unaffected (eviction
		// only costs a future TokenReview round trip).
		for k, e := range c.entries {
			if len(c.entries) < c.maxEntry {
				break
			}
			if now.Before(e.expires()) {
				delete(c.entries, k)
			}
		}
	}
	value.stored = now
	value.ttl = c.ttl
	c.entries[key] = value
}

// cacheEntry is one bounded-cache slot: either a verified caller or a
// negatively cached denial. TokenReview API errors are never entries.
type cacheEntry struct {
	caller *Caller
	denied bool
	err    error
	// stored is the insert time; expiry is derived per read.
	stored time.Time
	ttl    time.Duration
}

func (e cacheEntry) expires() time.Time { return e.stored.Add(e.ttl) }
