package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// fakeReviewer is a controllable TokenReviewer recording every request.
type fakeReviewer struct {
	resp     *authenticationv1.TokenReview
	err      error
	requests []*authenticationv1.TokenReview
}

func (f *fakeReviewer) Create(_ context.Context, in *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	f.requests = append(f.requests, in)
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

// saUserInfo builds an authenticated TokenReview for a service account
// token, with the given extra claims.
func saUserInfo(username string, extra map[string][]string) *authenticationv1.TokenReview {
	ev := map[string]authenticationv1.ExtraValue{}
	for k, v := range extra {
		ev[k] = authenticationv1.ExtraValue(v)
	}
	return &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User: authenticationv1.UserInfo{
				Username: username,
				Groups:   []string{"system:authenticated"},
				Extra:    ev,
			},
		},
	}
}

func deniedReview() *authenticationv1.TokenReview {
	return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}
}

func podExtra(podName string) map[string][]string {
	return map[string][]string{podNameExtraClaim: {podName}}
}

func TestVerifyScopesTokenReviewToAudience(t *testing.T) {
	r := &fakeReviewer{resp: saUserInfo("system:serviceaccount:runners:arc-runner", podExtra("runner-pod-0"))}
	a := NewAuthenticator(r, DefaultAudience, DefaultCacheTTL)

	caller, err := a.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if caller.Namespace != "runners" || caller.ServiceAccount != "arc-runner" || caller.PodName != "runner-pod-0" {
		t.Errorf("caller = %+v, want runners/arc-runner/runner-pod-0", caller)
	}
	if len(r.requests) != 1 {
		t.Fatalf("want 1 TokenReview, got %d", len(r.requests))
	}
	got := r.requests[0].Spec.Audiences
	if len(got) != 1 || got[0] != DefaultAudience {
		t.Errorf("TokenReview audiences = %v, want [%s]", got, DefaultAudience)
	}
}

func TestVerifyFailClosed(t *testing.T) {
	ctx := context.Background()
	valid := saUserInfo("system:serviceaccount:runners:arc-runner", nil)

	tests := []struct {
		name    string
		reviews *fakeReviewer
		token   string
		wantErr error
	}{
		{"empty token", &fakeReviewer{resp: valid}, "", ErrUnauthenticated},
		{"whitespace token", &fakeReviewer{resp: valid}, "   ", ErrUnauthenticated},
		{"denied token", &fakeReviewer{resp: deniedReview()}, "tok", ErrUnauthenticated},
		{
			"malformed username (missing namespace)",
			&fakeReviewer{resp: saUserInfo("system:serviceaccount::bob", nil)},
			"tok", ErrUnauthenticated,
		},
		{
			"malformed username (no colon)",
			&fakeReviewer{resp: saUserInfo("system:serviceaccount:runners", nil)},
			"tok", ErrUnauthenticated,
		},
		{
			"non-service-account user",
			&fakeReviewer{resp: saUserInfo("jane", nil)},
			"tok", ErrUnauthenticated,
		},
		{"API error", &fakeReviewer{err: errors.New("apiserver unreachable")}, "tok", ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := NewAuthenticator(tt.reviews, DefaultAudience, DefaultCacheTTL)
			caller, err := a.Verify(ctx, tt.token)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Verify err = %v, want %v", err, tt.wantErr)
			}
			if caller != nil {
				t.Fatalf("Verify returned caller %+v on failure, want nil", caller)
			}
		})
	}
}

func TestVerifyCacheHitAndExpiry(t *testing.T) {
	r := &fakeReviewer{resp: saUserInfo("system:serviceaccount:runners:arc-runner", nil)}
	a := NewAuthenticator(r, DefaultAudience, DefaultCacheTTL)
	clock := time.Unix(1700000000, 0)
	a.cache.now = func() time.Time { return clock }

	if _, err := a.Verify(context.Background(), "tok-a"); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if _, err := a.Verify(context.Background(), "tok-a"); err != nil {
		t.Fatalf("second Verify: %v", err)
	}
	if len(r.requests) != 1 {
		t.Fatalf("second Verify must be a cache hit, got %d reviews", len(r.requests))
	}
	// A different token must miss the cache.
	if _, err := a.Verify(context.Background(), "tok-b"); err != nil {
		t.Fatalf("Verify(tok-b): %v", err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("a different token must miss the cache, got %d reviews", len(r.requests))
	}
	// Within the TTL: still cached.
	clock = clock.Add(DefaultCacheTTL - time.Second)
	if _, err := a.Verify(context.Background(), "tok-a"); err != nil {
		t.Fatalf("Verify within TTL: %v", err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("want cache hit within TTL, got %d reviews", len(r.requests))
	}
	// Past the TTL: the entry expires and a fresh review happens.
	clock = clock.Add(2 * time.Second)
	if _, err := a.Verify(context.Background(), "tok-a"); err != nil {
		t.Fatalf("Verify after TTL: %v", err)
	}
	if len(r.requests) != 3 {
		t.Fatalf("expired entry must miss the cache, got %d reviews", len(r.requests))
	}
}

func TestVerifyNegativeCache(t *testing.T) {
	r := &fakeReviewer{resp: deniedReview()}
	a := NewAuthenticator(r, DefaultAudience, DefaultCacheTTL)

	for range 2 {
		if _, err := a.Verify(context.Background(), "bad-tok"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("denied token must fail closed, got %v", err)
		}
	}
	if len(r.requests) != 1 {
		t.Fatalf("denials must be negatively cached, got %d reviews", len(r.requests))
	}
}

func TestVerifyAPIErrorsNeverCached(t *testing.T) {
	r := &fakeReviewer{err: errors.New("apiserver unreachable")}
	a := NewAuthenticator(r, DefaultAudience, DefaultCacheTTL)

	for range 2 {
		if _, err := a.Verify(context.Background(), "tok"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("API error must fail closed with ErrUnavailable, got %v", err)
		}
	}
	if len(r.requests) != 2 {
		t.Fatalf("API errors must never be cached, got %d reviews", len(r.requests))
	}
}

func TestVerifyPodNameOptional(t *testing.T) {
	r := &fakeReviewer{resp: saUserInfo("system:serviceaccount:runners:arc-runner", nil)}
	a := NewAuthenticator(r, DefaultAudience, DefaultCacheTTL)

	caller, err := a.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if caller.PodName != "" {
		t.Errorf("PodName = %q, want empty without pod-bound claims", caller.PodName)
	}
}

func TestCacheTTLClamped(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second, 25 * time.Hour} {
		c := newTTLCache(ttl)
		if c.ttl != DefaultCacheTTL {
			t.Errorf("newTTLCache(%v).ttl = %v, want clamp to %v", ttl, c.ttl, DefaultCacheTTL)
		}
	}
	c := newTTLCache(5 * time.Second)
	if c.ttl != 5*time.Second {
		t.Errorf("newTTLCache(5s).ttl = %v, want 5s", c.ttl)
	}
}

func TestCacheMaxEntriesBound(t *testing.T) {
	c := newTTLCache(DefaultCacheTTL)
	if c.maxEntry != DefaultMaxCacheEntries {
		t.Fatalf("maxEntry = %d, want %d", c.maxEntry, DefaultMaxCacheEntries)
	}
	// A flood of unique keys within the TTL window must not grow the
	// map beyond the cap: evicted keys simply miss on the next get.
	now := time.Unix(1700000000, 0)
	c.now = func() time.Time { return now }
	for i := range c.maxEntry + 64 {
		c.set(fmt.Sprintf("key-%d", i), cacheEntry{caller: &Caller{Namespace: "runners", ServiceAccount: "sa"}})
	}
	if len(c.entries) > c.maxEntry {
		t.Errorf("cache size = %d, want <= %d", len(c.entries), c.maxEntry)
	}
	// The newest entry must still be cached (eviction makes room for it).
	if _, ok := c.get(fmt.Sprintf("key-%d", c.maxEntry+63)); !ok {
		t.Error("newest entry must remain cached after eviction")
	}
}

func TestTokenCacheKeyIsDigestNotRawToken(t *testing.T) {
	key := tokenCacheKey("super-secret-token")
	sum := sha256.Sum256([]byte("super-secret-token"))
	want := hex.EncodeToString(sum[:])
	if key != want {
		t.Errorf("cache key = %q, want the SHA-256 digest %q", key, want)
	}
	if containsRaw := len(key) > 0; containsRaw && key == "super-secret-token" {
		t.Error("cache key must never contain the raw token")
	}
}
