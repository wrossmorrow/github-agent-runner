package auth

import (
	"testing"
	"time"
)

func TestExtractBearer(t *testing.T) {
	cases := []struct {
		name    string
		header  string
		want    string
		wantErr bool
	}{
		{name: "ok", header: "Bearer abc.def.ghi", want: "abc.def.ghi"},
		{name: "case-insensitive scheme", header: "bearer tok123", want: "tok123"},
		{name: "extra whitespace", header: "  Bearer   tok  ", want: "tok"},
		{name: "missing", header: "", wantErr: true},
		{name: "no token", header: "Bearer", wantErr: true},
		{name: "empty token", header: "Bearer ", wantErr: true},
		{name: "wrong scheme", header: "Basic dXNlcjpwYXNz", wantErr: true},
		{name: "two tokens", header: "Bearer one two", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := newRequestWithProxyAuth(tc.header)
			got, err := ExtractBearer(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ExtractBearer(%q) = %q, want error", tc.header, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ExtractBearer(%q) = %q, %v; want %q", tc.header, got, err, tc.want)
			}
		})
	}
}

func TestCacheTTLExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := &fakeClock{now: now}
	c := NewCache(60*time.Second, 10, clock.Now)
	id := Identity{Username: "system:serviceaccount:ns:sa"}
	c.Put("k1", id)
	if got, ok := c.Get("k1"); !ok || got.Username != id.Username {
		t.Fatalf("Get after Put = %v, %v", got, ok)
	}
	clock.Advance(59 * time.Second)
	if _, ok := c.Get("k1"); !ok {
		t.Fatal("entry expired before TTL")
	}
	clock.Advance(2 * time.Second)
	if _, ok := c.Get("k1"); ok {
		t.Fatal("entry still cached after TTL")
	}
}

func TestCacheTokenExpiryCapsTTL(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := &fakeClock{now: now}
	c := NewCache(time.Hour, 10, clock.Now)
	// Token expires in 10s even though cacheTTL is an hour.
	c.Put("k1", Identity{Username: "u", Expiry: now.Add(10 * time.Second)})
	clock.Advance(9 * time.Second)
	if _, ok := c.Get("k1"); !ok {
		t.Fatal("entry expired before token expiry")
	}
	clock.Advance(2 * time.Second)
	if _, ok := c.Get("k1"); ok {
		t.Fatal("entry outlived token expiry")
	}
}

func TestCacheBoundedEviction(t *testing.T) {
	c := NewCache(time.Hour, 2, time.Now)
	for _, k := range []string{"a", "b", "c"} {
		c.Put(k, Identity{Username: k})
	}
	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2 (bounded)", c.Len())
	}
	if _, ok := c.Get("a"); ok {
		t.Fatal("oldest entry should have been evicted")
	}
	if _, ok := c.Get("c"); !ok {
		t.Fatal("newest entry should be cached")
	}
	// Touching b makes it MRU; inserting d must evict c.
	c.Get("b")
	c.Put("d", Identity{Username: "d"})
	if _, ok := c.Get("b"); !ok {
		t.Fatal("MRU entry evicted incorrectly")
	}
	if _, ok := c.Get("c"); ok {
		t.Fatal("LRU entry should have been evicted")
	}
}

type fakeClock struct {
	now time.Time
}

func (f *fakeClock) Now() time.Time { return f.now }

func (f *fakeClock) Advance(d time.Duration) { f.now = f.now.Add(d) }
