package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

// fixtureNow is the clock the test store is pinned to: it sits inside every
// fixture payload's validity window (10 minutes before the sample IssuedAt),
// so expiry-sensitive assertions never depend on the wall clock.
var fixtureNow = time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

func newStore(t *testing.T, ttl time.Duration) *store.Store {
	t.Helper()
	st, err := store.Open("", ttl) // in-memory
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetNow(func() time.Time { return fixtureNow })
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

func samplePayload(tree string) claims.ClaimPayload {
	return claims.ClaimPayload{
		Subject: claims.Subject{Repo: "wrossmorrow/github-agent-runner", GitTree: tree, Commit: "44ef213"},
		Claim: claims.Claim{
			Kind:        "test-pass",
			Command:     "just check",
			CommandHash: "sha256:abcdef",
			Toolchain:   "go1.26.0/linux-amd64",
			ExitCode:    0,
			Summary:     claims.Summary{Passed: 3, Failed: 0},
		},
		IssuedAt:  time.Date(2026, 12, 20, 15, 10, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 12, 21, 15, 10, 0, 0, time.UTC),
	}
}

func sealSample(t *testing.T, tree string) (claims.Envelope, claims.ClaimPayload) {
	t.Helper()
	payload := samplePayload(tree)
	env, err := claims.Seal(payload, mustKey(t))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return env, payload
}

func TestPutGetRoundTrip(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	env, payload := sealSample(t, "tree-a")
	id, err := st.Put(context.Background(), env, payload)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if id <= 0 {
		t.Fatalf("Put returned id %d, want positive", id)
	}
	got, err := st.Get(context.Background(), store.Filter{Repo: payload.Subject.Repo, GitTree: "tree-a"})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("Get returned %d claims, want 1", len(got))
	}
	if got[0].Payload != env.Payload {
		t.Fatal("stored envelope payload does not round trip")
	}
	if got[0].PayloadType != claims.PayloadType || len(got[0].Signatures) != 1 {
		t.Fatalf("stored envelope malformed: %+v", got[0])
	}
}

func TestGetFilters(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	// Two claims on the same tree: different kinds/command hashes.
	envA, payloadA := sealSample(t, "tree-a")
	if _, err := st.Put(context.Background(), envA, payloadA); err != nil {
		t.Fatalf("put A: %v", err)
	}
	payloadB := payloadA
	payloadB.Claim.Kind = "lint-pass"
	payloadB.Claim.CommandHash = "sha256:999999"
	payloadB.IssuedAt = payloadA.IssuedAt.Add(time.Minute)
	payloadB.ExpiresAt = payloadA.ExpiresAt.Add(time.Minute)
	envB, err := claims.Seal(payloadB, mustKey(t))
	if err != nil {
		t.Fatalf("seal B: %v", err)
	}
	if _, err := st.Put(context.Background(), envB, payloadB); err != nil {
		t.Fatalf("put B: %v", err)
	}
	// A claim on a different tree must not leak into tree-a lookups.
	envC, payloadC := sealSample(t, "tree-b")
	if _, err := st.Put(context.Background(), envC, payloadC); err != nil {
		t.Fatalf("put C: %v", err)
	}

	tests := []struct {
		name   string
		filter store.Filter
		want   int
	}{
		{"repo+tree", store.Filter{Repo: payloadA.Subject.Repo, GitTree: "tree-a"}, 2},
		{"kind filter", store.Filter{Repo: payloadA.Subject.Repo, GitTree: "tree-a", Kind: "lint-pass"}, 1},
		{"command_hash filter", store.Filter{Repo: payloadA.Subject.Repo, GitTree: "tree-a", CommandHash: "sha256:abcdef"}, 1},
		{"toolchain filter", store.Filter{Repo: payloadA.Subject.Repo, GitTree: "tree-a", Toolchain: "go1.26.0/linux-amd64"}, 2},
		{"other tree", store.Filter{Repo: payloadA.Subject.Repo, GitTree: "tree-b"}, 1},
		{"wrong repo", store.Filter{Repo: "other/repo", GitTree: "tree-a"}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := st.Get(context.Background(), tc.filter)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if len(got) != tc.want {
				t.Fatalf("Get(%+v) returned %d claims, want %d", tc.filter, len(got), tc.want)
			}
		})
	}
}

func TestExpiredRowsReadAsMisses(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	env, payload := sealSample(t, "tree-a")
	if _, err := st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("put: %v", err)
	}
	f := store.Filter{Repo: payload.Subject.Repo, GitTree: "tree-a"}
	if got, err := st.Get(context.Background(), f); err != nil || len(got) != 1 {
		t.Fatalf("pre-expiry Get = %d claims (err %v), want 1", len(got), err)
	}
	// Advance past expires_at: the row must read as a miss (and be deleted).
	st.SetNow(func() time.Time { return payload.ExpiresAt.Add(time.Second) })
	if got, err := st.Get(context.Background(), f); err != nil || len(got) != 0 {
		t.Fatalf("expired Get = %d claims (err %v), want 0", len(got), err)
	}
	n, err := st.DeleteExpired(context.Background())
	if err != nil {
		t.Fatalf("DeleteExpired: %v", err)
	}
	if n != 0 { // already swept by Get
		t.Fatalf("DeleteExpired deleted %d rows, want 0 (already swept)", n)
	}
	// Wall-clock restore keeps the store usable for future claims.
	st.SetNow(nil)
	if _, err := st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("re-put after clock restore: %v", err)
	}
}

func TestDefaultTTLAppliedWhenExpiresAtZero(t *testing.T) {
	const ttl = 6 * time.Hour
	st := newStore(t, ttl)
	env, payload := sealSample(t, "tree-no-expiry")
	payload.ExpiresAt = time.Time{} // store applies issued_at + ttl
	if _, err := st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("put: %v", err)
	}
	f := store.Filter{Repo: payload.Subject.Repo, GitTree: "tree-no-expiry"}
	if got, err := st.Get(context.Background(), f); err != nil || len(got) != 1 {
		t.Fatalf("within-TTL Get = %d claims (err %v), want 1", len(got), err)
	}
	// Just past issued_at+ttl the row must be a miss, proving the default
	// TTL was applied to the stored expires_at.
	st.SetNow(func() time.Time { return payload.IssuedAt.Add(ttl).Add(time.Second) })
	if got, err := st.Get(context.Background(), f); err != nil || len(got) != 0 {
		t.Fatalf("post-TTL Get = %d claims (err %v), want 0", len(got), err)
	}
}

func TestPutRejectsInvalidInputs(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	if _, err := st.Put(ctx, claims.Envelope{}, claims.ClaimPayload{}); err == nil {
		t.Fatal("Put accepted an invalid payload")
	}
	env, payload := sealSample(t, "tree-x")
	badType := env
	badType.PayloadType = "application/vnd.other.v1+json"
	if _, err := st.Put(ctx, badType, payload); err == nil {
		t.Fatal("Put accepted a foreign payloadType")
	}
	noSig := env
	noSig.Signatures = nil
	if _, err := st.Put(ctx, noSig, payload); err == nil {
		t.Fatal("Put accepted an unsigned envelope")
	}
	if _, err := st.Put(ctx, env, claims.ClaimPayload{ // missing lookup key fields
		Subject:  claims.Subject{Repo: "r", GitTree: "t"},
		IssuedAt: time.Now().UTC(),
	}); err == nil {
		t.Fatal("Put accepted a payload without kind/command_hash")
	}
}

// TestGetSkipsAndDeletesUndecodableRows checks that one corrupted row does not
// fail the whole lookup (storage is untrusted): the bad row is logged,
// skipped, and deleted.
func TestGetSkipsAndDeletesUndecodableRows(t *testing.T) {
	dbPath := t.TempDir() + "/claims.db"
	st, err := store.Open(dbPath, time.Hour)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetNow(func() time.Time { return fixtureNow })
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	env, payload := sealSample(t, "tree-bad-row")
	id, err := st.Put(ctx, env, payload)
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	// Corrupt the stored row directly, as a bad disk write or manual DB edit
	// would leave it.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`UPDATE claims SET envelope = '{"payloadType":' WHERE id = ?`, id); err != nil {
		t.Fatalf("corrupt row: %v", err)
	}

	filter := store.Filter{Repo: payload.Subject.Repo, GitTree: "tree-bad-row"}
	got, err := st.Get(ctx, filter)
	if err != nil {
		t.Fatalf("Get with an undecodable row returned an error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("claims = %d, want 0", len(got))
	}
	// The corrupt row was deleted opportunistically.
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM claims WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if n != 0 {
		t.Fatalf("undecodable row still present after Get (count = %d)", n)
	}
}

// --- §4 single-flight lease tests ---

func leaseFilter(tree string) store.Filter {
	return store.Filter{
		Repo:        "wrossmorrow/github-agent-runner",
		GitTree:     tree,
		Kind:        "test-pass",
		CommandHash: "sha256:abcdef",
		Toolchain:   "go1.26.0/linux-amd64",
	}
}

func TestUpsertLeaseIdempotentRefresh(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	f := leaseFilter("tree-lease")

	lease, err := st.UpsertLease(ctx, f, "run-1", "https://example.test/run/1", store.DefaultLeaseTTL)
	if err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}
	if lease.Status != store.LeasePending || lease.ID <= 0 {
		t.Fatalf("lease = %+v, want pending with positive id", lease)
	}

	// A second acquire for the same key refreshes the same lease row.
	refreshed, err := st.UpsertLease(ctx, f, "run-1", "https://example.test/run/1", store.DefaultLeaseTTL)
	if err != nil {
		t.Fatalf("UpsertLease refresh: %v", err)
	}
	if refreshed.ID != lease.ID {
		t.Fatalf("refreshed id = %d, want same id %d", refreshed.ID, lease.ID)
	}
	active, err := st.ListActiveLeases(ctx, f)
	if err != nil {
		t.Fatalf("ListActiveLeases: %v", err)
	}
	if len(active) != 1 {
		t.Fatalf("active leases = %d, want 1", len(active))
	}
}

func TestUpsertLeaseRequiresKeyFields(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	if _, err := st.UpsertLease(ctx, store.Filter{GitTree: "t", Kind: "k", CommandHash: "h"}, "run", "", store.DefaultLeaseTTL); err == nil {
		t.Fatal("UpsertLease accepted a filter without repo")
	}
}

// TestUpsertLeaseConcurrentSingleFlight checks the partial unique index +
// atomic upsert: concurrent first-acquires of the same key must all resolve
// to one and the same live pending lease, never duplicate rows.
func TestUpsertLeaseConcurrentSingleFlight(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	f := leaseFilter("tree-concurrent")
	const workers = 8
	ids := make([]int64, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			lease, err := st.UpsertLease(ctx, f, fmt.Sprintf("run-%d", i), fmt.Sprintf("https://example.test/run/%d", i), store.DefaultLeaseTTL)
			if err != nil {
				t.Errorf("UpsertLease: %v", err)
				return
			}
			ids[i] = lease.ID
		}(i)
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("concurrent acquires returned ids %v, want all the same id", ids)
		}
	}
	active, err := st.ListActiveLeases(ctx, f)
	if err != nil {
		t.Fatalf("ListActiveLeases: %v", err)
	}
	if len(active) != 1 {
		t.Fatalf("active leases = %d, want exactly 1 (single-flight)", len(active))
	}
	if active[0].ID != ids[0] {
		t.Fatalf("active lease id = %d, want %d", active[0].ID, ids[0])
	}
}

func TestLeaseTransitions(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	f := leaseFilter("tree-transition")
	if _, err := st.UpsertLease(ctx, f, "run-1", "https://example.test/run/1", store.DefaultLeaseTTL); err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}

	transitioned, err := st.TransitionLease(ctx, f, store.LeaseVerified)
	if err != nil || !transitioned {
		t.Fatalf("TransitionLease(verified) = (%t, %v), want (true, nil)", transitioned, err)
	}
	// A second transition finds no live pending lease.
	transitioned, err = st.TransitionLease(ctx, f, store.LeaseFailed)
	if err != nil || transitioned {
		t.Fatalf("second TransitionLease = (%t, %v), want (false, nil)", transitioned, err)
	}
	if active, err := st.ListActiveLeases(ctx, f); err != nil || len(active) != 0 {
		t.Fatalf("active leases after verified = %d (err %v), want 0", len(active), err)
	}
	// Invalid statuses are rejected.
	if _, err := st.TransitionLease(ctx, f, "expired"); err == nil {
		t.Fatal("TransitionLease accepted status \"expired\"")
	}

	// failed edge.
	if _, err := st.UpsertLease(ctx, f, "run-2", "https://example.test/run/2", store.DefaultLeaseTTL); err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}
	transitioned, err = st.TransitionLease(ctx, f, store.LeaseFailed)
	if err != nil || !transitioned {
		t.Fatalf("TransitionLease(failed) = (%t, %v), want (true, nil)", transitioned, err)
	}
}

func TestExpiredLeasesReadAsMisses(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	f := leaseFilter("tree-expired")
	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	now := base
	st.SetNow(func() time.Time { return now })
	if _, err := st.UpsertLease(ctx, f, "run-1", "", 10*time.Minute); err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}
	if active, err := st.ListActiveLeases(ctx, f); err != nil || len(active) != 1 {
		t.Fatalf("active before expiry = %d (err %v), want 1", len(active), err)
	}
	now = base.Add(11 * time.Minute)
	active, err := st.ListActiveLeases(ctx, f)
	if err != nil || len(active) != 0 {
		t.Fatalf("active after expiry = %d (err %v), want 0 (miss)", len(active), err)
	}
	// The expired row was deleted opportunistically.
	n, err := st.DeleteExpiredLeases(ctx)
	if err != nil {
		t.Fatalf("DeleteExpiredLeases: %v", err)
	}
	if n != 0 {
		t.Fatalf("DeleteExpiredLeases deleted %d, want 0 (already pruned)", n)
	}
	// An expired lease cannot transition to verified.
	transitioned, err := st.TransitionLease(ctx, f, store.LeaseVerified)
	if err != nil || transitioned {
		t.Fatalf("TransitionLease on expired lease = (%t, %v), want (false, nil)", transitioned, err)
	}
}

func TestLatestFailedLeases(t *testing.T) {
	st := newStore(t, store.DefaultTTL)
	ctx := context.Background()
	const tree = "tree-failed"
	qf := store.Filter{Repo: "wrossmorrow/github-agent-runner", GitTree: tree}
	keyFilter := func(hash string) store.Filter {
		f := qf
		f.Kind = "test-pass"
		f.Toolchain = "go1.26.0/linux-amd64"
		f.CommandHash = hash
		return f
	}
	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	now := base
	st.SetNow(func() time.Time { return now })

	// A pending lease for the same key must not surface as failed.
	if _, err := st.UpsertLease(ctx, keyFilter("sha256:other"), "run-p", "https://example.test/p", 10*time.Minute); err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}
	if got, err := st.LatestFailedLeases(ctx, qf, 10); err != nil || len(got) != 0 {
		t.Fatalf("failed leases with only a pending row = %d (err %v), want 0", len(got), err)
	}

	// Two failed leases plus a verified row: failed-only, newest-first.
	for i, hash := range []string{"sha256:old", "sha256:new"} {
		if _, err := st.UpsertLease(ctx, keyFilter(hash), fmt.Sprintf("run-%d", i), fmt.Sprintf("https://example.test/%d", i), 10*time.Minute); err != nil {
			t.Fatalf("UpsertLease: %v", err)
		}
		now = now.Add(time.Minute)
		if _, err := st.TransitionLease(ctx, keyFilter(hash), store.LeaseFailed); err != nil {
			t.Fatalf("TransitionLease: %v", err)
		}
	}
	if _, err := st.UpsertLease(ctx, keyFilter("sha256:verified"), "run-v", "", 10*time.Minute); err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}
	if _, err := st.TransitionLease(ctx, keyFilter("sha256:verified"), store.LeaseVerified); err != nil {
		t.Fatalf("TransitionLease(verified): %v", err)
	}

	got, err := st.LatestFailedLeases(ctx, qf, 10)
	if err != nil {
		t.Fatalf("LatestFailedLeases: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("LatestFailedLeases = %d rows (err %v), want 2", len(got), err)
	}
	if got[0].CommandHash != "sha256:new" || got[1].CommandHash != "sha256:old" {
		t.Errorf("ordering = [%s %s], want [sha256:new sha256:old]", got[0].CommandHash, got[1].CommandHash)
	}
	if got[0].Status != store.LeaseFailed || got[0].RunURL != "https://example.test/1" {
		t.Errorf("unexpected failed lease shape: %+v", got[0])
	}
	// The limit bounds the scan.
	limited, err := st.LatestFailedLeases(ctx, qf, 1)
	if err != nil || len(limited) != 1 || limited[0].CommandHash != "sha256:new" {
		t.Fatalf("LatestFailedLeases(limit=1) = %+v (err %v), want just sha256:new", limited, err)
	}
	// A filter on another tree finds nothing.
	otherTree := store.Filter{Repo: qf.Repo, GitTree: "tree-other"}
	if got, err := st.LatestFailedLeases(ctx, otherTree, 10); err != nil || len(got) != 0 {
		t.Fatalf("LatestFailedLeases(other tree) = %d (err %v), want 0", len(got), err)
	}
}
