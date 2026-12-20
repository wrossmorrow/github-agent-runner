// Package store persists DSSE claim envelopes and single-flight verification
// leases in a SQLite database (pure-Go modernc.org/sqlite driver,
// CGO_ENABLED=0) indexed by the lookup key (repo, git_tree, kind,
// command_hash, toolchain) from docs/notes/test-proofs.md §2. Claims carry
// the §4 lease state machine (pending → verified | failed | expired) so
// concurrent CI jobs and reviewers do not duplicate the same test run.
//
// The store honors expires_at TTLs: expired rows read as misses. Storage is
// untrusted — consumers must verify DSSE signatures themselves (§3 invariant 4).
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS claims (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	repo         TEXT    NOT NULL,
	git_tree     TEXT    NOT NULL,
	kind         TEXT    NOT NULL,
	command_hash TEXT    NOT NULL,
	toolchain    TEXT    NOT NULL,
	envelope     TEXT    NOT NULL,
	issued_at    INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_claims_lookup
	ON claims (repo, git_tree, kind, command_hash, toolchain, expires_at);
CREATE TABLE IF NOT EXISTS leases (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	repo             TEXT    NOT NULL,
	git_tree         TEXT    NOT NULL,
	kind             TEXT    NOT NULL,
	command_hash     TEXT    NOT NULL,
	toolchain        TEXT    NOT NULL DEFAULT '',
	status           TEXT    NOT NULL,
	run_id           TEXT    NOT NULL DEFAULT '',
	run_url          TEXT    NOT NULL DEFAULT '',
	created_at       INTEGER NOT NULL,
	lease_expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_leases_lookup
	ON leases (repo, git_tree, kind, command_hash, toolchain, status, lease_expires_at);
`

// migrateLeasesUniqueIndex deduplicates pending lease rows (keeping the
// newest id per lookup key) and creates the partial unique index backing the
// atomic UpsertLease upsert. The index only covers live-or-stale pending
// rows, so terminal (verified/failed) history is unaffected.
const migrateLeasesUniqueIndex = `
DELETE FROM leases
 WHERE status = 'pending'
   AND id NOT IN (
	SELECT MAX(id) FROM leases WHERE status = 'pending'
	GROUP BY repo, git_tree, kind, command_hash, toolchain);
CREATE UNIQUE INDEX IF NOT EXISTS idx_leases_pending
	ON leases (repo, git_tree, kind, command_hash, toolchain) WHERE status = 'pending';
`

// DefaultTTL is the default claim TTL when a payload carries no expires_at.
const DefaultTTL = 24 * time.Hour

// DefaultLeaseTTL is the default single-flight lease TTL (§4): a crashed CI
// job never blocks a tree longer than its lease.
const DefaultLeaseTTL = 10 * time.Minute

// Lease statuses of the §4 state machine: pending (lease_expires_at) →
// verified | failed, with expiry treated as a miss.
const (
	LeasePending  = "pending"
	LeaseVerified = "verified"
	LeaseFailed   = "failed"
)

// Filter selects claims by the §2 lookup key. Empty fields match anything.
type Filter struct {
	Repo        string
	GitTree     string
	Kind        string
	CommandHash string
	Toolchain   string
}

// Store is a SQLite-backed claim store.
type Store struct {
	db         *sql.DB
	defaultTTL time.Duration
	now        func() time.Time
	log        *slog.Logger
}

// Open opens (creating if needed) the SQLite database at path ("":memory: uses
// an in-memory database) with the given default TTL for payloads that omit
// expires_at. A zero ttl falls back to DefaultTTL.
func Open(path string, ttl time.Duration) (*Store, error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	dsn := path
	if dsn == "" {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// modernc.org/sqlite serializes writers; a single connection keeps
	// -race tests and concurrent handlers off SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create schema: %w", err)
	}
	// migrateLeasesUniqueIndex upgrades databases created before the
	// single-flight unique index existed: any duplicate live pending rows
	// left by the pre-index check-then-act race are collapsed to one row per
	// key, then the partial unique index that makes UpsertLease atomic is
	// created (it only covers pending rows, so verified/failed history is
	// never constrained).
	if _, err := db.Exec(migrateLeasesUniqueIndex); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate lease unique index: %w", err)
	}
	return &Store{db: db, defaultTTL: ttl, now: time.Now, log: slog.Default()}, nil
}

// Close closes the underlying database.
func (s *Store) Close() error { return s.db.Close() }

// SetNow overrides the clock used for expiry checks (tests and clock-skew
// tooling). A nil fn restores wall-clock time.
func (s *Store) SetNow(fn func() time.Time) {
	if fn == nil {
		fn = time.Now
	}
	s.now = fn
}

// SetLogger overrides the logger used for storage anomalies (tests).
func (s *Store) SetLogger(log *slog.Logger) {
	if log != nil {
		s.log = log
	}
}

var errClosed = errors.New("store: closed")

// Put validates the payload, applies the default TTL when expires_at is unset,
// and stores the envelope indexed by the lookup key. It returns the row id.
func (s *Store) Put(ctx context.Context, env claims.Envelope, payload claims.ClaimPayload) (int64, error) {
	if err := payload.Validate(); err != nil {
		return 0, err
	}
	if env.PayloadType != claims.PayloadType {
		return 0, fmt.Errorf("store: unexpected payloadType %q", env.PayloadType)
	}
	if env.Payload == "" || len(env.Signatures) == 0 {
		return 0, errors.New("store: envelope must carry a payload and at least one signature")
	}
	expiresAt := payload.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = payload.IssuedAt.Add(s.defaultTTL)
	}
	envelopeJSON, err := json.Marshal(env)
	if err != nil {
		return 0, fmt.Errorf("store: marshal envelope: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO claims (repo, git_tree, kind, command_hash, toolchain, envelope, issued_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		payload.Subject.Repo, payload.Subject.GitTree, payload.Claim.Kind,
		payload.Claim.CommandHash, payload.Claim.Toolchain, envelopeJSON,
		payload.IssuedAt.Unix(), expiresAt.Unix())
	if err != nil {
		if errors.Is(err, driver.ErrBadConn) {
			return 0, errClosed
		}
		return 0, fmt.Errorf("store: insert claim: %w", err)
	}
	return res.LastInsertId()
}

// Get returns the non-expired envelopes matching the filter (each non-empty
// filter field must match), newest-first, and opportunistically deletes
// expired rows so the table stays bounded. Storage is untrusted: rows whose
// envelope fails to decode are logged, skipped, and deleted rather than
// failing the whole lookup (consumers verify signatures anyway).
func (s *Store) Get(ctx context.Context, f Filter) ([]claims.Envelope, error) {
	if _, err := s.DeleteExpired(ctx); err != nil {
		return nil, err
	}
	query := `SELECT id, envelope FROM claims WHERE expires_at > ?`
	args := []any{s.now().Unix()}
	add := func(col, val string) {
		if val != "" {
			query += " AND " + col + " = ?"
			args = append(args, val)
		}
	}
	add("repo", f.Repo)
	add("git_tree", f.GitTree)
	add("kind", f.Kind)
	add("command_hash", f.CommandHash)
	add("toolchain", f.Toolchain)
	query += " ORDER BY issued_at DESC, id DESC"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query claims: %w", err)
	}
	var out []claims.Envelope
	var badIDs []int64
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("store: scan claim: %w", err)
		}
		var env claims.Envelope
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			s.log.Warn("skipping undecodable stored claim",
				slog.Int64("id", id), slog.Any("error", err))
			badIDs = append(badIDs, id)
			continue
		}
		out = append(out, env)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("store: iterate claims: %w", err)
	}
	for _, id := range badIDs {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM claims WHERE id = ?`, id); err != nil {
			s.log.Warn("failed to delete undecodable claim row",
				slog.Int64("id", id), slog.Any("error", err))
		}
	}
	return out, nil
}

// DeleteExpired removes rows whose expires_at is not in the future and
// returns the number deleted.
func (s *Store) DeleteExpired(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM claims WHERE expires_at <= ?`, s.now().Unix())
	if err != nil {
		return 0, fmt.Errorf("store: delete expired claims: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: rows affected: %w", err)
	}
	return n, nil
}

// Lease is one row of the §4 single-flight lease state machine.
type Lease struct {
	ID             int64     `json:"id"`
	Repo           string    `json:"repo"`
	GitTree        string    `json:"git_tree"`
	Kind           string    `json:"kind"`
	CommandHash    string    `json:"command_hash"`
	Toolchain      string    `json:"toolchain"`
	Status         string    `json:"status"`
	RunID          string    `json:"run_id,omitempty"`
	RunURL         string    `json:"run_url,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
}

// UpsertLease registers or refreshes a pending lease for the lookup key.
// repo, git_tree, kind, and command_hash must be non-empty; toolchain may
// be empty (exact match, including the empty string). It is a single atomic
// INSERT ... ON CONFLICT statement guarded by the partial unique index
// idx_leases_pending: if a pending lease already exists for the key it is
// refreshed in place (TTL extended, run_id/run_url updated), so concurrent
// first-acquires of the same key can never create duplicate live pending
// rows and a re-run of the same workflow is idempotent. A ttl <= 0 falls
// back to DefaultLeaseTTL. It returns the live lease.
func (s *Store) UpsertLease(ctx context.Context, f Filter, runID, runURL string, ttl time.Duration) (Lease, error) {
	if strings.TrimSpace(f.Repo) == "" || strings.TrimSpace(f.GitTree) == "" ||
		strings.TrimSpace(f.Kind) == "" || strings.TrimSpace(f.CommandHash) == "" {
		return Lease{}, errors.New("store: lease requires repo, git_tree, kind, and command_hash")
	}
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	now := s.now()
	expiresAt := now.Add(ttl)
	var (
		id        int64
		createdAt int64
	)
	err := s.db.QueryRowContext(ctx,
		`INSERT INTO leases (repo, git_tree, kind, command_hash, toolchain, status, run_id, run_url, created_at, lease_expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (repo, git_tree, kind, command_hash, toolchain) WHERE status = 'pending'
		 DO UPDATE SET lease_expires_at = excluded.lease_expires_at, run_id = excluded.run_id, run_url = excluded.run_url
		 RETURNING id, created_at`,
		f.Repo, f.GitTree, f.Kind, f.CommandHash, f.Toolchain,
		LeasePending, runID, runURL, now.Unix(), expiresAt.Unix()).
		Scan(&id, &createdAt)
	if err != nil {
		return Lease{}, fmt.Errorf("store: upsert lease: %w", err)
	}
	return Lease{
		ID: id, Repo: f.Repo, GitTree: f.GitTree, Kind: f.Kind,
		CommandHash: f.CommandHash, Toolchain: f.Toolchain,
		Status: LeasePending, RunID: runID, RunURL: runURL,
		CreatedAt: time.Unix(createdAt, 0).UTC(), LeaseExpiresAt: expiresAt,
	}, nil
}

// TransitionLease moves the matching live pending lease to status
// (LeaseVerified or LeaseFailed) and reports whether a lease was transitioned.
// It is the §4 pending → verified | failed edge driven by a successful or
// failed notary-mode claim submission.
func (s *Store) TransitionLease(ctx context.Context, f Filter, status string) (bool, error) {
	if status != LeaseVerified && status != LeaseFailed {
		return false, fmt.Errorf("store: invalid lease transition %q", status)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE leases SET status = ?
		 WHERE repo = ? AND git_tree = ? AND kind = ? AND command_hash = ? AND toolchain = ?
		   AND status = ? AND lease_expires_at > ?`,
		status, f.Repo, f.GitTree, f.Kind, f.CommandHash, f.Toolchain,
		LeasePending, s.now().Unix())
	if err != nil {
		return false, fmt.Errorf("store: transition lease: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: rows affected: %w", err)
	}
	return n > 0, nil
}

// ListActiveLeases returns live pending leases matching the filter (each
// non-empty filter field must match), newest-first, after removing expired
// leases so they read as misses (§4). Terminal (verified/failed) and expired
// leases are never returned.
func (s *Store) ListActiveLeases(ctx context.Context, f Filter) ([]Lease, error) {
	if _, err := s.DeleteExpiredLeases(ctx); err != nil {
		return nil, err
	}
	query := `SELECT id, repo, git_tree, kind, command_hash, toolchain, status, run_id, run_url, created_at, lease_expires_at
		 FROM leases WHERE status = ? AND lease_expires_at > ?`
	args := []any{LeasePending, s.now().Unix()}
	add := func(col, val string) {
		if val != "" {
			query += " AND " + col + " = ?"
			args = append(args, val)
		}
	}
	add("repo", f.Repo)
	add("git_tree", f.GitTree)
	add("kind", f.Kind)
	add("command_hash", f.CommandHash)
	add("toolchain", f.Toolchain)
	query += " ORDER BY created_at DESC, id DESC"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query leases: %w", err)
	}
	var out []Lease
	for rows.Next() {
		var (
			l                    Lease
			createdAt, expiresAt int64
		)
		if err := rows.Scan(&l.ID, &l.Repo, &l.GitTree, &l.Kind, &l.CommandHash,
			&l.Toolchain, &l.Status, &l.RunID, &l.RunURL, &createdAt, &expiresAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("store: scan lease: %w", err)
		}
		l.CreatedAt = time.Unix(createdAt, 0).UTC()
		l.LeaseExpiresAt = time.Unix(expiresAt, 0).UTC()
		out = append(out, l)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("store: iterate leases: %w", err)
	}
	return out, nil
}

// LatestFailedLeases returns the newest terminal failed lease rows for
// the lookup key (each non-empty filter field must match), newest-first,
// capped at limit (<= 0 → DefaultLeaseTTL-free default of 50). Terminal
// rows are never expunged, so consumers bounding their own scan (the MCP
// check_claim surface) pass an explicit limit. Expired pending leases and
// verified rows are not returned; only status = 'failed' rows are.
func (s *Store) LatestFailedLeases(ctx context.Context, f Filter, limit int) ([]Lease, error) {
	if limit <= 0 {
		limit = 50
	}
	query := `SELECT id, repo, git_tree, kind, command_hash, toolchain, status, run_id, run_url, created_at, lease_expires_at
		 FROM leases WHERE status = ?`
	args := []any{LeaseFailed}
	add := func(col, val string) {
		if val != "" {
			query += " AND " + col + " = ?"
			args = append(args, val)
		}
	}
	add("repo", f.Repo)
	add("git_tree", f.GitTree)
	add("kind", f.Kind)
	add("command_hash", f.CommandHash)
	add("toolchain", f.Toolchain)
	query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query failed leases: %w", err)
	}
	var out []Lease
	for rows.Next() {
		var (
			l                    Lease
			createdAt, expiresAt int64
		)
		if err := rows.Scan(&l.ID, &l.Repo, &l.GitTree, &l.Kind, &l.CommandHash,
			&l.Toolchain, &l.Status, &l.RunID, &l.RunURL, &createdAt, &expiresAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("store: scan failed lease: %w", err)
		}
		l.CreatedAt = time.Unix(createdAt, 0).UTC()
		l.LeaseExpiresAt = time.Unix(expiresAt, 0).UTC()
		out = append(out, l)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("store: iterate failed leases: %w", err)
	}
	return out, nil
}

// DeleteExpiredLeases removes lease rows whose lease_expires_at is not in the
// future and returns the number deleted.
func (s *Store) DeleteExpiredLeases(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM leases WHERE lease_expires_at <= ?`, s.now().Unix())
	if err != nil {
		return 0, fmt.Errorf("store: delete expired leases: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: rows affected: %w", err)
	}
	return n, nil
}
