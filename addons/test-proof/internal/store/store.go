// Package store persists DSSE claim envelopes in a SQLite database (pure-Go
// modernc.org/sqlite driver, CGO_ENABLED=0) indexed by the lookup key
// (repo, git_tree, kind, command_hash, toolchain) from docs/notes/test-proofs.md §2.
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
`

// DefaultTTL is the default claim TTL when a payload carries no expires_at.
const DefaultTTL = 24 * time.Hour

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
	return &Store{db: db, defaultTTL: ttl, now: time.Now}, nil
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
// expired rows so the table stays bounded.
func (s *Store) Get(ctx context.Context, f Filter) ([]claims.Envelope, error) {
	if _, err := s.DeleteExpired(ctx); err != nil {
		return nil, err
	}
	query := `SELECT envelope FROM claims WHERE expires_at > ?`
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
	defer rows.Close()
	var out []claims.Envelope
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("store: scan claim: %w", err)
		}
		var env claims.Envelope
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			return nil, fmt.Errorf("store: decode stored envelope: %w", err)
		}
		out = append(out, env)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate claims: %w", err)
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
