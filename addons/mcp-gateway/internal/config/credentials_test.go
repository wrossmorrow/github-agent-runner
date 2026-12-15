package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialSourceValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("  token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewCredentialSource(path)
	got, err := s.Value()
	if err != nil {
		t.Fatalf("Value: %v", err)
	}
	// Trailing newline/whitespace from projected Secret files is
	// stripped; the raw value is otherwise verbatim.
	if got != "token-value" {
		t.Errorf("Value = %q, want %q", got, "token-value")
	}
	if s.Path() != path {
		t.Errorf("Path = %q, want %q", s.Path(), path)
	}
}

// TestCredentialSourceRotation asserts the live-change behavior: a
// rewritten authFile (rotated Infisical/Secret projection) is picked up
// on the next Value() call without any restart.
func TestCredentialSourceRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("old-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewCredentialSource(path)
	if got, err := s.Value(); err != nil || got != "old-token" {
		t.Fatalf("Value = (%q, %v), want (old-token, nil)", got, err)
	}
	if err := os.WriteFile(path, []byte("rotated-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := s.Value()
	if err != nil {
		t.Fatalf("Value after rotation: %v", err)
	}
	if got != "rotated-token" {
		t.Errorf("Value after rotation = %q, want %q (rotation must take effect immediately)", got, "rotated-token")
	}
}

// TestCredentialSourceFailClosed asserts missing/unreadable/empty
// credential files surface as *CredentialError (never a stale or empty
// value), so request-time code fails closed for the server.
func TestCredentialSourceFailClosed(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing file", func(t *testing.T) {
		s := NewCredentialSource(filepath.Join(dir, "missing"))
		_, err := s.Value()
		var credErr *CredentialError
		if !errors.As(err, &credErr) {
			t.Fatalf("err = %v, want *CredentialError", err)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		path := filepath.Join(dir, "empty")
		if err := os.WriteFile(path, []byte("   \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := NewCredentialSource(path)
		_, err := s.Value()
		var credErr *CredentialError
		if !errors.As(err, &credErr) {
			t.Fatalf("err = %v, want *CredentialError", err)
		}
	})

	t.Run("unreadable file", func(t *testing.T) {
		// Reading a directory always fails with EISDIR, regardless of
		// the process's uid (root ignores permission bits).
		s := NewCredentialSource(dir)
		_, err := s.Value()
		var credErr *CredentialError
		if !errors.As(err, &credErr) {
			t.Fatalf("err = %v, want *CredentialError", err)
		}
		// The error message must never contain the file contents.
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("CredentialError leaks unexpected content: %v", err)
		}
	})
}

func TestUpstreamRequiresAuth(t *testing.T) {
	if (Upstream{AuthScheme: AuthSchemeNone}).RequiresAuth() {
		t.Error("no-scheme upstream must not require auth")
	}
	if !(Upstream{AuthScheme: AuthSchemeBearer}).RequiresAuth() {
		t.Error("bearer upstream must require auth")
	}
}
