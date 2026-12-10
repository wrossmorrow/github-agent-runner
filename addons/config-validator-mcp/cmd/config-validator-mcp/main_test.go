package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveAuthToken(t *testing.T) {
	// Env token wins and is trimmed.
	t.Setenv("CONFIG_VALIDATOR_AUTH_TOKEN", " env-token ")
	got, err := resolveAuthToken("")
	if err != nil || got != "env-token" {
		t.Fatalf("env token: got %q, err %v", got, err)
	}

	// The env var takes precedence over --auth-token-file when both are set.
	precedencePath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(precedencePath, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err = resolveAuthToken(precedencePath); err != nil || got != "env-token" {
		t.Fatalf("env/file precedence: got %q, err %v", got, err)
	}

	// No env token and no file path means auth disabled.
	t.Setenv("CONFIG_VALIDATOR_AUTH_TOKEN", "")
	got, err = resolveAuthToken("   ")
	if err != nil || got != "" {
		t.Fatalf("no token source: got %q, err %v", got, err)
	}

	dir := t.TempDir()

	// A readable token file yields the trimmed token.
	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenPath, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = resolveAuthToken(tokenPath)
	if err != nil || got != "file-token" {
		t.Fatalf("token file: got %q, err %v", got, err)
	}

	// An empty or whitespace-only token file fails closed instead of
	// silently disabling authentication.
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyPath, []byte("   \n\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveAuthToken(emptyPath); err == nil {
		t.Fatal("expected error for empty token file")
	}

	// A missing token file is also an error.
	if _, err := resolveAuthToken(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing token file")
	}
}
