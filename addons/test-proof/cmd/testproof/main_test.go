package main

import (
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/cli"
)

func TestResolveBackend(t *testing.T) {
	// http is the default backend (§7.8).
	if _, err := resolveBackend("http", "http://127.0.0.1:1", "owner/repo", 0); err != nil {
		t.Fatalf("http backend rejected: %v", err)
	}
	if _, err := resolveBackend("", "http://127.0.0.1:1", "owner/repo", 0); err != nil {
		t.Fatalf("empty backend should default to http: %v", err)
	}
	// github is the zero-infra Sigstore/Check-Runs backend (#461).
	gb, err := resolveBackend("github", "", "wrossmorrow/github-agent-runner", 0)
	if err != nil {
		t.Fatalf("github backend rejected: %v", err)
	}
	if _, ok := gb.(cli.Attester); !ok {
		t.Fatal("github backend does not implement cli.Attester")
	}
	if _, ok := gb.(cli.PayloadSource); !ok {
		t.Fatal("github backend does not implement cli.PayloadSource")
	}
	if _, err := resolveBackend("github", "", "", 0); err == nil {
		t.Fatal("github backend without a repo should fail")
	}
	if _, err := resolveBackend("carrier-pigeon", "", "", 0); err == nil || !strings.Contains(err.Error(), "unknown backend") {
		t.Fatalf("unknown backend error = %v, want an unknown-backend error", err)
	}
	// The http backend implements the pluggable contracts the CLI needs.
	b, _ := cli.NewHTTPBackend("http://127.0.0.1:1", nil)
	if _, ok := interface{}(b).(cli.KeyRing); !ok {
		t.Fatal("http backend does not implement cli.KeyRing")
	}
	if _, ok := interface{}(b).(cli.Attester); !ok {
		t.Fatal("http backend does not implement cli.Attester")
	}
}

func TestResolvedRepo(t *testing.T) {
	t.Setenv("GITHUB_REPOSITORY", "env-owner/env-repo")
	if got := resolvedRepo(""); got != "env-owner/env-repo" {
		t.Fatalf("resolvedRepo(\"\") = %q, want env fallback", got)
	}
	if got := resolvedRepo(" flag-owner/flag-repo "); got != "flag-owner/flag-repo" {
		t.Fatalf("resolvedRepo(flag) = %q, want trimmed flag value", got)
	}
}
