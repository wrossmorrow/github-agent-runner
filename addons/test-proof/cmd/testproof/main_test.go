package main

import (
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/cli"
)

func TestResolveBackend(t *testing.T) {
	// http is the v1 backend (§7.8).
	if _, err := resolveBackend("http", "http://127.0.0.1:1"); err != nil {
		t.Fatalf("http backend rejected: %v", err)
	}
	if _, err := resolveBackend("", "http://127.0.0.1:1"); err != nil {
		t.Fatalf("empty backend should default to http: %v", err)
	}
	// github parses but must report a clear not-implemented error.
	_, err := resolveBackend("github", "")
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("github backend error = %v, want a not-implemented error", err)
	}
	if _, err := resolveBackend("carrier-pigeon", ""); err == nil {
		t.Fatal("unknown backend accepted")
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
