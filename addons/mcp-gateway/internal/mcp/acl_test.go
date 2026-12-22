package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// TestCallerAllowedSAGlobs covers the issue #488 semantics: the
// serviceAccount selector is a path.Match glob within one exact
// namespace; namespace stays an exact match; malformed patterns fail
// closed.
func TestCallerAllowedSAGlobs(t *testing.T) {
	rules := []config.ACLRule{
		// Exact selector (literal with no metacharacters): behaves
		// exactly like the previous == match.
		{Namespace: "runners", ServiceAccount: "arc-runner", Tools: []string{"hub__exact"}},
		// Fleet glob over per-deployment runner SAs.
		{Namespace: "runners", ServiceAccount: "arc-runner-*", Tools: []string{"hub__glob"}},
		// Different namespace: never authorizes another namespace's
		// callers, even with a matching SA glob.
		{Namespace: "other", ServiceAccount: "*", Tools: []string{"hub__cross"}},
		// Malformed SA pattern: invalid glob syntax, must never match.
		{Namespace: "runners", ServiceAccount: "arc-runner[", Tools: []string{"hub__bad"}},
	}

	tests := []struct {
		name   string
		caller Caller
		tool   string
		want   bool
	}{
		{"exact selector still matches exactly", Caller{Namespace: "runners", ServiceAccount: "arc-runner"}, "hub__exact", true},
		{"exact selector does not match a different SA", Caller{Namespace: "runners", ServiceAccount: "arc-runner-x"}, "hub__exact", false},
		{"glob matches in the same namespace", Caller{Namespace: "runners", ServiceAccount: "arc-runner-review"}, "hub__glob", true},
		{"glob matches another fleet member", Caller{Namespace: "runners", ServiceAccount: "arc-runner-author"}, "hub__glob", true},
		{"glob does not match a prefix miss", Caller{Namespace: "runners", ServiceAccount: "runners/arc-runner"}, "hub__glob", false},
		{"rule in other namespace never authorizes callers here", Caller{Namespace: "runners", ServiceAccount: "anyone"}, "hub__cross", false},
		{"cross-namespace rule matches only its own namespace", Caller{Namespace: "other", ServiceAccount: "mallory"}, "hub__cross", true},
		{"malformed SA pattern denies", Caller{Namespace: "runners", ServiceAccount: "arc-runner"}, "hub__bad", false},
		{"no rule matches at all", Caller{Namespace: "runners", ServiceAccount: "mallory"}, "hub__exact", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := callerAllowed(rules, tt.caller, tt.tool); got != tt.want {
				t.Errorf("callerAllowed(%+v, %q) = %v, want %v", tt.caller, tt.tool, got, tt.want)
			}
		})
	}
}

// TestCallerAllowedUnionSemantics verifies a caller's allowed tools
// remain the union of every rule whose identity matches (exact + glob
// rules can both grant the same caller).
func TestCallerAllowedUnionSemantics(t *testing.T) {
	rules := []config.ACLRule{
		{Namespace: "runners", ServiceAccount: "arc-runner-review", Tools: []string{"hub__a"}},
		{Namespace: "runners", ServiceAccount: "arc-runner-*", Tools: []string{"hub__b"}},
	}
	caller := Caller{Namespace: "runners", ServiceAccount: "arc-runner-review"}
	if !callerAllowed(rules, caller, "hub__a") || !callerAllowed(rules, caller, "hub__b") {
		t.Errorf("caller %q must see the union of exact + glob rules, got a=%v b=%v",
			caller.ServiceAccount,
			callerAllowed(rules, caller, "hub__a"),
			callerAllowed(rules, caller, "hub__b"))
	}
}

// TestCallerAllowedNamespaceWildcard covers the issue #490 semantics:
// namespace: "*" is an explicit cross-namespace opt-in (the
// serviceAccount selector still narrows which callers it reaches), any
// other metacharacter namespace that reaches the matcher without passing
// Validate fails closed, and exact namespaces behave as before.
func TestCallerAllowedNamespaceWildcard(t *testing.T) {
	rules := []config.ACLRule{
		// Explicit any-namespace opt-in, narrowed by an SA glob.
		{Namespace: "*", ServiceAccount: "arc-runner-*", Tools: []string{"hub__shared"}},
		// In-memory config that bypassed Validate: a glob-looking
		// namespace never matches.
		{Namespace: "runners-*", ServiceAccount: "arc-runner-*", Tools: []string{"hub__globns"}},
	}

	tests := []struct {
		name   string
		caller Caller
		tool   string
		want   bool
	}{
		{"wildcard namespace authorizes namespace A", Caller{Namespace: "runners", ServiceAccount: "arc-runner-review"}, "hub__shared", true},
		{"wildcard namespace authorizes namespace B", Caller{Namespace: "other", ServiceAccount: "arc-runner-author"}, "hub__shared", true},
		{"wildcard namespace still requires the SA selector", Caller{Namespace: "mallory-ns", ServiceAccount: "mallory"}, "hub__shared", false},
		{"glob namespace from an unvalidated config denies", Caller{Namespace: "runners-1", ServiceAccount: "arc-runner-review"}, "hub__globns", false},
		{"glob namespace does not leak its tools to an exact namespace", Caller{Namespace: "other", ServiceAccount: "arc-runner"}, "hub__globns", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := callerAllowed(rules, tt.caller, tt.tool); got != tt.want {
				t.Errorf("callerAllowed(%+v, %q) = %v, want %v", tt.caller, tt.tool, got, tt.want)
			}
		})
	}
}

// TestServerNamespaceWildcardEndToEnd exercises the "*" namespace opt-in
// through the HTTP surface: a caller in an unrelated namespace gets the
// tool and a successful tools/call, while a caller whose SA misses the
// selector is denied without reaching the upstream.
func TestServerNamespaceWildcardEndToEnd(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: \"*\"\n    serviceAccount: \"arc-runner-*\"\n    tools: [\"hub__echo\"]\n",
	)

	t.Run("caller in another namespace gets the tool", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "other", ServiceAccount: "arc-runner-review"},
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if w.Code != 200 {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		resp := decodeResponse(t, w)
		if !strings.Contains(string(resp.Result), "hub__echo") {
			t.Errorf("tools/list = %s, want hub__echo", resp.Result)
		}
	})

	t.Run("caller in another namespace may call", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "other", ServiceAccount: "arc-runner-author"},
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hub__echo","arguments":{}}}`)
		if w.Code != 200 {
			t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
	})

	t.Run("SA miss is denied and never reaches upstream", func(t *testing.T) {
		before, _ := up.seenCalls()
		w := postJSONRPC(t, s, Caller{Namespace: "other", ServiceAccount: "mallory"},
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if w.Code != 403 {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		after, _ := up.seenCalls()
		if len(after) != len(before) {
			t.Errorf("denied call reached upstream (%d -> %d calls)", len(before), len(after))
		}
	})
}

// TestServerMalformedNamespaceDenies checks the runtime fail-closed
// behavior for a namespace selector that never passed Validate: a
// metacharacter namespace must deny instead of matching broadly.
func TestServerMalformedNamespaceDenies(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	cfg := &config.Config{
		Upstreams: []config.Upstream{{Name: "hub", URL: up.url() + "/mcp"}},
		ACL: []config.ACLRule{
			// Deliberately invalid: load-time Validate rejects this, but
			// the runtime must still fail closed.
			{Namespace: "runners-*", ServiceAccount: "arc-runner-*", Tools: []string{"hub__*"}},
		},
	}
	s := NewServerWithTTL(cfg, oneMinute)

	t.Run("tools/list is empty", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners-1", ServiceAccount: "arc-runner"},
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
		if strings.Contains(string(resp.Result), "hub__") {
			t.Errorf("glob namespace must deny (empty tools/list), saw: %s", resp.Result)
		}
	})

	t.Run("tools/call is 403", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners-1", ServiceAccount: "arc-runner"},
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if w.Code != 403 {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		calls, _ := up.seenCalls()
		if len(calls) != 0 {
			t.Errorf("denied call reached upstream (%v calls)", len(calls))
		}
	})
}

// TestServerSAGlobACLEndToEnd exercises the glob selector through the
// HTTP surface: a fleet member's tools/list is filtered by the glob rule
// and tools/call succeeds; an exact selector's behavior is unchanged.
func TestServerSAGlobACLEndToEnd(t *testing.T) {
	up := newFakeUpstream(t,
		toolDef{Name: "echo"},
		toolDef{Name: "secret_tool"},
	)
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: \"arc-runner-*\"\n    tools: [\"hub__echo\"]\n",
	)

	t.Run("glob rule filters tools/list to the rule's globs", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "arc-runner-review"},
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if w.Code != 200 {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		resp := decodeResponse(t, w)
		var result struct {
			Tools []toolDef `json:"tools"`
		}
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range result.Tools {
			names = append(names, tool.Name)
		}
		if strings.Join(names, ",") != "hub__echo" {
			t.Errorf("tools = %v, want [hub__echo]", names)
		}
	})

	t.Run("glob-matched caller may call", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "arc-runner-author"},
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hub__echo","arguments":{}}}`)
		if w.Code != 200 {
			t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
	})

	t.Run("non-matching SA is denied even in the same namespace", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "mallory"},
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if w.Code != 403 {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})

	t.Run("same SA name in another namespace is denied", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "other", ServiceAccount: "arc-runner-review"},
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if w.Code != 403 {
			t.Fatalf("status = %d, want 403 (namespace must match exactly)", w.Code)
		}
	})
}

// TestServerMalformedSAPatternDenies checks the runtime fail-closed
// behavior: if a malformed SA pattern ever reaches the matcher (config
// loaded out-of-band of Validate, e.g. an operator-built in-memory
// config), the rule denies rather than allowing everything.
func TestServerMalformedSAPatternDenies(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	cfg := &config.Config{
		Upstreams: []config.Upstream{{Name: "hub", URL: up.url() + "/mcp"}},
		ACL: []config.ACLRule{
			// Deliberately malformed: load-time Validate rejects this
			// ("arc-runner["), but the runtime must still fail closed.
			{Namespace: "runners", ServiceAccount: "arc-runner[", Tools: []string{"hub__*"}},
		},
	}
	s := NewServerWithTTL(cfg, oneMinute)

	t.Run("tools/list is empty", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "arc-runner"},
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
		if strings.Contains(string(resp.Result), "hub__") {
			t.Errorf("malformed SA pattern must deny (empty tools/list), saw: %s", resp.Result)
		}
	})

	t.Run("tools/call is 403", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "arc-runner"},
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if w.Code != 403 {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeAccessDenied {
			t.Fatalf("want access-denied JSON-RPC error, got %+v", resp.Error)
		}
		calls, _ := up.seenCalls()
		if len(calls) != 0 {
			t.Errorf("denied call reached upstream (%v calls)", len(calls))
		}
	})
}
