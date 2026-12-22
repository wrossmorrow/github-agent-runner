package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const validYAML = `
upstreams:
  - name: config-validator
    url: https://config-validator.mcp-system.svc:443/mcp
    authFile: /etc/mcp-gateway/secrets/config-validator
    authScheme: bearer
    timeout: 30s
    requireGrantTools:
      - config-validator__approve_*
  - name: session-hub
    url: http://session-hub.mcp-system.svc:8080/mcp
acl:
  - namespace: runners
    serviceAccount: arc-runner
    tools:
      - config-validator__*
      - session-hub__get_*
`

func TestParseValidYAML(t *testing.T) {
	c, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Upstreams) != 2 {
		t.Fatalf("want 2 upstreams, got %d", len(c.Upstreams))
	}
	u := c.Upstreams[0]
	if u.Name != "config-validator" || u.AuthScheme != AuthSchemeBearer || u.AuthFile == "" {
		t.Errorf("upstream[0] = %+v, unexpected shape", u)
	}
	if u.Timeout.Duration() != 30*time.Second {
		t.Errorf("timeout = %v, want 30s", u.Timeout.Duration())
	}
	if len(u.RequireGrantTools) != 1 || u.RequireGrantTools[0] != "config-validator__approve_*" {
		t.Errorf("requireGrantTools = %v", u.RequireGrantTools)
	}
	if c.Upstreams[1].Timeout.IsZero() {
		if got := c.Upstreams[1].TimeoutOrDefault(); got != DefaultTimeout {
			t.Errorf("TimeoutOrDefault() = %v, want %v", got, DefaultTimeout)
		}
	}
	if len(c.ACL) != 1 || c.ACL[0].Namespace != "runners" || c.ACL[0].ServiceAccount != "arc-runner" {
		t.Errorf("acl = %+v, unexpected shape", c.ACL)
	}
	if len(c.ACL[0].Tools) != 2 {
		t.Errorf("acl tools = %v, want 2 entries", c.ACL[0].Tools)
	}
}

func TestParseGlobServiceAccount(t *testing.T) {
	doc := `
upstreams:
  - name: s
    url: http://a:80/mcp
acl:
  - namespace: runners
    serviceAccount: arc-runner-*
    tools: [s__*]
`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse with glob serviceAccount: %v", err)
	}
	if len(c.ACL) != 1 || c.ACL[0].ServiceAccount != "arc-runner-*" || c.ACL[0].Namespace != "runners" {
		t.Fatalf("acl = %+v, want (runners, arc-runner-*)", c.ACL)
	}
}

func TestParseNamespaceSelector(t *testing.T) {
	// The namespace selector accepts one exact namespace or the literal
	// "*" (any namespace, an explicit cross-namespace opt-in). Every
	// other glob-looking value is rejected at Parse/Validate time so a
	// rule can never be silently dead at match time.
	newDoc := func(ns string) string {
		return fmt.Sprintf(`
upstreams:
  - name: s
    url: http://a:80/mcp
acl:
  - namespace: %s
    serviceAccount: r
    tools: [s__*]
`, ns)
	}

	for _, tc := range []struct {
		name string
		ns   string
	}{
		{"exact name", "runners"},
		{"explicit any-namespace opt-in", `"*"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse([]byte(newDoc(tc.ns)))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			want := tc.ns
			if want == `"*"` {
				want = "*"
			}
			if c.ACL[0].Namespace != want {
				t.Errorf("namespace = %q, want %q", c.ACL[0].Namespace, want)
			}
		})
	}

	for _, ns := range []string{`"runners-*"`, `"run?ers"`, `"r[a-z]ners"`, `"a\\b"`} {
		t.Run("rejected glob "+ns, func(t *testing.T) {
			_, err := Parse([]byte(newDoc(ns)))
			if err == nil {
				t.Fatalf("Parse with namespace %s: want an error, got nil", ns)
			}
			if !strings.Contains(err.Error(), "namespace") || !strings.Contains(err.Error(), "not supported") {
				t.Errorf("error = %v, want an actionable namespace rejection", err)
			}
		})
	}
}

func TestParseJSON(t *testing.T) {
	doc := `{"upstreams":[{"name":"hub","url":"http://hub:80/mcp"}],"acl":[]}`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse JSON: %v", err)
	}
	if len(c.Upstreams) != 1 || c.Upstreams[0].Name != "hub" {
		t.Fatalf("unexpected parse result: %+v", c)
	}
}

func TestValidateFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			"no upstreams",
			"upstreams: []\n",
			"at least one upstream",
		},
		{
			"duplicate server names",
			"upstreams:\n  - name: dup\n    url: http://a:80/mcp\n  - name: dup\n    url: http://b:80/mcp\n",
			"duplicate server name",
		},
		{
			"__ in server name",
			"upstreams:\n  - name: bad__name\n    url: http://a:80/mcp\n",
			`must not contain "__"`,
		},
		{
			"unknown URL scheme",
			"upstreams:\n  - name: s\n    url: ftp://a:80/mcp\n",
			"http or https",
		},
		{
			"URL without scheme",
			"upstreams:\n  - name: s\n    url: a.example.com/mcp\n",
			"http or https",
		},
		{
			"userinfo in URL",
			"upstreams:\n  - name: s\n    url: https://user:pass@a.example.com/mcp\n",
			"must not carry userinfo",
		},
		{
			"bad auth scheme",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    authScheme: digest\n",
			"authScheme",
		},
		{
			"authHeader without bearer/raw scheme",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    authFile: /etc/secret\n    authScheme: basic\n    authHeader: X-Key\n",
			"authHeader",
		},
		{
			"bad requireGrantTools glob",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    requireGrantTools:\n      - \"s__[\"\n",
			"invalid glob",
		},
		{
			"bad ACL glob",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\nacl:\n  - namespace: runners\n    serviceAccount: r\n    tools:\n      - \"s__a[\"\n",
			"invalid glob",
		},
		{
			"bad ACL serviceAccount glob",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\nacl:\n  - namespace: runners\n    serviceAccount: \"arc-runner[\"\n    tools: [s__*]\n",
			"invalid glob",
		},
		{
			"ACL rule without serviceAccount",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\nacl:\n  - namespace: runners\n    tools: [s__*]\n",
			"namespace and serviceAccount are required",
		},
		{
			"ACL rule without namespace",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\nacl:\n  - serviceAccount: r\n    tools: [s__*]\n",
			"namespace and serviceAccount are required",
		},
		{
			"unknown top-level field rejected (strict decoding)",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\nacls:\n  - namespace: runners\n    serviceAccount: r\n    tools: [s__*]\n",
			"acls",
		},
		{
			"unknown upstream field rejected (strict decoding)",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    requireGrantTols:\n      - s__a\n",
			"requireGrantTols",
		},
		{
			"authScheme without authFile",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    authScheme: bearer\n",
			"requires a non-empty authFile",
		},
		{
			"authFile without authScheme",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    authFile: /etc/secret\n",
			"authScheme",
		},
		{
			"server name with glob metacharacter rejected",
			"upstreams:\n  - name: star*\n    url: http://a:80/mcp\n",
			"glob metacharacters",
		},
		{
			"server name with uppercase rejected",
			"upstreams:\n  - name: Hub\n    url: http://a:80/mcp\n",
			"glob metacharacters",
		},
		{
			"numeric timeout rejected",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    timeout: 30\n",
			"duration string",
		},
		{
			"unparseable duration",
			"upstreams:\n  - name: s\n    url: http://a:80/mcp\n    timeout: soon\n",
			"invalid timeout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc))
			if err == nil {
				t.Fatalf("Parse(%q) = nil, want error containing %q", tt.doc, tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse error = %q, want it to contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestLoadFileMissing(t *testing.T) {
	if _, err := LoadFile("/nonexistent/mcp-gateway-config.yaml"); err == nil {
		t.Fatal("LoadFile on a missing path must fail")
	}
}
