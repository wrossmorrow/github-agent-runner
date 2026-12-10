package review

import (
	"strings"
	"testing"
)

// syntheticGitHubClassicToken builds a classic-token-shaped fixture at
// runtime (prefix + 36 alphanumeric chars) so no contiguous literal token
// pattern is ever embedded in test source (GitHub push protection).
func syntheticGitHubClassicToken(prefix string) string {
	return prefix + strings.Repeat("aB3", 12)
}

// syntheticGitHubPATAmount builds a fine-grained PAT-shaped fixture at
// runtime.
func syntheticGitHubPAT() string {
	return "github_pat_" + strings.Repeat("a1", 11) + "_" + strings.Repeat("B2", 11)
}

// syntheticAWSAccessKeyID builds an AWS access-key-ID-shaped fixture at
// runtime.
func syntheticAWSAccessKeyID() string {
	return "AKIA" + "IOSFODNN7EXAMPLE"
}

// syntheticPEMPrivateKey builds a PEM private-key-block-shaped fixture at
// runtime so no contiguous key material is embedded in test source.
func syntheticPEMPrivateKey() string {
	return "-----BEGIN RSA PRIVATE KEY-----\n" +
		strings.Repeat("QUJDREVG", 8) + "\n" +
		"-----END RSA PRIVATE KEY-----"
}

func TestSecretRedactorPatternRedaction(t *testing.T) {
	red := NewSecretRedactor(Config{})
	cases := []struct {
		name  string
		input string
	}{
		{"ghp classic", syntheticGitHubClassicToken("ghp_")},
		{"gho classic", syntheticGitHubClassicToken("gho_")},
		{"ghu classic", syntheticGitHubClassicToken("ghu_")},
		{"ghs classic", syntheticGitHubClassicToken("ghs_")},
		{"ghr classic", syntheticGitHubClassicToken("ghr_")},
		{"fine-grained pat", syntheticGitHubPAT()},
		{"aws access key", syntheticAWSAccessKeyID()},
		{"pem private key block", syntheticPEMPrivateKey()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := "prefix text " + tc.input + " suffix text"
			out := red.Redact(in)
			if strings.Contains(out, tc.input) {
				t.Fatalf("secret pattern survived redaction: %q", out)
			}
			if !strings.Contains(out, redactedPlaceholder) {
				t.Fatalf("expected %q placeholder in %q", redactedPlaceholder, out)
			}
			if !strings.HasPrefix(out, "prefix text ") || !strings.HasSuffix(out, " suffix text") {
				t.Fatalf("pattern redaction ate adjacent text: %q", out)
			}
		})
	}
}

func TestSecretRedactorRedactsTokenLikeRun(t *testing.T) {
	tok := syntheticGitHubClassicToken("ghs_")
	// The token embedded in a URL-style run must be redacted as the whole
	// token-like run (greedy to the end of the run), not partially.
	in := "see https://example.com/raw/" + tok + " done"
	out := NewSecretRedactor(Config{}).Redact(in)
	if strings.Contains(out, "aB3") {
		t.Fatalf("partial token fragments survived redaction: %q", out)
	}
	if !strings.Contains(out, "https://example.com/raw/"+redactedPlaceholder) {
		t.Fatalf("unexpected redacted output: %q", out)
	}
}

func TestSecretRedactorLiteralRedaction(t *testing.T) {
	gatewayTok := "gw-" + strings.Repeat("S", 40)
	sinkTok := "sk-" + strings.Repeat("t", 32)
	mcpTok := "mcp-" + strings.Repeat("u", 28)
	t.Setenv("AGENT_GATEWAY_TOKEN", gatewayTok)
	t.Setenv("SESSION_SINK_TOKEN", sinkTok)
	t.Setenv("TEST_MCP_TOKEN_ENV", mcpTok)

	cfg := Config{
		MCPServers: []MCPServerConfig{
			{Name: "internal-docs", AuthTokenEnv: "TEST_MCP_TOKEN_ENV"},
		},
	}
	red := NewSecretRedactor(cfg)
	if red == nil || len(red.literals) != 3 {
		t.Fatalf("expected 3 configured literals, got %+v", red)
	}

	out := red.Redact("gateway=" + gatewayTok + " sink=" + sinkTok + " mcp=" + mcpTok)
	for _, secret := range []string{gatewayTok, sinkTok, mcpTok} {
		if strings.Contains(out, secret) {
			t.Fatalf("configured literal %q survived redaction: %q", secret, out)
		}
	}
	if strings.Count(out, redactedPlaceholder) != 3 {
		t.Fatalf("expected 3 placeholders, got %q", out)
	}
}

func TestSecretRedactorLiteralOverlapLongestFirst(t *testing.T) {
	// A configured literal that is a prefix of another configured literal
	// must not partially survive: the longer value is replaced whole.
	longTok := strings.Repeat("L", 30) + "-TAIL"
	shortTok := strings.Repeat("L", 30)
	t.Setenv("AGENT_GATEWAY_TOKEN", shortTok)
	t.Setenv("SESSION_SINK_TOKEN", longTok)

	red := NewSecretRedactor(Config{})
	out := red.Redact("value: " + longTok)
	if strings.Contains(out, "TAIL") {
		t.Fatalf("longer literal tail partially survived redaction: %q", out)
	}
	if out != "value: "+redactedPlaceholder {
		t.Fatalf("unexpected redacted output: %q", out)
	}
}

func TestSecretRedactorRegistersInlineAuthorizationHeaders(t *testing.T) {
	bearerTok := "mcp-inline-" + strings.Repeat("b", 24)
	rawTok := "mcp-raw-" + strings.Repeat("r", 24)
	shortTok := "short"
	cfg := Config{
		MCPServers: []MCPServerConfig{
			{
				Name: "inline-bearer",
				Headers: map[string]string{
					"authorization": "Bearer " + bearerTok,
					"X-Org":         "example",
				},
			},
			{
				Name:    "inline-raw",
				Headers: map[string]string{"Authorization": " " + rawTok + " "},
			},
			{
				Name:    "inline-short",
				Headers: map[string]string{"Authorization": "Bearer " + shortTok},
			},
		},
	}
	red := NewSecretRedactor(cfg)
	if red == nil || len(red.literals) != 2 {
		t.Fatalf("expected 2 literals (bearer token + raw token, short value skipped), got %+v", red)
	}
	out := red.Redact("auth=" + bearerTok + " other=" + rawTok)
	if strings.Contains(out, bearerTok) || strings.Contains(out, rawTok) {
		t.Fatalf("inline Authorization header token survived redaction: %q", out)
	}
	if strings.Count(out, redactedPlaceholder) != 2 {
		t.Fatalf("expected 2 placeholders, got %q", out)
	}
}

func TestSecretRedactorPEMBlockRedaction(t *testing.T) {
	red := NewSecretRedactor(Config{})
	// Two PEM blocks separated by ordinary prose: both are replaced whole and
	// the text between them survives untouched.
	between := " between keys "
	in := syntheticPEMPrivateKey() + between + syntheticPEMPrivateKey()
	out := red.Redact(in)
	if out != redactedPlaceholder+between+redactedPlaceholder {
		t.Fatalf("unexpected PEM redaction output: %q", out)
	}
	// A truncated block without an END footer fails open (left as-is) rather
	// than swallowing the rest of the payload.
	truncated := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("QUJDREVG", 4)
	if got := red.Redact(truncated); got != truncated {
		t.Fatalf("truncated PEM block should fail open, got %q", got)
	}
}

func TestSecretRedactorNoFalsePositivesOnOrdinaryText(t *testing.T) {
	red := NewSecretRedactor(Config{})
	ordinary := []string{
		"",
		"plain prose about pull requests and unit tests",
		"prefix " + "ghp_" + strings.Repeat("x", 8) + " suffix", // too short for a token
		"github_pat_short_not_a_token",
		"AKIA123", // too short / not 16 uppercase alphanumerics
		"AKIAIOSFODNN7EXAMPLEX",
		"the word AKIA alone",
		"issue-271 add secret-redaction helper",
		"func redact(s string) string { return s }",
	}
	for _, in := range ordinary {
		if out := red.Redact(in); out != in {
			t.Fatalf("ordinary text %q was modified to %q", in, out)
		}
	}
}

func TestSecretRedactorFailOpenOnEmptyEnv(t *testing.T) {
	t.Setenv("AGENT_GATEWAY_TOKEN", "")
	t.Setenv("SESSION_SINK_TOKEN", "   ")
	cfg := Config{
		MCPServers: []MCPServerConfig{
			{Name: "unset-env", AuthTokenEnv: "TEST_MCP_MISSING_TOKEN"},
			{Name: "no-env"},
		},
	}
	red := NewSecretRedactor(cfg)
	if red == nil || len(red.literals) != 0 {
		t.Fatalf("expected zero literals for blank/missing env values, got %+v", red)
	}

	// Pattern redaction still applies (fail open, never fail the run)...
	tok := syntheticGitHubClassicToken("ghp_")
	if out := red.Redact("token: " + tok); strings.Contains(out, tok) || !strings.Contains(out, redactedPlaceholder) {
		t.Fatalf("expected pattern-only redaction, got %q", out)
	}
	// ...and empty string / ordinary text pass through.
	if got := red.Redact(""); got != "" {
		t.Fatalf("Redact(\"\") = %q, want empty", got)
	}
	// A nil redactor must not panic and still pattern-redacts.
	var nilRed *SecretRedactor
	if out := nilRed.Redact("token: " + tok); strings.Contains(out, tok) || !strings.Contains(out, redactedPlaceholder) {
		t.Fatalf("nil redactor failed open incorrectly, got %q", out)
	}
	if got := nilRed.Redact("plain text"); got != "plain text" {
		t.Fatalf("nil redactor modified ordinary text: %q", got)
	}
}
