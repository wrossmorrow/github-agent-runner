package review

import (
	"os"
	"regexp"
	"sort"
	"strings"
)

// redactedPlaceholder replaces redacted secrets in outbound payloads (session
// archive patches, GitHub-posted bodies) so reviewers/sink consumers can see
// that something was stripped without learning the secret itself.
const redactedPlaceholder = "[redacted]"

// minSecretLiteralLen is the shortest configured secret value that is redacted
// verbatim. Shorter values (misconfigured env vars, empty placeholders) are
// skipped so ordinary prose is never shredded by a stray two-character token.
const minSecretLiteralLen = 8

// secretPatternRegexps match common secret formats so outbound payloads are
// redacted even when the secret is not one of the configured literals (fail
// open: pattern-only redaction). Each pattern matches the whole token-like
// run (greedy to the end of the alphanumeric/underscore run) so a partial
// match cannot leave secret fragments behind, and a leading word boundary
// avoids matching inside unrelated words.
var secretPatternRegexps = []*regexp.Regexp{
	// Classic GitHub tokens: ghp_/gho_/ghu_/ghs_/ghr_ + 20+ alphanumeric
	// chars (classic tokens carry a 36-char body; the floor is lenient).
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}`),
	// Fine-grained GitHub PATs: github_pat_ + a mixed alphanumeric/underscore
	// body of 22+ chars.
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}`),
	// AWS access key IDs: AKIA followed by exactly 16 uppercase alphanumeric
	// chars, bounded by non-key characters.
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	// PEM private key blocks: a -----BEGIN <type> PRIVATE KEY----- header
	// through the matching -----END ... ----- footer, including everything
	// between (the base64 key body). (?s) makes the dot match newlines so the
	// multi-line block is replaced whole; the lazy match stops at the first
	// matching END header so an unrelated trailing key is not swallowed.
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
}

// SecretRedactor scrubs secrets from outbound payloads: outbound
// wip.patch.gz archive uploads and GitHub-posted review bodies. It replaces
// (a) values of secrets configured for the runtime — read verbatim, longest
// first so overlapping literals cannot partially survive — and (b) common
// secret formats matched by secretPatternRegexps.
//
// A SecretRedactor is immutable after construction and safe for concurrent
// use (agentrunnerd serves requests concurrently). Redact is safe on a nil
// receiver: it then performs pattern-only redaction, so failed secret
// assembly fails open instead of failing the run.
type SecretRedactor struct {
	// literals holds the configured secret values, sorted longest-first and
	// deduplicated. Never mutated after construction.
	literals []string
}

// NewSecretRedactor assembles the configured literal secret set from the same
// sources the runtime already uses for outbound auth:
//
//   - AGENT_GATEWAY_TOKEN (the model-gateway token),
//   - SESSION_SINK_TOKEN (the session-sink bearer token), and
//   - for each cfg.MCPServers entry with a non-empty AuthTokenEnv, the value
//     of that environment variable, and
//   - inline MCP Authorization header values (rendered verbatim into
//     mcp.json), with an optional "Bearer " scheme prefix stripped.
//
// Blank/unset values and values shorter than minSecretLiteralLen are skipped.
// The returned redactor never fails: assembling no literals simply leaves
// pattern-only redaction in place.
func NewSecretRedactor(cfg Config) *SecretRedactor {
	seen := make(map[string]struct{})
	var literals []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < minSecretLiteralLen {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		literals = append(literals, v)
	}
	add(os.Getenv("AGENT_GATEWAY_TOKEN"))
	add(os.Getenv("SESSION_SINK_TOKEN"))
	for _, srv := range cfg.MCPServers {
		if envName := strings.TrimSpace(srv.AuthTokenEnv); envName != "" {
			add(os.Getenv(envName))
		}
		// piconfig.go renders inline headers verbatim into mcp.json, so a
		// static Authorization token must also be redacted. Non-secret header
		// names are skipped (fail-open), as are short values.
		for k, v := range srv.Headers {
			if !strings.EqualFold(strings.TrimSpace(k), "authorization") {
				continue
			}
			v = strings.TrimSpace(v)
			if len(v) >= len("bearer ") && strings.EqualFold(v[:len("bearer ")], "bearer ") {
				v = strings.TrimSpace(v[len("bearer "):])
			}
			add(v)
		}
	}
	// Longest-first so a shorter literal that is a prefix/substring of a
	// longer one cannot leave the longer secret's tail behind.
	sort.SliceStable(literals, func(i, j int) bool { return len(literals[i]) > len(literals[j]) })
	return &SecretRedactor{literals: literals}
}

// Redact replaces secret patterns and configured literal values in s with
// redactedPlaceholder. Safe on a nil receiver (pattern-only redaction).
//
// Patterns run before literal replacement: when a configured literal also
// matches a token pattern (e.g. a ghs_ gateway token), the pattern removes
// the whole token-like run first, avoiding a partial-literal replacement that
// would leave the token tail exposed.
func (r *SecretRedactor) Redact(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, re := range secretPatternRegexps {
		out = re.ReplaceAllString(out, redactedPlaceholder)
	}
	if r != nil {
		for _, lit := range r.literals {
			if strings.Contains(out, lit) {
				out = strings.ReplaceAll(out, lit, redactedPlaceholder)
			}
		}
	}
	return out
}
