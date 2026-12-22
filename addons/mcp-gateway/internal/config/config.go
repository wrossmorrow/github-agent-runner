// Package config loads and validates the MCP gateway's upstream + ACL
// configuration. It fails closed: any validation violation is an error,
// never a silently-relaxed default.
//
// Routing and ACL enforcement themselves land in a follow-up issue; this
// package owns the on-disk shape and its invariants, so a config that
// cannot be routed or split unambiguously is rejected here rather than
// at request time.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// DefaultTimeout is the upstream request timeout applied when an
// upstream does not set one.
const DefaultTimeout = 30 * time.Second

// NamespaceAny is the only wildcard accepted for ACLRule.Namespace: an
// explicit opt-in letting one rule grant its tools to callers in every
// namespace (the serviceAccount selector still narrows which callers).
// It must be spelled out — no other glob is accepted on namespace.
const NamespaceAny = "*"

// AuthScheme selects how the gateway authenticates itself to an upstream
// MCP server.
type AuthScheme string

const (
	// AuthSchemeNone (the zero value) sends no upstream credentials.
	AuthSchemeNone AuthScheme = ""
	// AuthSchemeBearer sends `Authorization: Bearer <secret>`.
	AuthSchemeBearer AuthScheme = "bearer"
	// AuthSchemeBasic sends `Authorization: Basic <base64(user:pass)>`
	// where the auth file holds `user:password`.
	AuthSchemeBasic AuthScheme = "basic"
	// AuthSchemeRaw sends the auth file contents verbatim as a header
	// value (header name via AuthHeader).
	AuthSchemeRaw AuthScheme = "raw"
)

// Upstream is one remote MCP server the gateway can route tool calls to.
type Upstream struct {
	// Name is the server's routing name. Tool names exposed through it
	// are "<name>__<tool>", so Name must never contain "__" (enforced
	// in Validate): the split must be unambiguous.
	Name string `json:"name"`
	// URL is the upstream MCP endpoint; must be a valid http(s) URL
	// with no userinfo (credentials never live in the URL).
	URL string `json:"url"`
	// AuthFile is a path whose contents are the upstream credential
	// (bearer token, `user:password`, or a raw header value depending
	// on AuthScheme).
	AuthFile string `json:"authFile,omitempty"`
	// AuthScheme selects the upstream credential encoding.
	AuthScheme AuthScheme `json:"authScheme,omitempty"`
	// AuthHeader overrides the header name used for bearer/raw schemes.
	AuthHeader string `json:"authHeader,omitempty"`
	// Timeout is the per-request upstream timeout; DefaultTimeout when
	// unset.
	Timeout Duration `json:"timeout,omitempty"`
	// RequireGrantTools lists tool-glob patterns (e.g.
	// "config-validator__approve_*") that, when the upstream supports
	// them, must be explicitly granted before use. Each non-empty glob
	// must be valid glob syntax.
	RequireGrantTools []string `json:"requireGrantTools,omitempty"`
}

// ACLRule grants a (namespace, serviceAccount) caller a set of allowed
// tool globs, e.g. ("runners", "arc-runner-*") → ["config-validator__*"].
//
//   - ServiceAccount is a path.Match glob over the verified SA name
//     (e.g. "arc-runner-*" covers a fleet of per-deployment runner SAs;
//     a literal with no metacharacters matches exactly one name).
//   - Namespace is one exact namespace, or the literal NamespaceAny
//     ("*") as an explicit opt-in to cross-namespace reach. Any other
//     namespace carrying glob metacharacters is rejected at load time,
//     so a rule can never be silently dead or accidentally broad.
type ACLRule struct {
	// Namespace is the caller namespace: one exact name, or the
	// literal "*" (NamespaceAny) to match every caller namespace.
	Namespace string `json:"namespace"`
	// ServiceAccount is a path.Match glob over the caller's verified
	// ServiceAccount name (required, must be valid glob syntax).
	ServiceAccount string   `json:"serviceAccount"`
	Tools          []string `json:"tools"`
}

// Config is the whole gateway configuration document.
type Config struct {
	Upstreams []Upstream `json:"upstreams"`
	ACL       []ACLRule  `json:"acl"`
}

// Duration wraps time.Duration so YAML/JSON config can use Go duration
// strings ("30s", "1m") instead of nanosecond integers.
type Duration time.Duration

// Duration returns the underlying time.Duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// IsZero reports whether the duration was unset.
func (d Duration) IsZero() bool { return d == 0 }

// TimeoutOrDefault returns the configured timeout, or DefaultTimeout
// when unset.
func (u Upstream) TimeoutOrDefault() time.Duration {
	if u.Timeout.IsZero() {
		return DefaultTimeout
	}
	return u.Timeout.Duration()
}

// UnmarshalJSON parses a Go duration string ("30s"); a JSON number is
// rejected (nanosecond integers are not human-reviewable config).
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("timeout must be a duration string like \"30s\": %w", err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("invalid timeout %q: %w", s, err)
	}
	if parsed <= 0 {
		return fmt.Errorf("timeout %q must be positive", s)
	}
	*d = Duration(parsed)
	return nil
}

// LoadFile reads and validates the config at path (YAML or JSON).
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data)
}

// Parse validates a raw YAML (or JSON) config document. Decoding is
// strict: unknown fields are rejected, so a typo such as
// `requireGrantTols:` fails at load time instead of silently disabling
// the setting it was meant to configure.
func Parse(data []byte) (*Config, error) {
	var c Config
	if err := yaml.UnmarshalStrict(data, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// serverNamePattern constrains upstream server names to lowercase
// alphanumeric characters, dots, and hyphens (DNS-subdomain style).
// Names become literal prefix text in "<name>__<tool>" prefixes that
// ACL and requireGrantTools globs match against, so glob metacharacters
// (*, ?, [), spaces, and control characters are rejected: a name
// containing "*" would make prefix matching ambiguous or surprising.
var serverNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// Validate enforces every config invariant, failing closed on the first
// violation:
//   - at least one upstream, with unique names matching
//     [a-z0-9]([a-z0-9.-]*[a-z0-9])? (server names are literal prefix
//     text in "<server>__<tool>" prefixes matched by ACL globs, so glob
//     metacharacters, spaces, and control characters are rejected)
//   - upstream URLs are valid http(s), with a host and no userinfo
//     (credentials never live in the URL)
//   - AuthScheme is one of "", bearer, basic, raw; a scheme requires a
//     non-empty authFile and a non-empty authFile requires an explicit
//     scheme (the two are set together or not at all); AuthHeader is
//     only meaningful for bearer/raw
//   - every non-empty requireGrantTools / tools / ACL serviceAccount
//     glob is valid glob syntax; every ACL namespace is either one exact
//     name or the literal "*" opt-in (no other glob is accepted)
func (c *Config) Validate() error {
	if len(c.Upstreams) == 0 {
		return errors.New("config must define at least one upstream")
	}
	seen := map[string]bool{}
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if u.Name == "" {
			return fmt.Errorf("upstream[%d]: name is required", i)
		}
		if strings.Contains(u.Name, "__") {
			return fmt.Errorf("upstream %q: server name must not contain \"__\" (tool names are <server>__<tool>; the split must be unambiguous)", u.Name)
		}
		if !serverNamePattern.MatchString(u.Name) {
			return fmt.Errorf("upstream %q: server name must match [a-z0-9]([a-z0-9.-]*[a-z0-9])? (no glob metacharacters, spaces, or control characters: names are literal prefix text in ACL and requireGrantTools globs)", u.Name)
		}
		if seen[u.Name] {
			return fmt.Errorf("upstream %q: duplicate server name", u.Name)
		}
		seen[u.Name] = true

		if err := validateURL(u); err != nil {
			return fmt.Errorf("upstream %q: %w", u.Name, err)
		}
		if err := validateAuth(u); err != nil {
			return fmt.Errorf("upstream %q: %w", u.Name, err)
		}
		for _, g := range u.RequireGrantTools {
			if err := validateGlob(g); err != nil {
				return fmt.Errorf("upstream %q: requireGrantTools: %w", u.Name, err)
			}
		}
	}
	for i := range c.ACL {
		r := &c.ACL[i]
		if r.Namespace == "" || r.ServiceAccount == "" {
			return fmt.Errorf("acl[%d]: namespace and serviceAccount are required", i)
		}
		// Namespace is one exact name or the explicit "*" opt-in; every
		// other glob-looking value is rejected here so the rule cannot be
		// silently dead at match time.
		if err := validateNamespaceSelector(r.Namespace); err != nil {
			return fmt.Errorf("acl[%d]: %w", i, err)
		}
		// The serviceAccount selector is a path.Match glob over the
		// verified SA name; validate its syntax at load time like the
		// tools globs.
		if err := validateGlob(r.ServiceAccount); err != nil {
			return fmt.Errorf("acl[%d] (%s/%s): serviceAccount: %w", i, r.Namespace, r.ServiceAccount, err)
		}
		for _, g := range r.Tools {
			if err := validateGlob(g); err != nil {
				return fmt.Errorf("acl[%d] (%s/%s): tools: %w", i, r.Namespace, r.ServiceAccount, err)
			}
		}
	}
	return nil
}

func validateURL(u *Upstream) error {
	if u.URL == "" {
		return errors.New("url is required")
	}
	parsed, err := url.Parse(u.URL)
	if err != nil {
		return fmt.Errorf("invalid url %q: %w", u.URL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("url %q must use http or https (got %q)", u.URL, parsed.Scheme)
	}
	if parsed.Host == "" {
		return fmt.Errorf("url %q must include a host", u.URL)
	}
	if parsed.User != nil {
		return fmt.Errorf("url %q must not carry userinfo (credentials never live in the URL)", u.URL)
	}
	return nil
}

func validateAuth(u *Upstream) error {
	switch u.AuthScheme {
	case AuthSchemeNone, AuthSchemeBearer, AuthSchemeBasic, AuthSchemeRaw:
	default:
		return fmt.Errorf("authScheme %q must be one of bearer, basic, raw (or empty)", u.AuthScheme)
	}
	// The credential block is cross-validated: a scheme with no file
	// would call the upstream with no credential (failing later, at
	// request time, instead of at load time), and a file with no scheme
	// would be silently ignored. Both fail closed at load time.
	if u.AuthScheme != AuthSchemeNone && strings.TrimSpace(u.AuthFile) == "" {
		return fmt.Errorf("authScheme %q requires a non-empty authFile (the upstream would otherwise be called with no credential)", u.AuthScheme)
	}
	if u.AuthFile != "" && u.AuthScheme == AuthSchemeNone {
		return fmt.Errorf("authFile is set without an authScheme (bearer, basic, or raw): the file would be silently ignored and the upstream called with no auth")
	}
	if u.AuthHeader != "" && u.AuthScheme != AuthSchemeBearer && u.AuthScheme != AuthSchemeRaw {
		return fmt.Errorf("authHeader %q is only valid with authScheme bearer or raw", u.AuthHeader)
	}
	return nil
}

// validateNamespaceSelector reports whether ns is an acceptable
// namespace selector: the exact literal NamespaceAny ("*", any caller
// namespace) or a single exact namespace name. Any other value carrying
// glob metacharacters is rejected: unlike serviceAccount, namespace has
// no glob semantics, so such a rule would silently match nothing.
func validateNamespaceSelector(ns string) error {
	if ns == "" {
		return errors.New("namespace is required")
	}
	if ns == NamespaceAny {
		return nil
	}
	if strings.ContainsAny(ns, "*?[]\\") {
		return fmt.Errorf("namespace %q is not supported: only the exact literal %q (any namespace) or a single exact namespace name is allowed — globs are supported on serviceAccount only", ns, NamespaceAny)
	}
	return nil
}

// validateGlob reports whether pattern is a valid glob and non-empty.
func validateGlob(pattern string) error {
	if pattern == "" {
		return errors.New("glob must not be empty")
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("invalid glob %q: %w", pattern, err)
	}
	return nil
}
