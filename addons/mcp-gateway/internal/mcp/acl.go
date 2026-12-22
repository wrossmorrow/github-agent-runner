package mcp

import (
	"path"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// callerAllowed reports whether the caller's ACL rules grant tool
// (a fully-qualified "<server>__<tool>" name). Matching is a union of
// the globs from every rule for the caller's (namespace, serviceAccount)
// pair; it fails closed:
//   - a caller with no matching rule is denied (empty tools/list),
//   - an invalid glob (tools or serviceAccount pattern) never matches
//     (it can only fail closed),
//   - a namespace carrying glob metacharacters other than the literal
//     "*" never matches (Validate rejects it at load; this only
//     protects against a hand-built in-memory config).
//
// The namespace is matched exactly, or by the explicit "*" opt-in (see
// config.NamespaceAny); the serviceAccount selector is a path.Match
// glob over the verified SA name, so one rule like ("runners",
// "arc-runner-*") covers a fleet of per-deployment runner SAs. A literal
// pattern with no metacharacters is path.Match-equivalent to ==, so
// exact selectors behave exactly as before.
func callerAllowed(rules []config.ACLRule, caller Caller, tool string) bool {
	for _, rule := range rules {
		if !namespaceMatches(rule, caller) {
			continue
		}
		saMatch, err := path.Match(rule.ServiceAccount, caller.ServiceAccount)
		if err != nil || !saMatch {
			// A malformed SA pattern fails closed (no match),
			// mirroring the tools-glob behavior below.
			continue
		}
		for _, glob := range rule.Tools {
			ok, err := path.Match(glob, tool)
			if err != nil || ok {
				// A pattern error fails closed (no match); a match
				// short-circuits regardless.
				return ok
			}
		}
	}
	return false
}

// namespaceMatches reports whether rule's namespace selector applies to
// caller: the literal "*" (config.NamespaceAny) matches every namespace,
// anything else must be an exact equality match. A namespace carrying
// other glob metacharacters never matches (fail closed for a config that
// bypassed Validate).
func namespaceMatches(rule config.ACLRule, caller Caller) bool {
	if rule.Namespace == config.NamespaceAny {
		return true
	}
	if strings.ContainsAny(rule.Namespace, "*?[]\\") {
		return false
	}
	return rule.Namespace == caller.Namespace
}

// grantRequired reports whether the fully-qualified tool name matches
// the upstream's requireGrantTools globs. Globs match the full
// "<server>__<tool>" name (config comments and examples use e.g.
// "config-validator__approve_*"). Like the ACL check, this fails
// closed: an invalid glob means the tool cannot be shown to be
// ungated, so it is treated as grant-required rather than un-gated.
func grantRequired(up config.Upstream, tool string) bool {
	for _, glob := range up.RequireGrantTools {
		ok, err := path.Match(glob, tool)
		if err != nil {
			// Unreachable via validated config; fail closed by treating
			// the tool as grant-required rather than un-gating it.
			return true
		}
		if ok {
			return true
		}
	}
	return false
}
