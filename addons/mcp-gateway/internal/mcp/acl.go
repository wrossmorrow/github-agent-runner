package mcp

import (
	"path"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// callerAllowed reports whether the caller's ACL rules grant tool
// (a fully-qualified "<server>__<tool>" name). Matching is a union of
// the globs from every rule for the caller's (namespace, serviceAccount)
// pair; it fails closed:
//   - a caller with no matching rule is denied (empty tools/list),
//   - an invalid glob never matches (it can only fail closed).
func callerAllowed(rules []config.ACLRule, caller Caller, tool string) bool {
	for _, rule := range rules {
		if rule.Namespace != caller.Namespace || rule.ServiceAccount != caller.ServiceAccount {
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

// grantRequired reports whether the fully-qualified tool name matches
// the upstream's requireGrantTools globs. Globs match the full
// "<server>__<tool>" name (config comments and examples use e.g.
// "config-validator__approve_*").
func grantRequired(up config.Upstream, tool string) bool {
	for _, glob := range up.RequireGrantTools {
		ok, err := path.Match(glob, tool)
		if err != nil {
			continue // invalid glob fails closed (no grant implied)
		}
		if ok {
			return true
		}
	}
	return false
}
