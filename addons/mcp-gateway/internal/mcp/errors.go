package mcp

import "fmt"

// Denial errors are ACL/grant failures: they fail closed and map to
// HTTP 403 semantics at the HTTP layer, while still being reported as
// proper JSON-RPC error objects in the body (the JSON-RPC id, when
// present, is echoed so clients can correlate the denial).

// DeniedError marks a tools/call rejected by the caller's static ACL
// globs (or an unknown tool name): the caller has no grant for it.
type DeniedError struct {
	// Tool is the fully-qualified "<server>__<tool>" name that was
	// denied.
	Tool string
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("tool %q is not allowed for this caller", e.Tool)
}

// GrantRequiredError marks a tools/call on a tool that the static ACL
// would otherwise allow, but which is listed under the upstream's
// requireGrantTools: dynamic ToolGrant enforcement (issue #385) allows
// it only when an approved, in-TTL ToolGrant CR covers it; otherwise the
// denial is reported with this structured error (distinguishable from
// DeniedError), optionally naming the pending ToolGrant CR created or
// reused for the request so the agent/human can find and approve it.
type GrantRequiredError struct {
	// Tool is the fully-qualified "<server>__<tool>" name that requires
	// a grant.
	Tool string
	// GrantRef is the "namespace/name" reference of the pending ToolGrant
	// CR created or reused for this denial ("" when no gate is configured
	// or the escalation itself failed).
	GrantRef string
	// Reason is a human-readable explanation of the denial ("" when
	// unknown).
	Reason string
}

func (e *GrantRequiredError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("tool %q requires an approved ToolGrant: %s", e.Tool, e.Reason)
	}
	if e.GrantRef != "" {
		return fmt.Sprintf("tool %q requires an approved ToolGrant (pending request recorded as %s)", e.Tool, e.GrantRef)
	}
	return fmt.Sprintf("tool %q requires an explicit grant (dynamic ToolGrant enforcement is not configured)", e.Tool)
}
