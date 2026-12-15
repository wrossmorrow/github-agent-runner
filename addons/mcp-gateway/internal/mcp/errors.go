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
// requireGrantTools: dynamic ToolGrant enforcement lands in a later
// issue, and until then such tools are excluded from static grants and
// denied with this structured error (distinguishable from DeniedError
// so the router hook is easy to swap once dynamic grants land).
type GrantRequiredError struct {
	// Tool is the fully-qualified "<server>__<tool>" name that requires
	// a grant.
	Tool string
}

func (e *GrantRequiredError) Error() string {
	return fmt.Sprintf("tool %q requires an explicit grant (dynamic grants are not enforced yet)", e.Tool)
}
