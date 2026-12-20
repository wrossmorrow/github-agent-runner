package mcp

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrUnauthenticated marks token-level auth failures (missing, empty,
// or wrong tokens). Callers map it to HTTP 401.
var ErrUnauthenticated = errors.New("unauthenticated")

// ErrUnavailable marks authenticator failures (missing or unreadable
// credential files, I/O errors). Callers map it to HTTP 503. It is
// deliberately distinguishable from ErrUnauthenticated so callers can
// tell "your token is bad" from "I could not check your token"; both
// fail closed.
var ErrUnavailable = errors.New("authenticator unavailable")

// Caller is the verified MCP caller identity used for the audit trail.
type Caller struct {
	// Identity is a human-readable audit identity (e.g.
	// "file-token:<path-basename>"). Token values never appear here.
	Identity string
}

// Authenticator verifies the bearer token on an MCP request.
// Implementations fail closed: anything short of an explicit match is
// an error (ErrUnauthenticated or ErrUnavailable).
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (Caller, error)
}

// FileTokenAuthenticator verifies bearer tokens against the token in a
// credential file, re-read on every request so a rotated projected
// Secret takes effect without a restart (the same rotation discipline
// as addons/mcp-gateway's upstream CredentialSource). The file must be
// non-empty; a missing, unreadable, or empty file fails closed with
// ErrUnavailable, and a token mismatch with ErrUnauthenticated.
// Comparison is constant-time over equal-length tokens.
type FileTokenAuthenticator struct {
	path string
}

// NewFileTokenAuthenticator builds an authenticator reading its token
// from path on every request.
func NewFileTokenAuthenticator(path string) *FileTokenAuthenticator {
	return &FileTokenAuthenticator{path: path}
}

// Path returns the configured credential file path.
func (a *FileTokenAuthenticator) Path() string { return a.path }

// Authenticate reads the credential file and compares the bearer token
// against it (trailing whitespace/newlines stripped, as projected
// Secret files commonly end with a newline). The token value is never
// logged.
func (a *FileTokenAuthenticator) Authenticate(_ context.Context, token string) (Caller, error) {
	data, err := os.ReadFile(a.path)
	if err != nil {
		return Caller{}, fmt.Errorf("%w: read token file: %v", ErrUnavailable, err)
	}
	want := strings.TrimSpace(string(data))
	if want == "" {
		return Caller{}, fmt.Errorf("%w: token file is empty", ErrUnavailable)
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(token)) != 1 {
		return Caller{}, ErrUnauthenticated
	}
	return Caller{Identity: "file-token:" + baseName(a.path)}, nil
}

// baseName returns the final element of a path (a path is not a secret;
// the token contents never are).
func baseName(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	return path
}
