package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
)

// CredentialError marks a failure to read an upstream credential file.
// It is a distinct type so request-time code can fail closed for the
// affected upstream (tool calls error, tools/list drops its tools)
// instead of falling back to a stale cache or anonymous forwarding.
// The file path is included (a path is not a secret); the file
// contents never are.
type CredentialError struct {
	// Path is the authFile path that could not be read.
	Path string
	// Err is the underlying read/parse failure.
	Err error
}

func (e *CredentialError) Error() string {
	return fmt.Sprintf("read credential file %q: %v", e.Path, e.Err)
}

func (e *CredentialError) Unwrap() error { return e.Err }

// RequiresAuth reports whether the upstream needs a credential.
func (u Upstream) RequiresAuth() bool { return u.AuthScheme != AuthSchemeNone }

// CredentialSource reads an upstream authFile from disk on every use,
// so a rotated Infisical/Secret projection (rewritten file) takes
// effect without a pod restart. Each read re-reads the file and
// compares the value against the last one seen; a detected rotation is
// logged at debug level (never the contents). Read failures surface as
// *CredentialError so callers fail closed.
type CredentialSource struct {
	path string

	mu     sync.Mutex
	last   string
	loaded bool
}

// NewCredentialSource builds a source for the authFile at path.
func NewCredentialSource(path string) *CredentialSource {
	return &CredentialSource{path: path}
}

// Path returns the configured authFile path.
func (s *CredentialSource) Path() string { return s.path }

// Value returns the current credential (trailing whitespace/newlines
// stripped, as projected Secret files commonly end with a newline).
// The file is re-read on every call; a *CredentialError is returned
// when the file is missing, unreadable, or empty — never a stale
// cached value, because a stale credential silently defeating a
// rotation is worse than a loud failure.
func (s *CredentialSource) Value() (string, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return "", &CredentialError{Path: s.path, Err: err}
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", &CredentialError{Path: s.path, Err: errors.New("credential file is empty")}
	}
	s.mu.Lock()
	rotated := s.loaded && s.last != value
	s.last, s.loaded = value, true
	s.mu.Unlock()
	if rotated {
		// Debug only, and never the contents: rotation is an operator
		// signal, not something to repeat in default log volume.
		slog.Debug("upstream credential file changed; new value in use", "path", s.path)
	}
	return value, nil
}
