package validators

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

// sslCertJail is the only absolute directory envoy bootstrap filename:
// references may point into.
const sslCertJail = "/etc/ssl/certs"

// EnvoyInput is the JSON arguments for validate_envoy_bootstrap.
type EnvoyInput struct {
	YAML string `json:"yaml"`
}

// EnvoyValidator runs `envoy --mode validate` against a candidate bootstrap.
type EnvoyValidator struct {
	Runner Runner
	Bin    string // defaults to "envoy"
}

// NewEnvoyValidator builds an EnvoyValidator.
func NewEnvoyValidator(r Runner, bin string) *EnvoyValidator {
	if bin == "" {
		bin = "envoy"
	}
	return &EnvoyValidator{Runner: r, Bin: bin}
}

// ValidateResult is the structured result returned to the model.
type ValidateResult struct {
	Valid       bool     `json:"valid"`
	Errors      []string `json:"errors,omitempty"`
	Unavailable bool     `json:"unavailable,omitempty"`
	Error       string   `json:"error,omitempty"`
	Stderr      string   `json:"stderr,omitempty"`
}

// Validate parses the candidate bootstrap, jails filename: references, and
// runs envoy in validate mode against a file in an isolated temp dir.
func (e *EnvoyValidator) Validate(ctx context.Context, in EnvoyInput) ValidateResult {
	var doc any
	if err := yaml.Unmarshal([]byte(in.YAML), &doc); err != nil {
		return ValidateResult{Valid: false, Errors: []string{"yaml syntax error: " + err.Error()}}
	}
	if violations := FilenameJailViolations(doc); len(violations) > 0 {
		return ValidateResult{Valid: false, Errors: violations}
	}

	tmpDir, err := os.MkdirTemp("", "envoy-bootstrap-")
	if err != nil {
		return ValidateResult{Valid: false, Error: "temp dir: " + err.Error()}
	}
	defer os.RemoveAll(tmpDir) //nolint:errcheck // best-effort cleanup
	cfgPath := filepath.Join(tmpDir, "bootstrap.yaml")
	if err := os.WriteFile(cfgPath, []byte(in.YAML), 0o600); err != nil {
		return ValidateResult{Valid: false, Error: "write config: " + err.Error()}
	}

	res, err := e.Runner.Run(ctx, CommandSpec{
		Bin:  e.Bin,
		Args: []string{"--mode", "validate", "-c", cfgPath, "--log-level", "warn"},
		Dir:  tmpDir,
		Home: tmpDir,
	})
	return resultFromRun(res, err, "envoy validation failed")
}

// resultFromRun maps a subprocess outcome into a ValidateResult.
func resultFromRun(res RunResult, err error, msg string) ValidateResult {
	if err != nil {
		if errors.Is(err, ErrBinaryNotFound) {
			return ValidateResult{Valid: false, Unavailable: true, Error: err.Error()}
		}
		out := ValidateResult{Valid: false, Error: msg}
		if text := strings.TrimSpace(res.Stderr + res.Stdout); text != "" {
			out.Stderr = text
		}
		return out
	}
	return ValidateResult{Valid: true, Stderr: strings.TrimSpace(res.Stderr)}
}

// FilenameJailViolations walks a parsed YAML document and reports any
// filename: reference that is absolute outside the SSL cert jail or
// relative with a path-traversal escape. Note: the jail is filename-only
// (defense in depth for `envoy --mode validate`, which reports rather than
// serves files); other path-typed bootstrap keys such as
// path_config_source.path are not constrained.
func FilenameJailViolations(node any) []string {
	var violations []string
	var walk func(v any, where string)
	walk = func(v any, where string) {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				child := where + "." + k
				if k == "filename" {
					if s, ok := val.(string); ok {
						if v := filenameViolation(child, s); v != "" {
							violations = append(violations, v)
						}
					}
				}
				walk(val, child)
			}
		case []any:
			for i, item := range t {
				walk(item, fmt.Sprintf("%s[%d]", where, i))
			}
		}
	}
	walk(node, "$")
	return violations
}

// filenameViolation returns a violation message for one filename: value, or
// "" when the reference is allowed.
func filenameViolation(where, value string) string {
	if strings.ContainsRune(value, '\\') {
		return fmt.Sprintf("%s: filename must not contain backslashes: %q", where, value)
	}
	if filepath.IsAbs(value) || strings.HasPrefix(value, "/") {
		cleaned := path.Clean(value)
		if cleaned == sslCertJail || strings.HasPrefix(cleaned, sslCertJail+"/") {
			return "" // allowed: read-only SSL certs are jail-escaped
		}
		return fmt.Sprintf("%s: absolute filename %q outside %s is rejected", where, value, sslCertJail)
	}
	cleaned := path.Clean(value)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Sprintf("%s: relative filename %q escapes the config directory", where, value)
	}
	return ""
}
