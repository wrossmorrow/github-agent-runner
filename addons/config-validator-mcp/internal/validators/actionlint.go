package validators

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ActionlintInput is the JSON arguments for validate_github_workflow.
type ActionlintInput struct {
	YAML     string `json:"yaml"`
	Filename string `json:"filename,omitempty"`
}

// ActionlintFinding is one structured finding from actionlint.
type ActionlintFinding struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

// ActionlintResult is the structured result for validate_github_workflow.
type ActionlintResult struct {
	Valid bool `json:"valid"`
	// Unavailable is true when the actionlint binary is missing, so callers
	// can distinguish "actionlint not installed" from a genuine lint finding.
	Unavailable bool                `json:"unavailable,omitempty"`
	Findings    []ActionlintFinding `json:"findings,omitempty"`
	Errors      []string            `json:"errors,omitempty"`
	Stdout      string              `json:"stdout,omitempty"`
}

// ActionlintValidator runs actionlint against a candidate workflow.
type ActionlintValidator struct {
	Runner Runner
	Bin    string // defaults to "actionlint"
}

// NewActionlintValidator builds an ActionlintValidator.
func NewActionlintValidator(r Runner, bin string) *ActionlintValidator {
	if bin == "" {
		bin = "actionlint"
	}
	return &ActionlintValidator{Runner: r, Bin: bin}
}

// findingLineRE matches actionlint's default "file:line:col: message" lines.
var findingLineRE = regexp.MustCompile(`^(.+?):(\d+):(\d+):\s*(.*)$`)

// Validate lints the workflow YAML, optionally staged under
// .github/workflows/<filename> so actionlint applies path-aware rules.
func (a *ActionlintValidator) Validate(ctx context.Context, in ActionlintInput) ActionlintResult {
	if strings.TrimSpace(in.YAML) == "" {
		return ActionlintResult{Valid: false, Errors: []string{"yaml is empty"}}
	}

	tmpDir, err := os.MkdirTemp("", "actionlint-")
	if err != nil {
		return ActionlintResult{Valid: false, Errors: []string{"temp dir: " + err.Error()}}
	}
	defer os.RemoveAll(tmpDir) //nolint:errcheck // best-effort cleanup

	args := []string{"-"} // read workflow from stdin
	if name := safeWorkflowName(in.Filename); name != "" {
		wfDir := filepath.Join(tmpDir, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			return ActionlintResult{Valid: false, Errors: []string{err.Error()}}
		}
		_wfPath := filepath.Join(wfDir, name)
		if err := os.WriteFile(_wfPath, []byte(in.YAML), 0o600); err != nil {
			return ActionlintResult{Valid: false, Errors: []string{err.Error()}}
		}
		args = []string{_wfPath}
	}

	res, err := a.Runner.Run(ctx, CommandSpec{
		Bin:   a.Bin,
		Args:  args,
		Stdin: strings.NewReader(in.YAML),
		Dir:   tmpDir,
		Home:  tmpDir,
	})
	out := ActionlintResult{Findings: parseActionlintFindings(res.Stdout), Stdout: strings.TrimSpace(res.Stdout)}
	if err == nil {
		out.Valid = true
		return out
	}
	if isUnavailable(err) {
		out.Unavailable = true
		out.Errors = []string{err.Error()}
		return out
	}
	out.Valid = false
	if len(out.Findings) == 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		out.Errors = []string{msg}
	}
	return out
}

// safeWorkflowName reduces a user-supplied filename to a safe base name for
// staging under .github/workflows, rejecting traversal or odd names.
func safeWorkflowName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	base := path.Base(filepath.ToSlash(name))
	if base == "." || base == ".." || base == "/" || strings.ContainsRune(base, '\\') {
		return ""
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(base) {
		return ""
	}
	return base
}

// parseActionlintFindings extracts structured findings from actionlint's
// default text output.
func parseActionlintFindings(stdout string) []ActionlintFinding {
	var findings []ActionlintFinding
	for _, line := range strings.Split(stdout, "\n") {
		m := findingLineRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		lineNum, _ := strconv.Atoi(m[2])
		col, _ := strconv.Atoi(m[3])
		findings = append(findings, ActionlintFinding{File: m[1], Line: lineNum, Column: col, Message: m[4]})
	}
	return findings
}
