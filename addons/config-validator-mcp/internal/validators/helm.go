package validators

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	maxHelmFiles = 64
	// 1 MiB total payload cap for a chart submission.
	maxHelmTotalBytes = 1 << 20
)

// HelmInput is the JSON arguments for validate_helm_chart.
type HelmInput struct {
	Files      map[string]string `json:"files"`
	ValuesYAML string            `json:"values_yaml,omitempty"`
	KubeVer    string            `json:"kube_version,omitempty"`
}

// HelmLint/HelmRender diagnostics returned alongside overall validity.
type HelmStage struct {
	OK     bool   `json:"ok"`
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

// HelmResult is the structured result for validate_helm_chart.
type HelmResult struct {
	Valid bool `json:"valid"`
	// Unavailable is true when a validator binary is missing, so callers
	// can distinguish "helm not installed" from a genuine lint failure.
	Unavailable bool      `json:"unavailable,omitempty"`
	Lint        HelmStage `json:"lint"`
	Render      HelmStage `json:"render"`
}

// HelmValidator writes a candidate chart into an isolated temp dir and runs
// `helm lint` plus a client-side dry-run render. It never uses
// --dry-run=server, dependency updates, or post-renderers.
type HelmValidator struct {
	Runner Runner
	Bin    string // defaults to "helm"
}

// NewHelmValidator builds a HelmValidator.
func NewHelmValidator(r Runner, bin string) *HelmValidator {
	if bin == "" {
		bin = "helm"
	}
	return &HelmValidator{Runner: r, Bin: bin}
}

// Validate lints then renders the submitted chart.
func (h *HelmValidator) Validate(ctx context.Context, in HelmInput) HelmResult {
	if err := validateChartPaths(in.Files); err != nil {
		return HelmResult{Valid: false, Lint: HelmStage{Error: err.Error()}}
	}

	tmpDir, err := os.MkdirTemp("", "helm-chart-")
	if err != nil {
		return HelmResult{Valid: false, Lint: HelmStage{Error: "temp dir: " + err.Error()}}
	}
	defer os.RemoveAll(tmpDir) //nolint:errcheck // best-effort cleanup
	chartDir := filepath.Join(tmpDir, "chart")
	if err := writeChartFiles(chartDir, in.Files); err != nil {
		return HelmResult{Valid: false, Lint: HelmStage{Error: err.Error()}}
	}
	valuesPath := ""
	if strings.TrimSpace(in.ValuesYAML) != "" {
		var v any
		if err := yaml.Unmarshal([]byte(in.ValuesYAML), &v); err != nil {
			return HelmResult{Valid: false, Lint: HelmStage{Error: "values_yaml syntax error: " + err.Error()}}
		}
		valuesPath = filepath.Join(tmpDir, "values-override.yaml")
		if err := os.WriteFile(valuesPath, []byte(in.ValuesYAML), 0o600); err != nil {
			return HelmResult{Valid: false, Lint: HelmStage{Error: "write values: " + err.Error()}}
		}
	}

	result := HelmResult{}
	lintArgs := []string{"lint", chartDir}
	renderArgs := []string{"template", "test-release", chartDir, "--dry-run=client"}
	if valuesPath != "" {
		lintArgs = append(lintArgs, "--values", valuesPath)
		renderArgs = append(renderArgs, "--values", valuesPath)
	}
	if v := strings.TrimSpace(in.KubeVer); v != "" {
		renderArgs = append(renderArgs, "--kube-version", v)
	}

	lintRes, lintErr := h.Runner.Run(ctx, CommandSpec{Bin: h.Bin, Args: lintArgs, Dir: tmpDir, Home: tmpDir})
	result.Lint = stageFromRun(lintRes, lintErr, "helm lint")
	renderRes, renderErr := h.Runner.Run(ctx, CommandSpec{Bin: h.Bin, Args: renderArgs, Dir: tmpDir, Home: tmpDir})
	result.Render = stageFromRun(renderRes, renderErr, "helm template")
	result.Valid = lintErr == nil && renderErr == nil
	result.Unavailable = isUnavailable(lintErr) || isUnavailable(renderErr)
	return result
}

// stageFromRun maps a helm subprocess outcome into a stage diagnostic.
func stageFromRun(res RunResult, err error, name string) HelmStage {
	out := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if err != nil {
		if isUnavailable(err) {
			return HelmStage{Error: err.Error()}
		}
		return HelmStage{OK: false, Output: out, Error: name + ": " + err.Error()}
	}
	return HelmStage{OK: true, Output: out}
}

// validateChartPaths enforces the strict path rules on chart file keys:
// no empty paths, leading slashes, backslashes, ".." segments, more than
// maxHelmFiles files, or more than maxHelmTotalBytes total content.
func validateChartPaths(files map[string]string) error {
	if len(files) == 0 {
		return fmt.Errorf("chart contains no files")
	}
	if len(files) > maxHelmFiles {
		return fmt.Errorf("too many chart files: %d > %d", len(files), maxHelmFiles)
	}
	total := 0
	for name := range files {
		if name == "" {
			return fmt.Errorf("chart file path must not be empty")
		}
		if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
			return fmt.Errorf("chart file path must be relative: %q", name)
		}
		if strings.ContainsRune(name, '\\') {
			return fmt.Errorf("chart file path must not contain backslashes: %q", name)
		}
		for _, seg := range strings.Split(filepath.ToSlash(name), "/") {
			if seg == ".." {
				return fmt.Errorf("chart file path must not contain .. segments: %q", name)
			}
		}
		if path.Clean(name) != name {
			return fmt.Errorf("chart file path is not canonical: %q", name)
		}
		total += len(files[name])
		if total > maxHelmTotalBytes {
			return fmt.Errorf("chart exceeds %d bytes total", maxHelmTotalBytes)
		}
	}
	return nil
}

// writeChartFiles materializes the chart into dir under the validated paths.
func writeChartFiles(dir string, files map[string]string) error {
	for name, content := range files {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}
