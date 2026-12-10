package validators

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

// K8sInput is the JSON arguments for validate_k8s_manifests.
type K8sInput struct {
	YAML              string `json:"yaml"`
	KubernetesVersion string `json:"kubernetes_version,omitempty"`
	Strict            *bool  `json:"strict,omitempty"`
}

// K8sValidator runs kubeconform against multi-document Kubernetes YAML.
type K8sValidator struct {
	Runner            Runner
	Bin               string // defaults to "kubeconform"
	SchemaDir         string // baked schema dir, e.g. /schemas
	DefaultK8sVersion string
}

// NewK8sValidator builds a K8sValidator.
func NewK8sValidator(r Runner, bin, schemaDir, defaultK8sVersion string) *K8sValidator {
	if bin == "" {
		bin = "kubeconform"
	}
	return &K8sValidator{Runner: r, Bin: bin, SchemaDir: schemaDir, DefaultK8sVersion: defaultK8sVersion}
}

// Validate checks YAML syntax per document, then runs kubeconform with the
// baked core + CRD schemas and returns its structured summary.
func (k *K8sValidator) Validate(ctx context.Context, in K8sInput) ValidateResult {
	if strings.TrimSpace(in.YAML) == "" {
		return ValidateResult{Valid: false, Errors: []string{"yaml is empty"}}
	}
	if _, err := splitYAMLDocs(in.YAML); err != nil {
		return ValidateResult{Valid: false, Errors: []string{err.Error()}}
	}

	tmpDir, err := os.MkdirTemp("", "k8s-manifests-")
	if err != nil {
		return ValidateResult{Valid: false, Error: "temp dir: " + err.Error()}
	}
	defer os.RemoveAll(tmpDir) //nolint:errcheck // best-effort cleanup
	manifestPath := filepath.Join(tmpDir, "manifests.yaml")
	if err := os.WriteFile(manifestPath, []byte(in.YAML), 0o600); err != nil {
		return ValidateResult{Valid: false, Error: "write manifests: " + err.Error()}
	}

	strict := true
	if in.Strict != nil {
		strict = *in.Strict
	}
	version := strings.TrimSpace(in.KubernetesVersion)
	if version == "" {
		version = k.DefaultK8sVersion
	}
	args := []string{"-summary", "-output", "json"}
	if strict {
		args = append(args, "-strict")
	}
	if k.SchemaDir != "" {
		args = append(args, "-schema-location", k.SchemaDir)
	}
	if version != "" {
		args = append(args, "-kubernetes-version", version)
	}
	args = append(args, manifestPath)

	res, err := k.Runner.Run(ctx, CommandSpec{Bin: k.Bin, Args: args, Dir: tmpDir, Home: tmpDir})
	if err != nil {
		out := resultFromRun(res, err, "kubeconform validation failed")
		return out
	}
	// kubeconform exits non-zero on failure; treat success exit as valid.
	out := ValidateResult{Valid: err == nil, Stderr: strings.TrimSpace(res.Stderr)}
	if !out.Valid {
		out.Errors = append(out.Errors, strings.TrimSpace(res.Stdout))
	}
	if summary := strings.TrimSpace(res.Stdout); summary != "" {
		out.Stderr = strings.TrimSpace(out.Stderr + " " + summary)
	}
	return out
}

// splitYAMLDocs validates that every `---`-separated document parses, and
// returns the number of non-empty documents.
func splitYAMLDocs(src string) (int, error) {
	docs := 0
	var current strings.Builder
	flush := func() error {
		text := strings.TrimSpace(current.String())
		current.Reset()
		if text == "" {
			return nil
		}
		var v any
		if err := yaml.Unmarshal([]byte(text), &v); err != nil {
			return fmt.Errorf("yaml syntax error in document %d: %w", docs+1, err)
		}
		docs++
		return nil
	}
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" || trimmed == "..." {
			if err := flush(); err != nil {
				return 0, err
			}
			continue
		}
		current.WriteString(line)
		current.WriteByte('\n')
	}
	if err := flush(); err != nil {
		return 0, err
	}
	if docs == 0 {
		return 0, fmt.Errorf("no YAML documents found")
	}
	return docs, nil
}
