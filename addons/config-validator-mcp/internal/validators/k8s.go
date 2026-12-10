package validators

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

// Validate runs kubeconform with the baked CRD + core schemas and returns
// its structured summary. kubeconform itself parses the YAML stream, so
// multi-document input (including `---` lines inside block scalars) is
// handled correctly; parse errors are surfaced from its output.
func (k *K8sValidator) Validate(ctx context.Context, in K8sInput) ValidateResult {
	if strings.TrimSpace(in.YAML) == "" {
		return ValidateResult{Valid: false, Errors: []string{"yaml is empty"}}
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
	// kubeconform's --kubernetes-version only accepts "master" or x.y.z,
	// so trim any v prefix users pass (the tool docs advertise v1.31.0).
	version := strings.TrimPrefix(strings.TrimSpace(in.KubernetesVersion), "v")
	if version == "" {
		version = strings.TrimPrefix(strings.TrimSpace(k.DefaultK8sVersion), "v")
	}
	args := []string{"-summary", "-output", "json"}
	if strict {
		args = append(args, "-strict")
	}
	if k.SchemaDir != "" {
		// Two search paths: the CRD schemas baked by crd2jsonschema, named
		// after kubeconform's template data (lowercased kind, group, and
		// version alone), and the core kubernetes-json-schema standalone
		// tree baked under <SchemaDir>/core.
		args = append(args,
			"-schema-location", k.SchemaDir+"/{{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json",
			"-schema-location", k.SchemaDir+"/core/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json",
		)
	}
	if version != "" {
		args = append(args, "-kubernetes-version", version)
	}
	args = append(args, manifestPath)

	res, err := k.Runner.Run(ctx, CommandSpec{Bin: k.Bin, Args: args, Dir: tmpDir, Home: tmpDir})
	if err != nil {
		// kubeconform exits non-zero on validation or parse failure;
		// surface its stderr/stdout as the reason.
		return resultFromRun(res, err, "kubeconform validation failed")
	}
	out := ValidateResult{Valid: true, Stderr: strings.TrimSpace(res.Stderr)}
	if summary := strings.TrimSpace(res.Stdout); summary != "" {
		out.Stderr = strings.TrimSpace(out.Stderr + " " + summary)
	}
	return out
}
