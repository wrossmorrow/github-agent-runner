package validators

import (
	"context"
	"encoding/json"

	"github.com/wrossmorrow/github-agent-runner/addons/config-validator-mcp/internal/mcp"
)

// Config carries the runtime configuration used to register all validator
// tools with an MCP registry.
type Config struct {
	Runner Runner
	// Binary paths (empty = default names resolved via PATH).
	EnvoyBin string
	// EnvoyBinDir holds the baked versioned envoy binaries
	// (envoy-<version>); empty disables the optional `version`
	// input of validate_envoy_bootstrap.
	EnvoyBinDir    string
	KubeconformBin string
	HelmBin        string
	ActionlintBin  string
	SchemaDir      string
	DefaultK8sVer  string
}

// Register wires every validator tool into reg.
func Register(reg *mcp.Registry, cfg Config) {
	envoy := NewEnvoyValidator(cfg.Runner, cfg.EnvoyBin, cfg.EnvoyBinDir)
	reg.Register(mcp.Tool{
		Name:        "validate_envoy_bootstrap",
		Description: "Validate an Envoy v3 bootstrap config by running `envoy --mode validate` in an isolated sandbox. Optionally selects a baked Envoy version via `version` (defaults to the newest baked version).",
		InputSchema: mustJSON(map[string]any{
			"type": "object",
			"properties": map[string]any{
				"yaml":    map[string]any{"type": "string", "description": "Envoy bootstrap YAML"},
				"version": map[string]any{"type": "string", "description": "Optional Envoy version to validate against, e.g. \"1.38\"; defaults to the baked primary (newest) envoy binary"},
			},
			"required": []string{"yaml"},
		}),
		Handler: func(ctx context.Context, args json.RawMessage) (any, error) {
			in, err := decodeInput[EnvoyInput](args)
			if err != nil {
				return nil, err
			}
			return envoy.Validate(ctx, *in), nil
		},
	})

	k8s := NewK8sValidator(cfg.Runner, cfg.KubeconformBin, cfg.SchemaDir, cfg.DefaultK8sVer)
	reg.Register(mcp.Tool{
		Name:        "validate_k8s_manifests",
		Description: "Validate multi-document Kubernetes YAML with kubeconform against baked core + CRD schemas.",
		InputSchema: mustJSON(map[string]any{
			"type": "object",
			"properties": map[string]any{
				"yaml":               map[string]any{"type": "string", "description": "Kubernetes manifests YAML (multi-document)"},
				"kubernetes_version": map[string]any{"type": "string", "description": "Optional target Kubernetes version, e.g. v1.31.0"},
				"strict":             map[string]any{"type": "boolean", "description": "Enable kubeconform strict mode (default true)"},
			},
			"required": []string{"yaml"},
		}),
		Handler: func(ctx context.Context, args json.RawMessage) (any, error) {
			in, err := decodeInput[K8sInput](args)
			if err != nil {
				return nil, err
			}
			return k8s.Validate(ctx, *in), nil
		},
	})

	helm := NewHelmValidator(cfg.Runner, cfg.HelmBin)
	reg.Register(mcp.Tool{
		Name:        "validate_helm_chart",
		Description: "Lint and client-side render a Helm chart in an isolated sandbox (never --dry-run=server).",
		InputSchema: mustJSON(map[string]any{
			"type": "object",
			"properties": map[string]any{
				"files": map[string]any{
					"type":                 "object",
					"description":          "Chart files keyed by relative path (max 64 files, 1 MiB total).",
					"additionalProperties": map[string]any{"type": "string"},
				},
				"values_yaml":  map[string]any{"type": "string", "description": "Optional values override YAML"},
				"kube_version": map[string]any{"type": "string", "description": "Optional --kube-version for the render step"},
			},
			"required": []string{"files"},
		}),
		Handler: func(ctx context.Context, args json.RawMessage) (any, error) {
			in, err := decodeInput[HelmInput](args)
			if err != nil {
				return nil, err
			}
			return helm.Validate(ctx, *in), nil
		},
	})

	actionlint := NewActionlintValidator(cfg.Runner, cfg.ActionlintBin)
	reg.Register(mcp.Tool{
		Name:        "validate_github_workflow",
		Description: "Lint a GitHub Actions workflow with actionlint and return structured line/column findings.",
		InputSchema: mustJSON(map[string]any{
			"type": "object",
			"properties": map[string]any{
				"yaml":     map[string]any{"type": "string", "description": "Workflow YAML"},
				"filename": map[string]any{"type": "string", "description": "Optional workflow file name, e.g. ci.yml"},
			},
			"required": []string{"yaml"},
		}),
		Handler: func(ctx context.Context, args json.RawMessage) (any, error) {
			in, err := decodeInput[ActionlintInput](args)
			if err != nil {
				return nil, err
			}
			return actionlint.Validate(ctx, *in), nil
		},
	})
}

// decodeInput strictly decodes tool arguments JSON.
func decodeInput[T any](args json.RawMessage) (*T, error) {
	var out T
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	if err := json.Unmarshal(args, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// mustJSON marshals a schema literal; schemas are compile-time constants so
// a marshal failure is a programming error.
func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic("validators: invalid input schema: " + err.Error())
	}
	return b
}
