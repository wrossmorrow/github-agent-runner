// Command crd2jsonschema converts Kubernetes CRD YAML files into
// kubeconform-compatible JSONSchema files named
// {{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json.
// It runs at Docker build time to bake /schemas for the config-validator
// MCP server.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/wrossmorrow/github-agent-runner/addons/config-validator-mcp/internal/schema"
)

func main() {
	outDir := flag.String("out", ".", "output directory for generated JSONSchema files")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: crd2jsonschema -out <dir> <crd.yaml>...")
		os.Exit(2)
	}
	if err := run(*outDir, flag.Args()); err != nil {
		slog.Error("crd2jsonschema failed", slog.Any("error", err))
		os.Exit(1)
	}
}

func run(outDir string, paths []string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	for _, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // paths come from the operator
		if err != nil {
			return err
		}
		schemas, err := schema.Convert(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, s := range schemas {
			target := filepath.Join(outDir, s.Name)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(target, s.JSON, 0o644); err != nil {
				return err
			}
			slog.Info("wrote schema", slog.String("file", target))
		}
	}
	return nil
}
