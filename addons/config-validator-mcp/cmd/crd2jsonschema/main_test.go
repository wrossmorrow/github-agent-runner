package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRunWritesSchemaFiles(t *testing.T) {
	dir := t.TempDir()
	crdPath := filepath.Join(dir, "crd.yaml")
	err := os.WriteFile(crdPath, []byte(`apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: gadgets.test.io
spec:
  group: test.io
  names:
    kind: Gadget
  versions:
    - name: v1
      schema:
        openAPIV3Schema:
          type: object
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if err := run(outDir, []string{crdPath}); err != nil {
		t.Fatal(err)
	}
	// kubeconform naming: {{Kind}}_{{Group}}_{{APIVersion}}.json with the
	// kind lowercased and the version alone (flat file, no subdirectory).
	data, err := os.ReadFile(filepath.Join(outDir, "gadget_test.io_v1.json"))
	if err != nil {
		t.Fatalf("expected schema output file: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("empty schema output")
	}
	// kubeconform compiles schemas with encoding/json.
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("schema output is not valid JSON: %v", err)
	}
	// No stray nested directories.
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "gadget_test.io_v1.json" || entries[0].IsDir() {
		t.Fatalf("unexpected output layout: %v", entries)
	}
}

func TestRunBadPathFails(t *testing.T) {
	if err := run(t.TempDir(), []string{filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("expected error for missing input")
	}
}
