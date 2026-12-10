package main

import (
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
	// kubeconform naming: {{Kind}}_{{Group}}_{{APIVersion}}.json (APIVersion
	// includes the group/version slash, so the file may live in a subdir).
	data, err := os.ReadFile(filepath.Join(outDir, "Gadget_test.io_test.io", "v1.json"))
	if err != nil {
		t.Fatalf("expected schema output file: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("empty schema output")
	}
}

func TestRunBadPathFails(t *testing.T) {
	if err := run(t.TempDir(), []string{filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("expected error for missing input")
	}
}
