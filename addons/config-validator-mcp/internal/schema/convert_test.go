package schema

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const sampleCRD = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  names:
    kind: Widget
    listKind: WidgetList
    plural: widgets
  versions:
    - name: v1alpha1
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
    - name: v1beta1
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              required: [size]
`

func TestCRDConvertExtractsAllVersions(t *testing.T) {
	got, err := Convert([]byte(sampleCRD))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 schemas, got %d", len(got))
	}
	want := []string{"Widget_example.com_example.com/v1alpha1.json", "Widget_example.com_example.com/v1beta1.json"}
	for i, w := range want {
		if got[i].Name != w {
			t.Errorf("schema %d name = %q, want %q", i, got[i].Name, w)
		}
		if !strings.Contains(string(got[i].JSON), "type: object") && !strings.Contains(string(got[i].JSON), `"type":"object"`) {
			t.Errorf("schema %d missing object type: %s", i, got[i].JSON)
		}
	}
}

func TestCRDConvertErrors(t *testing.T) {
	cases := []string{
		"apiVersion: v1\nkind: ConfigMap\n",                                          // not a CRD (no spec.group)
		"spec:\n  group: example.com\n  names:\n    kind: X\n",                       // no versions
		"spec:\n  group: g.io\n  names:\n    kind: X\n  versions:\n    - name: v1\n", // no openAPIV3Schema
	}
	for i, src := range cases {
		if _, err := Convert([]byte(src)); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestCRDConvertRepoCRDs(t *testing.T) {
	// Locate the repo's config/crd directory relative to this test file so
	// the converter is exercised against real CRDs.
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("cannot locate test file")
	}
	crdDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "..", "config", "crd")
	if _, err := os.Stat(crdDir); err != nil {
		t.Skipf("repo config/crd not available: %v", err)
	}
	entries, err := os.ReadDir(crdDir)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(crdDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		schemas, err := Convert(data)
		if err != nil {
			t.Errorf("%s: convert: %v", e.Name(), err)
			continue
		}
		if len(schemas) == 0 {
			t.Errorf("%s: no schemas extracted", e.Name())
		}
		for _, s := range schemas {
			if !strings.HasPrefix(s.Name, "AgenticRunner") {
				t.Errorf("%s: unexpected schema name %q", e.Name(), s.Name)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Skip("no CRD yaml files found")
	}
}

func TestFileName(t *testing.T) {
	if got := FileName("Widget", "example.com", "example.com/v1"); got != "Widget_example.com_example.com/v1.json" {
		t.Errorf("FileName = %q", got)
	}
}
