package schema

import (
	"encoding/json"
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
	want := []string{"widget_example.com_v1alpha1.json", "widget_example.com_v1beta1.json"}
	for i, w := range want {
		if got[i].Name != w {
			t.Errorf("schema %d name = %q, want %q", i, got[i].Name, w)
		}
		// kubeconform compiles schemas with encoding/json: output must be
		// valid JSON, not YAML.
		var doc map[string]any
		if err := json.Unmarshal(got[i].JSON, &doc); err != nil {
			t.Errorf("schema %d is not valid JSON: %v (%s)", i, err, got[i].JSON)
			continue
		}
		if doc["type"] != "object" {
			t.Errorf("schema %d missing object type: %s", i, got[i].JSON)
		}
	}
}

func TestCRDConvertSeparatorInsideBlockScalar(t *testing.T) {
	// A `---` line inside a block scalar must not split the document.
	src := `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  names:
    kind: Widget
  versions:
    - name: v1
      schema:
        openAPIV3Schema:
          type: object
          description: |
            embedded docs:
            ---
            more content
            -----
`
	got, err := Convert([]byte(src))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].Name != "widget_example.com_v1.json" {
		t.Fatalf("expected single intact schema, got %+v", got)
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
			if !strings.HasPrefix(s.Name, "agenticrunner") && !strings.HasPrefix(s.Name, "egressgrant") && !strings.HasPrefix(s.Name, "toolgrant") {
				t.Errorf("%s: unexpected schema name %q", e.Name(), s.Name)
			}
		}
		// toolgrants.yaml specifically: assert it registers the expected
		// ToolGrant schema (issue #385).
		if e.Name() == "toolgrants.yaml" && len(schemas) == 1 && schemas[0].Name != "toolgrant_agentrunner.wrossmorrow.org_v1alpha1.json" {
			t.Errorf("toolgrants.yaml: schema name = %q", schemas[0].Name)
		}
		// agenticrunnergithubapps.yaml specifically: assert it registers the
		// expected AgenticRunnerGitHubApp schema (issue #416).
		if e.Name() == "agenticrunnergithubapps.yaml" && len(schemas) == 1 && schemas[0].Name != "agenticrunnergithubapp_agentrunner.wrossmorrow.org_v1alpha1.json" {
			t.Errorf("agenticrunnergithubapps.yaml: schema name = %q", schemas[0].Name)
		}
		checked++
	}
	if checked == 0 {
		t.Skip("no CRD yaml files found")
	}
}

func TestFileName(t *testing.T) {
	// FileName takes (kind, group, version): kind is lowercased and the
	// result is a flat file matching kubeconform's template data.
	if got := FileName("Widget", "example.com", "v1"); got != "widget_example.com_v1.json" {
		t.Errorf("FileName = %q", got)
	}
	if got := FileName("AgenticRunnerDeployment", "agentrunner.wrossmorrow.org", "v1alpha1"); got != "agenticrunnerdeployment_agentrunner.wrossmorrow.org_v1alpha1.json" {
		t.Errorf("FileName = %q", got)
	}
}
