// Package schema extracts per-version openAPIV3Schema documents from
// Kubernetes CRD YAML files and writes them as kubeconform-compatible
// JSONSchema files named {{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json.
package schema

import (
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

// ExtractedSchema is one JSONSchema document derived from a CRD version.
type ExtractedSchema struct {
	// Name is the output file name (without directory).
	Name string
	// JSON is the marshaled openAPIV3Schema document.
	JSON []byte
}

// crdDocument is the subset of a CustomResourceDefinition we consume.
type crdDocument struct {
	Spec struct {
		Group string `json:"group"`
		Names struct {
			Kind string `json:"kind"`
		} `json:"names"`
		Versions []struct {
			Name   string `json:"name"`
			Schema struct {
				OpenAPIV3Schema map[string]any `json:"openAPIV3Schema"`
			} `json:"schema"`
		} `json:"versions"`
	} `json:"spec"`
}

// Convert extracts every version schema from a multi-document YAML stream
// of CustomResourceDefinition(s).
func Convert(src []byte) ([]ExtractedSchema, error) {
	docs := splitDocs(src)
	if len(docs) == 0 {
		return nil, fmt.Errorf("no YAML documents found")
	}
	var out []ExtractedSchema
	for i, doc := range docs {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var crd crdDocument
		if err := yaml.Unmarshal([]byte(doc), &crd); err != nil {
			return nil, fmt.Errorf("document %d: %w", i+1, err)
		}
		kind := crd.Spec.Names.Kind
		group := crd.Spec.Group
		if kind == "" || group == "" {
			return nil, fmt.Errorf("document %d: missing spec.names.kind or spec.group", i+1)
		}
		if len(crd.Spec.Versions) == 0 {
			return nil, fmt.Errorf("document %d (%s): no spec.versions", i+1, kind)
		}
		for _, ver := range crd.Spec.Versions {
			if len(ver.Schema.OpenAPIV3Schema) == 0 {
				return nil, fmt.Errorf("document %d (%s): version %q has no spec.versions[].schema.openAPIV3Schema", i+1, kind, ver.Name)
			}
			apiVersion := group + "/" + ver.Name
			jsonBytes, err := yaml.Marshal(ver.Schema.OpenAPIV3Schema)
			if err != nil {
				return nil, fmt.Errorf("document %d (%s): marshal schema: %w", i+1, kind, err)
			}
			out = append(out, ExtractedSchema{
				Name: FileName(kind, group, apiVersion),
				JSON: jsonBytes,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no schemas extracted")
	}
	return out, nil
}

// FileName builds the kubeconform schema file name for a resource kind.
func FileName(kind, group, apiVersion string) string {
	return fmt.Sprintf("%s_%s_%s.json", kind, group, apiVersion)
}

// splitDocs splits a YAML stream on document separators.
func splitDocs(src []byte) []string {
	return strings.Split(string(src), "\n---")
}
