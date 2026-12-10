// Package schema extracts per-version openAPIV3Schema documents from
// Kubernetes CRD YAML files and writes them as kubeconform-compatible
// JSONSchema files named {{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json
// (kubeconform's template data uses the lowercased kind and the version
// alone, e.g. agenticrunnerdeployment_agentrunner.wrossmorrow.org_v1alpha1.json).
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	yamlv3 "gopkg.in/yaml.v3"
	"sigs.k8s.io/yaml"
)

// ExtractedSchema is one JSONSchema document derived from a CRD version.
type ExtractedSchema struct {
	// Name is the output file name (without directory).
	Name string
	// JSON is the marshaled openAPIV3Schema document. kubeconform compiles
	// schema files with encoding/json, so this must be JSON, never YAML.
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
// of CustomResourceDefinition(s). Documents are split with a real YAML
// decoder, so `---`-looking lines inside block scalars or quoted strings
// are not treated as document separators.
func Convert(src []byte) ([]ExtractedSchema, error) {
	docs, err := decodeDocs(src)
	if err != nil {
		return nil, err
	}
	var out []ExtractedSchema
	for i, doc := range docs {
		var crd crdDocument
		if err := yaml.Unmarshal(doc, &crd); err != nil {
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
			jsonBytes, err := json.MarshalIndent(ver.Schema.OpenAPIV3Schema, "", "  ")
			if err != nil {
				return nil, fmt.Errorf("document %d (%s): marshal schema: %w", i+1, kind, err)
			}
			out = append(out, ExtractedSchema{
				Name: FileName(kind, group, ver.Name),
				JSON: jsonBytes,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no schemas extracted")
	}
	return out, nil
}

// FileName builds the kubeconform schema file name for a resource kind:
// a flat file named {{ lowercased kind }}_{{ group }}_{{ version }}.json,
// matching kubeconform's template data (`.ResourceKind` is lowercased and
// `.ResourceAPIVersion` is the version alone, e.g. v1alpha1).
func FileName(kind, group, version string) string {
	return fmt.Sprintf("%s_%s_%s.json", strings.ToLower(kind), group, version)
}

// decodeDocs splits a YAML stream into individual documents using a proper
// YAML decoder (so separators inside scalars are handled correctly) and
// returns the raw bytes of each non-empty document.
func decodeDocs(src []byte) ([][]byte, error) {
	dec := yamlv3.NewDecoder(bytes.NewReader(src))
	var docs [][]byte
	for {
		var node yamlv3.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("yaml syntax error: %w", err)
		}
		if len(node.Content) == 0 {
			continue // empty document
		}
		doc, err := yamlv3.Marshal(&node)
		if err != nil {
			return nil, err
		}
		docs = append(docs, doc)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("no YAML documents found")
	}
	return docs, nil
}
