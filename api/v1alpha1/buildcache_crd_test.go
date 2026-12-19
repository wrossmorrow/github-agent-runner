/*
Copyright 2025

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"bytes"
	"os"
	"testing"

	"sigs.k8s.io/yaml"
)

// TestRemoteHTTPProtocolCRDHasNoDefault guards spec.remote.http.protocol
// against a CRD-level default. The API server applies structural-schema
// defaults on every write, so `default: bazel-remote` would persist
// protocol: bazel-remote for manifests that omit the field; the ""-means-
// bazel-remote default is applied in code via Validate()/pkg/render
// instead, and an API-server default would break round-tripping (same
// rationale as TestEgressModeCRDHasNoDefault). The enum must still carry
// exactly [bazel-remote webdav http].
func TestRemoteHTTPProtocolCRDHasNoDefault(t *testing.T) {
	paths := []string{
		"../../config/crd/agenticrunnerbuildcaches.yaml",
		"../../charts/agentrunner-controller/crds/agenticrunnerbuildcaches.yaml",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			var crd map[string]any
			if err := yaml.Unmarshal(data, &crd); err != nil {
				t.Fatalf("unmarshal %s: %v", path, err)
			}
			// Locate spec.versions[0].schema...properties.spec.properties.
			// remote.properties.http.properties.protocol by walking manually
			// (dig does not support array indexing).
			versions, _ := dig(crd, "spec", "versions").([]any)
			if len(versions) == 0 {
				t.Fatalf("%s: no CRD versions found", path)
			}
			v, _ := versions[0].(map[string]any)
			props := dig(v, "schema", "openAPIV3Schema", "properties", "spec", "properties",
				"remote", "properties", "http", "properties")
			protocolSchema, ok := props.(map[string]any)["protocol"]
			if !ok {
				t.Fatalf("%s: no spec.remote.http.properties.protocol schema found", path)
			}
			fieldSchema, ok := protocolSchema.(map[string]any)
			if !ok {
				t.Fatalf("%s: protocol schema is not an object", path)
			}
			if def, exists := fieldSchema["default"]; exists {
				t.Errorf("%s: spec.remote.http.protocol must not carry an API-server default (got %v); "+
					"an API-server-applied default would persist protocol: bazel-remote for manifests that "+
					"omit the field and fight the \"\"-means-bazel-remote code default, breaking round-tripping",
					path, def)
			}
			if typ, _ := fieldSchema["type"].(string); typ != "string" {
				t.Errorf("%s: expected protocol type string, got %v", path, fieldSchema["type"])
			}
			enum, _ := fieldSchema["enum"].([]any)
			if len(enum) != 3 || enum[0] != "bazel-remote" || enum[1] != "webdav" || enum[2] != "http" {
				t.Errorf("%s: expected enum [bazel-remote webdav http], got %v", path, fieldSchema["enum"])
			}
		})
	}
}

// TestRemoteHTTPCRDCopiesByteIdentical verifies the config/ and charts/ CRD
// copies of the AgenticRunnerBuildCache schema are byte-identical.
func TestRemoteHTTPCRDCopiesByteIdentical(t *testing.T) {
	configPath := "../../config/crd/agenticrunnerbuildcaches.yaml"
	chartPath := "../../charts/agentrunner-controller/crds/agenticrunnerbuildcaches.yaml"
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	chartData, err := os.ReadFile(chartPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(configData, chartData) {
		t.Errorf("CRD copies differ: %s and %s are not byte-identical", configPath, chartPath)
	}
}
