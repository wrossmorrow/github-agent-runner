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
	"os"
	"reflect"
	"testing"

	"sigs.k8s.io/yaml"
)

// TestGHBrokerModeCRDSchema guards the spec.agent.githubBrokerMode schema in
// both CRD copies: the enum must carry exactly the GH_BROKER_MODE vocabulary
// (cmd/gh-broker's ParseMode: read-only, write, release, release-draft) and
// must not carry
// an API-server default — unset means "derive from the agent mode" in
// pkg/render, which a persisted default would defeat.
func TestGHBrokerModeCRDSchema(t *testing.T) {
	paths := []string{
		"../../config/crd/agenticrunnerdeployments.yaml",
		"../../charts/agentrunner-controller/crds/agenticrunnerdeployments.yaml",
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
			versions, ok := dig(crd, "spec", "versions").([]any)
			if !ok || len(versions) == 0 {
				t.Fatalf("%s: no spec.versions in CRD", path)
			}
			field := dig(versions[0], "schema", "openAPIV3Schema",
				"properties", "spec", "properties", "agent", "properties", "githubBrokerMode")
			if field == nil {
				t.Fatalf("%s: no spec.agent.githubBrokerMode schema found", path)
			}
			schema, ok := field.(map[string]any)
			if !ok {
				t.Fatalf("%s: githubBrokerMode schema is not an object", path)
			}
			if typ, _ := schema["type"].(string); typ != "string" {
				t.Errorf("%s: expected githubBrokerMode type string, got %v", path, schema["type"])
			}
			want := []any{GHBrokerModeReadOnly, GHBrokerModeWrite, GHBrokerModeRelease, GHBrokerModeReleaseDraft}
			got, _ := schema["enum"].([]any)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s: expected githubBrokerMode enum %v, got %v", path, want, schema["enum"])
			}
			if def, exists := schema["default"]; exists {
				t.Errorf("%s: githubBrokerMode must not carry an API-server default (got %v); "+
					"unset means the mode is derived from the agent mode in pkg/render", path, def)
			}
		})
	}
}
