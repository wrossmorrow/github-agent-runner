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

// TestEgressModeCRDHasNoDefault guards the deprecated backend: envoy alias
// against a CRD-level default on egress.mode. The API server applies
// structural-schema defaults on every write, so `default: static` would
// persist `{mode: static, backend: envoy}` for a manifest carrying only the
// alias, which Validate() then rejects as a conflict. The default is applied
// in code via AgentSpec.EgressMode() instead.
func TestEgressModeCRDHasNoDefault(t *testing.T) {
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
			mode, ok := findEgressModeSchema(crd)
			if !ok {
				t.Fatalf("%s: no spec.agent.egress.mode schema found", path)
			}
			if def, exists := mode["default"]; exists {
				t.Errorf("%s: egress.mode must not carry an API-server default (got %v); "+
					"it would break the deprecated backend: envoy alias (mode: dynamic) "+
					"on every write that omits mode", path, def)
			}
			// The mode enum must still be present and default to static in code.
			if enum, _ := mode["enum"].([]any); len(enum) != 2 {
				t.Errorf("%s: expected enum [static dynamic], got %v", path, mode["enum"])
			}
		})
	}
}

// TestEgressExtProcUnixSocketCRDHasNoDefault guards the nil-is-UDS semantics
// of egress.extProcUnixSocket against a CRD-level default. The API server
// applies structural-schema defaults on every write, so `default: true`
// would persist extProcUnixSocket: true for any manifest that sets an egress:
// block but omits the field; in the default static mode Validate() then
// rejects the object (the field is only valid with mode: dynamic), flipping
// the deployment to InvalidSpec. The UDS default is applied in code instead.
func TestEgressExtProcUnixSocketCRDHasNoDefault(t *testing.T) {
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
			egress, ok := findEgressSchema(crd)
			if !ok {
				t.Fatalf("%s: no spec.agent.egress schema found", path)
			}
			spec, ok := egress.(map[string]any)
			if !ok {
				t.Fatalf("%s: egress schema is not an object", path)
			}
			props, ok := spec["properties"].(map[string]any)
			if !ok {
				t.Fatalf("%s: egress schema has no properties", path)
			}
			field, ok := props["extProcUnixSocket"]
			if !ok {
				t.Fatalf("%s: no spec.agent.egress.extProcUnixSocket schema found", path)
			}
			fieldSchema, ok := field.(map[string]any)
			if !ok {
				t.Fatalf("%s: extProcUnixSocket schema is not an object", path)
			}
			if def, exists := fieldSchema["default"]; exists {
				t.Errorf("%s: egress.extProcUnixSocket must not carry an API-server default (got %v); "+
					"the API server persists defaults on write, so a static-mode manifest that omits the "+
					"field would be rejected by Validate() (InvalidSpec) even though unset means UDS",
					path, def)
			}
			if typ, _ := fieldSchema["type"].(string); typ != "boolean" {
				t.Errorf("%s: expected extProcUnixSocket type boolean, got %v", path, fieldSchema["type"])
			}
		})
	}
}

// TestEgressCRDCopiesInSync verifies the config/ and charts/ CRD copies of
// the egress block are identical.
func TestEgressCRDCopiesInSync(t *testing.T) {
	configPath := "../../config/crd/agenticrunnerdeployments.yaml"
	chartPath := "../../charts/agentrunner-controller/crds/agenticrunnerdeployments.yaml"
	configBlock, err := egressSpecBlock(configPath)
	if err != nil {
		t.Fatal(err)
	}
	chartBlock, err := egressSpecBlock(chartPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(configBlock, chartBlock) {
		t.Errorf("egress block differs between %s and %s", configPath, chartPath)
	}
}

func egressSpecBlock(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var crd map[string]any
	if err := yaml.Unmarshal(data, &crd); err != nil {
		return nil, err
	}
	egress, ok := findEgressSchema(crd)
	if !ok {
		return nil, nil
	}
	block, ok := egress.(map[string]any)
	if !ok {
		return nil, nil
	}
	return block, nil
}

func findEgressModeSchema(crd map[string]any) (map[string]any, bool) {
	egress, ok := findEgressSchema(crd)
	if !ok {
		return nil, false
	}
	spec, ok := egress.(map[string]any)
	if !ok {
		return nil, false
	}
	props, ok := spec["properties"].(map[string]any)
	if !ok {
		return nil, false
	}
	mode, ok := props["mode"]
	if !ok {
		return nil, false
	}
	modeSchema, ok := mode.(map[string]any)
	return modeSchema, ok
}

func findEgressSchema(crd map[string]any) (any, bool) {
	versions, ok := crd["spec"].(map[string]any)["versions"].([]any)
	if !ok || len(versions) == 0 {
		return nil, false
	}
	v, ok := versions[0].(map[string]any)
	if !ok {
		return nil, false
	}
	schema, ok := v["schema"]
	if !ok {
		return nil, false
	}
	egress := dig(schema, "openAPIV3Schema", "properties", "spec", "properties",
		"agent", "properties", "egress")
	if egress == nil {
		return nil, false
	}
	return egress, true
}

func dig(node any, keys ...string) any {
	cur := node
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[k]
		if !ok {
			return nil
		}
	}
	return cur
}
