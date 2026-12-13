package render

import (
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

func TestRenderBuildCacheRemoteHTTP(t *testing.T) {
	t.Run("pure remote with basic authSecretRef (read-write)", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{
			Name:    "bazel-remote",
			SubPath: "repo-a",
		}
		cache := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "bazel-remote", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				Remote: &v1alpha1.RemoteBuildCacheSpec{
					HTTP: &v1alpha1.RemoteHTTPBuildCacheSpec{
						Endpoint:      "http://bazel-remote.cache-ns.svc:8080",
						Prefix:        "go",
						AuthSecretRef: &v1alpha1.SecretRef{Name: "bazel-remote-rw", Key: "basic"},
						AuthScheme:    "basic",
					},
				},
			},
		}

		bundle, err := Render(dep, tc, Options{BuildCache: cache})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}

		// Pure remote -> no build-cache volume mounted on agent.
		agent, ok := findContainer(t, bundle.AutoscalingRunnerSet, "agent")
		if !ok {
			t.Fatal("agent container not found")
		}
		for _, m := range agent["volumeMounts"].([]K8sObject) {
			if m["name"] == "build-cache" {
				t.Fatal("pure remote build cache should not mount a build-cache volume")
			}
		}

		// GOCACHEPROG points at Envoy :10001/build-cache with deployment-derived prefix and no --read-only.
		env := containerEnvByName(agent)
		gotProg := env["GOCACHEPROG"]
		wantProg := "/usr/local/bin/gocacheprog --endpoint http://127.0.0.1:10001/build-cache --prefix go/repo-a"
		if gotProg != wantProg {
			t.Fatalf("GOCACHEPROG = %q, want %q", gotProg, wantProg)
		}

		// Envoy bootstrap carries Basic header_value_prefix for build-cache hop.
		envoyYAML := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["envoy.yaml"]
		if !strings.Contains(envoyYAML, "cred_hop_build-cache") {
			t.Fatal("expected cred_hop_build-cache listener in envoy bootstrap")
		}
		if !strings.Contains(envoyYAML, "Basic ") {
			t.Fatal("expected Basic header_value_prefix in envoy bootstrap")
		}

		// NetworkPolicy includes an EGR-06 namespaceSelector rule for cache-ns:8080.
		egress := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
		foundNetpol := false
		for _, rule := range egress {
			toList, _ := rule["to"].([]K8sObject)
			portsList, _ := rule["ports"].([]K8sObject)
			for _, to := range toList {
				nsSel, _ := to["namespaceSelector"].(K8sObject)
				ml, _ := nsSel["matchLabels"].(map[string]string)
				if ml["kubernetes.io/metadata.name"] == "cache-ns" {
					for _, p := range portsList {
						if p["port"] == 8080 {
							foundNetpol = true
						}
					}
				}
			}
		}
		if !foundNetpol {
			t.Fatal("expected NetworkPolicy egress rule to cache-ns TCP 8080")
		}
	})

	t.Run("readOnly deployment omits write authSecretRef and passes --read-only", func(t *testing.T) {
		dep, tc := sampleInputs()
		ro := true
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{
			Name:     "bazel-remote",
			ReadOnly: &ro,
		}
		cache := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "bazel-remote", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				PersistentVolumeClaim: &v1alpha1.PVCBuildCacheSpec{ClaimName: "deps-pvc"},
				Remote: &v1alpha1.RemoteBuildCacheSpec{
					HTTP: &v1alpha1.RemoteHTTPBuildCacheSpec{
						Endpoint:      "http://bazel-remote.cache-ns.svc:8080",
						AuthSecretRef: &v1alpha1.SecretRef{Name: "bazel-remote-rw", Key: "basic"},
						AuthScheme:    "basic",
					},
				},
			},
		}

		bundle, err := Render(dep, tc, Options{BuildCache: cache})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}

		// Hybrid: PVC volume IS mounted readOnly, AND GOCACHEPROG points directly at
		// bazel-remote (no :10001 hop) with --read-only and deployment repo prefix.
		agent, ok := findContainer(t, bundle.AutoscalingRunnerSet, "agent")
		if !ok {
			t.Fatal("agent container not found")
		}
		foundPVC := false
		for _, m := range agent["volumeMounts"].([]K8sObject) {
			if m["name"] == "build-cache" && m["readOnly"] == true {
				foundPVC = true
			}
		}
		if !foundPVC {
			t.Fatal("hybrid build cache should mount build-cache volume readOnly")
		}

		env := containerEnvByName(agent)
		gotProg := env["GOCACHEPROG"]
		if !strings.Contains(gotProg, "--endpoint http://bazel-remote.cache-ns.svc:8080") || !strings.Contains(gotProg, "--read-only") {
			t.Fatalf("expected direct endpoint + --read-only in GOCACHEPROG, got %q", gotProg)
		}

		// Write Secret must NOT appear in Envoy bootstrap or pod volumes.
		envoyYAML := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["envoy.yaml"]
		if strings.Contains(envoyYAML, "cred_hop_build-cache") {
			t.Fatal("readOnly deployment must not wire build-cache write credential into Envoy")
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		for _, vol := range podSpec["volumes"].([]K8sObject) {
			if vol["name"] == credentialVolumeName {
				proj := vol["projected"].(K8sObject)["sources"].([]K8sObject)
				for _, src := range proj {
					if sec, ok := src["secret"].(K8sObject); ok && sec["name"] == "bazel-remote-rw" {
						t.Fatal("readOnly deployment must never mount bazel-remote-rw Secret")
					}
				}
			}
		}
	})

	t.Run("external remote cache endpoint gets static port pin and dynamic allowlist", func(t *testing.T) {
		dep, tc := sampleInputs()
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{Name: "ext-cache"}
		cache := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "ext-cache", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				Remote: &v1alpha1.RemoteBuildCacheSpec{
					HTTP: &v1alpha1.RemoteHTTPBuildCacheSpec{
						Endpoint: "https://cache.example.com:8443",
					},
				},
			},
		}

		staticBundle, err := Render(dep, tc, Options{BuildCache: cache})
		if err != nil {
			t.Fatalf("static Render failed: %v", err)
		}
		envoyYAML := staticBundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["envoy.yaml"]
		if !strings.Contains(envoyYAML, "cache.example.com:8443") {
			t.Fatal("expected static Envoy bootstrap to pin cache.example.com:8443")
		}

		// Dynamic mode: mergedEgressAllowlist feeds decision-point --allow.
		allow := mergedEgressAllowlist(dep, tc, nil, Options{BuildCache: cache})
		found := false
		for _, h := range allow {
			if h == "cache.example.com" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected cache.example.com in mergedEgressAllowlist, got %v", allow)
		}
	})
}
