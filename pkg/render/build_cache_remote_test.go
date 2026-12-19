package render

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// TestRenderBuildCacheRemoteProtocolMatrix pins the per-protocol env
// injection selected by spec.remote.http.protocol (issue #443): "" and
// "bazel-remote" keep the byte-identical GOCACHEPROG shape, "webdav"
// injects the sccache WebDAV env, and "http" injects the Gradle
// HttpBuildCache env. All protocols reuse the same security boundary:
// the Envoy 127.0.0.1:10001 credential proxy (auth Secret mounted into
// envoy only) on read-write pods, and the Secret-omitted direct endpoint
// with read-only env flags on readOnly pods.
func TestRenderBuildCacheRemoteProtocolMatrix(t *testing.T) {
	const (
		cacheEndpoint   = "http://bazel-remote.cache-ns.svc:8080"
		cachePrefix     = "go"
		subPath         = "repo-a"
		proxyEndpoint   = "http://127.0.0.1:10001/build-cache"
		fullPrefix      = "go/repo-a"
		gradleCacheURL  = proxyEndpoint + "/" + fullPrefix + "/"
		directCacheURL  = cacheEndpoint + "/" + fullPrefix + "/"
		gradleCacheProg = "GOCACHEPROG"
	)

	renderMatrix := func(t *testing.T, protocol string, readOnly bool) *Bundle {
		t.Helper()
		dep, tc := sampleInputs()
		ro := readOnly
		dep.Spec.BuildCacheRef = &v1alpha1.BuildCacheRef{
			Name:     "bazel-remote",
			SubPath:  subPath,
			ReadOnly: &ro,
		}
		cache := &v1alpha1.AgenticRunnerBuildCache{
			Metadata: v1alpha1.ObjectMeta{Name: "bazel-remote", Namespace: "actions-runners"},
			Spec: v1alpha1.AgenticRunnerBuildCacheSpec{
				Remote: &v1alpha1.RemoteBuildCacheSpec{
					HTTP: &v1alpha1.RemoteHTTPBuildCacheSpec{
						Endpoint:      cacheEndpoint,
						Prefix:        cachePrefix,
						Protocol:      protocol,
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
		return bundle
	}

	// assertCredentialMountsOnlyInEnvoy verifies the build-cache auth Secret
	// rides the projected egress-creds volume, which mounts into envoy only.
	assertCredentialMountsOnlyInEnvoy := func(t *testing.T, bundle *Bundle, wantSecret bool) {
		t.Helper()
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		for _, name := range []string{"agent", "runner", "github-auth"} {
			container, ok := findContainer(t, bundle.AutoscalingRunnerSet, name)
			if !ok {
				continue
			}
			for _, m := range container["volumeMounts"].([]K8sObject) {
				if m["name"] == credentialVolumeName {
					t.Fatalf("%s container must not mount the credential volume (Secret in %s container)", name, name)
				}
			}
		}
		envoy, ok := findContainer(t, bundle.AutoscalingRunnerSet, "envoy")
		if !ok {
			t.Fatal("envoy container not found")
		}
		envoyMountsCreds := false
		for _, m := range envoy["volumeMounts"].([]K8sObject) {
			if m["name"] == credentialVolumeName {
				envoyMountsCreds = true
			}
		}
		secretSeen := false
		for _, vol := range podSpec["volumes"].([]K8sObject) {
			if vol["name"] != credentialVolumeName {
				continue
			}
			proj := vol["projected"].(K8sObject)["sources"].([]K8sObject)
			for _, src := range proj {
				if sec, ok := src["secret"].(K8sObject); ok && sec["name"] == "bazel-remote-rw" {
					secretSeen = true
				}
			}
		}
		if wantSecret {
			if !envoyMountsCreds || !secretSeen {
				t.Fatalf("read-write pod must project bazel-remote-rw into the envoy-only credential volume (envoyMounts=%v secretSeen=%v)", envoyMountsCreds, secretSeen)
			}
		} else if envoyMountsCreds || secretSeen {
			t.Fatal("readOnly pod must not wire the build-cache credential anywhere")
		}
	}

	// assertEGR06CacheRule verifies the endpoint-based EGR-06 NetworkPolicy
	// rule for the cache namespace exists — protocol-independent.
	assertEGR06CacheRule := func(t *testing.T, bundle *Bundle) {
		t.Helper()
		egress := bundle.NetworkPolicy["spec"].(K8sObject)["egress"].([]K8sObject)
		for _, rule := range egress {
			toList, _ := rule["to"].([]K8sObject)
			portsList, _ := rule["ports"].([]K8sObject)
			for _, to := range toList {
				nsSel, _ := to["namespaceSelector"].(K8sObject)
				ml, _ := nsSel["matchLabels"].(map[string]string)
				if ml["kubernetes.io/metadata.name"] == "cache-ns" {
					for _, p := range portsList {
						if p["port"] == 8080 {
							return
						}
					}
				}
			}
		}
		t.Fatal("expected NetworkPolicy egress rule to cache-ns TCP 8080 for every protocol")
	}

	for _, protocol := range []string{"", "bazel-remote", "webdav", "http"} {
		t.Run("read-write protocol "+protocol, func(t *testing.T) {
			bundle := renderMatrix(t, protocol, false)
			agent, ok := findContainer(t, bundle.AutoscalingRunnerSet, "agent")
			if !ok {
				t.Fatal("agent container not found")
			}
			env := containerEnvByName(agent)

			switch protocol {
			case "", "bazel-remote":
				wantProg := "/usr/local/bin/gocacheprog --endpoint " + proxyEndpoint + " --prefix " + fullPrefix
				if got := env[gradleCacheProg]; got != wantProg {
					t.Fatalf("GOCACHEPROG = %q, want %q", got, wantProg)
				}
				for _, forbidden := range []string{"RUSTC_WRAPPER", "SCCACHE_WEBDAV_ENDPOINT", "SCCACHE_WEBDAV_KEY_PREFIX", "SCCACHE_WEBDAV_RW_MODE", "AGENTRUNNER_GRADLE_CACHE_URL", "GRADLE_OPTS"} {
					if _, ok := env[forbidden]; ok {
						t.Fatalf("bazel-remote protocol must not inject %s", forbidden)
					}
				}
			case "webdav":
				if _, ok := env[gradleCacheProg]; ok {
					t.Fatal("webdav protocol must not inject GOCACHEPROG")
				}
				if got := env["RUSTC_WRAPPER"]; got != "/usr/local/bin/sccache" {
					t.Fatalf("RUSTC_WRAPPER = %q, want /usr/local/bin/sccache", got)
				}
				if got := env["SCCACHE_WEBDAV_ENDPOINT"]; got != proxyEndpoint {
					t.Fatalf("SCCACHE_WEBDAV_ENDPOINT = %q, want %q (Envoy :10001 rewrite)", got, proxyEndpoint)
				}
				if got := env["SCCACHE_WEBDAV_KEY_PREFIX"]; got != fullPrefix {
					t.Fatalf("SCCACHE_WEBDAV_KEY_PREFIX = %q, want %q", got, fullPrefix)
				}
				if _, ok := env["SCCACHE_WEBDAV_RW_MODE"]; ok {
					t.Fatal("read-write webdav cache must not set SCCACHE_WEBDAV_RW_MODE")
				}
			case "http":
				if _, ok := env[gradleCacheProg]; ok {
					t.Fatal("http protocol must not inject GOCACHEPROG")
				}
				if got := env["AGENTRUNNER_GRADLE_CACHE_URL"]; got != gradleCacheURL {
					t.Fatalf("AGENTRUNNER_GRADLE_CACHE_URL = %q, want %q (trailing slash required by HttpBuildCache)", got, gradleCacheURL)
				}
				if got := env["AGENTRUNNER_GRADLE_CACHE_READONLY"]; got != "false" {
					t.Fatalf("AGENTRUNNER_GRADLE_CACHE_READONLY = %q, want false", got)
				}
				// The init script is auto-discovered from the Gradle
				// distribution's init.d/; GRADLE_OPTS goes to the JVM verbatim,
				// so it must never carry an "-I" flag.
				if _, ok := env["GRADLE_OPTS"]; ok {
					t.Fatal("http protocol must not set GRADLE_OPTS (gradlew passes it to the JVM, where -I is fatal)")
				}
			}

			// Read-write + authSecretRef: Envoy carries the build-cache cred hop.
			envoyYAML := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["envoy.yaml"]
			if !strings.Contains(envoyYAML, "cred_hop_build-cache") {
				t.Fatal("expected cred_hop_build-cache listener in envoy bootstrap")
			}
			assertCredentialMountsOnlyInEnvoy(t, bundle, true)
			assertEGR06CacheRule(t, bundle)
		})

		t.Run("read-only protocol "+protocol, func(t *testing.T) {
			bundle := renderMatrix(t, protocol, true)
			agent, ok := findContainer(t, bundle.AutoscalingRunnerSet, "agent")
			if !ok {
				t.Fatal("agent container not found")
			}
			env := containerEnvByName(agent)

			switch protocol {
			case "", "bazel-remote":
				wantProg := "/usr/local/bin/gocacheprog --endpoint " + cacheEndpoint + " --prefix " + fullPrefix + " --read-only"
				if got := env[gradleCacheProg]; got != wantProg {
					t.Fatalf("GOCACHEPROG = %q, want %q", got, wantProg)
				}
			case "webdav":
				if _, ok := env[gradleCacheProg]; ok {
					t.Fatal("webdav protocol must not inject GOCACHEPROG")
				}
				if got := env["SCCACHE_WEBDAV_ENDPOINT"]; got != cacheEndpoint {
					t.Fatalf("SCCACHE_WEBDAV_ENDPOINT = %q, want the direct endpoint (no :10001 hop)", got)
				}
				if got := env["SCCACHE_WEBDAV_KEY_PREFIX"]; got != fullPrefix {
					t.Fatalf("SCCACHE_WEBDAV_KEY_PREFIX = %q, want %q", got, fullPrefix)
				}
				if got := env["SCCACHE_WEBDAV_RW_MODE"]; got != "READ_ONLY" {
					t.Fatalf("SCCACHE_WEBDAV_RW_MODE = %q, want READ_ONLY", got)
				}
			case "http":
				if _, ok := env[gradleCacheProg]; ok {
					t.Fatal("http protocol must not inject GOCACHEPROG")
				}
				if got := env["AGENTRUNNER_GRADLE_CACHE_URL"]; got != directCacheURL {
					t.Fatalf("AGENTRUNNER_GRADLE_CACHE_URL = %q, want %q", got, directCacheURL)
				}
				if got := env["AGENTRUNNER_GRADLE_CACHE_READONLY"]; got != "true" {
					t.Fatalf("AGENTRUNNER_GRADLE_CACHE_READONLY = %q, want true", got)
				}
				if _, ok := env["GRADLE_OPTS"]; ok {
					t.Fatal("http protocol must not set GRADLE_OPTS (gradlew passes it to the JVM, where -I is fatal)")
				}
			}

			// Zero :10001 references for the cache on read-only pods.
			for name, value := range env {
				if strings.Contains(value, ":10001") {
					t.Fatalf("readOnly pod env %s must not reference the :10001 credential proxy, got %q", name, value)
				}
			}
			envoyYAML := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["envoy.yaml"]
			if strings.Contains(envoyYAML, "cred_hop_build-cache") {
				t.Fatal("readOnly deployment must not wire build-cache write credential into Envoy")
			}
			assertCredentialMountsOnlyInEnvoy(t, bundle, false)
			assertEGR06CacheRule(t, bundle)
		})
	}

	// protocol: "" golden output must be byte-identical to explicit
	// "bazel-remote" (and to the pre-protocol renderer, whose output this
	// shape pins) in both read-write and read-only modes.
	for _, readOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("protocol empty is byte-identical to bazel-remote (readOnly=%v)", readOnly), func(t *testing.T) {
			emptyJSON, err := json.Marshal(renderMatrix(t, "", readOnly))
			if err != nil {
				t.Fatalf("marshal empty-protocol bundle: %v", err)
			}
			namedJSON, err := json.Marshal(renderMatrix(t, "bazel-remote", readOnly))
			if err != nil {
				t.Fatalf("marshal bazel-remote bundle: %v", err)
			}
			if !bytes.Equal(emptyJSON, namedJSON) {
				t.Fatal("protocol: \"\" render differs from protocol: bazel-remote; the default must stay byte-identical")
			}
		})
	}
}

// TestRenderBuildCacheRemoteHTTPTrailingSlashBase pins that neither the http
// protocol's AGENTRUNNER_GRADLE_CACHE_URL nor the webdav protocol's
// SCCACHE_WEBDAV_ENDPOINT ever contains a doubled slash, even when the cache
// endpoint carries a trailing-slash base path and rides the credentialed Envoy
// proxy: credentialProxyRewriteURL preserves the base path verbatim
// (including a trailing '/'), so the renderer must trim it before joining the
// prefix. HttpBuildCache and sccache/opendal (raw endpoint + '/' + rooted key
// path) would otherwise request keys under a doubled-slash namespace that the
// cache typically misses.
func TestRenderBuildCacheRemoteHTTPTrailingSlashBase(t *testing.T) {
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
					Endpoint:      "http://bazel-remote.cache-ns.svc:8080/webdav/",
					Prefix:        "go",
					Protocol:      "http",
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
	agent, ok := findContainer(t, bundle.AutoscalingRunnerSet, "agent")
	if !ok {
		t.Fatal("agent container not found")
	}
	env := containerEnvByName(agent)

	// WebDAV arm: SCCACHE_WEBDAV_ENDPOINT must drop the trailing slash
	// credentialProxyRewriteURL preserved, so sccache/opendal (raw endpoint +
	// '/' + rooted key path) never requests a doubled-slash namespace.
	cache.Spec.Remote.HTTP.Protocol = "webdav"
	webdavBundle, err := Render(dep, tc, Options{BuildCache: cache})
	if err != nil {
		t.Fatalf("Render failed (webdav): %v", err)
	}
	webdavAgent, ok := findContainer(t, webdavBundle.AutoscalingRunnerSet, "agent")
	if !ok {
		t.Fatal("agent container not found (webdav)")
	}
	webdavEnv := containerEnvByName(webdavAgent)
	wantWebdav := "http://127.0.0.1:10001/build-cache/webdav"
	if got := webdavEnv["SCCACHE_WEBDAV_ENDPOINT"]; got != wantWebdav {
		t.Fatalf("SCCACHE_WEBDAV_ENDPOINT = %q, want %q (no trailing slash from the credentialed base path)", got, wantWebdav)
	}

	cache.Spec.Remote.HTTP.Protocol = "http"
	want := "http://127.0.0.1:10001/build-cache/webdav/go/repo-a/"
	if got := env["AGENTRUNNER_GRADLE_CACHE_URL"]; got != want {
		t.Fatalf("AGENTRUNNER_GRADLE_CACHE_URL = %q, want %q (no doubled slash between base path and prefix)", got, want)
	}
	if strings.Contains(env["AGENTRUNNER_GRADLE_CACHE_URL"], "//go") {
		t.Fatal("AGENTRUNNER_GRADLE_CACHE_URL contains a doubled slash between base path and prefix")
	}

	// Empty prefix: the URL must still end in exactly one trailing slash.
	cache.Spec.Remote.HTTP.Prefix = ""
	bundle, err = Render(dep, tc, Options{BuildCache: cache})
	if err != nil {
		t.Fatalf("Render failed (empty prefix): %v", err)
	}
	agent, ok = findContainer(t, bundle.AutoscalingRunnerSet, "agent")
	if !ok {
		t.Fatal("agent container not found")
	}
	env = containerEnvByName(agent)
	// An empty spec prefix still keeps the deployment-derived subPath, and the
	// URL must end in exactly one trailing slash (no ".../repo-a//").
	if got := env["AGENTRUNNER_GRADLE_CACHE_URL"]; got != "http://127.0.0.1:10001/build-cache/webdav/repo-a/" {
		t.Fatalf("AGENTRUNNER_GRADLE_CACHE_URL = %q, want %q (single trailing slash, empty spec prefix)", got, "http://127.0.0.1:10001/build-cache/webdav/repo-a/")
	}
}
