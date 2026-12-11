package validators

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeRunner records invocations and returns canned results.
type fakeRunner struct {
	calls []CommandSpec
	res   RunResult
	err   error
}

func (f *fakeRunner) Run(_ context.Context, spec CommandSpec) (RunResult, error) {
	f.calls = append(f.calls, spec)
	return f.res, f.err
}

// writeStub creates an executable shell stub in dir and returns its path.
func writeStub(t *testing.T, dir, name, script string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEnvoyRejectsBadYAML(t *testing.T) {
	fr := &fakeRunner{}
	v := NewEnvoyValidator(fr, "envoy", "")
	res := v.Validate(context.Background(), EnvoyInput{YAML: "\tnot: valid: yaml: ["})
	if res.Valid || len(res.Errors) == 0 || !strings.Contains(res.Errors[0], "yaml syntax error") {
		t.Fatalf("expected yaml syntax error, got %+v", res)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("runner should not be invoked on yaml syntax error: %v", fr.calls)
	}
}

func TestEnvoyFilenameJail(t *testing.T) {
	fr := &fakeRunner{res: RunResult{}}
	v := NewEnvoyValidator(fr, "envoy", "")

	// Absolute path outside the jail is rejected without invoking envoy.
	doc := `static_resources: {tls: {filename: /etc/shadow}}`
	res := v.Validate(context.Background(), EnvoyInput{YAML: doc})
	if res.Valid || len(res.Errors) == 0 {
		t.Fatalf("expected rejection of absolute filename outside jail, got %+v", res)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("runner should not run for jailed filenames: %v", fr.calls)
	}

	// Relative traversal is rejected.
	res = v.Validate(context.Background(), EnvoyInput{YAML: `a: {filename: ../../etc/passwd}`})
	if res.Valid {
		t.Fatalf("expected rejection of relative traversal, got %+v", res)
	}

	// Absolute path inside /etc/ssl/certs is allowed (runner is fake, so it
	// simply succeeds) and relative filenames are allowed.
	for _, doc := range []string{
		`a: {filename: /etc/ssl/certs/ca-certificates.crt}`,
		`a: {filename: certs/leaf.pem}`,
	} {
		res = v.Validate(context.Background(), EnvoyInput{YAML: doc})
		if !res.Valid {
			t.Fatalf("expected %q to be allowed, got %+v", doc, res)
		}
	}
}

func TestEnvoyRunsInIsolatedTempDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stub binaries require POSIX sh")
	}
	dir := t.TempDir()
	stub := writeStub(t, dir, "envoy", `
config="$4"
[ -f "$config" ] || { echo "no config at $config" >&2; exit 1; }
grep -q cluster "$config" || { echo "bad config" >&2; exit 2; }
echo validated
`)
	fr := &fakeRunner{res: RunResult{}, err: nil}
	v := NewEnvoyValidator(fr, stub, "")
	res := v.Validate(context.Background(), EnvoyInput{YAML: "admin: {address: {socket_address: {}}}\ncluster: []\n"})
	if !res.Valid {
		t.Fatalf("expected valid, got %+v (stub=%s)", res, stub)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("expected one recorded call, got %d", len(fr.calls))
	}
}

// touchBinary creates an empty executable file in dir (the fake runner never
// execs it, but resolution stats the path).
func touchBinary(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestEnvoyVersionSelectsVersionedBinary(t *testing.T) {
	dir := t.TempDir()
	touchBinary(t, dir, "envoy-1.37")
	touchBinary(t, dir, "envoy-1.38")
	touchBinary(t, dir, "envoy-1.40")

	fr := &fakeRunner{res: RunResult{}}
	v := NewEnvoyValidator(fr, "", dir)

	// Explicit version resolves to envoy-<version> in the bin dir.
	res := v.Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n", Version: "1.38"})
	if !res.Valid {
		t.Fatalf("expected valid, got %+v", res)
	}
	if len(fr.calls) != 1 || fr.calls[0].Bin != filepath.Join(dir, "envoy-1.38") {
		t.Fatalf("expected envoy-1.38 invocation, got %+v", fr.calls)
	}

	// Empty version uses the default binary.
	fr2 := &fakeRunner{res: RunResult{}}
	NewEnvoyValidator(fr2, "", dir).Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n"})
	if len(fr2.calls) != 1 || fr2.calls[0].Bin != "envoy" {
		t.Fatalf("expected default envoy invocation, got %+v", fr2.calls)
	}
}

func TestEnvoyBinaryMissingIsUnavailableNotPanic(t *testing.T) {
	fr := &fakeRunner{err: ErrBinaryNotFound}
	v := NewEnvoyValidator(fr, "envoy", "")
	res := v.Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n"})
	if res.Valid || !res.Unavailable || res.Error == "" {
		t.Fatalf("expected unavailable result, got %+v", res)
	}
}

func TestEnvoyUnknownVersionIsStructuredError(t *testing.T) {
	dir := t.TempDir()
	touchBinary(t, dir, "envoy-1.37")
	touchBinary(t, dir, "envoy-1.40")
	// Files that are not versioned binaries must not pollute the listing.
	touchBinary(t, dir, "envoy")
	touchBinary(t, dir, "envoy-notes")

	fr := &fakeRunner{res: RunResult{}}
	v := NewEnvoyValidator(fr, "", dir)
	res := v.Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n", Version: "9.99"})
	if res.Valid || res.Unavailable || res.Error == "" {
		t.Fatalf("expected structured unknown-version error, got %+v", res)
	}
	for _, want := range []string{"unknown envoy version", "1.37", "1.40"} {
		if !strings.Contains(res.Error, want) {
			t.Errorf("error %q missing %q", res.Error, want)
		}
	}
	if strings.Contains(res.Error, "envoy-notes") {
		t.Errorf("non-versioned files leaked into available versions: %q", res.Error)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("runner must not be invoked for unknown version: %v", fr.calls)
	}
}

func TestEnvoyVersionValidationAndFallbacks(t *testing.T) {
	dir := t.TempDir()
	touchBinary(t, dir, "envoy-1.40")
	fr := &fakeRunner{res: RunResult{}}

	// Malformed / traversal-shaped versions are rejected without invoking
	// the runner.
	v := NewEnvoyValidator(fr, "", dir)
	for _, version := range []string{"latest", "../1.40", "1", "1.40.2.3"} {
		res := v.Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n", Version: version})
		if res.Valid || !strings.Contains(res.Error, "invalid envoy version") {
			t.Fatalf("version %q: expected invalid-version error, got %+v", version, res)
		}
	}
	if len(fr.calls) != 0 {
		t.Fatalf("runner must not be invoked for invalid versions: %v", fr.calls)
	}

	// Version input without a configured bin dir is a structured error.
	v2 := NewEnvoyValidator(fr, "", "")
	res := v2.Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n", Version: "1.40"})
	if res.Valid || !strings.Contains(res.Error, "not configured") {
		t.Fatalf("expected unconfigured error, got %+v", res)
	}

	// An explicit ENVOY_BIN override wins over version selection.
	fr2 := &fakeRunner{res: RunResult{}}
	v3 := NewEnvoyValidator(fr2, "/custom/envoy", dir)
	res = v3.Validate(context.Background(), EnvoyInput{YAML: "admin: {}\n", Version: "1.40"})
	if !res.Valid || len(fr2.calls) != 1 || fr2.calls[0].Bin != "/custom/envoy" {
		t.Fatalf("expected ENVOY_BIN override to win, got %+v / %+v", res, fr2.calls)
	}
}

func TestK8sSurfacesKubeconformFailures(t *testing.T) {
	// kubeconform parses the YAML stream itself, so the validator passes
	// input through and surfaces its failure output.
	fr := &fakeRunner{
		res: RunResult{Stderr: "failed to parse yaml: yaml: line 1: did not find expected node content"},
		err: errors.New("exit status 1"),
	}
	v := NewK8sValidator(fr, "kubeconform", "/schemas", "")
	res := v.Validate(context.Background(), K8sInput{YAML: "a: [1, 2\nb: }{"})
	if res.Valid {
		t.Fatalf("expected invalid result, got %+v", res)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("expected kubeconform to be invoked, got %d calls", len(fr.calls))
	}
	if !strings.Contains(res.Stderr, "failed to parse yaml") {
		t.Errorf("expected kubeconform stderr surfaced, got %+v", res)
	}

	// Empty input is rejected before invoking the binary.
	res = v.Validate(context.Background(), K8sInput{YAML: "  \n"})
	if res.Valid || len(res.Errors) == 0 {
		t.Fatalf("expected empty-yaml rejection, got %+v", res)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("runner should not run for empty yaml: %d calls", len(fr.calls))
	}
}

func TestK8sPassesStrictAndSchemaArgs(t *testing.T) {
	fr := &fakeRunner{res: RunResult{Stdout: `{"summary":{}}`}}
	v := NewK8sValidator(fr, "kubeconform", "/schemas", "v1.31.0")
	res := v.Validate(context.Background(), K8sInput{YAML: "kind: ConfigMap\napiVersion: v1\n"})
	if !res.Valid {
		t.Fatalf("expected valid, got %+v", res)
	}
	call := fr.calls[0]
	joined := strings.Join(call.Args, " ")
	for _, want := range []string{
		"-strict", "-summary", "-output json",
		"-schema-location /schemas/{{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json",
		"-schema-location /schemas/core/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json",
		// v prefix is trimmed: kubeconform only accepts master or x.y.z.
		"-kubernetes-version 1.31.0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("kubeconform args missing %q: %v", want, call.Args)
		}
	}
	if strings.Contains(joined, "1.31.0-standalone") {
		t.Errorf("unnormalized version leaked into args: %v", call.Args)
	}

	// strict=false drops -strict.
	fr2 := &fakeRunner{res: RunResult{}}
	strictOff := false
	v2 := NewK8sValidator(fr2, "kubeconform", "", "")
	v2.Validate(context.Background(), K8sInput{YAML: "kind: Pod\n", Strict: &strictOff})
	if strings.Contains(strings.Join(fr2.calls[0].Args, " "), "-strict") {
		t.Errorf("expected -strict omitted when strict=false: %v", fr2.calls[0].Args)
	}
	if strings.Contains(strings.Join(fr2.calls[0].Args, " "), "-schema-location") {
		t.Errorf("expected no -schema-location when schema dir empty: %v", fr2.calls[0].Args)
	}
}

func TestK8sAllowsSeparatorInsideBlockScalar(t *testing.T) {
	// A `---` line inside a block scalar is legal YAML content; the
	// validator must not falsely reject it (kubeconform parses the stream).
	fr := &fakeRunner{res: RunResult{Stdout: `{"summary":{}}`}}
	v := NewK8sValidator(fr, "kubeconform", "", "")
	src := "apiVersion: v1\nkind: ConfigMap\ndata:\n  embedded.yaml: |\n    a: 1\n    ---\n    b: 2\n"
	res := v.Validate(context.Background(), K8sInput{YAML: src})
	if !res.Valid {
		t.Fatalf("expected valid manifest with --- inside block scalar, got %+v", res)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("expected kubeconform invocation, got %d calls", len(fr.calls))
	}
}

func TestCappedBufferWriteHonorsWriterContract(t *testing.T) {
	var b cappedBuffer

	// First write stays within the cap: full length, nil error.
	n, err := b.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("Write(hello) = (%d, %v), want (5, nil)", n, err)
	}

	// Write crossing the truncation boundary must still report the full
	// consumed length with nil error (io.Writer contract), otherwise
	// io.Copy in os/exec reports ErrShortWrite for a successful process.
	payload := make([]byte, maxOutputBytes) // exactly fills the buffer
	n, err = b.Write(payload)
	if err != nil || n != maxOutputBytes {
		t.Fatalf("Write(%d bytes) = (%d, %v), want (%d, nil)", maxOutputBytes, n, err, maxOutputBytes)
	}

	// Overflowing write: truncates but reports the original length.
	big := make([]byte, maxOutputBytes+4096)
	n, err = b.Write(big)
	if err != nil || n != len(big) {
		t.Fatalf("Write(%d bytes) = (%d, %v), want (%d, nil)", len(big), n, err, len(big))
	}
	if b.buf.Len() > maxOutputBytes {
		t.Fatalf("buffer grew past cap: %d > %d", b.buf.Len(), maxOutputBytes)
	}
}
