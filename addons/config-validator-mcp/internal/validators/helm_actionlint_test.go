package validators

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestHelmMissingBinaryReportsUnavailable(t *testing.T) {
	v := NewHelmValidator(&fakeRunner{err: ErrBinaryNotFound}, "helm")
	res := v.Validate(context.Background(), HelmInput{Files: map[string]string{"Chart.yaml": "apiVersion: v2\nname: x\n"}})
	if res.Valid || !res.Unavailable {
		t.Fatalf("expected unavailable result, got %+v", res)
	}
	if !strings.Contains(res.Lint.Error, "not found") {
		t.Errorf("expected lint stage to carry the not-found error, got %+v", res.Lint)
	}
}

func TestActionlintMissingBinaryReportsUnavailable(t *testing.T) {
	v := NewActionlintValidator(&fakeRunner{err: ErrBinaryNotFound}, "actionlint")
	res := v.Validate(context.Background(), ActionlintInput{YAML: "name: ci\non: push\n"})
	if res.Valid || !res.Unavailable {
		t.Fatalf("expected unavailable result, got %+v", res)
	}
	if len(res.Errors) == 0 || !strings.Contains(res.Errors[0], "not found") {
		t.Errorf("expected not-found error, got %+v", res)
	}
}

func TestTraversalGuards(t *testing.T) {
	bad := []map[string]string{
		{"": "x"},
		{"/etc/passwd": "x"},
		{"../evil.yaml": "x"},
		{"chart/templates/../../evil.yaml": "x"},
		{`chart\templates\evil.yaml`: "x"},
	}
	for _, files := range bad {
		v := NewHelmValidator(&fakeRunner{}, "helm")
		res := v.Validate(context.Background(), HelmInput{Files: files})
		if res.Valid {
			t.Errorf("expected rejection of path %v", files)
		}
	}
}

func TestTraversalLimits(t *testing.T) {
	// More than 64 files.
	tooMany := map[string]string{}
	for i := 0; i < 65; i++ {
		tooMany[fmt.Sprintf("templates/cm-%d.yaml", i)] = "kind: ConfigMap"
	}
	v := NewHelmValidator(&fakeRunner{}, "helm")
	if res := v.Validate(context.Background(), HelmInput{Files: tooMany}); res.Valid {
		t.Error("expected rejection of >64 files")
	}

	// More than 1 MiB total.
	big := map[string]string{
		"Chart.yaml":           "name: big",
		"templates/big-1.yaml": strings.Repeat("a", 700<<10),
		"templates/big-2.yaml": strings.Repeat("b", 700<<10),
	}
	if res := v.Validate(context.Background(), HelmInput{Files: big}); res.Valid {
		t.Error("expected rejection of >1 MiB total payload")
	}

	// Empty chart.
	if res := v.Validate(context.Background(), HelmInput{Files: map[string]string{}}); res.Valid {
		t.Error("expected rejection of empty chart")
	}
}

func TestHelmValuesRejectedOnBadYAML(t *testing.T) {
	v := NewHelmValidator(&fakeRunner{}, "helm")
	res := v.Validate(context.Background(), HelmInput{
		Files:      map[string]string{"Chart.yaml": "apiVersion: v2\nname: x\nversion: 0.1.0\n"},
		ValuesYAML: "a: [",
	})
	if res.Valid || !strings.Contains(res.Lint.Error, "values_yaml syntax error") {
		t.Fatalf("expected values_yaml syntax error, got %+v", res)
	}
}

func TestHelmIntegration(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	runner := NewExecRunner(2, 10_000_000_000)
	v := NewHelmValidator(runner, "helm")
	good := map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: testchart\nversion: 0.1.0\n",
		"values.yaml":           "replicaCount: 1\n",
		"templates/config.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cm\ndata:\n  replicas: {{ .Values.replicaCount }}\n",
	}
	res := v.Validate(context.Background(), HelmInput{Files: good, KubeVer: "v1.31.0"})
	if !res.Valid {
		t.Fatalf("expected valid chart, lint=%+v render=%+v", res.Lint, res.Render)
	}
	if !strings.Contains(res.Render.Output, "testchart/templates/config.yaml") || !strings.Contains(res.Render.Output, "kind: ConfigMap") {
		t.Errorf("render output missing rendered ConfigMap: %s", res.Render.Output)
	}

	bad := map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: badchart\nversion: 0.1.0\n",
		"templates/broken.yaml": "this is not: [valid yaml\n",
	}
	res = v.Validate(context.Background(), HelmInput{Files: bad})
	if res.Valid {
		t.Fatal("expected invalid chart to fail")
	}
}

func TestActionlintIntegration(t *testing.T) {
	if _, err := exec.LookPath("actionlint"); err != nil {
		t.Skip("actionlint not installed")
	}
	runner := NewExecRunner(2, 10_000_000_000)
	v := NewActionlintValidator(runner, "actionlint")

	good := `name: ci
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
`
	res := v.Validate(context.Background(), ActionlintInput{YAML: good, Filename: "ci.yml"})
	if !res.Valid {
		t.Fatalf("expected valid workflow, got %+v", res)
	}

	bad := `name: broken
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
      - run: echo world
        nonsense-key: true
`
	res = v.Validate(context.Background(), ActionlintInput{YAML: bad, Filename: "broken.yml"})
	if res.Valid {
		t.Fatal("expected invalid workflow to fail")
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected structured findings, got %+v", res)
	}
	if res.Findings[0].Line < 1 {
		t.Errorf("finding line = %d, want >= 1", res.Findings[0].Line)
	}
}

func TestExecRunnerScrubbedEnvAndMissingBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stub requires POSIX sh")
	}
	runner := NewExecRunner(1, 0)
	res, err := runner.Run(context.Background(), CommandSpec{Bin: "definitely-not-a-real-binary-xyz"})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected ErrBinaryNotFound, got %v / %+v", err, res)
	}

	dir := t.TempDir()
	stub := writeStub(t, dir, "envprobe", `echo "HOME=$HOME"; env | grep -c '^HOME=' || true`)
	res, err = runner.Run(context.Background(), CommandSpec{Bin: stub, Home: dir})
	if err != nil {
		t.Fatalf("stub run: %v (%s)", err, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "HOME="+dir) {
		t.Errorf("expected scrubbed HOME=%s, got %q", dir, res.Stdout)
	}
}
