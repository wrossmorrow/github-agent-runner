// Guard tests for the EgressGrant API-group migration documentation (#374).
//
// The dynamic-mode EgressGrant CRD moved from the v0.7.0-era group
// `egress.agentrunner.dev/v1alpha1` to `agentrunner.wrossmorrow.org/v1alpha1`
// (#373). These tests keep the docs honest:
//
//   - docs/ARCHITECTURE.md carries the "Upgrade note (EgressGrant API-group
//     rename)" with the migration steps (old-CRD detection, grant re-issue,
//     doctor re-verify) and names the in-repo proctor chart and the new
//     decision-point image,
//   - the "External proctor prerequisite" section and docs/ONBOARDING.md
//     present charts/agentrunner-egress-proctor as the supported install path
//     (sibling repo noted as legacy/external),
//   - the old group string appears only in the migration/upgrade note — never
//     in code, templates, or manifests,
//   - the group is consistent across the doctor check, the render package,
//     the config CRD, and the chart copy (byte-identical).
package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	// This test file lives in docs/, so the repo root is one level up.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Dir(wd)
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

const (
	oldGroup = "egress.agentrunner.dev"
	newGroup = "agentrunner.wrossmorrow.org"
)

func TestEgressGrantGroupRenameUpgradeNote(t *testing.T) {
	arch := mustRead(t, filepath.Join("ARCHITECTURE.md"))

	note := "Upgrade note (EgressGrant API-group rename)"
	idx := strings.Index(arch, note)
	if idx < 0 {
		t.Fatalf("ARCHITECTURE.md is missing the %q upgrade note", note)
	}
	// The note runs until the next heading.
	end := strings.Index(arch[idx:], "\n### ")
	if end < 0 {
		end = len(arch) - idx
	}
	noteBody := arch[idx : idx+end]

	for _, want := range []string{
		oldGroup,                            // the renamed-away group must be named
		newGroup + "/v1alpha1",              // and the new group spelled out
		"k8s.egress_grant_crd",              // doctor re-verify check id
		"charts/agentrunner-egress-proctor", // in-repo CRD/chart install path
		"config/crd/egressgrants.yaml",      // byte-identical source CRD
		"ghcr.io/wrossmorrow/agentrunner-egress-decision-point", // new decision-point image
		"fail closed", // interim fail-closed behavior
	} {
		if !strings.Contains(noteBody, want) {
			t.Errorf("upgrade note missing %q", want)
		}
	}

	// Migration order sanity: detection precedes CRD install precedes grant
	// re-issue precedes doctor re-verify.
	for _, step := range []string{"Detect", "Install the new-group CRD", "Re-issue the grants", "re-verify"} {
		if !strings.Contains(noteBody, step) {
			t.Errorf("upgrade note missing migration step %q", step)
		}
	}
}

func TestExternalProctorPrerequisiteReconciled(t *testing.T) {
	arch := mustRead(t, filepath.Join("ARCHITECTURE.md"))

	section := "### External proctor prerequisite (dynamic mode only)"
	idx := strings.Index(arch, section)
	if idx < 0 {
		t.Fatalf("ARCHITECTURE.md is missing the %q section", section)
	}
	end := strings.Index(arch[idx+len(section):], "\n### ")
	if end < 0 {
		end = len(arch) - idx
	}
	body := arch[idx : idx+end]

	for _, want := range []string{
		"charts/agentrunner-egress-proctor", // supported in-repo install path
		"legacy/external",                   // sibling repo demoted, not deleted
		"wrossmorrow/agentrunner-envoyegress",
		newGroup + "/v1alpha1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%q section missing %q", section, want)
		}
	}
	if strings.Contains(body, "requires an external install of the sibling") {
		t.Error("prerequisite section still presents the sibling repo as the only install path")
	}
}

func TestOnboardingPresentsInRepoProctorChart(t *testing.T) {
	on := mustRead(t, filepath.Join("ONBOARDING.md"))

	if !strings.Contains(on, "charts/agentrunner-egress-proctor") {
		t.Error("ONBOARDING.md does not point at the in-repo charts/agentrunner-egress-proctor chart")
	}
	if strings.Contains(on, "has an external\n  prerequisite") {
		t.Error("ONBOARDING.md still describes the sibling repo install as the external prerequisite")
	}
	if !strings.Contains(on, "legacy/external") {
		t.Error("ONBOARDING.md does not mark the sibling repo path as legacy/external")
	}
	if !strings.Contains(on, "EgressGrant API-group rename") {
		t.Error("ONBOARDING.md does not cross-reference the API-group migration note")
	}
}

func TestOldEgressGroupAbsentFromCodeAndTemplates(t *testing.T) {
	root := repoRoot(t)
	scanDirs := []string{"pkg", "cmd", "config", "charts", "addons", "api"}
	exts := map[string]bool{".go": true, ".yaml": true, ".yml": true, ".tpl": true, ".json": true}

	var offenders []string
	for _, dir := range scanDirs {
		base := filepath.Join(root, dir)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !exts[filepath.Ext(path)] {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(b), oldGroup) {
				rel, _ := filepath.Rel(root, path)
				offenders = append(offenders, rel)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	if len(offenders) > 0 {
		t.Errorf("old API group %q must only appear in the migration/upgrade note, found in: %s",
			oldGroup, strings.Join(offenders, ", "))
	}
}

func TestEgressGrantGroupConsistentAcrossCodeAndCRDs(t *testing.T) {
	root := repoRoot(t)

	checks := []struct {
		path   string
		needle string
	}{
		{"pkg/doctor/kubernetes.go", `egressgrants.` + newGroup},
		{"pkg/render/render.go", `egressGrantAPIGroup = "` + newGroup + `"`},
		{"addons/egress-proctor/internal/grants/grants.go", `Group:    "` + newGroup + `"`},
		{"addons/egress-proctor/internal/intake/store.go", newGroup},
		{"config/crd/egressgrants.yaml", newGroup},
		{"charts/agentrunner-egress-proctor/crds/egressgrants.yaml", newGroup},
	}
	for _, c := range checks {
		b := mustRead(t, filepath.Join(root, c.path))
		if !strings.Contains(b, c.needle) {
			t.Errorf("%s missing %q", c.path, c.needle)
		}
	}

	// The chart CRD must stay byte-identical to the config copy.
	cfg, err := os.ReadFile(filepath.Join(root, "config/crd/egressgrants.yaml"))
	if err != nil {
		t.Fatalf("read config CRD: %v", err)
	}
	chart, err := os.ReadFile(filepath.Join(root, "charts/agentrunner-egress-proctor/crds/egressgrants.yaml"))
	if err != nil {
		t.Fatalf("read chart CRD: %v", err)
	}
	if string(cfg) != string(chart) {
		t.Error("charts/agentrunner-egress-proctor/crds/egressgrants.yaml drifted from config/crd/egressgrants.yaml")
	}
}
