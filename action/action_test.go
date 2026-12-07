package action

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// extractRunScript extracts the composite action's run script from action.yml
// (the same yq invocation used when verifying the action) and returns it as
// text.
func extractRunScript(t *testing.T) string {
	t.Helper()
	target, err := filepath.Abs("action.yml")
	if err != nil {
		t.Fatalf("resolve action.yml: %v", err)
	}
	cmd := exec.Command("yq", ".runs.steps[0].run", target)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("yq unavailable or failed to extract run script: %v (install mikefarah/yq or ensure it is on PATH)", err)
	}
	return string(out)
}

// stubCurl writes a fake curl executable into dir that captures stdin (the
// JSON request payload) into capturePath and prints a canned result trailer.
func stubCurl(t *testing.T, dir, capturePath string) {
	t.Helper()
	script := `#!/bin/bash
cat > "$FAKE_CURL_CAPTURE"
cat <<'OUT'
AGENTRUNNER_RESULT={"verdict":"APPROVE","summary":"ok","findings":0,"turns":1,"exitCode":0,"sessionId":"sess-test"}
OUT
`
	bin := filepath.Join(dir, "curl")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write stub curl: %v", err)
	}
}

func runAction(t *testing.T, script, prNumberIn string, modelIn ...string) (payload map[string]any, stdout string, exitCode int) {
	modelInVal := ""
	if len(modelIn) > 0 {
		modelInVal = modelIn[0]
	}
	t.Helper()
	bin := t.TempDir()
	wrap := t.TempDir()
	capture := filepath.Join(wrap, "payload.json")
	stubCurl(t, bin, capture)

	workspace := filepath.Join(wrap, "workspace")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatalf("mkdir workspace: %v", err)
	}
	outFile := filepath.Join(wrap, "gh_output")
	summaryFile := filepath.Join(wrap, "gh_summary")
	for _, f := range []string{outFile, summaryFile} {
		if err := os.WriteFile(f, []byte{}, 0o644); err != nil {
			t.Fatalf("write file %s: %v", f, err)
		}
	}

	// PATH: prefer stub bin dir so `curl` resolves to the stub.
	path := bin + ":" + os.Getenv("PATH")

	env := []string{
		"AGENT_INSTRUCTIONS=test instruction",
		"AGENT_FAIL_ON=error",
		"AGENT_OUTPUT=stdout",
		"AGENT_BRANCH=",
		"AGENT_OPEN_PR=false",
		"AGENT_TAG=",
		"AGENT_PR_NUMBER=" + prNumberIn,
		"AGENT_MODEL=" + modelInVal,
		"AGENT_ENDPOINT=http://127.0.0.1:8788/run",
		"GITHUB_WORKSPACE=" + workspace,
		"GITHUB_EVENT_PATH=" + filepath.Join(wrap, "event.json"),
		"GITHUB_EVENT_NAME=workflow_dispatch",
		"GITHUB_REPOSITORY=octo/repo",
		"GITHUB_RUN_ID=123",
		"GITHUB_REF_TYPE=",
		"GITHUB_OUTPUT=" + outFile,
		"GITHUB_STEP_SUMMARY=" + summaryFile,
		"FAKE_CURL_CAPTURE=" + capture,
		"PATH=" + path,
	}

	cmd := exec.Command("bash", "-c", script)
	cmd.Env = env
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		exitCode = 0
	} else {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("run script: %v", err)
		}
	}

	raw, _ := os.ReadFile(capture) // may not exist when validation fails fast
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("payload is not valid JSON: %v\n%s", err, raw)
		}
	}
	return payload, out.String(), exitCode
}

func TestActionPrNumberEmptyOmitsPayload(t *testing.T) {
	script := extractRunScript(t)
	payload, _, code := runAction(t, script, "")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if payload == nil {
		t.Fatal("expected payload to be captured")
	}
	if _, ok := payload["prNumber"]; ok {
		t.Fatalf("expected prNumber to be omitted when pr-number input is empty, got %v", payload["prNumber"])
	}
}

func TestActionPrNumberValidInteger(t *testing.T) {
	script := extractRunScript(t)
	for _, tc := range []struct {
		name   string
		input  string
		stored float64
	}{
		{"plain integer", "42", 42},
		{"leading zeros", "007", 7},
		{"multi-digit", "123456", 123456},
		{"2^53-1", "9007199254740991", 9007199254740991},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, _, code := runAction(t, script, tc.input)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d", code)
			}
			if payload == nil {
				t.Fatal("expected payload to be captured")
			}
			got, ok := payload["prNumber"]
			if !ok {
				t.Fatal("expected integer prNumber in payload")
			}
			num, ok := got.(float64)
			if !ok {
				t.Fatalf("prNumber must be an integer, got %T (%v)", got, got)
			}
			if num != tc.stored {
				t.Fatalf("prNumber: want %v, got %v", tc.stored, num)
			}
		})
	}
}

func TestActionPrNumberInvalidFailsFast(t *testing.T) {
	script := extractRunScript(t)
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"zero", "0"},
		{"negative", "-1"},
		{"leading sign space", " 42"},
		{"trailing space", "42 "},
		{"not a number", "abc"},
		{"float", "1.5"},
		{"plus sign", "+42"},
		{"non-numeric junk", "12ab"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, stdout, code := runAction(t, script, tc.input)
			if code == 0 {
				t.Fatalf("expected non-zero exit for pr-number %q, got 0", tc.input)
			}
			if !strings.Contains(stdout, "::error::") {
				t.Fatalf("expected ::error:: annotation in output, got:\n%s", stdout)
			}
			if !strings.Contains(stdout, "pr-number") {
				t.Fatalf("expected pr-number in error message, got:\n%s", stdout)
			}
			if payload != nil {
				t.Fatalf("expected payload to be omitted on validation failure, got %v", payload)
			}
		})
	}
}

func TestActionPrNumberLargeValuesRejected(t *testing.T) {
	script := extractRunScript(t)
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"2^53", "9007199254740992"},
		{"16-digit above bound", "9999999999999999"},
		{"17-digit", "10000000000000000"},
		{"int64 max", "9223372036854775807"},
		{"overflow beyond int64", "99999999999999999999"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, stdout, code := runAction(t, script, tc.input)
			if code == 0 {
				t.Fatalf("expected non-zero exit for pr-number %q, got 0", tc.input)
			}
			if !strings.Contains(stdout, "::error::") {
				t.Fatalf("expected ::error:: annotation in output, got:\n%s", stdout)
			}
			if payload != nil {
				t.Fatalf("expected payload to be omitted on validation failure, got %v", payload)
			}
		})
	}
}

func TestActionPrNumberNewlineNotInjected(t *testing.T) {
	script := extractRunScript(t)
	input := "1\n::warning::fake-annotation\r\n::debug::fake-command"
	payload, stdout, code := runAction(t, script, input)
	if code == 0 {
		t.Fatalf("expected non-zero exit for newline-containing pr-number, got 0")
	}
	if !strings.Contains(stdout, "::error::") {
		t.Fatalf("expected ::error:: annotation in output, got:\n%s", stdout)
	}
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "::warning::") || strings.HasPrefix(trimmed, "::debug::") {
			t.Fatalf("newline in pr-number injected a separate ::-command:\n%s", stdout)
		}
	}
	if payload != nil {
		t.Fatalf("expected payload to be omitted on validation failure, got %v", payload)
	}
}

func TestActionModelOmittedWhenEmpty(t *testing.T) {
	script := extractRunScript(t)
	payload, _, code := runAction(t, script, "")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if payload == nil {
		t.Fatal("expected payload to be captured")
	}
	if _, ok := payload["model"]; ok {
		t.Fatalf("expected model to be omitted when model input is empty, got %v", payload["model"])
	}
}

func TestActionModelForwardedWhenSet(t *testing.T) {
	script := extractRunScript(t)
	payload, _, code := runAction(t, script, "", "claude-opus-4-5")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if payload == nil {
		t.Fatal("expected payload to be captured")
	}
	if payload["model"] != "claude-opus-4-5" {
		t.Fatalf("expected model=claude-opus-4-5 in payload, got %v", payload["model"])
	}
}

func runActionWithEnv(t *testing.T, script, workspace string, extraEnv ...string) (payload map[string]any, stdout string, exitCode int) {
	t.Helper()
	bin := t.TempDir()
	wrap := t.TempDir()
	capture := filepath.Join(wrap, "payload.json")
	stubCurl(t, bin, capture)

	if workspace == "" {
		workspace = filepath.Join(wrap, "workspace")
		if err := os.MkdirAll(workspace, 0o755); err != nil {
			t.Fatalf("mkdir workspace: %v", err)
		}
	}
	outFile := filepath.Join(wrap, "gh_output")
	summaryFile := filepath.Join(wrap, "gh_summary")
	for _, f := range []string{outFile, summaryFile} {
		if err := os.WriteFile(f, []byte{}, 0o644); err != nil {
			t.Fatalf("write file %s: %v", f, err)
		}
	}

	env := []string{
		"AGENT_INSTRUCTIONS=test instruction",
		"AGENT_FAIL_ON=error",
		"AGENT_OUTPUT=stdout",
		"AGENT_BRANCH=",
		"AGENT_OPEN_PR=false",
		"AGENT_TAG=",
		"AGENT_PR_NUMBER=",
		"AGENT_MODEL=",
		"AGENT_ENDPOINT=http://127.0.0.1:8788/run",
		"GITHUB_WORKSPACE=" + workspace,
		"GITHUB_EVENT_PATH=" + filepath.Join(wrap, "event.json"),
		"GITHUB_EVENT_NAME=workflow_dispatch",
		"GITHUB_REPOSITORY=octo/repo",
		"GITHUB_RUN_ID=123",
		"GITHUB_REF_TYPE=",
		"GITHUB_OUTPUT=" + outFile,
		"GITHUB_STEP_SUMMARY=" + summaryFile,
		"FAKE_CURL_CAPTURE=" + capture,
		"PATH=" + bin + ":" + os.Getenv("PATH"),
	}
	env = append(env, extraEnv...)

	cmd := exec.Command("bash", "-c", script)
	cmd.Env = env
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		exitCode = 0
	} else {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("run script: %v", err)
		}
	}

	raw, _ := os.ReadFile(capture)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("payload is not valid JSON: %v\n%s", err, raw)
		}
	}
	return payload, out.String(), exitCode
}

func TestActionBaseRefOmittedWhenEmptyAndForwardedWhenSet(t *testing.T) {
	script := extractRunScript(t)
	payload, _, code := runActionWithEnv(t, script, "")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if _, ok := payload["baseRef"]; ok {
		t.Fatalf("expected baseRef to be omitted when empty, got %v", payload["baseRef"])
	}

	payload, _, code = runActionWithEnv(t, script, "", "AGENT_BASE_REF=main")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if payload["baseRef"] != "main" {
		t.Fatalf("expected baseRef=main in payload, got %v", payload["baseRef"])
	}
}

func TestActionForceWithLeaseConfiguresGitIdentity(t *testing.T) {
	script := extractRunScript(t)
	workspace := t.TempDir()
	initCmd := exec.Command("git", "init", workspace)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v\n%s", err, out)
	}

	payload, stdout, code := runActionWithEnv(
		t, script, workspace,
		"AGENT_FORCE_WITH_LEASE=true",
		"AGENT_BASE_REF=main",
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d\n%s", code, stdout)
	}
	if payload["forceWithLease"] != true {
		t.Fatalf("expected forceWithLease=true, got %v", payload["forceWithLease"])
	}
	if payload["baseRef"] != "main" {
		t.Fatalf("expected baseRef=main, got %v", payload["baseRef"])
	}

	for _, tc := range []struct {
		key  string
		want string
	}{
		{"user.name", "agentrunner-bot"},
		{"user.email", "agentrunner-bot@users.noreply.github.com"},
		{"core.editor", "true"},
	} {
		out, err := exec.Command("git", "-C", workspace, "config", "--get", tc.key).Output()
		if err != nil {
			t.Fatalf("git config --get %s failed: %v", tc.key, err)
		}
		if got := strings.TrimSpace(string(out)); got != tc.want {
			t.Fatalf("git config %s = %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestActionPostOnFailForwardedWhenTrue(t *testing.T) {
	script := extractRunScript(t)
	payload, _, code := runActionWithEnv(t, script, "", "AGENT_POST_ON_FAIL=true")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if payload == nil {
		t.Fatal("expected payload to be captured")
	}
	if payload["postOnFail"] != true {
		t.Fatalf("expected postOnFail=true in payload, got %v", payload["postOnFail"])
	}
}

func TestActionPostOnFailOmittedWhenOff(t *testing.T) {
	script := extractRunScript(t)
	for _, in := range []string{"AGENT_POST_ON_FAIL=false", "AGENT_POST_ON_FAIL="} {
		payload, _, code := runActionWithEnv(t, script, "", in)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if payload == nil {
			t.Fatal("expected payload to be captured")
		}
		if _, ok := payload["postOnFail"]; ok {
			t.Fatalf("expected postOnFail to be omitted when input is %q, got %v", in, payload["postOnFail"])
		}
	}
}

func TestActionIssueNumberOmittedWhenEmpty(t *testing.T) {
	script := extractRunScript(t)
	payload, _, code := runActionWithEnv(t, script, "")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if payload == nil {
		t.Fatal("expected payload to be captured")
	}
	if _, ok := payload["issueNumber"]; ok {
		t.Fatalf("expected issueNumber to be omitted when issue-number input is empty, got %v", payload["issueNumber"])
	}
}

func TestActionIssueNumberForwardedWhenValid(t *testing.T) {
	script := extractRunScript(t)
	for _, tc := range []struct {
		name   string
		input  string
		stored float64
	}{
		{"plain integer", "248", 248},
		{"leading zeros", "007", 7},
		{"2^53-1", "9007199254740991", 9007199254740991},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, _, code := runActionWithEnv(t, script, "", "AGENT_ISSUE_NUMBER="+tc.input)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d", code)
			}
			if payload == nil {
				t.Fatal("expected payload to be captured")
			}
			got, ok := payload["issueNumber"]
			if !ok {
				t.Fatal("expected integer issueNumber in payload")
			}
			num, ok := got.(float64)
			if !ok {
				t.Fatalf("issueNumber must be an integer, got %T (%v)", got, got)
			}
			if num != tc.stored {
				t.Fatalf("issueNumber = %v, want %v", num, tc.stored)
			}
		})
	}
}

func TestActionIssueNumberRejectsMalformed(t *testing.T) {
	script := extractRunScript(t)
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"zero", "0"},
		{"negative", "-1"},
		{"non-numeric", "abc"},
		{"newline injection", "1\n::warning::fake-annotation\r\n::debug::fake-command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, stdout, code := runActionWithEnv(t, script, "", "AGENT_ISSUE_NUMBER="+tc.input)
			if code == 0 {
				t.Fatalf("expected non-zero exit for issue-number %q, got 0", tc.input)
			}
			if !strings.Contains(stdout, "::error::") {
				t.Fatalf("expected ::error:: annotation in output, got:\n%s", stdout)
			}
			for _, line := range strings.Split(stdout, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "::warning::") || strings.HasPrefix(trimmed, "::debug::") {
					t.Fatalf("newline in issue-number injected a separate ::-command:\n%s", stdout)
				}
			}
			if payload != nil {
				t.Fatalf("expected payload to be omitted on validation failure, got %v", payload)
			}
		})
	}
}

// TestActionStatusOutputExposed verifies the composite action parses the
// trailer's status (daemon-stamped COMPLETED | NOOP | BLOCKED | FAILED for
// write runs) and exposes it as the step output `status`.
func TestActionStatusOutputExposed(t *testing.T) {
	script := extractRunScript(t)
	bin := t.TempDir()
	wrap := t.TempDir()
	stub := `#!/bin/bash
cat > /dev/null
cat <<'OUT'
AGENTRUNNER_RESULT={"status":"NOOP","summary":"already in place","findings":0,"turns":1,"exitCode":0,"sessionId":"sess-status"}
OUT
`
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(stub), 0o755); err != nil {
		t.Fatalf("write stub curl: %v", err)
	}
	outFile := filepath.Join(wrap, "gh_output")
	if err := os.WriteFile(outFile, []byte{}, 0o644); err != nil {
		t.Fatalf("write output file: %v", err)
	}
	summaryFile := filepath.Join(wrap, "gh_summary")
	if err := os.WriteFile(summaryFile, []byte{}, 0o644); err != nil {
		t.Fatalf("write summary file: %v", err)
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = []string{
		"AGENT_INSTRUCTIONS=test instruction",
		"AGENT_FAIL_ON=error",
		"AGENT_OUTPUT=branch-commit",
		"AGENT_BRANCH=bot/x",
		"AGENT_OPEN_PR=false",
		"AGENT_TAG=",
		"AGENT_PR_NUMBER=",
		"AGENT_MODEL=",
		"AGENT_ENDPOINT=http://127.0.0.1:8788/run",
		"GITHUB_WORKSPACE=" + wrap,
		"GITHUB_EVENT_PATH=" + filepath.Join(wrap, "event.json"),
		"GITHUB_EVENT_NAME=workflow_dispatch",
		"GITHUB_REPOSITORY=octo/repo",
		"GITHUB_RUN_ID=123",
		"GITHUB_REF_TYPE=",
		"GITHUB_OUTPUT=" + outFile,
		"GITHUB_STEP_SUMMARY=" + summaryFile,
		"PATH=" + bin + ":" + os.Getenv("PATH"),
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run script: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	content := string(raw)
	if !strings.Contains(content, "status=NOOP") {
		t.Fatalf("expected status=NOOP in step outputs, got:\n%s", content)
	}
	if !strings.Contains(content, "verdict") {
		t.Fatalf("expected verdict output key (empty for write runs) in step outputs, got:\n%s", content)
	}
	summaryRaw, _ := os.ReadFile(summaryFile)
	if !strings.Contains(string(summaryRaw), "**Status:** `NOOP`") {
		t.Fatalf("expected Status line in step summary, got:\n%s", string(summaryRaw))
	}
}
