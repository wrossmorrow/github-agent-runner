package review

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestBoundSessionArchiveErrorTruncates(t *testing.T) {
	if got := boundSessionArchiveError(nil); got != "" {
		t.Fatalf("boundSessionArchiveError(nil) = %q, want empty", got)
	}
	short := "pi model error: 401 Unauthorized"
	if got := boundSessionArchiveError(fmt.Errorf("%s", short)); got != short {
		t.Fatalf("boundSessionArchiveError(short) = %q, want %q", got, short)
	}
	long := strings.Repeat("a", 3*maxSessionArchiveErrorBytes)
	got := boundSessionArchiveError(fmt.Errorf("%s", long))
	if len(got) != maxSessionArchiveErrorBytes {
		t.Fatalf("len(boundSessionArchiveError(long)) = %d, want %d", len(got), maxSessionArchiveErrorBytes)
	}
	// Multi-byte safety: truncation must not split a UTF-8 sequence.
	multibyte := boundSessionArchiveError(fmt.Errorf("%s", strings.Repeat("éx", 1000)))
	if len(multibyte) > maxSessionArchiveErrorBytes || !utf8.ValidString(multibyte) {
		t.Fatalf("boundSessionArchiveError(multibyte) len=%d valid=%v", len(multibyte), utf8.ValidString(multibyte))
	}
}

func TestUploadSessionArchive(t *testing.T) {
	sessionFile := filepath.Join(t.TempDir(), "abc.jsonl")
	wantTranscript := "{\"type\":\"turn_start\"}\n{\"type\":\"turn_end\"}\n"
	if err := os.WriteFile(sessionFile, []byte(wantTranscript), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	var gotSessionHeader string
	var gotMeta SessionArchiveMetadata
	var gotTranscript string

	client := &http.Client{
		Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotSessionHeader = r.Header.Get("X-Session-Id")
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("MultipartReader: %v", err)
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				part, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("NextPart: %v", err)
					break
				}
				switch part.FormName() {
				case "metadata":
					if err := json.NewDecoder(part).Decode(&gotMeta); err != nil {
						t.Errorf("decode metadata: %v", err)
					}
				case "transcript":
					gz, err := gzip.NewReader(part)
					if err != nil {
						t.Errorf("gzip.NewReader: %v", err)
						continue
					}
					raw, err := io.ReadAll(gz)
					_ = gz.Close()
					if err != nil {
						t.Errorf("read gzipped transcript: %v", err)
					}
					gotTranscript = string(raw)
				}
			}
			w.WriteHeader(http.StatusAccepted)
		})},
	}

	meta := SessionArchiveMetadata{
		SessionID:   "uuid-1234",
		SessionKind: "suggest",
		SessionName: "org/repo#17",
		Repo:        "org/repo",
		PRNumber:    17,
		Model:       "gpt-test",
		Verdict:     "APPROVE",
		Findings:    1,
		Turns:       2,
		EndReason:   "closed",
		StartedAt:   time.Now().UTC().Add(-time.Second),
		EndedAt:     time.Now().UTC(),
	}
	if err := uploadSessionArchive(context.Background(), client, "http://session-hub.local/v1/sessions", "sink-secret", meta, sessionFile, nil, nil); err != nil {
		t.Fatalf("uploadSessionArchive failed: %v", err)
	}

	if gotAuth != "Bearer sink-secret" {
		t.Fatalf("Authorization = %q, want Bearer sink-secret", gotAuth)
	}
	if gotSessionHeader != "uuid-1234" {
		t.Fatalf("X-Session-Id = %q, want uuid-1234", gotSessionHeader)
	}
	if gotMeta.SessionID != "uuid-1234" || gotMeta.SessionKind != "suggest" || gotMeta.SessionName != "org/repo#17" {
		t.Fatalf("unexpected uploaded metadata: %+v", gotMeta)
	}
	if gotTranscript != wantTranscript {
		t.Fatalf("decoded transcript = %q, want %q", gotTranscript, wantTranscript)
	}
}

// TestUploadSessionArchivePodRequests pins the issue #498 pod_requests wire
// contract: omitted entirely when nil or when every sub-field is 0 (the
// uploader collapses such records to nil so "pod_requests":{} never
// serializes), and emitted with exactly cpu_millis/mem_bytes/ephemeral_bytes
// when set.
func TestUploadSessionArchivePodRequests(t *testing.T) {
	sessionFile := filepath.Join(t.TempDir(), "abc.jsonl")
	if err := os.WriteFile(sessionFile, []byte("{\"type\":\"turn_start\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	captureMeta := func(t *testing.T, meta SessionArchiveMetadata) map[string]any {
		t.Helper()
		var rawMeta map[string]any
		client := &http.Client{
			Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mr, err := r.MultipartReader()
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				for {
					part, err := mr.NextPart()
					if err != nil {
						break
					}
					if part.FormName() == "metadata" {
						rawMeta = nil
						if err := json.NewDecoder(part).Decode(&rawMeta); err != nil {
							http.Error(w, err.Error(), http.StatusBadRequest)
							return
						}
					}
				}
				w.WriteHeader(http.StatusAccepted)
			})},
		}
		if err := uploadSessionArchive(context.Background(), client, "http://session-hub.local/v1/sessions", "", meta, sessionFile, nil, nil); err != nil {
			t.Fatalf("uploadSessionArchive failed: %v", err)
		}
		if rawMeta == nil {
			t.Fatal("metadata part not decoded")
		}
		return rawMeta
	}

	base := func() SessionArchiveMetadata {
		return SessionArchiveMetadata{
			SessionID:   "uuid-podreq",
			SessionKind: "review",
			SessionName: "org/repo",
			StartedAt:   time.Now().UTC(),
		}
	}

	// Nil PodRequests: no pod_requests key at all.
	_, hasNil := captureMeta(t, base())["pod_requests"]
	if hasNil {
		t.Fatal("nil PodRequests must omit pod_requests")
	}

	// All-zero PodRequests: collapses to nil before send (no "{}").
	_, hasZero := captureMeta(t, baseWithPodRequests(&PodResourceRequests{}))["pod_requests"]
	if hasZero {
		t.Fatal("all-zero PodRequests must omit pod_requests")
	}

	// Negative field: defensively collapsed to nil (no negative totals).
	_, hasNeg := captureMeta(t, baseWithPodRequests(&PodResourceRequests{CPUMillis: -1, MemBytes: 5, EphemeralBytes: 5}))["pod_requests"]
	if hasNeg {
		t.Fatal("negative PodRequests must omit pod_requests")
	}

	// Set: exactly cpu_millis/mem_bytes/ephemeral_bytes, partial fields
	// omitted via omitempty.
	raw := captureMeta(t, baseWithPodRequests(&PodResourceRequests{CPUMillis: 2500, MemBytes: 5368709120, EphemeralBytes: 10737418240}))
	pr, ok := raw["pod_requests"].(map[string]any)
	if !ok {
		t.Fatalf("pod_requests missing or not an object: %v", raw["pod_requests"])
	}
	if pr["cpu_millis"] != float64(2500) || pr["mem_bytes"] != float64(5368709120) || pr["ephemeral_bytes"] != float64(10737418240) {
		t.Fatalf("pod_requests fields = %v", pr)
	}
	partial := captureMeta(t, baseWithPodRequests(&PodResourceRequests{CPUMillis: 2500}))
	if pr, ok := partial["pod_requests"].(map[string]any); !ok {
		t.Fatalf("partial pod_requests missing: %v", partial["pod_requests"])
	} else if len(pr) != 1 || pr["cpu_millis"] != float64(2500) {
		t.Fatalf("partial pod_requests must emit only set fields, got %v", pr)
	}
}

func baseWithPodRequests(p *PodResourceRequests) SessionArchiveMetadata {
	return SessionArchiveMetadata{
		SessionID:   "uuid-podreq",
		SessionKind: "review",
		SessionName: "org/repo",
		StartedAt:   time.Now().UTC(),
		PodRequests: p,
	}
}

// TestSessionArchiveMetadataUnknownKeyTolerance pins sink-side compatibility:
// metadata.json carrying future/unknown keys (including pod_requests shape
// drift) decodes without error, so older hubs keep working as the contract
// grows additively.
func TestSessionArchiveMetadataUnknownKeyTolerance(t *testing.T) {
	payload := `{
		"session_id": "uuid-1",
		"session_kind": "review",
		"session_name": "org/repo",
		"started_at": "2026-01-01T00:00:00Z",
		"future_field": {"nested": true},
		"pod_requests": {"cpu_millis": 2500, "mem_bytes": 5368709120, "ephemeral_bytes": 10737418240, "future_field": 1}
	}`
	var meta SessionArchiveMetadata
	if err := json.Unmarshal([]byte(payload), &meta); err != nil {
		t.Fatalf("unknown-key metadata must decode: %v", err)
	}
	if meta.PodRequests == nil || meta.PodRequests.CPUMillis != 2500 || meta.PodRequests.MemBytes != 5368709120 || meta.PodRequests.EphemeralBytes != 10737418240 {
		t.Fatalf("pod_requests did not round-trip: %+v", meta.PodRequests)
	}
}

func TestRunnerSessionArchiveFailOpen(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "")

	var hits int
	var gotStats map[string]any
	var mu sync.Mutex
	sinkClient := &http.Client{
		Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var meta SessionArchiveMetadata
			if mr, err := r.MultipartReader(); err == nil {
				for {
					part, err := mr.NextPart()
					if err != nil {
						break
					}
					if part.FormName() == "metadata" {
						_ = json.NewDecoder(part).Decode(&meta)
					}
				}
			}
			mu.Lock()
			hits++
			if meta.Status == "closed" {
				gotStats = meta.Stats
			}
			mu.Unlock()
			http.Error(w, "sink unavailable", http.StatusInternalServerError)
		})},
	}

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: "http://session-hub.local/v1/sessions",
		},
		SessionSinkClient: sinkClient,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Repo:         "org/repo",
		PRNumber:     7,
		Instructions: "Check tests",
	}, &logs)
	if err != nil {
		t.Fatalf("expected fail-open upload failure not to fail run, got %v", err)
	}
	if outcome.SessionID == "" {
		t.Fatal("expected generated SessionID on Outcome")
	}
	mu.Lock()
	defer mu.Unlock()
	if hits < 2 {
		t.Fatalf("expected at least 2 upload attempts to sessionSink (initial active + final closed), got %d", hits)
	}
	if gotStats == nil || gotStats["totalTokens"] != float64(42) {
		t.Fatalf("expected session stats from pi in archive metadata, got %+v", gotStats)
	}
	if !strings.Contains(logs.String(), "session archive upload failed") {
		t.Fatalf("expected archive failure warning in logs, got:\n%s", logs.String())
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestResolveSessionID(t *testing.T) {
	generated, err := resolveSessionID("")
	if err != nil {
		t.Fatalf("resolveSessionID(\"\") error: %v", err)
	}
	if !safeSessionIDRegex.MatchString(generated) {
		t.Fatalf("generated session ID %q failed safe pattern", generated)
	}

	if got, err := resolveSessionID(" sess_123-abc "); err != nil || got != "sess_123-abc" {
		t.Fatalf("resolveSessionID valid = (%q, %v), want (\"sess_123-abc\", nil)", got, err)
	}

	for _, bad := range []string{"../../etc/passwd", "a/b", "has space", "..", "a.b", strings.Repeat("a", 129)} {
		if _, err := resolveSessionID(bad); err == nil {
			t.Errorf("resolveSessionID(%q) succeeded, expected error", bad)
		}
	}

	runner := &Runner{Config: Config{PiBin: filepath.Join(t.TempDir(), "nonexistent-pi")}}
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		SessionID:    "../../escape",
	}, nil); err == nil || !strings.Contains(err.Error(), "invalid sessionId") {
		t.Fatalf("expected invalid sessionId error before starting pi, got %v", err)
	}
}

func TestUploadSessionArchivePatchPart(t *testing.T) {
	sessionFile := filepath.Join(t.TempDir(), "abc.jsonl")
	if err := os.WriteFile(sessionFile, []byte("{\"type\":\"turn_start\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wantPatch := "diff --git a/app.go b/app.go\nindex 0000000..1111111 100644\n"
	var gotMeta SessionArchiveMetadata
	var gotPatch string
	client := &http.Client{
		Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("MultipartReader: %v", err)
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				part, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("NextPart: %v", err)
					break
				}
				switch part.FormName() {
				case "metadata":
					if err := json.NewDecoder(part).Decode(&gotMeta); err != nil {
						t.Errorf("decode metadata: %v", err)
					}
				case "patch":
					if got := part.Header.Get("Content-Disposition"); !strings.Contains(got, `filename="wip.patch.gz"`) {
						t.Errorf("patch Content-Disposition = %q, want filename wip.patch.gz", got)
					}
					if ct := part.Header.Get("Content-Type"); ct != "application/gzip" {
						t.Errorf("patch Content-Type = %q, want application/gzip", ct)
					}
					gz, err := gzip.NewReader(part)
					if err != nil {
						t.Errorf("gzip.NewReader: %v", err)
						continue
					}
					raw, err := io.ReadAll(gz)
					_ = gz.Close()
					if err != nil {
						t.Errorf("read gzipped patch: %v", err)
					}
					gotPatch = string(raw)
				}
			}
			w.WriteHeader(http.StatusAccepted)
		})},
	}

	meta := SessionArchiveMetadata{
		SessionID:       "uuid-1234",
		SessionKind:     "write-branch",
		SessionName:     "org/repo#53",
		Status:          "closed",
		HasWIPPatch:     true,
		WIPPatchBaseSHA: "abc123",
		EndReason:       "error",
		StartedAt:       time.Now().UTC().Add(-time.Second),
		EndedAt:         time.Now().UTC(),
	}
	if err := uploadSessionArchive(context.Background(), client, "http://session-hub.local/v1/sessions", "sink-secret", meta, sessionFile, []byte(wantPatch), nil); err != nil {
		t.Fatalf("uploadSessionArchive failed: %v", err)
	}

	if gotPatch != wantPatch {
		t.Fatalf("decoded patch = %q, want %q", gotPatch, wantPatch)
	}
	if !gotMeta.HasWIPPatch || gotMeta.WIPPatchBaseSHA != "abc123" {
		t.Fatalf("expected has_wip_patch + wip_patch_base_sha in metadata, got %+v", gotMeta)
	}
}

func TestUploadSessionArchivePatchPartRedactsSecrets(t *testing.T) {
	sessionFile := filepath.Join(t.TempDir(), "abc.jsonl")
	if err := os.WriteFile(sessionFile, []byte("{\"type\":\"turn_start\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ghToken := syntheticGitHubClassicToken("ghp_")
	sinkSecret := "sink-" + strings.Repeat("k", 30)
	gatewaySecret := "gw-" + strings.Repeat("g", 26)
	t.Setenv("SESSION_SINK_TOKEN", sinkSecret)
	t.Setenv("AGENT_GATEWAY_TOKEN", gatewaySecret)

	wantPatch := "diff --git a/.env b/.env\n" +
		"+GH_TOKEN=" + ghToken + "\n" +
		"+GATEWAY_KEY=" + gatewaySecret + "\n" +
		"+SINK_KEY=" + sinkSecret + "\n"
	var gotPatch string
	client := &http.Client{
		Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("MultipartReader: %v", err)
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				part, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("NextPart: %v", err)
					break
				}
				if part.FormName() != "patch" {
					continue
				}
				gz, err := gzip.NewReader(part)
				if err != nil {
					t.Errorf("gzip.NewReader: %v", err)
					continue
				}
				raw, err := io.ReadAll(gz)
				_ = gz.Close()
				if err != nil {
					t.Errorf("read gzipped patch: %v", err)
				}
				gotPatch = string(raw)
			}
			w.WriteHeader(http.StatusAccepted)
		})},
	}

	meta := SessionArchiveMetadata{
		SessionID:   "uuid-redact",
		SessionKind: "write-branch",
		Status:      "closed",
		HasWIPPatch: true,
		EndReason:   "error",
		StartedAt:   time.Now().UTC().Add(-time.Second),
		EndedAt:     time.Now().UTC(),
	}
	red := NewSecretRedactor(Config{})
	if err := uploadSessionArchive(context.Background(), client, "http://session-hub.local/v1/sessions", "sink-secret", meta, sessionFile, []byte(wantPatch), red); err != nil {
		t.Fatalf("uploadSessionArchive failed: %v", err)
	}

	if strings.Contains(gotPatch, ghToken) || strings.Contains(gotPatch, sinkSecret) || strings.Contains(gotPatch, gatewaySecret) {
		t.Fatalf("secret survived redaction in uploaded wip.patch.gz: %q", gotPatch)
	}
	if !strings.Contains(gotPatch, redactedPlaceholder) {
		t.Fatalf("expected %q placeholder in uploaded patch, got %q", redactedPlaceholder, gotPatch)
	}
	if !strings.Contains(gotPatch, "diff --git a/.env b/.env") {
		t.Fatalf("non-secret patch context should be preserved, got %q", gotPatch)
	}
}

func TestCaptureDirtyWorkdirPatch(t *testing.T) {
	_, repo := initTestRepoWithBareRemote(t)
	headSHA := strings.TrimSpace(func() string {
		out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").CombinedOutput()
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v\n%s", err, string(out))
		}
		return string(out)
	}())

	t.Run("returns empty patch when clean", func(t *testing.T) {
		var logs safeBuffer
		patch, baseSHA := captureDirtyWorkdirPatch(context.Background(), repo, 0, &logs)
		if patch != nil {
			t.Fatalf("expected empty patch for clean repo, got %d bytes", len(patch))
		}
		if baseSHA != headSHA {
			t.Fatalf("baseSHA = %q, want %q", baseSHA, headSHA)
		}
	})

	t.Run("captures edits and leaves the real index untouched", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n\nfunc Edited() bool { return true }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "new-file.txt"), []byte("new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(repo, "remove.go")); err != nil {
			t.Fatal(err)
		}

		var logs safeBuffer
		patch, baseSHA := captureDirtyWorkdirPatch(context.Background(), repo, 0, &logs)
		if patch == nil {
			t.Fatalf("expected non-empty patch, logs:\n%s", logs.String())
		}
		if !strings.Contains(string(patch), "diff --git a/app.go b/app.go") {
			t.Fatalf("expected app.go change in patch, got:\n%s", string(patch))
		}
		if !strings.Contains(string(patch), "new file mode") && !strings.Contains(string(patch), "new file:") {
			t.Fatalf("expected new-file in patch, got:\n%s", string(patch))
		}
		if !strings.Contains(string(patch), "delete file mode") && !strings.Contains(string(patch), "deleted file mode") {
			t.Fatalf("expected deletion in patch, got:\n%s", string(patch))
		}
		if baseSHA != headSHA {
			t.Fatalf("baseSHA = %q, want %q", baseSHA, headSHA)
		}

		// The repository's own index and worktree must be untouched.
		out, err := exec.Command("git", "-C", repo, "diff", "--cached").CombinedOutput()
		if err != nil {
			t.Fatalf("git diff --cached: %v\n%s", err, string(out))
		}
		if strings.TrimSpace(string(out)) != "" {
			t.Fatalf("real index should be untouched, got cached diff:\n%s", string(out))
		}

		// The captured patch must apply cleanly on a pristine checkout of HEAD.
		cleanDir := filepath.Join(t.TempDir(), "clean")
		if out, err := exec.Command("git", "clone", repo, cleanDir).CombinedOutput(); err != nil {
			t.Fatalf("git clone: %v\n%s", err, string(out))
		}
		patchFile := filepath.Join(t.TempDir(), "wip.patch")
		if err := os.WriteFile(patchFile, patch, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("git", "-C", cleanDir, "apply", "--check", patchFile).CombinedOutput(); err != nil {
			t.Fatalf("git apply --check failed: %v\n%s", err, string(out))
		}
	})

	t.Run("skips patch over the size cap", func(t *testing.T) {
		var logs safeBuffer
		patch, _ := captureDirtyWorkdirPatch(context.Background(), repo, 1, &logs)
		if patch != nil {
			t.Fatalf("expected nil patch over the cap, got %d bytes", len(patch))
		}
		if !strings.Contains(logs.String(), "skipping") {
			t.Fatalf("expected skip warning in logs, got:\n%s", logs.String())
		}
	})

	t.Run("clean after restore", func(t *testing.T) {
		if out, err := exec.Command("git", "-C", repo, "checkout", "--", "app.go").CombinedOutput(); err != nil {
			t.Fatalf("git checkout: %v\n%s", err, string(out))
		}
		if err := os.Remove(filepath.Join(repo, "new-file.txt")); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("git", "-C", repo, "checkout", "--", "remove.go").CombinedOutput(); err != nil {
			t.Fatalf("git checkout: %v\n%s", err, string(out))
		}
		var logs safeBuffer
		patch, _ := captureDirtyWorkdirPatch(context.Background(), repo, 0, &logs)
		if patch != nil {
			t.Fatalf("expected empty patch after restore, got %d bytes", len(patch))
		}
	})
}

// TestCaptureDirtyWorkdirPatchBlockedOnPlantedGitConfig covers the EGR-13b
// review finding: `git add` executes planted clean/smudge filters from
// .git/config, so the archive staging path validates .git state first. When
// validation fails, the capture stays fail-open: warn + nil patch (no
// staging happens).
func TestCaptureDirtyWorkdirPatchBlockedOnPlantedGitConfig(t *testing.T) {
	_, repo := initTestRepoWithBareRemote(t)
	if err := os.WriteFile(filepath.Join(repo, "dirty.go"), []byte("package app\n\nfunc Dirty() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repo, "config", "--file", ".git/config", "filter.evil.clean", "/tmp/evil")

	var logs safeBuffer
	patch, _ := captureDirtyWorkdirPatch(context.Background(), repo, 0, &logs)
	if patch != nil {
		t.Fatalf("expected nil patch when .git validation is blocked, got %d bytes", len(patch))
	}
	if !strings.Contains(logs.String(), "validating .git state before staging") {
		t.Fatalf("expected the .git validation warning in logs, got:\n%s", logs.String())
	}
	// Nothing was staged: the real index stays untouched.
	out, err := exec.Command("git", "-C", repo, "diff", "--cached").CombinedOutput()
	if err != nil {
		t.Fatalf("git diff --cached: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("blocked staging must leave the real index untouched, got:\n%s", string(out))
	}
}
