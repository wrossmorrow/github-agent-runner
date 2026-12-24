package review

import (
	"bufio"
	"bytes"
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
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/pirpc"
)

func TestHelperPiReview(t *testing.T) {
	if os.Getenv("GO_WANT_REVIEW_HELPER") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	sc := bufio.NewScanner(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	// encMu serializes stdout writes: the live_progress mode drives its
	// prompt sequence from a goroutine while the main loop answers
	// get_session_stats concurrently.
	var encMu sync.Mutex
	encode := func(v any) {
		encMu.Lock()
		_ = enc.Encode(v)
		encMu.Unlock()
	}
	promptCount := 0
	for sc.Scan() {
		var cmd map[string]any
		if err := json.Unmarshal(sc.Bytes(), &cmd); err != nil {
			continue
		}
		if cmd["type"] == "get_session_stats" {
			encode(map[string]any{
				"type":    "response",
				"id":      cmd["id"],
				"success": true,
				"data": map[string]any{
					"totalTokens": 42,
					"tokens":      map[string]any{"input": 1000, "output": 200, "total": 1200},
					"toolCalls":   3,
				},
			})
			continue
		}
		if cmd["type"] != "prompt" {
			continue
		}
		promptCount++
		if mode == "idle_transcript" {
			// Simulate a long-running tool call: the session stays open >1s
			// while the JSONL transcript file is never appended to, so the
			// 1s metrics sampling ticker must drive the incremental flushes.
			deadline := time.Now().Add(1300 * time.Millisecond)
			for time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			_ = enc.Encode(map[string]any{"type": "response", "id": cmd["id"], "success": true})
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","summary":"Ran with idle transcript","comments":[]}`,
					},
				},
			})
			continue
		}
		if mode == "live_progress" {
			// Simulate a multi-turn run: emit turn_start events spread over
			// ~600ms with transcript growth between them, so the active
			// flusher captures intermediate turn counts and stats while the
			// stream is still open (issue #379). Runs on a goroutine so the
			// main loop keeps answering get_session_stats during the sleeps.
			appendLine := func(s string) {
				if sf := os.Getenv("AGENTRUNNER_SESSION_FILE"); sf != "" {
					if f, err := os.OpenFile(sf, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
						_, _ = fmt.Fprintln(f, s)
						_ = f.Close()
					}
				}
			}
			go func() {
				encode(map[string]any{"type": "response", "id": cmd["id"], "success": true})
				encode(map[string]any{"type": "turn_start"})
				appendLine(`{"type":"event","turn":1}`)
				time.Sleep(300 * time.Millisecond)
				appendLine(`{"type":"event","turn":1}`)
				encode(map[string]any{"type": "turn_start"})
				appendLine(`{"type":"event","turn":2}`)
				time.Sleep(300 * time.Millisecond)
				encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":    "assistant",
							"content": `{"verdict":"APPROVE","summary":"Ran with live progress","comments":[]}`,
						},
					},
				})
			}()
			continue
		}
		if mode == "write_transcript" || mode == "write_transcript_slow" {
			// Simulate a live run: grow the pi JSONL transcript while the
			// assistant is still working so incremental flushers observe growth.
			if sf := os.Getenv("AGENTRUNNER_SESSION_FILE"); sf != "" {
				// Keep the transcript growing in the background (after the
				// assistant turn) so ticker flushers also fire during cleanup.
				// Bounded so the helper does not keep writing through
				// cleanup/closed-archive upload.
				go func(sf string) {
					for i := 0; i < 50; i++ {
						f, err := os.OpenFile(sf, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
						if err == nil {
							_, _ = fmt.Fprintf(f, `{"type":"event","n":%d}`+"\n", i+5)
							_ = f.Sync()
							_ = f.Close()
						}
						time.Sleep(10 * time.Millisecond)
					}
				}(sf)
				if f, err := os.OpenFile(sf, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
					for i := 0; i < 4; i++ {
						_, _ = fmt.Fprintf(f, `{"type":"event","n":%d}`+"\n", i+1)
						_ = f.Sync()
						time.Sleep(40 * time.Millisecond)
					}
					if mode == "write_transcript_slow" {
						// Hold the session open >1s with continued transcript
						// growth so the 1s metrics sampling ticker lands at
						// samples while the session is still active.
						deadline := time.Now().Add(1300 * time.Millisecond)
						for time.Now().Before(deadline) {
							_, _ = fmt.Fprintf(f, `{"type":"event","n":late}`+"\n")
							_ = f.Sync()
							time.Sleep(100 * time.Millisecond)
						}
					}
					_ = f.Close()
				}
			}
			_ = enc.Encode(map[string]any{"type": "response", "id": cmd["id"], "success": true})
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","summary":"Ran with live transcript","comments":[]}`,
					},
				},
			})
			continue
		}
		if mode == "pi_auto_retry_during_backoff" && promptCount > 1 {
			_ = enc.Encode(map[string]any{"type": "response", "id": cmd["id"], "success": false, "error": "unexpected duplicate prompt"})
			continue
		}
		if mode == "already_processing_then_followup" && promptCount > 1 {
			if cmd["streamingBehavior"] != "followUp" {
				_ = enc.Encode(map[string]any{"type": "response", "id": cmd["id"], "success": false, "error": "Agent is already processing"})
				continue
			}
			_ = enc.Encode(map[string]any{"type": "response", "id": cmd["id"], "success": true})
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","summary":"Recovered via followUp","comments":[]}`,
					},
				},
			})
			continue
		}
		_ = enc.Encode(map[string]any{"type": "response", "id": cmd["id"], "success": true})

		if mode == "pi_auto_retry_during_backoff" && promptCount == 1 {
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":         "assistant",
						"stopReason":   "error",
						"errorMessage": "UND_ERR_SOCKET: other side closed",
						"content":      []any{},
					},
				},
			})
			time.Sleep(10 * time.Millisecond)
			_ = enc.Encode(map[string]any{"type": "auto_retry_start"})
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","summary":"Pi auto-retried","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "already_processing_then_followup" && promptCount == 1 {
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":         "assistant",
						"stopReason":   "error",
						"errorMessage": "UND_ERR_SOCKET: other side closed",
						"content":      []any{},
					},
				},
			})
			continue
		}

		if mode == "too_many_turns" {
			for i := 0; i < 5; i++ {
				_ = enc.Encode(map[string]any{"type": "turn_start"})
			}
			continue
		}

		if mode == "write_and_fail" {
			// Simulate an agent that starts editing the workspace and then dies
			// with a permanent model error (no retries).
			_ = os.WriteFile("wip-edit.txt", []byte("wip\n"), 0o600)
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":         "assistant",
						"stopReason":   "error",
						"errorMessage": "401 Unauthorized",
						"content":      []any{},
					},
				},
			})
			continue
		}

		if mode == "model_error" {
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":         "assistant",
						"stopReason":   "error",
						"errorMessage": "401 Unauthorized",
						"content":      []any{},
					},
				},
			})
			continue
		}

		if mode == "transient_socket_then_ok" && promptCount == 1 {
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":         "assistant",
						"stopReason":   "error",
						"errorMessage": "UND_ERR_SOCKET: other side closed",
						"content":      []any{},
					},
				},
			})
			continue
		}

		if mode == "bad_format_then_ok" && promptCount == 1 {
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": "Everything looks great, LGTM!",
					},
				},
			})
			continue
		}

		if (mode == "bad_json_then_ok" || mode == "bad_json_write_branch_then_ok") && promptCount == 1 {
			// Malformed JSON: unescaped double quotes inside "summary".
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","summary":"status:"active","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "bad_json_write_branch_then_ok" && promptCount == 2 {
			// Zero-edits continuation nudge: verify the expected prompt, then
			// emit malformed JSON again (no workspace edits) so the format nudge runs.
			msg, _ := cmd["message"].(string)
			if !strings.Contains(msg, "Use your file and bash tools") || strings.Contains(msg, "Do not run any more tools") {
				_ = enc.Encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":         "assistant",
							"stopReason":   "error",
							"errorMessage": "expected tool-enabled continuation prompt, got: " + msg,
							"content":      []any{},
						},
					},
				})
				continue
			}
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","summary":"status:"active","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "write_branch_plan_then_edit" {
			if promptCount == 1 {
				_ = enc.Encode(map[string]any{"type": "turn_start"})
				_ = enc.Encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":    "assistant",
							"content": "I have finished exploring the repo and will now plan the edits.",
						},
					},
				})
				continue
			}
			msg, _ := cmd["message"].(string)
			if !strings.Contains(msg, "Use your file and bash tools") || strings.Contains(msg, "Do not run any more tools") {
				_ = enc.Encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":         "assistant",
							"stopReason":   "error",
							"errorMessage": "expected tool-enabled continuation prompt, got: " + msg,
							"content":      []any{},
						},
					},
				})
				continue
			}
			_ = os.WriteFile("implemented.txt", []byte("done\n"), 0o600)
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"status":"COMPLETED","title":"feat: implement fix","summary":"Wrote implemented.txt","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "write_noop" {
			// Model reports NOOP with a clean worktree: nothing to commit.
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"status":"NOOP","title":"chore: nothing to do","summary":"The requested change is already in place","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "write_legacy_verdict_no_status" {
			// Legacy writer payload with only a verdict and no status: the
			// runner must fail closed after the format nudge.
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"APPROVE","title":"feat: legacy","summary":"legacy writer payload","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "write_completed_no_edits" {
			// Model reports COMPLETED on every turn without making any edits.
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": `{"status":"COMPLETED","title":"feat: claim edits","summary":"Claimed edits that were never made","comments":[]}`,
					},
				},
			})
			continue
		}

		if mode == "forbidden_paths_then_revert" || mode == "forbidden_paths_no_revert" {
			if promptCount == 1 {
				// Write-branch agent that edits a pkg file plus a forbidden
				// workflow file without bothering to mention the workflow edit.
				_ = os.MkdirAll(filepath.Join("pkg"), 0o755)
				_ = os.WriteFile(filepath.Join("pkg", "forbidden_edit.txt"), []byte("edit\n"), 0o600)
				_ = os.MkdirAll(filepath.Join(".github", "workflows"), 0o755)
				_ = os.WriteFile(filepath.Join(".github", "workflows", "ci.yaml"), []byte("name: ci\n"), 0o600)
				_ = enc.Encode(map[string]any{"type": "turn_start"})
				_ = enc.Encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":    "assistant",
							"content": `{"status":"COMPLETED","title":"feat: edit pkg","summary":"Edited pkg/forbidden_edit.txt","comments":[]}`,
						},
					},
				})
				continue
			}
			if promptCount == 2 {
				msg, _ := cmd["message"].(string)
				if !strings.Contains(msg, ".github/workflows/ci.yaml") || !strings.Contains(strings.ToLower(msg), "revert") {
					_ = enc.Encode(map[string]any{
						"type": "agent_end",
						"messages": []any{
							map[string]any{
								"role":         "assistant",
								"stopReason":   "error",
								"errorMessage": "expected forbidden-path nudge prompt listing the forbidden path, got: " + msg,
								"content":      []any{},
							},
						},
					})
					continue
				}
				if mode == "forbidden_paths_then_revert" {
					// Revert the forbidden workflow file only; leave the pkg edit.
					_ = os.Remove(filepath.Join(".github", "workflows", "ci.yaml"))
				}
				summary := "Documented workflow change needed: add a CI lint step; workflow file not committed"
				if mode == "forbidden_paths_no_revert" {
					summary = "Still wanted the workflow change; leaving the file in place"
				}
				_ = enc.Encode(map[string]any{"type": "turn_start"})
				_ = enc.Encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":    "assistant",
							"content": `{"status":"COMPLETED","title":"feat: edit pkg","summary":"` + summary + `","comments":[]}`,
						},
					},
				})
				continue
			}
			_ = enc.Encode(map[string]any{"type": "agent_end", "messages": []any{map[string]any{"role": "assistant", "stopReason": "error", "errorMessage": "unexpected prompt count", "content": []any{}}}})
			continue
		}

		if mode == "release_markdown" {
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": "# v0.1.0\n\n## Features\n- Added `release-draft`",
					},
				},
			})
			continue
		}

		if (mode == "transient_socket_then_ok" || mode == "bad_format_then_ok" || mode == "bad_json_then_ok" || mode == "bad_json_write_branch_then_ok") && promptCount > 1 {
			if sp, _ := cmd["systemPrompt"].(string); strings.TrimSpace(sp) == "" {
				_ = enc.Encode(map[string]any{
					"type": "agent_end",
					"messages": []any{
						map[string]any{
							"role":         "assistant",
							"stopReason":   "error",
							"errorMessage": "missing systemPrompt on follow-up",
							"content":      []any{},
						},
					},
				})
				continue
			}
			if mode == "bad_json_then_ok" || mode == "bad_json_write_branch_then_ok" {
				msg, _ := cmd["message"].(string)
				if !strings.Contains(msg, "Parse error:") {
					_ = enc.Encode(map[string]any{
						"type": "agent_end",
						"messages": []any{
							map[string]any{
								"role":         "assistant",
								"stopReason":   "error",
								"errorMessage": "missing Parse error in format nudge prompt",
								"content":      []any{},
							},
						},
					})
					continue
				}
				if !strings.Contains(msg, "invalid character") {
					_ = enc.Encode(map[string]any{
						"type": "agent_end",
						"messages": []any{
							map[string]any{
								"role":         "assistant",
								"stopReason":   "error",
								"errorMessage": "missing concrete parse error in format nudge prompt",
								"content":      []any{},
							},
						},
					})
					continue
				}
				if mode == "bad_json_write_branch_then_ok" && !strings.Contains(msg, `"comments": []`) {
					_ = enc.Encode(map[string]any{
						"type": "agent_end",
						"messages": []any{
							map[string]any{
								"role":         "assistant",
								"stopReason":   "error",
								"errorMessage": "missing comments: [] reminder in write-branch format nudge prompt",
								"content":      []any{},
							},
						},
					})
					continue
				}
			}
			summary := "Recovered cleanly"
			if mode == "bad_format_then_ok" || mode == "bad_json_then_ok" || mode == "bad_json_write_branch_then_ok" {
				summary = "Formatted after nudge"
			}
			var finalJSON string
			_ = enc.Encode(map[string]any{"type": "turn_start"})
			if mode == "bad_json_write_branch_then_ok" {
				// Land the edit the final format-nudge response claims so the
				// COMPLETED status is backed by an actual workspace change.
				_ = os.WriteFile("implemented.txt", []byte("done\n"), 0o600)
				finalJSON = `{"status":"COMPLETED","title":"feat: fix json nudge","summary":"` + summary + `","comments":[]}`
			} else {
				finalJSON = `{"verdict":"APPROVE","summary":"` + summary + `","comments":[]}`
			}
			_ = enc.Encode(map[string]any{
				"type": "agent_end",
				"messages": []any{
					map[string]any{
						"role":    "assistant",
						"content": finalJSON,
					},
				},
			})
			continue
		}

		_ = enc.Encode(map[string]any{"type": "turn_start"})
		_ = enc.Encode(map[string]any{"type": "tool_execution_start", "toolName": "read"})
		_ = enc.Encode(map[string]any{"type": "tool_execution_end", "result": map[string]any{"lines": 20}})
		sp, _ := cmd["systemPrompt"].(string)
		content := "Here is my review:\n```json\n" +
			`{"verdict":"REQUEST_CHANGES","summary":"Missing unit tests","comments":[{"path":"pkg/a.go","line":12,"severity":"error","body":"Add test"}]}` +
			"\n```"
		if strings.Contains(sp, "branch-writing coding agent") {
			// Write-branch runs get the status vocabulary; land a workspace edit
			// so the COMPLETED status is backed by an actual change.
			_ = os.WriteFile("agentrunner-helper-edit.txt", []byte("helper edit\n"), 0o600)
			content = `{"status":"COMPLETED","title":"feat: helper write","summary":"Edited agentrunner-helper-edit.txt","comments":[]}`
		}
		_ = enc.Encode(map[string]any{
			"type": "agent_end",
			"messages": []any{
				map[string]any{
					"role":    "assistant",
					"content": content,
				},
			},
		})
	}
	os.Exit(0)
}

type mockPoster struct {
	called         bool
	req            Request
	res            *Result
	openedPRNumber int
}

func (m *mockPoster) PostReview(_ context.Context, req Request, res *Result) error {
	m.called = true
	m.req = req
	if m.openedPRNumber > 0 {
		res.OpenedPRNumber = m.openedPRNumber
	}
	m.res = res
	return nil
}

func TestAssembleAgentsMDOrder(t *testing.T) {
	d1 := t.TempDir()
	d2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(d1, "15-toolchain.md"), []byte("toolchain"), 0o600)
	_ = os.WriteFile(filepath.Join(d2, "00-base.md"), []byte("base"), 0o600)
	_ = os.WriteFile(filepath.Join(d2, "20-deploy.md"), []byte("deploy"), 0o600)

	got, err := AssembleAgentsMD(d1, d2, filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("AssembleAgentsMD: %v", err)
	}
	want := "base\n\ntoolchain\n\ndeploy"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRunnerEndToEnd(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "AGENTS.md"), []byte("repo rules"), 0o600)
	eventPath := filepath.Join(ws, "event.json")
	_ = os.WriteFile(eventPath, []byte(`{"pull_request":{"number":42,"base":{"ref":"main"},"head":{"sha":"abc123"}},"repository":{"full_name":"org/repo"}}`), 0o600)

	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:           exe,
			PiArgs:          []string{"-test.run=TestHelperPiReview"},
			Model:           "claude-sonnet-4-5",
			GatewayEndpoint: "https://gateway.internal/v1",
			Limits:          v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "10s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    ws,
		EventPath:    eventPath,
		Instructions: "Ensure new functions have tests",
		FailOn:       "error",
		Output:       "pr-review",
	}, &logs)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if outcome.ExitCode != 1 || outcome.Result.Verdict != "REQUEST_CHANGES" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if outcome.SessionID == "" {
		t.Fatal("expected generated SessionID on Outcome")
	}
	if !poster.called || poster.req.PRNumber != 42 || poster.req.Repo != "org/repo" || poster.req.SessionID != outcome.SessionID {
		t.Fatalf("poster not called with enriched PR info & SessionID: %+v", poster)
	}
	if !strings.Contains(logs.String(), "::group::Tool: read") || !strings.Contains(logs.String(), "::endgroup::") {
		t.Fatalf("expected ::group:: logs, got:\n%s", logs.String())
	}
}

func TestRunnerMaxTurnsExceeded(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "too_many_turns")

	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 2, MaxDuration: (5 * time.Second).String()},
		},
	}

	_, err = runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check everything",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "maxTurns") {
		t.Fatalf("expected maxTurns error, got %v", err)
	}
}

func TestWritePiConfigDir(t *testing.T) {
	dir, err := writePiConfigDir(Config{
		Model:           "flint",
		GatewayEndpoint: "http://host.docker.internal:11500/v1",
		Limits: v1alpha1.LimitsSpec{
			ContextWindow: 262144,
			MaxTokens:     32768,
		},
		Attribution: map[string]string{
			"sessionName": "x-custom-session-name",
		},
	}, Request{
		Repo:     "my-org/my-repo",
		RunID:    "999",
		PRNumber: 17,
	}, "base instructions", "secret-tok\n", "sess-uuid-42", "suggest", "my-org/my-repo#17", nil)
	if err != nil {
		t.Fatalf("writePiConfigDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	agentsRaw, err := os.ReadFile(filepath.Join(dir, "AGENTS.md"))
	if err != nil || strings.TrimSpace(string(agentsRaw)) != "base instructions" {
		t.Fatalf("unexpected AGENTS.md: %q err=%v", string(agentsRaw), err)
	}

	modelsRaw, err := os.ReadFile(filepath.Join(dir, "models.json"))
	if err != nil {
		t.Fatalf("reading models.json: %v", err)
	}
	var parsed piModelsFile
	if err := json.Unmarshal(modelsRaw, &parsed); err != nil {
		t.Fatalf("unmarshaling models.json: %v", err)
	}
	gw, ok := parsed.Providers["gateway"]
	if !ok {
		t.Fatalf("expected gateway provider, got %+v", parsed.Providers)
	}
	if gw.BaseURL != "http://host.docker.internal:11500/v1" || gw.API != "openai-completions" || gw.APIKey != "secret-tok" || !gw.AuthHeader {
		t.Fatalf("unexpected provider config: %+v", gw)
	}
	if gw.Headers["Authorization"] != "Bearer secret-tok" {
		t.Fatalf("unexpected Authorization header: %q", gw.Headers["Authorization"])
	}
	if gw.Headers["x-github-repo"] != "my-org/my-repo" || gw.Headers["x-github-pr"] != "17" ||
		gw.Headers["x-session-id"] != "sess-uuid-42" || gw.Headers["x-session-kind"] != "suggest" ||
		gw.Headers["x-custom-session-name"] != "my-org/my-repo#17" {
		t.Fatalf("unexpected attribution headers: %+v", gw.Headers)
	}
	if len(gw.Models) != 1 || gw.Models[0].ID != "flint" || gw.Models[0].Compat.MaxTokensField != "max_tokens" {
		t.Fatalf("unexpected model config: %+v", gw.Models)
	}
	if gw.Models[0].ContextWindow != 262144 || gw.Models[0].MaxTokens != 32768 {
		t.Fatalf("unexpected token limits in model config: %+v", gw.Models[0])
	}
}

func TestRunnerModelErrorSurfaced(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "model_error")

	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check everything",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "401 Unauthorized") {
		t.Fatalf("expected surfaced model error, got %v", err)
	}
	if outcome == nil || outcome.SessionID == "" {
		t.Fatalf("expected non-empty SessionID on error outcome, got %+v", outcome)
	}
}

func TestRunnerTransientTransportRetry(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "transient_socket_then_ok")

	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster:       poster,
		RetryBackoff: time.Millisecond,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check everything",
		Output:       "pr-review",
		Repo:         "org/repo",
		PRNumber:     3,
	}, &logs)
	if err != nil {
		t.Fatalf("expected transient transport retry to recover, got %v", err)
	}
	if outcome.Result.Verdict != "APPROVE" || outcome.ExitCode != 0 || outcome.Turns != 2 {
		t.Fatalf("unexpected outcome after retry: %+v", outcome)
	}
	if !poster.called {
		t.Fatal("expected poster to be called after recovery")
	}
	if !strings.Contains(logs.String(), "retrying in-session (1/2)") {
		t.Fatalf("expected retry log line, got:\n%s", logs.String())
	}

	t.Run("disabled when MaxTransportRetries is zero", func(t *testing.T) {
		zero := 0
		noRetryRunner := &Runner{
			Config: Config{
				PiBin:  exe,
				PiArgs: []string{"-test.run=TestHelperPiReview"},
				Limits: v1alpha1.LimitsSpec{
					MaxTurns:            5,
					MaxDuration:         "5s",
					MaxTransportRetries: &zero,
				},
			},
			RetryBackoff: time.Millisecond,
		}
		_, err := noRetryRunner.Run(context.Background(), Request{
			Workspace:    t.TempDir(),
			Instructions: "Check everything",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "UND_ERR_SOCKET") {
			t.Fatalf("expected immediate UND_ERR_SOCKET error when retries=0, got %v", err)
		}
	})
}

func TestRunnerFormatNudge(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "bad_format_then_ok")

	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check everything",
		Output:       "pr-review",
		Repo:         "org/repo",
		PRNumber:     9,
	}, &logs)
	if err != nil {
		t.Fatalf("expected format nudge to recover, got %v", err)
	}
	if outcome.Result.Verdict != "APPROVE" || outcome.Result.Summary != "Formatted after nudge" || outcome.Turns != 2 {
		t.Fatalf("unexpected outcome after nudge: %+v", outcome)
	}
	if !poster.called {
		t.Fatal("expected poster to be called after format nudge")
	}
	if !strings.Contains(logs.String(), "nudging once in-session") {
		t.Fatalf("expected nudge log line, got:\n%s", logs.String())
	}

	t.Run("respects MaxTurns budget", func(t *testing.T) {
		budgetRunner := &Runner{
			Config: Config{
				PiBin:  exe,
				PiArgs: []string{"-test.run=TestHelperPiReview"},
				Limits: v1alpha1.LimitsSpec{MaxTurns: 1, MaxDuration: "5s"},
			},
		}
		_, err := budgetRunner.Run(context.Background(), Request{
			Workspace:    t.TempDir(),
			Instructions: "Check everything",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "no valid review result JSON") {
			t.Fatalf("expected JSON parse error without exceeding MaxTurns=1, got %v", err)
		}
	})
}

func TestRunnerFormatNudgeIncludesParseError(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "bad_json_then_ok")

	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check everything",
		Output:       "pr-review",
		Repo:         "org/repo",
		PRNumber:     9,
	}, &logs)
	if err != nil {
		// The helper errors out when the format-nudge prompt is missing the
		// concrete parse error.
		t.Fatalf("expected format nudge with parse error to recover, got %v", err)
	}
	if outcome.Result.Verdict != "APPROVE" || outcome.Result.Summary != "Formatted after nudge" {
		t.Fatalf("unexpected outcome after nudge: %+v", outcome)
	}
	if !poster.called {
		t.Fatal("expected poster to be called after format nudge")
	}
	if !strings.Contains(logs.String(), "nudging once in-session") {
		t.Fatalf("expected nudge log line, got:\n%s", logs.String())
	}
}

func TestRunnerWriteBranchFormatNudgeIncludesParseError(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "bad_json_write_branch_then_ok")

	_, repo := initTestRepoWithBareRemote(t)
	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		IssueNumber:  53,
	}, &logs)
	if err != nil {
		t.Fatalf("expected write-branch format nudge with parse error to recover, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome.Turns != 3 || outcome.Result.Title != "feat: fix json nudge" || outcome.Result.Summary != "Formatted after nudge" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if !poster.called {
		t.Fatal("expected poster to be called")
	}
	if !strings.Contains(logs.String(), "nudging once in-session") {
		t.Fatalf("expected nudge log line, got:\n%s", logs.String())
	}
}

func TestRunnerTransportRetryRaceRecovery(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		helperMode  string
		backoff     time.Duration
		wantSummary string
		wantLog     string
	}{
		{
			name:        "awaits pi internal auto_retry_start during backoff",
			helperMode:  "pi_auto_retry_during_backoff",
			backoff:     500 * time.Millisecond,
			wantSummary: "Pi auto-retried",
			wantLog:     "pi became active during backoff (auto_retry_start)",
		},
		{
			name:        "falls back to streamingBehavior=followUp when pi still processing",
			helperMode:  "already_processing_then_followup",
			backoff:     time.Millisecond,
			wantSummary: "Recovered via followUp",
			wantLog:     "streamingBehavior=followUp",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GO_WANT_REVIEW_HELPER", "1")
			t.Setenv("HELPER_MODE", tc.helperMode)

			poster := &mockPoster{}
			runner := &Runner{
				Config: Config{
					PiBin:  exe,
					PiArgs: []string{"-test.run=TestHelperPiReview"},
					Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
				},
				Poster:       poster,
				RetryBackoff: tc.backoff,
			}

			var logs bytes.Buffer
			outcome, err := runner.Run(context.Background(), Request{
				Workspace:    t.TempDir(),
				Instructions: "Check everything",
				Output:       "pr-review",
				Repo:         "org/repo",
				PRNumber:     11,
			}, &logs)
			if err != nil {
				t.Fatalf("Run(%s) failed: %v\nlogs:\n%s", tc.helperMode, err, logs.String())
			}
			if outcome.Result.Verdict != "APPROVE" || outcome.Result.Summary != tc.wantSummary {
				t.Fatalf("unexpected outcome: %+v", outcome.Result)
			}
			if !poster.called {
				t.Fatal("expected poster to be called after recovery")
			}
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("expected log substring %q, got:\n%s", tc.wantLog, logs.String())
			}
		})
	}
}

func TestRunnerReleaseDraftMarkdown(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "release_markdown")

	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Draft release notes for v0.1.0",
		Output:       OutputReleaseDraft,
		Repo:         "org/repo",
		Tag:          "v0.1.0",
	}, nil)
	if err != nil {
		t.Fatalf("Run release-draft failed: %v", err)
	}
	if outcome.Result.Title != "v0.1.0" || !strings.Contains(outcome.Result.Body, "Added `release-draft`") {
		t.Fatalf("unexpected release result: %+v", outcome.Result)
	}
	if !poster.called || poster.req.Output != OutputReleaseDraft || poster.req.Tag != "v0.1.0" {
		t.Fatalf("expected poster called with release-draft request, got %+v", poster)
	}
}

func TestResolvePreviousTag(t *testing.T) {
	runGit := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		full := append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	t.Run("no prior tag returns empty string", func(t *testing.T) {
		repo := t.TempDir()
		runGit(t, repo, "init")
		if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("init\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "README.md")
		runGit(t, repo, "commit", "-m", "initial commit")
		runGit(t, repo, "tag", "v0.1.0")

		if got := resolvePreviousTag(context.Background(), repo, "v0.1.0"); got != "" {
			t.Fatalf("expected empty previous tag, got %q", got)
		}
	})

	t.Run("annotated and lightweight tags resolve previous tag", func(t *testing.T) {
		repo := t.TempDir()
		runGit(t, repo, "init")
		if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("one\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "file.txt")
		runGit(t, repo, "commit", "-m", "first")
		runGit(t, repo, "tag", "v0.1.0") // lightweight

		if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("two\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "file.txt")
		runGit(t, repo, "commit", "-m", "second")
		runGit(t, repo, "tag", "-a", "v0.2.0", "-m", "release v0.2.0") // annotated

		if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("three\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "file.txt")
		runGit(t, repo, "commit", "-m", "third")
		runGit(t, repo, "tag", "v0.3.0") // lightweight

		if got := resolvePreviousTag(context.Background(), repo, "v0.2.0"); got != "v0.1.0" {
			t.Fatalf("resolvePreviousTag(annotated v0.2.0) = %q, want v0.1.0", got)
		}
		if got := resolvePreviousTag(context.Background(), repo, "v0.3.0"); got != "v0.2.0" {
			t.Fatalf("resolvePreviousTag(lightweight v0.3.0) = %q, want v0.2.0", got)
		}
		if got := resolvePreviousTag(context.Background(), repo, ""); got != "v0.2.0" {
			t.Fatalf("resolvePreviousTag(HEAD fallback) = %q, want v0.2.0", got)
		}
		if got := resolvePreviousTag(context.Background(), repo, "--help"); got != "v0.2.0" {
			t.Fatalf("resolvePreviousTag(--help fallback) = %q, want v0.2.0", got)
		}
	})
}

func TestResolvePreviousTagDetachedReleaseCommits(t *testing.T) {
	runGit := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		full := append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	repo := t.TempDir()
	runGit(t, repo, "init", "-b", "main")

	writeFile := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(name, content, msg string) {
		t.Helper()
		writeFile(name, content)
		runGit(t, repo, "add", name)
		runGit(t, repo, "commit", "-m", msg)
	}
	// cutRelease tags a new detached commit off the current main tip,
	// mirroring scripts/release.sh, then returns to main.
	cutRelease := func(tag, msg string) {
		t.Helper()
		runGit(t, repo, "checkout", "--detach", "HEAD")
		commit("release-"+tag+".txt", tag+"\n", msg)
		runGit(t, repo, "tag", tag)
		runGit(t, repo, "checkout", "main")
	}

	commit("main.txt", "main 1\n", "main commit 1")
	cutRelease("v0.1.0", "release v0.1.0")
	commit("main.txt", "main 2\n", "main commit 2")
	cutRelease("v0.1.1", "release v0.1.1")
	commit("main.txt", "main 3\n", "main commit 3")
	cutRelease("v0.1.2", "release v0.1.2")
	// Floating major tag pointing at main; it must be ignored.
	runGit(t, repo, "tag", "v0")

	if got := resolvePreviousTag(context.Background(), repo, "v0.1.2"); got != "v0.1.1" {
		t.Fatalf("resolvePreviousTag(detached v0.1.2) = %q, want v0.1.1", got)
	}
	if got := resolvePreviousTag(context.Background(), repo, "v0.1.1"); got != "v0.1.0" {
		t.Fatalf("resolvePreviousTag(detached v0.1.1) = %q, want v0.1.0", got)
	}
	// currentTag is not itself in the tag list yet; still resolves by semver.
	if got := resolvePreviousTag(context.Background(), repo, "v0.1.3"); got != "v0.1.2" {
		t.Fatalf("resolvePreviousTag(untagged v0.1.3) = %q, want v0.1.2", got)
	}
}

func TestResolvePreviousTagNonSemverFallback(t *testing.T) {
	runGit := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		full := append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	repo := t.TempDir()
	runGit(t, repo, "init", "-b", "main")

	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "file.txt")
	runGit(t, repo, "commit", "-m", "first")
	runGit(t, repo, "tag", "release-1")

	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "file.txt")
	runGit(t, repo, "commit", "-m", "second")
	runGit(t, repo, "tag", "release-2")

	// Non-semver tags are not resolved via the semver path; git describe fallback applies.
	if got := resolvePreviousTag(context.Background(), repo, "release-2"); got != "release-1" {
		t.Fatalf("resolvePreviousTag(non-semver release-2) = %q, want release-1", got)
	}
}

func TestSelectDefaultSystemPrompt(t *testing.T) {
	cases := []struct {
		name   string
		mode   string
		output string
		want   string
	}{
		{"default reviewer", v1alpha1.AgentModeReadOnly, OutputPRReview, DefaultReviewerSystemPrompt},
		{"mode suggest", v1alpha1.AgentModeSuggest, OutputPRReview, DefaultSuggestSystemPrompt},
		{"output suggest", v1alpha1.AgentModeReadOnly, OutputSuggest, DefaultSuggestSystemPrompt},
		{"mode write-branch", v1alpha1.AgentModeWriteBranch, OutputBranchCommit, DefaultWriteBranchSystemPrompt},
		{"write-branch non-write output keeps reviewer prompt", v1alpha1.AgentModeWriteBranch, OutputStdout, DefaultReviewerSystemPrompt},
		{"write-branch suggest output keeps suggest prompt", v1alpha1.AgentModeWriteBranch, OutputSuggest, DefaultSuggestSystemPrompt},
		{"output revert-pr", v1alpha1.AgentModeWriteBranch, OutputRevertPR, DefaultWriteBranchSystemPrompt},
		{"release draft takes precedence", v1alpha1.AgentModeSuggest, OutputReleaseDraft, DefaultReleaseNotesSystemPrompt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectDefaultSystemPrompt(tc.mode, tc.output); got != tc.want {
				t.Fatalf("selectDefaultSystemPrompt(%q, %q) did not match expected prompt", tc.mode, tc.output)
			}
		})
	}
}

func TestSelectFormatNudgePrompt(t *testing.T) {
	cases := []struct {
		name   string
		mode   string
		output string
		want   string
	}{
		{"default reviewer", v1alpha1.AgentModeReadOnly, OutputPRReview, formatNudgePrompt},
		{"mode suggest", v1alpha1.AgentModeSuggest, OutputPRReview, formatSuggestNudgePrompt},
		{"output suggest", v1alpha1.AgentModeReadOnly, OutputSuggest, formatSuggestNudgePrompt},
		{"write-branch branch-commit", v1alpha1.AgentModeWriteBranch, OutputBranchCommit, formatWriteBranchNudgePrompt},
		{"write-branch revert-pr", v1alpha1.AgentModeWriteBranch, OutputRevertPR, formatWriteBranchNudgePrompt},
		{"write-branch stdout keeps reviewer nudge", v1alpha1.AgentModeWriteBranch, OutputStdout, formatNudgePrompt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectFormatNudgePrompt(tc.mode, tc.output); got != tc.want {
				t.Fatalf("selectFormatNudgePrompt(%q, %q) did not match expected prompt", tc.mode, tc.output)
			}
		})
	}
}

func TestFormatNudgeWithParseError(t *testing.T) {
	base := "BASE_NUDGE_PROMPT"

	// Real syntax error shape: unescaped quotes inside "summary".
	_, syntaxErr := ExtractReviewResult(`{"verdict":"APPROVE","summary":"status:"active","comments":[]}`, OutputPRReview)
	if syntaxErr == nil {
		t.Fatal("expected syntax error")
	}

	// Real type-error shape: comments entries that are not objects.
	_, typeErr := ExtractReviewResult(`{"verdict":"APPROVE","summary":"x","comments":[7]}`, OutputPRReview)
	if typeErr == nil {
		t.Fatal("expected type error")
	}

	// Plain error shape: successful parse that lacked a verdict carries no
	// parse error at all.
	plainErr := fmt.Errorf("no valid review result JSON found in assistant output")

	// Syntax errors keep the double-quote-escaping reminder.
	got := formatNudgeWithParseError(base, syntaxErr, false)
	for _, want := range []string{base, "Parse error: ", "invalid character", `escape any double quotes inside "summary"`} {
		if !strings.Contains(got, want) {
			t.Errorf("non-write-branch syntax nudge missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, `"comments": []`) {
		t.Errorf("non-write-branch nudge should not mention comments: []:\n%s", got)
	}

	// Type errors and plain errors do NOT get the quote-escape reminder; they
	// get a generic fix prompt instead.
	for _, err := range []error{typeErr, plainErr} {
		got := formatNudgeWithParseError(base, err, false)
		if strings.Contains(got, `escape any double quotes`) {
			t.Errorf("nudge for %v should not carry the quote-escape reminder:\n%s", err, got)
		}
		if !strings.Contains(got, "Fix the JSON error above") {
			t.Errorf("nudge for %v missing generic fix wording:\n%s", err, got)
		}
	}
	// Write-branch runs always get the comments: [] reminder, whatever the error shape.
	for _, err := range []error{syntaxErr, typeErr, plainErr} {
		got := formatNudgeWithParseError(base, err, true)
		for _, want := range []string{base, "Parse error: ", `"comments": []`} {
			if !strings.Contains(got, want) {
				t.Errorf("write-branch nudge missing %q:\n%s", want, got)
			}
		}
	}

	gotWrite := formatNudgeWithParseError(base, syntaxErr, true)
	if !strings.Contains(gotWrite, `escape any double quotes inside "summary"`) {
		t.Errorf("write-branch syntax nudge missing quote-escape reminder:\n%s", gotWrite)
	}
}

func TestRunnerWriteOutputRejectsDirtyWorkspace(t *testing.T) {
	_, repo := initTestRepoWithBareRemote(t)

	// Leave an untracked file in the workspace before running a write output.
	if err := os.WriteFile(filepath.Join(repo, "stray-artifact.tmp"), []byte("leftover\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &Runner{
		Config: Config{
			PiBin: filepath.Join(t.TempDir(), "nonexistent-pi"),
			Mode:  v1alpha1.AgentModeWriteBranch,
		},
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Fix tests",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-dirty",
		PRNumber:     19,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "pre-existing uncommitted changes") {
		t.Fatalf("expected dirty workspace error before starting pi, got %v", err)
	}
	if outcome == nil || outcome.PRNumber != 19 {
		t.Fatalf("expected PRNumber=19 preserved on early dirty-workspace error outcome, got %+v", outcome)
	}

	_, nonGitErr := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Fix tests",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-nongit",
	}, nil)
	if nonGitErr == nil || !strings.Contains(nonGitErr.Error(), "checking workspace git status") {
		t.Fatalf("expected git status failure before starting pi on non-git workspace, got %v", nonGitErr)
	}
}

func TestRunnerWriteOutputAllowDirtyProceedsPastDirtyWorkspaceGuard(t *testing.T) {
	_, repo := initTestRepoWithBareRemote(t)

	// Leave an untracked file in the workspace before running a write output.
	if err := os.WriteFile(filepath.Join(repo, "stray-artifact.tmp"), []byte("leftover\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &Runner{
		Config: Config{
			PiBin: filepath.Join(t.TempDir(), "nonexistent-pi"),
			Mode:  v1alpha1.AgentModeWriteBranch,
		},
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Fix tests",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-dirty",
		PRNumber:     19,
		AllowDirty:   true,
	}, nil)
	if err == nil || strings.Contains(err.Error(), "pre-existing uncommitted changes") {
		t.Fatalf("expected run to pass the dirty-workspace guard when AllowDirty=true, got %v", err)
	}
	if outcome == nil || outcome.PRNumber != 19 {
		t.Fatalf("expected PRNumber=19 preserved on mid-run outcome, got %+v", outcome)
	}
}

func TestBuildChildEnvStripsSidecarSecrets(t *testing.T) {
	t.Setenv("SESSION_SINK_TOKEN", "sink-top-secret")
	t.Setenv("AGENT_GATEWAY_TOKEN", "gateway-top-secret")
	t.Setenv("AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS", "mcp-top-secret")

	env := buildChildEnv(Config{Model: "gpt-test", Provider: "gateway"}, Request{Repo: "org/repo", RunID: "123"}, "/tmp/pi-dir")
	for _, entry := range env {
		if strings.HasPrefix(entry, "SESSION_SINK_TOKEN=") ||
			strings.HasPrefix(entry, "AGENT_GATEWAY_TOKEN=") ||
			strings.HasPrefix(entry, "AGENTRUNNER_MCP_TOKEN_") {
			t.Fatalf("child env leaked sidecar secret %q", entry)
		}
	}
	foundDir := false
	foundRepo := false
	for _, entry := range env {
		if entry == "PI_CODING_AGENT_DIR=/tmp/pi-dir" {
			foundDir = true
		}
		if entry == "AGENT_GITHUB_REPO=org/repo" {
			foundRepo = true
		}
	}
	if !foundDir || !foundRepo {
		t.Fatalf("expected PI_CODING_AGENT_DIR and AGENT_GITHUB_REPO in child env, got %v", env)
	}
}

func TestWritePiConfigDirWritesMCPJSON(t *testing.T) {
	t.Setenv("AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS", "mcp-secret-tok")

	dir, err := writePiConfigDir(Config{
		MCPServers: []MCPServerConfig{
			{
				Name:         "internal-docs",
				URL:          "http://docs-mcp.platform.svc.cluster.local:8080/mcp",
				Headers:      map[string]string{"X-Org": "example"},
				AuthTokenEnv: "AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS",
			},
			{
				Name:    "local-tool",
				Command: "/usr/local/bin/local-tool",
				Args:    []string{"--stdio"},
			},
		},
	}, Request{}, "", "", "", "", "", nil)
	if err != nil {
		t.Fatalf("writePiConfigDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	raw, err := os.ReadFile(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("reading mcp.json: %v", err)
	}
	var parsed struct {
		MCPServers map[string]struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Command string            `json:"command"`
			Args    []string          `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshaling mcp.json: %v", err)
	}
	docs, ok := parsed.MCPServers["internal-docs"]
	if !ok || docs.URL != "http://docs-mcp.platform.svc.cluster.local:8080/mcp" ||
		docs.Headers["Authorization"] != "Bearer mcp-secret-tok" || docs.Headers["X-Org"] != "example" {
		t.Fatalf("unexpected remote HTTP mcp.json entry: %+v", docs)
	}
	local, ok := parsed.MCPServers["local-tool"]
	if !ok || local.Command != "/usr/local/bin/local-tool" || len(local.Args) != 1 || local.Args[0] != "--stdio" {
		t.Fatalf("unexpected stdio mcp.json entry: %+v", local)
	}
}

func TestWritePiConfigDirWarnsOnEmptyMCPAuthTokenEnv(t *testing.T) {
	t.Setenv("AGENTRUNNER_MCP_TOKEN_EMPTY", "")
	const unsetEnv = "AGENTRUNNER_MCP_TOKEN_DEFINITELY_UNSET"
	if v, ok := os.LookupEnv(unsetEnv); ok && strings.TrimSpace(v) != "" {
		t.Skip("environment unexpectedly sets " + unsetEnv)
	}

	var buf bytes.Buffer
	dir, err := writePiConfigDir(Config{
		MCPServers: []MCPServerConfig{
			{
				Name:         "empty-token",
				URL:          "http://empty-mcp.platform.svc.cluster.local:8080/mcp",
				AuthTokenEnv: "AGENTRUNNER_MCP_TOKEN_EMPTY",
			},
			{
				Name:         "unset-token",
				URL:          "http://unset-mcp.platform.svc.cluster.local:8080/mcp",
				AuthTokenEnv: unsetEnv,
			},
		},
	}, Request{}, "", "", "", "", "", &buf)
	if err != nil {
		t.Fatalf("writePiConfigDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	out := buf.String()
	for _, want := range []string{
		`MCP server "empty-token"`, `AuthTokenEnv "AGENTRUNNER_MCP_TOKEN_EMPTY"`,
		`MCP server "unset-token"`, `AuthTokenEnv "` + unsetEnv + `"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected warning containing %q, got %q", want, out)
		}
	}

	raw, err := os.ReadFile(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("reading mcp.json: %v", err)
	}
	if strings.Contains(string(raw), "Authorization") {
		t.Fatalf("expected mcp.json without Authorization headers, got %s", raw)
	}

	// Token present: no warning and the header is written.
	t.Setenv("AGENTRUNNER_MCP_TOKEN_PRESENT", "real-tok")
	buf.Reset()
	dir2, err := writePiConfigDir(Config{
		MCPServers: []MCPServerConfig{
			{
				Name:         "present-token",
				URL:          "http://present-mcp.platform.svc.cluster.local:8080/mcp",
				AuthTokenEnv: "AGENTRUNNER_MCP_TOKEN_PRESENT",
			},
		},
	}, Request{}, "", "", "", "", "", &buf)
	if err != nil {
		t.Fatalf("writePiConfigDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir2) }()
	if buf.Len() != 0 {
		t.Fatalf("expected no warning when token is present, got %q", buf.String())
	}
	raw2, err := os.ReadFile(filepath.Join(dir2, "mcp.json"))
	if err != nil {
		t.Fatalf("reading mcp.json: %v", err)
	}
	if !strings.Contains(string(raw2), "Bearer real-tok") {
		t.Fatalf("expected Authorization header with token, got %s", raw2)
	}
}

func TestRunnerBackfillsOpenedPRNumberInOutcomeAndArchive(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "")

	metaCh := make(chan SessionArchiveMetadata, 64)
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
			metaCh <- meta
			w.WriteHeader(http.StatusAccepted)
		})},
	}

	poster := &mockPoster{openedPRNumber: 43}
	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			Mode:                v1alpha1.AgentModeWriteBranch,
			SessionSinkEndpoint: "http://session-hub.local/v1/sessions",
		},
		Poster:            poster,
		SessionSinkClient: sinkClient,
	}

	_, repo := initTestRepoWithBareRemote(t)
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Solve issue #12",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		IssueNumber:  12,
		OpenPR:       true,
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	if outcome.PRNumber != 43 {
		t.Fatalf("outcome.PRNumber = %d, want 43", outcome.PRNumber)
	}

	meta := waitForClosedMeta(t, metaCh)
	if meta.PRNumber != 43 || meta.IssueNumber != 12 {
		t.Fatalf("unexpected uploaded archive metadata: pr=%d issue=%d", meta.PRNumber, meta.IssueNumber)
	}
	// Writer runs record the stamped run status, not a reviewer verdict.
	if meta.RunStatus != RunStatusCompleted {
		t.Fatalf("archive meta.RunStatus = %q, want %q", meta.RunStatus, RunStatusCompleted)
	}
	if meta.Verdict != "" {
		t.Fatalf("archive meta.Verdict = %q, want empty for writer runs", meta.Verdict)
	}
}

func TestRunnerWriteBranchNOOPCleanWorkspaceSucceeds(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_noop")

	_, repo := initTestRepoWithBareRemote(t)
	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Sync the rebased branch",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs)
	if err != nil {
		t.Fatalf("NOOP write run should succeed, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome.Status != RunStatusNOOP {
		t.Fatalf("outcome.Status = %q, want %q", outcome.Status, RunStatusNOOP)
	}
	if outcome.Result == nil || outcome.Result.Status != RunStatusNOOP || outcome.ExitCode != 0 {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if !poster.called || poster.res == nil || poster.res.Status != RunStatusNOOP {
		t.Fatalf("poster should receive the NOOP result: %+v", poster)
	}
}

func TestRunnerWriteBranchCompletedNoEditsNudgesThenFails(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_completed_no_edits")

	_, repo := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: &GhPoster{TokenFile: tokenFile},
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested change",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		TargetBranch: "bot/fake-status",
	}, &logs)
	if err == nil || !strings.Contains(err.Error(), "no workspace changes") {
		t.Fatalf("expected no-workspace-changes failure, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome == nil || outcome.Status != RunStatusFailed {
		t.Fatalf("outcome.Status = %v, want %q", outcome, RunStatusFailed)
	}
	if outcome.Turns != 2 {
		t.Fatalf("expected exactly one corrective nudge (turns=2), got %+v", outcome)
	}
	if !strings.Contains(logs.String(), "reported COMPLETED but workspace has no edits") {
		t.Fatalf("expected corrective nudge log message, got:\n%s", logs.String())
	}
}

func TestRunnerWriteBranchLegacyVerdictFailsClosed(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_legacy_verdict_no_status")

	_, repo := initTestRepoWithBareRemote(t)
	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested change",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs)
	if err == nil || !strings.Contains(err.Error(), `expected "COMPLETED" or "NOOP"`) {
		t.Fatalf("expected fail-closed status validation error, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome == nil || outcome.Status != RunStatusFailed {
		t.Fatalf("outcome.Status = %v, want %q", outcome, RunStatusFailed)
	}
	if poster.called {
		t.Fatal("poster must not be called when writer status stays invalid after nudges")
	}
	if !strings.Contains(logs.String(), "nudging") {
		t.Fatalf("expected nudge log messages, got:\n%s", logs.String())
	}
}

func TestWritePiConfigDirModelOverride(t *testing.T) {
	dir, err := writePiConfigDir(Config{
		Model:           "claude-sonnet-4-5",
		GatewayEndpoint: "https://gateway.internal/v1",
	}, Request{
		Model: "flint",
	}, "base instructions", "secret-tok", "sess-override-1", "review", "org/repo#1", nil)
	if err != nil {
		t.Fatalf("writePiConfigDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	modelsRaw, err := os.ReadFile(filepath.Join(dir, "models.json"))
	if err != nil {
		t.Fatalf("reading models.json: %v", err)
	}
	var parsed piModelsFile
	if err := json.Unmarshal(modelsRaw, &parsed); err != nil {
		t.Fatalf("unmarshaling models.json: %v", err)
	}
	gw, ok := parsed.Providers["gateway"]
	if !ok {
		t.Fatalf("expected gateway provider, got %+v", parsed.Providers)
	}
	if len(gw.Models) != 1 || gw.Models[0].ID != "flint" || gw.Models[0].Name != "flint" {
		t.Fatalf("expected models.json to use overridden model flint, got %+v", gw.Models)
	}
}

func TestRunnerRejectsModelOverrideNotAllowed(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	for _, tc := range []struct {
		name          string
		cfg           Config
		req           Request
		wantErrSubstr string
	}{
		{
			name:          "no allowedModels configured",
			cfg:           Config{PiBin: exe, PiArgs: []string{"-test.run=TestHelperPiReview"}, Model: "claude-sonnet-4-5"},
			req:           Request{Workspace: t.TempDir(), Instructions: "check tests", Model: "flint"},
			wantErrSubstr: "flint",
		},
		{
			name:          "override not in allowedModels",
			cfg:           Config{PiBin: exe, PiArgs: []string{"-test.run=TestHelperPiReview"}, Model: "claude-sonnet-4-5", AllowedModels: []string{"gpt-4o"}},
			req:           Request{Workspace: t.TempDir(), Instructions: "check tests", Model: "flint"},
			wantErrSubstr: "flint",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &Runner{Config: tc.cfg}
			_, err := runner.Run(context.Background(), tc.req, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("expected model override rejection error containing %q, got %v", tc.wantErrSubstr, err)
			}
		})
	}
}

func TestBuildChildEnvModelOverride(t *testing.T) {
	// Isolate from inherited env (e.g. the harness's own PI_MODEL/PI_PROVIDER).
	t.Setenv("PI_MODEL", "")
	t.Setenv("PI_PROVIDER", "")
	cfg := Config{Model: "claude-sonnet-4-5", AllowedModels: []string{"flint"}}
	env := buildChildEnv(cfg, Request{Repo: "org/repo", Model: "flint"}, "/tmp/pi-dir")
	var modelEnv string
	for _, entry := range env {
		if strings.HasPrefix(entry, "PI_MODEL=") {
			modelEnv = strings.TrimPrefix(entry, "PI_MODEL=")
		}
	}
	if modelEnv != "flint" {
		t.Fatalf("PI_MODEL = %q, want %q", modelEnv, "flint")
	}
	// no override: configured model is used
	env = buildChildEnv(cfg, Request{Repo: "org/repo"}, "/tmp/pi-dir")
	for _, entry := range env {
		if strings.HasPrefix(entry, "PI_MODEL=") {
			modelEnv = strings.TrimPrefix(entry, "PI_MODEL=")
		}
	}
	if modelEnv != "claude-sonnet-4-5" {
		t.Fatalf("PI_MODEL = %q, want %q", modelEnv, "claude-sonnet-4-5")
	}
}

func TestRunnerArchiveMetadataModelOverride(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	metaCh := make(chan SessionArchiveMetadata, 64)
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
			metaCh <- meta
			w.WriteHeader(http.StatusAccepted)
		})},
	}

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			Model:               "claude-sonnet-4-5",
			AllowedModels:       []string{"flint"},
			GatewayEndpoint:     "https://gateway.internal/v1",
			SessionSinkEndpoint: "http://session-hub.local/v1/sessions",
		},
		SessionSinkClient: sinkClient,
	}

	_, err = runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check everything",
		Model:        "flint",
		Repo:         "org/repo",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	meta := waitForClosedMeta(t, metaCh)
	if meta.Model != "flint" {
		t.Fatalf("archive metadata model = %q, want %q", meta.Model, "flint")
	}
}

// waitForClosedMeta reads uploaded metadata until the final status="closed"
// snapshot arrives, failing the test on timeout.
func waitForClosedMeta(t *testing.T, metaCh <-chan SessionArchiveMetadata) SessionArchiveMetadata {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case meta := <-metaCh:
			if meta.Status == "closed" {
				return meta
			}
		case <-timeout:
			t.Fatal(`expected a session archive metadata upload with status="closed"`)
		}
	}
}

func TestRunnerWriteBranchZeroEditsNudge(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_branch_plan_then_edit")

	_, repo := initTestRepoWithBareRemote(t)
	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		IssueNumber:  53,
	}, &logs)
	if err != nil {
		t.Fatalf("expected zero-edits continuation nudge to recover, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome.Turns != 2 || outcome.Result.Title != "feat: implement fix" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if outcome.Status != RunStatusCompleted {
		t.Fatalf("outcome.Status = %q, want %q", outcome.Status, RunStatusCompleted)
	}
	if !poster.called {
		t.Fatal("expected poster to be called")
	}
	if !strings.Contains(logs.String(), "workspace has no edits; nudging to implement changes") {
		t.Fatalf("expected continuation log message, got:\n%s", logs.String())
	}
	if _, statErr := os.Stat(filepath.Join(repo, "implemented.txt")); statErr != nil {
		t.Fatalf("expected implemented.txt in workspace after continuation: %v", statErr)
	}
}

func TestRunnerStreamsIncrementalActiveUploads(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_transcript")

	type receivedMeta struct {
		meta          SessionArchiveMetadata
		rawMeta       []byte
		transcript    string
		hasTranscript bool
	}
	var mu sync.Mutex
	var activeMetas []receivedMeta
	var closedMetas []receivedMeta

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var meta SessionArchiveMetadata
		var rawMeta []byte
		var transcript string
		hasTranscript := false
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				switch part.FormName() {
				case "metadata":
					rawMeta, _ = io.ReadAll(part)
					_ = json.Unmarshal(rawMeta, &meta)
				case "transcript":
					hasTranscript = true
					raw, err := io.ReadAll(part)
					if err != nil {
						continue
					}
					gz, err := gzip.NewReader(bytes.NewReader(raw))
					if err != nil {
						continue
					}
					content, err := io.ReadAll(gz)
					_ = gz.Close()
					if err != nil {
						continue
					}
					transcript = string(content)
				}
			}
		}
		rec := receivedMeta{meta: meta, rawMeta: rawMeta, transcript: transcript, hasTranscript: hasTranscript}
		mu.Lock()
		if meta.Status == "active" {
			activeMetas = append(activeMetas, rec)
		} else if meta.Status == "closed" {
			closedMetas = append(closedMetas, rec)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 25 * time.Millisecond,
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-session-stream",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	if outcome == nil || outcome.SessionID != "test-session-stream" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(activeMetas) == 0 {
		t.Fatalf("expected at least one status=\"active\" upload, got %d", len(activeMetas))
	}
	foundActiveWithTranscript := false
	for _, am := range activeMetas {
		if am.hasTranscript && strings.Contains(am.transcript, `"type":"event"`) {
			foundActiveWithTranscript = true
			break
		}
	}
	if !foundActiveWithTranscript {
		t.Fatalf("expected an incremental status=\"active\" upload with a gzipped transcript, got %+v", activeMetas)
	}
	if len(closedMetas) == 0 {
		t.Fatal("expected a final status=\"closed\" upload")
	}
	closed := closedMetas[len(closedMetas)-1]
	if !strings.Contains(string(closed.rawMeta), `"status":"closed"`) {
		t.Fatalf("closed wire metadata must carry status=closed, got %s", closed.rawMeta)
	}
	if closed.meta.EndReason == "" {
		t.Fatalf("expected closed upload to carry an endReason, got %+v", closed.meta)
	}
	if closed.hasTranscript || strings.Contains(closed.transcript, `"type":"event"`) {
		// The final closed upload re-read the transcript after the run finished;
		// it is allowed to carry the transcript, but must never crash.
		t.Logf("closed upload transcript present (allowed): %d bytes", len(closed.transcript))
	}
	for _, am := range activeMetas {
		if !strings.Contains(string(am.rawMeta), `"status":"active"`) {
			t.Fatalf("active wire metadata must carry status, got %s", am.rawMeta)
		}
		if strings.Contains(string(am.rawMeta), "ended_at") {
			t.Fatalf("active wire metadata must omit ended_at, got %s", am.rawMeta)
		}
		if strings.Contains(string(am.rawMeta), "end_reason") {
			t.Fatalf("active wire metadata must omit end_reason, got %s", am.rawMeta)
		}
		if am.meta.Status != "active" {
			t.Fatalf("active meta has wrong status %q", am.meta.Status)
		}
		if am.meta.EndReason != "" {
			t.Fatalf("active meta must omit empty end_reason, got %+v", am.meta)
		}
		if !am.meta.EndedAt.IsZero() {
			t.Fatalf("active meta must omit zero ended_at, got %+v", am.meta)
		}
		if am.meta.StartedAt.IsZero() {
			t.Fatalf("active meta must carry started_at, got %+v", am.meta)
		}
	}
}

// TestRunnerActiveUploadsCarryLiveTurnsAndStats verifies issue #379: during a
// multi-turn run, status="active" archive uploads carry the live turn count
// and non-zero stats.tokens/stats.toolCalls before the run closes, and the
// final closed upload's turn total is not doubled by post-stream
// reconciliation.
func TestRunnerActiveUploadsCarryLiveTurnsAndStats(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "live_progress")

	var mu sync.Mutex
	var activeMetas []SessionArchiveMetadata
	var closedMetas []SessionArchiveMetadata

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var meta SessionArchiveMetadata
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "metadata" {
					raw, _ := io.ReadAll(part)
					_ = json.Unmarshal(raw, &meta)
				}
			}
		}
		mu.Lock()
		switch meta.Status {
		case "active":
			activeMetas = append(activeMetas, meta)
		case "closed":
			closedMetas = append(closedMetas, meta)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 25 * time.Millisecond,
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-session-live-progress",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	if outcome == nil {
		t.Fatal("expected an outcome")
	}

	mu.Lock()
	defer mu.Unlock()

	// Live turns: some active upload must carry the intermediate count while
	// the stream was still open.
	sawLiveTurn := false
	for _, am := range activeMetas {
		if am.Turns == 1 {
			sawLiveTurn = true
			break
		}
	}
	if !sawLiveTurn {
		turnsSeen := make([]int, 0, len(activeMetas))
		for _, am := range activeMetas {
			turnsSeen = append(turnsSeen, am.Turns)
		}
		t.Fatalf("expected an active upload with live turns=1 during the stream, saw turns %v", turnsSeen)
	}

	// Live stats: the same active upload must carry non-zero
	// stats.tokens/stats.toolCalls from the cached pi session stats.
	sawLiveStats := false
	for _, am := range activeMetas {
		tokens, ok := am.Stats["tokens"].(map[string]any)
		if !ok || tokens["total"] == nil {
			continue
		}
		if tc, ok := am.Stats["toolCalls"].(float64); ok && tc > 0 {
			sawLiveStats = true
			break
		}
	}
	if !sawLiveStats {
		t.Fatalf("expected an active upload with non-zero stats.tokens/stats.toolCalls, got %d active uploads", len(activeMetas))
	}

	// No double-count: the helper emits exactly two turn_start events, so the
	// closed total must be 2 (not 4 from a post-stream Add on top of the
	// in-loop increments), and the outcome must agree.
	if len(closedMetas) == 0 {
		t.Fatal("expected a final status=\"closed\" upload")
	}
	closed := closedMetas[len(closedMetas)-1]
	if closed.Turns != 2 {
		t.Fatalf("closed upload turns = %d, want 2 (no double-count)", closed.Turns)
	}
	if outcome.Turns != 2 {
		t.Fatalf("outcome turns = %d, want 2", outcome.Turns)
	}
	if closed.Stats == nil {
		t.Fatal("closed upload must carry the final session stats")
	}
}

func TestRunnerLiveMetricsUploadDuringActiveRun(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_transcript_slow")
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "1")
	t.Setenv("SESSION_SINK_TOKEN", "test-live-token")

	type receivedArchive struct {
		meta SessionArchiveMetadata
		raw  []byte
	}
	type metricPut struct {
		auth string
		body []byte
	}
	var mu sync.Mutex
	var actives, closes []receivedArchive
	var metricPUTs []metricPut

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/objects/metrics.jsonl.gz") {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			metricPUTs = append(metricPUTs, metricPut{auth: r.Header.Get("Authorization"), body: body})
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		var meta SessionArchiveMetadata
		var raw []byte
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "metadata" {
					raw, _ = io.ReadAll(part)
					_ = json.Unmarshal(raw, &meta)
				}
			}
		}
		mu.Lock()
		if meta.Status == "active" {
			actives = append(actives, receivedArchive{meta: meta, raw: raw})
		} else if meta.Status == "closed" {
			closes = append(closes, receivedArchive{meta: meta, raw: raw})
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 10 * time.Millisecond,
	}

	_, err = runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-live-metrics",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(actives) == 0 {
		t.Fatal("expected at least one status=\"active\" upload")
	}
	// The initial active flush (before any sample exists) must omit
	// resource_summary entirely (nil pointer, absent JSON field).
	if actives[0].meta.ResourceSummary != nil {
		t.Fatalf("initial active flush must omit resource_summary before first sample, got %+v", actives[0].meta.ResourceSummary)
	}
	if strings.Contains(string(actives[0].raw), "resource_summary") {
		t.Fatalf("initial active wire metadata must omit resource_summary, got %s", actives[0].raw)
	}
	// Once samples exist, flushes must carry a non-zero summary.
	var sawLiveSummary bool
	for i, am := range actives {
		if am.meta.ResourceSummary == nil {
			continue
		}
		r := am.meta.ResourceSummary
		if r.CPUSec == 0 && r.ThrottledSec == 0 && r.PeakMemBytes == 0 && r.PeakDiskBytes == 0 && r.PeakPids == 0 && r.PeakThreads == 0 {
			t.Fatalf("active flush %d carries all-zero resource_summary: %+v", i, r)
		}
		sawLiveSummary = true
	}
	if !sawLiveSummary {
		t.Fatalf("expected at least one active flush with a resource_summary, got %+v", actives)
	}

	// Live metrics PUTs hit the hub with the sink token and re-send the whole
	// object on every flush (idempotent).
	if len(metricPUTs) < 2 {
		t.Fatalf("expected at least one live PUT plus the final PUT, got %d", len(metricPUTs))
	}
	for i, p := range metricPUTs {
		if p.auth != "Bearer test-live-token" {
			t.Fatalf("PUT %d auth = %q, want bearer sink token", i, p.auth)
		}
	}
	type sampleCount struct{ samples []ResourceSample }
	decode := func(i int) *sampleCount {
		t.Helper()
		gz, err := gzip.NewReader(bytes.NewReader(metricPUTs[i].body))
		if err != nil {
			t.Fatalf("PUT %d gzip reader: %v", i, err)
		}
		raw, err := io.ReadAll(gz)
		_ = gz.Close()
		if err != nil {
			t.Fatalf("PUT %d read body: %v", i, err)
		}
		var parsed []ResourceSample
		for _, ln := range nonEmptyLines(string(raw)) {
			var s ResourceSample
			if err := json.Unmarshal([]byte(ln), &s); err != nil {
				t.Fatalf("PUT %d line %q: %v", i, ln, err)
			}
			parsed = append(parsed, s)
		}
		return &sampleCount{samples: parsed}
	}
	// The closed (final) metric PUT must supersede the live object: it carries
	// at least as many samples as the preceding live PUTs.
	last := decode(len(metricPUTs) - 1)
	for i := 0; i < len(metricPUTs)-1; i++ {
		prev := decode(i)
		if len(last.samples) < len(prev.samples) {
			t.Fatalf("final PUT (%d samples) does not supersede live PUT %d (%d samples)", len(last.samples), i, len(prev.samples))
		}
		if i > 0 && len(prev.samples) < 1 {
			t.Fatalf("PUT %d carries no samples in the middle of the run", i)
		}
	}
	if len(last.samples) == 0 {
		t.Fatal("final metrics PUT carries zero samples")
	}

	// The closed upload still happens at run end with a non-nil summary.
	if len(closes) == 0 {
		t.Fatal("expected a final status=\"closed\" upload")
	}
	closed := closes[len(closes)-1]
	if closed.meta.ResourceSummary == nil {
		t.Fatal("closed upload must carry resource_summary")
	}
	if closed.meta.ResourceSummary.PeakMemBytes == 0 && closed.meta.ResourceSummary.CPUSec == 0 {
		t.Fatalf("closed upload resource_summary all-zero: %+v", closed.meta.ResourceSummary)
	}
}

func TestRunnerLiveMetricsFlushDuringIdleTranscript(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "idle_transcript")
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "1")
	t.Setenv("SESSION_SINK_TOKEN", "test-live-token")

	var mu sync.Mutex
	var activeMetas []SessionArchiveMetadata
	var metricPUTs int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/objects/metrics.jsonl.gz") {
			_, _ = io.ReadAll(r.Body)
			mu.Lock()
			metricPUTs++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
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
		if meta.Status == "active" {
			activeMetas = append(activeMetas, meta)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 10 * time.Millisecond,
	}

	_, err = runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-idle-transcript",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	// The transcript never grew, yet the active flushes must still carry a
	// non-nil resource_summary and the live metrics object must hit the hub.
	var sawLiveSummary bool
	for i, m := range activeMetas {
		if m.ResourceSummary == nil {
			continue
		}
		r := m.ResourceSummary
		if r.CPUSec == 0 && r.ThrottledSec == 0 && r.PeakMemBytes == 0 && r.PeakDiskBytes == 0 && r.PeakPids == 0 && r.PeakThreads == 0 {
			t.Fatalf("active flush %d carries all-zero resource_summary: %+v", i, r)
		}
		sawLiveSummary = true
	}
	if !sawLiveSummary {
		t.Fatalf("expected at least one active flush with a non-nil resource_summary during idle transcript stretch, got %+v", activeMetas)
	}
	// At least one live PUT plus the final closed-run PUT.
	if metricPUTs < 2 {
		t.Fatalf("expected at least one live metrics PUT plus the final PUT, got %d", metricPUTs)
	}
}

func TestRunnerFinalMetricsPutNotSupersededByLivePut(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_transcript_slow")
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "1")
	t.Setenv("SESSION_SINK_TOKEN", "test-live-token")

	// Slow hub: a live metrics PUT can be in flight when the run ends, which
	// is exactly when finalizeMetrics runs. The final PUT is always the last
	// object to land -- it contains the final sample appended by
	// collector.Stop(), so it is strictly larger than any live object.
	var mu sync.Mutex
	var metricPUTs [][]ResourceSample

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/objects/metrics.jsonl.gz") {
			time.Sleep(300 * time.Millisecond)
			body, _ := io.ReadAll(r.Body)
			gz, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			raw, _ := io.ReadAll(gz)
			_ = gz.Close()
			var parsed []ResourceSample
			for _, ln := range nonEmptyLines(string(raw)) {
				var sm ResourceSample
				if err := json.Unmarshal([]byte(ln), &sm); err == nil {
					parsed = append(parsed, sm)
				}
			}
			mu.Lock()
			metricPUTs = append(metricPUTs, parsed)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 10 * time.Millisecond,
	}

	_, err = runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-live-final-ordering",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(metricPUTs) < 2 {
		t.Fatalf("expected at least one live PUT plus the final PUT, got %d", len(metricPUTs))
	}
	last := metricPUTs[len(metricPUTs)-1]
	if len(last) == 0 {
		t.Fatal("final metric PUT carries zero samples")
	}
	for i, pu := range metricPUTs[:len(metricPUTs)-1] {
		if len(pu) > len(last) {
			t.Fatalf("metric PUT %d (%d samples) landed before the final PUT (%d samples): a live object overwrote the final one", i, len(pu), len(last))
		}
	}
}

func TestRunnerLiveMetricsUploadFailOpen(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_transcript_slow")
	t.Setenv("AGENTRUNNER_METRICS_INTERVAL_SECONDS", "1")
	t.Setenv("SESSION_SINK_TOKEN", "test-live-token")

	var mu sync.Mutex
	var putAttempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/objects/metrics.jsonl.gz") {
			mu.Lock()
			putAttempts++
			attempt := putAttempts
			mu.Unlock()
			// Fail the first live PUT attempts; later ones succeed.
			if attempt <= 2 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 10 * time.Millisecond,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-live-fail-open",
	}, &logs)
	if err != nil {
		t.Fatalf("expected fail-open live metrics errors to not fail the run, got %v", err)
	}
	if outcome == nil {
		t.Fatal("expected outcome")
	}
	mu.Lock()
	defer mu.Unlock()
	if putAttempts < 3 {
		t.Fatalf("expected at least 3 metrics PUT attempts (fail-open retries), got %d", putAttempts)
	}
	if !strings.Contains(logs.String(), "metrics upload failed") {
		t.Fatalf("expected fail-open metrics warnings, got:\n%s", logs.String())
	}
}

func TestRunnerSinkErrorsNeverFailRun(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_transcript")

	var mu sync.Mutex
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		http.Error(w, "sink unavailable", http.StatusInternalServerError)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 20 * time.Millisecond,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
	}, &logs)
	if err != nil {
		t.Fatalf("expected fail-open sink errors not to fail the run, got %v", err)
	}
	if outcome == nil {
		t.Fatal("expected outcome")
	}
	mu.Lock()
	defer mu.Unlock()
	if hits < 2 {
		t.Fatalf("expected at least 2 sink upload attempts (initial + final), got %d", hits)
	}
	if !strings.Contains(logs.String(), "session archive upload failed") {
		t.Fatalf("expected archive failure warnings in logs, got:\n%s", logs.String())
	}
}

func TestRunnerSinkClosesActiveSnapshotOnStartFailure(t *testing.T) {
	var mu sync.Mutex
	var metas []SessionArchiveMetadata
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		metas = append(metas, meta)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               filepath.Join(t.TempDir(), "nonexistent-pi"),
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 5 * time.Millisecond,
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-start-fail",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "starting pi rpc") {
		t.Fatalf("expected starting pi rpc error, got %v", err)
	}
	if outcome == nil || outcome.SessionID != "test-start-fail" {
		t.Fatalf("expected outcome with session ID, got %+v", outcome)
	}

	// Run returned, so the deferred cleanup (cancel+Wait on the ticker
	// goroutine, closed upload) has already completed.
	mu.Lock()
	defer mu.Unlock()
	var active, closed bool
	for _, m := range metas {
		switch m.Status {
		case "active":
			active = true
		case "closed":
			closed = true
			if m.EndReason != "error" {
				t.Fatalf("expected closed snapshot with end_reason=error, got %+v", m)
			}
			if m.SessionID != "test-start-fail" {
				t.Fatalf("closed snapshot session_id = %q, want test-start-fail", m.SessionID)
			}
		}
	}
	if !active {
		t.Fatalf("expected the initial status=\"active\" upload, got %+v", metas)
	}
	if !closed {
		t.Fatalf("expected a status=\"closed\" snapshot after Start failure, got %+v", metas)
	}
}

func TestIsTransientTransportErrorHTTPStatus(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		// Exact 408 OpenAIBackendError payload, plus sibling transient statuses.
		{"408 OpenAIBackendError payload", `pi model error: 408: {"type":"OpenAIBackendError","code":"408","message":"Missing request, possibly due to expiry or cancellation"}`, true},
		{"429 variant", `pi model error: 429: {"type":"OpenAIBackendError","code":"429","message":"Too many requests"}`, true},
		{"502 variant", `pi model error: 502: {"type":"OpenAIBackendError","code":"502","message":"Bad gateway"}`, true},
		{"503 variant", `pi model error: 503: {"type":"OpenAIBackendError","code":"503","message":"Service unavailable"}`, true},
		{"504 variant", `pi model error: 504: {"type":"OpenAIBackendError","code":"504","message":"Gateway timeout"}`, true},
		// Status-indicator formats.
		{"bare code with colon", `pi model error: 503: Service unavailable`, true},
		{"status keyword", `pi model error: status 429: too many requests`, true},
		{"http keyword", `pi model error: http 504 gateway timeout`, true},
		{"http status 502", `pi model error: http status 502`, true},
		{"code numeric", `pi model error: {"type":"OpenAIBackendError","code": 503,"message":"Service unavailable"}`, true},
		// Permanent errors must not match, even when a transient-looking number
		// appears as a non-status value in the message.
		{"400", `pi model error: 400: {"type":"OpenAIBackendError","code":"400","message":"Bad request"}`, false},
		{"401", `pi model error: 401: {"type":"OpenAIBackendError","code":"401","message":"Unauthorized"}`, false},
		{"403", `pi model error: 403: {"type":"OpenAIBackendError","code":"403","message":"Forbidden"}`, false},
		{"404", `pi model error: 404: {"type":"OpenAIBackendError","code":"404","message":"Not found"}`, false},
		{"422", `pi model error: 422: {"type":"OpenAIBackendError","code":"422","message":"Unprocessable entity"}`, false},
		{"400 mentions 408 as non-status value", `pi model error: 400: {"type":"OpenAIBackendError","code":"400","message":"Bad request: failed after 408 bytes"}`, false},
		{"400 mentions 503 as non-status value", `pi model error: 400: Bad request: expected 503 tokens in response`, false},
		{"400 mentions 408 line number", `pi model error: 400: Bad request at line 408`, false},
		// Permanent errors whose message body mentions transient indicators must not match.
		{"400 body mentions status 503", `pi model error: 400: Bad request: status 503`, false},
		{"400 body mentions http 502", `pi model error: 400: Bad request: http 502`, false},
		{"400 body mentions status code 504", `pi model error: 400: Bad request: status code 504`, false},
		{"400 body mentions returned status 408", `pi model error: 400: Bad request: returned status 408`, false},
		{"400 JSON body mentions status 503", `pi model error: 400: {"type":"OpenAIBackendError","code":"400","message":"Bad request: status 503"}`, false},
		{"401 body mentions http status 502", `pi model error: 401: Bad request: http status 502`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientTransportError(fmt.Errorf("%s", tc.msg)); got != tc.want {
				t.Errorf("isTransientTransportError(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}

type sinkCapture struct {
	mu            sync.Mutex
	actedHadPatch bool
	closedMeta    SessionArchiveMetadata
	closedPatch   []byte
	activeMetas   []SessionArchiveMetadata
	closedMetas   []SessionArchiveMetadata
	// activeRaw/closedRaw capture the raw metadata JSON bodies so wire-level
	// field omission (omitempty) can be asserted, not just decoded values.
	activeRaw []string
	closedRaw []string
}

func (c *sinkCapture) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var meta SessionArchiveMetadata
		var metaRaw []byte
		var patch []byte
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				switch part.FormName() {
				case "metadata":
					metaRaw, _ = io.ReadAll(part)
					_ = json.Unmarshal(metaRaw, &meta)
				case "patch":
					gz, err := gzip.NewReader(part)
					if err == nil {
						raw, err := io.ReadAll(gz)
						_ = gz.Close()
						if err == nil {
							patch = raw
						}
					}
				}
			}
		}
		c.mu.Lock()
		if meta.Status == "active" {
			c.activeMetas = append(c.activeMetas, meta)
			c.activeRaw = append(c.activeRaw, string(metaRaw))
			if patch != nil {
				c.actedHadPatch = true
			}
		} else if meta.Status == "closed" {
			c.closedMetas = append(c.closedMetas, meta)
			c.closedRaw = append(c.closedRaw, string(metaRaw))
			c.closedMeta = meta
			c.closedPatch = patch
		}
		c.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}
}

func (c *sinkCapture) assertPatchAppliesOnCleanClone(t *testing.T, repo string, patch []byte) {
	t.Helper()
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
}

func TestRunnerFailedWriteBranchAttachesDirtyPatch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_and_fail")

	_, repo := initTestRepoWithBareRemote(t)
	headSHA := headSHAFor(t, repo)

	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:                       exe,
			PiArgs:                      []string{"-test.run=TestHelperPiReview"},
			Mode:                        v1alpha1.AgentModeWriteBranch,
			SessionSinkEndpoint:         server.URL,
			SessionSinkAttachDirtyPatch: true,
		},
	}

	var logs safeBuffer
	_, err = runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs)
	if err == nil {
		t.Fatal("expected the run to fail")
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.actedHadPatch {
		t.Fatal("status=\"active\" uploads must never carry a patch")
	}
	if len(cap.closedMetas) == 0 {
		t.Fatal("expected a status=\"closed\" upload")
	}
	closed := cap.closedMetas[len(cap.closedMetas)-1]
	if len(cap.closedPatch) == 0 {
		t.Fatalf("expected a gzipped patch part on the closed upload, logs:\n%s", logs.String())
	}
	if !closed.HasWIPPatch {
		t.Fatalf("expected has_wip_patch=true in closed metadata, got %+v", closed)
	}
	if closed.WIPPatchBaseSHA != headSHA {
		t.Fatalf("WIPPatchBaseSHA = %q, want %q", closed.WIPPatchBaseSHA, headSHA)
	}
	cap.assertPatchAppliesOnCleanClone(t, repo, cap.closedPatch)
}

func TestRunnerClosedUploadCarriesErrorAndExitCode(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name              string
		helperMode        string
		failOn            string
		maxTurns          int
		maxDuration       string
		wantErr           bool
		wantEndReason     string
		wantExitCode      int
		wantErrorContains []string
	}{
		{
			name:          "success omits error and emits exit_code 0",
			helperMode:    "",
			wantEndReason: "closed",
			wantExitCode:  0,
		},
		{
			name:          "fail-on tripped emits exit_code 1 without error",
			helperMode:    "",
			failOn:        "error",
			wantEndReason: "closed",
			wantExitCode:  1,
		},
		{
			name:              "timeout carries error text and exit_code 1",
			helperMode:        "idle_transcript",
			maxDuration:       "500ms",
			wantErr:           true,
			wantEndReason:     "timeout",
			wantExitCode:      1,
			wantErrorContains: []string{"review timed out"},
		},
		{
			name:              "maxTurns carries configured total and exit_code 1",
			helperMode:        "too_many_turns",
			maxTurns:          2,
			wantErr:           true,
			wantEndReason:     "error",
			wantExitCode:      1,
			wantErrorContains: []string{"exceeded maxTurns (2)"},
		},
		{
			name:              "model error carries terminal error text and exit_code 1",
			helperMode:        "model_error",
			wantErr:           true,
			wantEndReason:     "error",
			wantExitCode:      1,
			wantErrorContains: []string{"pi model error", "401 Unauthorized"},
		},
		{
			name:          "write_transcript active snapshots omit terminal fields",
			helperMode:    "write_transcript",
			wantEndReason: "closed",
			wantExitCode:  0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GO_WANT_REVIEW_HELPER", "1")
			t.Setenv("HELPER_MODE", tc.helperMode)

			_, repo := initTestRepoWithBareRemote(t)
			cap := &sinkCapture{}
			server := httptest.NewServer(cap.handler())
			defer server.Close()

			runner := &Runner{
				Config: Config{
					PiBin:               exe,
					PiArgs:              []string{"-test.run=TestHelperPiReview"},
					SessionSinkEndpoint: server.URL,
					Limits: v1alpha1.LimitsSpec{
						MaxTurns:    tc.maxTurns,
						MaxDuration: tc.maxDuration,
					},
				},
			}

			var logs safeBuffer
			gotOutcome, runErr := runner.Run(context.Background(), Request{
				Workspace:    repo,
				Instructions: "Check tests",
				Repo:         "org/repo",
				FailOn:       tc.failOn,
			}, &logs)
			if tc.wantErr && runErr == nil {
				t.Fatalf("expected the run to fail, logs:\n%s", logs.String())
			}
			if !tc.wantErr && runErr != nil {
				t.Fatalf("unexpected run error: %v, logs:\n%s", runErr, logs.String())
			}
			if gotOutcome == nil {
				// Pin the invariant that every Run return path (including error
				// paths) hands the caller a non-nil *Outcome.
				t.Fatalf("expected a non-nil *Outcome on every path, logs:\n%s", logs.String())
			}
			if !tc.wantErr && tc.wantExitCode == 1 && (gotOutcome == nil || gotOutcome.ExitCode != 1) {
				t.Fatalf("fail-on failure outcome = %+v, want ExitCode 1", gotOutcome)
			}

			cap.mu.Lock()
			defer cap.mu.Unlock()

			if len(cap.closedMetas) == 0 {
				t.Fatal("expected a status=\"closed\" upload")
			}
			closed := cap.closedMetas[len(cap.closedMetas)-1]
			closedRaw := cap.closedRaw[len(cap.closedRaw)-1]
			if closed.EndReason != tc.wantEndReason {
				t.Fatalf("EndReason = %q, want %q", closed.EndReason, tc.wantEndReason)
			}
			if closed.ExitCode == nil {
				t.Fatalf("ExitCode = nil, want %d", tc.wantExitCode)
			}
			if *closed.ExitCode != tc.wantExitCode {
				t.Fatalf("*ExitCode = %d, want %d", *closed.ExitCode, tc.wantExitCode)
			}
			for _, want := range tc.wantErrorContains {
				if !strings.Contains(closed.Error, want) {
					t.Fatalf("Error = %q, want it to contain %q", closed.Error, want)
				}
			}
			if len(tc.wantErrorContains) == 0 && closed.Error != "" {
				t.Fatalf("Error = %q, want empty", closed.Error)
			}
			if !strings.Contains(closedRaw, fmt.Sprintf("\"exit_code\":%d", tc.wantExitCode)) {
				t.Fatalf("closed raw metadata missing exit_code %d: %s", tc.wantExitCode, closedRaw)
			}
			if len(tc.wantErrorContains) > 0 {
				if !strings.Contains(closedRaw, "\"error\":") {
					t.Fatalf("closed raw metadata missing error key: %s", closedRaw)
				}
			} else if strings.Contains(closedRaw, "\"error\":") {
				t.Fatalf("closed raw metadata unexpectedly carries an error key: %s", closedRaw)
			}

			// Every captured active snapshot must omit both terminal fields.
			if len(cap.activeMetas) == 0 {
				t.Fatal("expected at least one status=\"active\" upload")
			}
			for i, active := range cap.activeMetas {
				if active.Error != "" || active.ExitCode != nil {
					t.Fatalf("active snapshot #%d carries terminal fields: %+v", i, active)
				}
				raw := cap.activeRaw[i]
				if strings.Contains(raw, "\"error\"") || strings.Contains(raw, "\"exit_code\"") {
					t.Fatalf("active snapshot #%d raw metadata carries terminal fields: %s", i, raw)
				}
			}
		})
	}
}

func TestStreamUntilEndReportsConfiguredMaxTurns(t *testing.T) {
	events := make(chan pirpc.Event, 2)
	events <- map[string]any{"type": "turn_start"}
	events <- map[string]any{"type": "turn_start"}
	close(events)

	// remainingTurns=1 (leftover budget), configuredMaxTurns=5: the cap must
	// fire on the budget but report the configured total. Stop is nil-safe on
	// a client that was never started.
	client := pirpc.NewClient("true", nil, "", nil)
	_, turns, err := streamUntilEnd(context.Background(), events, 1, 5, client, io.Discard, nil, nil)
	if err == nil || err.Error() != "exceeded maxTurns (5)" {
		t.Fatalf("streamUntilEnd error = %v, want %q", err, "exceeded maxTurns (5)")
	}
	if turns != 2 {
		t.Fatalf("turns = %d, want 2", turns)
	}
}

// TestStreamUntilEndAccumulatesTurnsLive feeds turn_start events incrementally
// and asserts the shared live counter is incremented inside the streaming
// loop (before agent_end arrives), not only after streamUntilEnd returns
// (issue #379). The unbuffered channel guarantees the assertion below only
// succeeds if the increment happened while the stream was still open.
func TestStreamUntilEndAccumulatesTurnsLive(t *testing.T) {
	client := pirpc.NewClient("true", nil, "", nil)
	events := make(chan pirpc.Event)
	var liveTurns atomic.Int64
	result := make(chan int, 1)
	go func() {
		text, turns, err := streamUntilEnd(context.Background(), events, 0, 0, client, io.Discard, &liveTurns, nil)
		if err != nil || text != "done" {
			result <- -1
			return
		}
		result <- turns
	}()

	// Unbuffered sends: each send only completes once streamUntilEnd has
	// received the previous event, so liveTurns must reflect turn 1 while
	// the stream is still open here.
	events <- map[string]any{"type": "turn_start"}
	deadline := time.Now().Add(2 * time.Second)
	for liveTurns.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := liveTurns.Load(); got != 1 {
		t.Fatalf("liveTurns = %d during stream, want 1 (turns must accumulate inside the loop)", got)
	}

	events <- map[string]any{"type": "turn_start"}
	events <- map[string]any{
		"type": "agent_end",
		"messages": []any{map[string]any{
			"role":    "assistant",
			"content": "done",
		}},
	}

	if got := <-result; got != 2 {
		t.Fatalf("streamUntilEnd attempt turns = %d, want 2", got)
	}
	if got := liveTurns.Load(); got != 2 {
		t.Fatalf("liveTurns = %d after stream, want 2 (no double-count)", got)
	}
}

// TestLiveStatsCollectorRefresh verifies the collector caches pi's
// get_session_stats snapshot (tokens/toolCalls) and rate-limits refreshes to
// the configured interval (issue #379).
func TestLiveStatsCollectorRefresh(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")

	client := pirpc.NewClient(exe, []string{"-test.run=TestHelperPiReview"}, "", nil)
	if err := client.Start(); err != nil {
		t.Fatalf("starting helper pi: %v", err)
	}
	defer func() {
		_ = client.CloseStdin()
		_ = client.Stop()
	}()

	collector := newLiveStatsCollector(time.Hour)
	collector.refreshAsync(client)
	deadline := time.Now().Add(5 * time.Second)
	for collector.snapshot() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	snapshot := collector.snapshot()
	if snapshot == nil {
		t.Fatal("liveStatsCollector never captured a stats snapshot")
	}
	tokens, ok := snapshot["tokens"].(map[string]any)
	if !ok || tokens["input"] == nil || tokens["output"] == nil || tokens["total"] == nil {
		t.Fatalf("snapshot tokens shape = %#v, want numeric input/output/total object", snapshot["tokens"])
	}
	if snapshot["toolCalls"] == nil {
		t.Fatalf("snapshot missing toolCalls: %#v", snapshot)
	}

	// A second refresh is rate-limited (lastFetch is fresh, interval is an
	// hour): it must be skipped, leaving the cached map pointer unchanged.
	before := collector.snapshot()
	collector.refreshAsync(client)
	time.Sleep(100 * time.Millisecond)
	after := collector.snapshot()
	if reflect.ValueOf(before).Pointer() != reflect.ValueOf(after).Pointer() {
		t.Fatal("rate-limited refresh unexpectedly re-fetched the snapshot")
	}
}

// TestWaitForBackoffTurnStartRefreshesStats verifies that a turn_start
// consumed during retry backoff keeps the live stats cache in step with the
// shared turn counter (issue #379 review follow-up): both increment and the
// background stats refresh must fire, so the active snapshot does not lag a
// turn behind.
func TestWaitForBackoffTurnStartRefreshesStats(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")

	client := pirpc.NewClient(exe, []string{"-test.run=TestHelperPiReview"}, "", nil)
	if err := client.Start(); err != nil {
		t.Fatalf("starting helper pi: %v", err)
	}
	defer func() {
		_ = client.CloseStdin()
		_ = client.Stop()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var turns atomic.Int64
	liveStats := newLiveStatsCollector(time.Hour)
	events := make(chan pirpc.Event)
	go func() {
		events <- map[string]any{"type": "turn_start"}
	}()

	logOut := io.Discard
	piActive, err := waitForBackoffOrActiveTurn(ctx, events, time.Hour, &turns, client, liveStats, logOut)
	if err != nil {
		t.Fatalf("waitForBackoffOrActiveTurn: %v", err)
	}
	if !piActive {
		t.Fatal("piActive = false, want true after turn_start during backoff")
	}
	if got := turns.Load(); got != 1 {
		t.Fatalf("turns = %d, want 1 after turn_start during backoff", got)
	}

	deadline := time.Now().Add(5 * time.Second)
	for liveStats.snapshot() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if liveStats.snapshot() == nil {
		t.Fatal("turn_start during backoff did not trigger a live stats refresh")
	}
}

func TestRunnerFailedWriteBranchPatchOmittedWhenDisabled(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_and_fail")

	_, repo := initTestRepoWithBareRemote(t)
	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			Mode:                v1alpha1.AgentModeWriteBranch,
			SessionSinkEndpoint: server.URL,
		},
	}

	var logs safeBuffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs); err == nil {
		t.Fatal("expected the run to fail")
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.closedPatch) != 0 {
		t.Fatalf("expected no patch part when attachDirtyPatch is disabled, got %d bytes", len(cap.closedPatch))
	}
	if len(cap.closedMetas) == 0 {
		t.Fatal("expected a status=\"closed\" upload")
	}
	if cap.closedMetas[len(cap.closedMetas)-1].HasWIPPatch {
		t.Fatalf("expected has_wip_patch=false when disabled, got %+v", cap.closedMetas[len(cap.closedMetas)-1])
	}
}

func TestRunnerFailedWriteBranchPatchOmittedWhenClean(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "model_error")

	_, repo := initTestRepoWithBareRemote(t)
	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:                       exe,
			PiArgs:                      []string{"-test.run=TestHelperPiReview"},
			Mode:                        v1alpha1.AgentModeWriteBranch,
			SessionSinkEndpoint:         server.URL,
			SessionSinkAttachDirtyPatch: true,
		},
	}

	var logs safeBuffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs); err == nil {
		t.Fatal("expected the run to fail")
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.closedPatch) != 0 {
		t.Fatalf("expected no patch part for a clean workspace, got %d bytes", len(cap.closedPatch))
	}
}

func TestRunnerFailedWriteBranchPatchOmittedOverCap(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_and_fail")

	_, repo := initTestRepoWithBareRemote(t)
	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:                       exe,
			PiArgs:                      []string{"-test.run=TestHelperPiReview"},
			Mode:                        v1alpha1.AgentModeWriteBranch,
			SessionSinkEndpoint:         server.URL,
			SessionSinkAttachDirtyPatch: true,
			SessionSinkMaxPatchBytes:    1,
		},
	}

	var logs safeBuffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs); err == nil {
		t.Fatal("expected the run to fail")
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.closedPatch) != 0 {
		t.Fatalf("expected no patch part over the cap, got %d bytes", len(cap.closedPatch))
	}
	if !strings.Contains(logs.String(), "skipping") {
		t.Fatalf("expected an over-cap skip warning, got:\n%s", logs.String())
	}
}

func TestRunnerFailedReadOnlyRunNeverAttachesPatch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "model_error")

	_, repo := initTestRepoWithBareRemote(t)
	if err := os.WriteFile(filepath.Join(repo, "dirty.txt"), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:                       exe,
			PiArgs:                      []string{"-test.run=TestHelperPiReview"},
			Mode:                        "read-only",
			SessionSinkEndpoint:         server.URL,
			SessionSinkAttachDirtyPatch: true,
		},
	}

	var logs safeBuffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Check tests",
		Repo:         "org/repo",
	}, &logs); err == nil {
		t.Fatal("expected the run to fail")
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.closedPatch) != 0 {
		t.Fatalf("read-only runs must never attach a patch, got %d bytes", len(cap.closedPatch))
	}
}

func TestRunnerSuccessfulRunNeverAttachesPatch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	_, repo := initTestRepoWithBareRemote(t)
	if err := os.WriteFile(filepath.Join(repo, "dirty.txt"), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:                       exe,
			PiArgs:                      []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint:         server.URL,
			SessionSinkAttachDirtyPatch: true,
		},
	}

	var logs safeBuffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Check tests",
		Repo:         "org/repo",
	}, &logs); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.closedPatch) != 0 {
		t.Fatalf("successful runs must never attach a patch, got %d bytes", len(cap.closedPatch))
	}
}

func headSHAFor(t *testing.T, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v\n%s", err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestRunnerFinalMetricsPutWaitsForFlushGoroutineShutdown(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_transcript")
	t.Setenv("AGENTRUNNER_METRICS_ENABLED", "1")

	type requestRecord struct {
		path string
		at   time.Time
	}
	var mu sync.Mutex
	var activeArchiveTimes []time.Time
	var metricsPUTTimes []time.Time

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var meta SessionArchiveMetadata
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "metadata" {
					raw, err := io.ReadAll(part)
					if err == nil {
						_ = json.Unmarshal(raw, &meta)
					}
				}
			}
		}
		if strings.HasSuffix(r.URL.Path, "/objects/metrics.jsonl.gz") {
			mu.Lock()
			metricsPUTTimes = append(metricsPUTTimes, time.Now())
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			return
		}
		// Slow every archive upload down so anything still in flight at
		// cleanup time is observable: a live flush in flight while the final
		// metrics PUT is sent would complete after the metrics PUT starts.
		time.Sleep(300 * time.Millisecond)
		if meta.Status == "active" {
			mu.Lock()
			activeArchiveTimes = append(activeArchiveTimes, time.Now())
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
		SessionSinkFlushInterval: 20 * time.Millisecond,
	}

	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-metrics-after-flush-stop",
	}, nil)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	if outcome == nil {
		t.Fatal("expected outcome")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(metricsPUTTimes) == 0 {
		t.Fatal("expected the final metrics PUT to reach the hub")
	}
	// activeArchiveTimes records when the (slow) active archive upload
	// completed; the metrics PUT must start only after every live flush has
	// returned.
	lastActiveCompleted := time.Time{}
	for _, at := range activeArchiveTimes {
		if at.After(lastActiveCompleted) {
			lastActiveCompleted = at
		}
	}
	finalMetricsPUT := metricsPUTTimes[len(metricsPUTTimes)-1]
	if lastActiveCompleted.After(finalMetricsPUT) {
		t.Fatalf("active archive upload completed after the final metrics PUT started: last active=%v, metricsPUT=%v", lastActiveCompleted, finalMetricsPUT)
	}
}

func TestRunnerWriteBranchForbiddenPathsNudgeRevertsAndSucceeds(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "forbidden_paths_then_revert")

	bareDir, repo := initTestRepoWithBareRemote(t)
	mainHeadBefore, err := exec.Command("git", "-C", bareDir, "rev-parse", "refs/heads/main").CombinedOutput()
	if err != nil {
		t.Fatalf("reading bare main: %v\n%s", err, string(mainHeadBefore))
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "10s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		TargetBranch: "bot/fix-42",
		IssueNumber:  53,
	}, &logs)
	if err != nil {
		t.Fatalf("expected forbidden-path nudge to recover, got %v\nlogs:\n%s", err, logs.String())
	}

	if outcome.Turns != 2 {
		t.Fatalf("expected exactly 2 turns (initial + one nudge), got %d\nlogs:\n%s", outcome.Turns, logs.String())
	}
	if strings.Count(logs.String(), "nudging once to revert") != 1 {
		t.Fatalf("expected exactly one forbidden-path nudge, got logs:\n%s", logs.String())
	}
	if outcome.Result == nil || !strings.Contains(outcome.Result.Summary, "Documented workflow change needed") {
		t.Fatalf("expected nudge-extracted summary to carry the documented workflow change, got %+v", outcome.Result)
	}

	// Remote branch must exist, be ahead of main, and contain the pkg edit
	// while no CI workflow path is committed.
	showBranch, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-42").CombinedOutput()
	if err != nil {
		t.Fatalf("expected refs/heads/bot/fix-42 on bare remote: %v (%s)", err, string(showBranch))
	}
	mainHead, _ := exec.Command("git", "-C", bareDir, "rev-parse", "refs/heads/main").CombinedOutput()
	if strings.TrimSpace(string(mainHead)) != strings.TrimSpace(string(mainHeadBefore)) {
		t.Fatal("expected main to be untouched")
	}
	overlay, err := exec.Command("git", "-C", bareDir, "ls-tree", "-r", "--name-only", "refs/heads/bot/fix-42").CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-tree failed: %v (%s)", err, string(overlay))
	}
	tree := string(overlay)
	if !strings.Contains(tree, "pkg/forbidden_edit.txt") {
		t.Fatalf("expected pkg/forbidden_edit.txt on bot/fix-42, got:\n%s", tree)
	}
	if strings.Contains(tree, ".github/workflows") {
		t.Fatalf("expected no .github/workflows path on bot/fix-42, got:\n%s", tree)
	}
	if _, statErr := os.Stat(filepath.Join(repo, ".github", "workflows", "ci.yaml")); statErr == nil {
		t.Fatal("expected workflow file to be reverted from the workspace")
	}
}

func TestRunnerWriteBranchForbiddenPathsStillDirtyFailsClosed(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "forbidden_paths_no_revert")

	bareDir, repo := initTestRepoWithBareRemote(t)
	headBefore := headSHAFor(t, repo)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cap := &sinkCapture{}
	server := httptest.NewServer(cap.handler())
	defer server.Close()

	poster := &GhPoster{TokenFile: tokenFile}
	runner := &Runner{
		Config: Config{
			PiBin:                       exe,
			PiArgs:                      []string{"-test.run=TestHelperPiReview"},
			Mode:                        v1alpha1.AgentModeWriteBranch,
			SessionSinkEndpoint:         server.URL,
			SessionSinkAttachDirtyPatch: true,
			Limits:                      v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "10s"},
		},
		Poster: poster,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		TargetBranch: "bot/fix-42",
	}, &logs)
	if err == nil || !strings.Contains(err.Error(), "blocked path") {
		t.Fatalf("expected blocked-path failure, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome == nil || outcome.Turns != 2 {
		t.Fatalf("expected exactly one nudge turn (turns=2), got %+v", outcome)
	}
	if strings.Count(logs.String(), "nudging once to revert") != 1 {
		t.Fatalf("expected exactly one forbidden-path nudge, got logs:\n%s", logs.String())
	}

	// No commit on the target branch and HEAD unchanged.
	if out, err2 := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-42").CombinedOutput(); err2 == nil {
		t.Fatalf("expected no bot/fix-42 branch on bare remote, got %s", out)
	}
	if headSHAFor(t, repo) != headBefore {
		t.Fatal("expected workspace HEAD to be unchanged")
	}

	// The WIP-patch rescue must capture the remaining work.
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.closedMetas) == 0 {
		t.Fatal("expected a status=\"closed\" upload")
	}
	closed := cap.closedMetas[len(cap.closedMetas)-1]
	if len(cap.closedPatch) == 0 {
		t.Fatalf("expected a gzipped patch part on the closed upload, logs:\n%s", logs.String())
	}
	if !closed.HasWIPPatch {
		t.Fatalf("expected has_wip_patch=true in closed metadata, got %+v", closed)
	}
	if closed.WIPPatchBaseSHA != headBefore {
		t.Fatalf("WIPPatchBaseSHA = %q, want %q", closed.WIPPatchBaseSHA, headBefore)
	}
	cap.assertPatchAppliesOnCleanClone(t, repo, cap.closedPatch)
}

func TestRunnerWriteBranchCleanWorkspaceSendsNoForbiddenNudge(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	_, repo := initTestRepoWithBareRemote(t)
	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Implement the requested file",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
	}, &logs)
	if err != nil {
		t.Fatalf("expected run to succeed, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome == nil || outcome.Turns != 1 {
		t.Fatalf("expected exactly one turn (no forbidden nudge), got %+v", outcome)
	}
	if strings.Contains(logs.String(), "nudging once to revert") {
		t.Fatalf("expected no forbidden-path nudge for clean workspace, got logs:\n%s", logs.String())
	}
	if !poster.called {
		t.Fatal("expected poster to be called")
	}
}

func TestRunnerForbiddenPathsNoNudgeForNonWriteOutput(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	_, repo := initTestRepoWithBareRemote(t)
	if err := os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yaml"), []byte("name: ci\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &mockPoster{}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs safeBuffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Check everything",
		Output:       OutputPRReview,
		Repo:         "org/repo",
		PRNumber:     7,
	}, &logs)
	if err != nil {
		t.Fatalf("expected run to succeed, got %v\nlogs:\n%s", err, logs.String())
	}
	if outcome == nil || outcome.Turns != 1 {
		t.Fatalf("expected exactly one turn (no forbidden nudge), got %+v", outcome)
	}
	if strings.Contains(logs.String(), "nudging once to revert") {
		t.Fatalf("expected no forbidden-path nudge for non-write output, got logs:\n%s", logs.String())
	}
	if !poster.called {
		t.Fatal("expected poster to be called")
	}
}

func TestSessionSinkFlushIntervalFromEnv(t *testing.T) {
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "")
	if got := sessionSinkFlushIntervalFromEnv(); got != 5*time.Second {
		t.Fatalf("empty = %v, want 5s default", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "unparseable")
	if got := sessionSinkFlushIntervalFromEnv(); got != 5*time.Second {
		t.Fatalf("unparseable = %v, want 5s default", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "1")
	if got := sessionSinkFlushIntervalFromEnv(); got != 1*time.Second {
		t.Fatalf("1 = %v, want 1s", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "60")
	if got := sessionSinkFlushIntervalFromEnv(); got != 60*time.Second {
		t.Fatalf("60 = %v, want 60s", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "0")
	if got := sessionSinkFlushIntervalFromEnv(); got != 1*time.Second {
		t.Fatalf("0 clamps low = %v, want 1s", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "-5")
	if got := sessionSinkFlushIntervalFromEnv(); got != 1*time.Second {
		t.Fatalf("negative clamps low = %v, want 1s", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", "61")
	if got := sessionSinkFlushIntervalFromEnv(); got != 60*time.Second {
		t.Fatalf("61 clamps high = %v, want 60s", got)
	}
	t.Setenv("AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS", " 30 ")
	if got := sessionSinkFlushIntervalFromEnv(); got != 30*time.Second {
		t.Fatalf("trimmed = %v, want 30s", got)
	}
}

// recordingGhPoster embeds *GhPoster (so it satisfies ghBinTokenResolver via
// the embedded ghBinToken method) while recording the request the runner
// hands to PostReview.
type recordingGhPoster struct {
	*GhPoster
	called bool
	req    Request
}

func (r *recordingGhPoster) PostReview(_ context.Context, req Request, _ *Result) error {
	r.called = true
	r.req = req
	return nil
}

func TestRunnerWriteBranchPrefetchesPriorReviewCommentIDs(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_noop")

	dir := t.TempDir()
	captureFile := filepath.Join(dir, "args.log")
	// Latest CHANGES_REQUESTED/COMMENTED review is id 60; its inline comments
	// are 201 and 202.
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *"/reviews?per_page=100"*)
    cat <<'REVIEWS_EOF'
[
  {"id": 50, "state": "CHANGES_REQUESTED"},
  {"id": 60, "state": "COMMENTED"}
]
REVIEWS_EOF
    ;;
  *"/reviews/60/comments?per_page=100"*)
    cat <<'COMMENTS_EOF'
[{"id": 201}, {"id": 202}]
COMMENTS_EOF
    ;;
  *)
    echo '[]'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, repo := initTestRepoWithBareRemote(t)
	poster := &recordingGhPoster{GhPoster: &GhPoster{TokenFile: tokenFile, GHBin: ghScript}}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	outcome, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Address the review feedback",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		PRNumber:     42,
		TargetBranch: "bot/fix-190",
	}, &logs)
	if err != nil {
		t.Fatalf("Run failed: %v\nlogs:\n%s", err, logs.String())
	}
	if outcome.Status != RunStatusNOOP {
		t.Fatalf("outcome.Status = %q, want %q", outcome.Status, RunStatusNOOP)
	}
	if !poster.called {
		t.Fatal("poster was not called")
	}
	if got := poster.req.PriorReviewCommentIDs; len(got) != 2 || got[0] != "201" || got[1] != "202" {
		t.Fatalf("poster req.PriorReviewCommentIDs = %v, want [201 202]", got)
	}
	argsSeen, readErr := os.ReadFile(captureFile)
	if readErr != nil {
		t.Fatalf("reading captured gh args: %v", readErr)
	}
	if !strings.Contains(string(argsSeen), "api repos/org/repo/pulls/42/reviews/60/comments") {
		t.Fatalf("expected latest-review comments API call, got:\n%s", argsSeen)
	}
	if strings.Contains(string(argsSeen), "api repos/org/repo/pulls/42/comments") {
		t.Fatalf("must not page the PR-wide inline comment history, got:\n%s", argsSeen)
	}
	if !strings.Contains(logs.String(), "found 2 inline comment ID") {
		t.Fatalf("expected allowlist log line, got:\n%s", logs.String())
	}
}

func TestRunnerWriteBranchPrefetchFailOpenOnAPIError(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "write_noop")

	dir := t.TempDir()
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", `#!/bin/sh
echo "gh: HTTP 404: Not Found" >&2
exit 1
`)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, repo := initTestRepoWithBareRemote(t)
	poster := &recordingGhPoster{GhPoster: &GhPoster{TokenFile: tokenFile, GHBin: ghScript}}
	runner := &Runner{
		Config: Config{
			PiBin:  exe,
			PiArgs: []string{"-test.run=TestHelperPiReview"},
			Mode:   v1alpha1.AgentModeWriteBranch,
			Limits: v1alpha1.LimitsSpec{MaxTurns: 5, MaxDuration: "5s"},
		},
		Poster: poster,
	}

	var logs bytes.Buffer
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    repo,
		Instructions: "Address the review feedback",
		Output:       OutputBranchCommit,
		Repo:         "org/repo",
		PRNumber:     42,
		TargetBranch: "bot/fix-190",
	}, &logs); err != nil {
		t.Fatalf("prefetch failure must be fail-open, got %v\nlogs:\n%s", err, logs.String())
	}
	if !poster.called {
		t.Fatal("poster was not called")
	}
	if got := poster.req.PriorReviewCommentIDs; len(got) != 0 {
		t.Fatalf("priorReviewCommentIDs = %v, want empty after prefetch error", got)
	}
	if !strings.Contains(logs.String(), "warning: could not fetch latest review comment IDs") {
		t.Fatalf("expected prefetch warning log, got:\n%s", logs.String())
	}
}

func TestPrefetchPriorReviewCommentIDsSkips(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "args.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
echo '[]'
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test"), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &recordingGhPoster{GhPoster: &GhPoster{TokenFile: tokenFile, GHBin: ghScript}}

	// PRNumber <= 0: no pre-fetch.
	if got := prefetchPriorReviewCommentIDs(context.Background(), poster, Request{Output: OutputBranchCommit}, io.Discard); got != nil {
		t.Fatalf("PRNumber <= 0: got %v, want nil", got)
	}
	// Non-write output: no pre-fetch.
	if got := prefetchPriorReviewCommentIDs(context.Background(), poster, Request{Output: OutputPRReview, PRNumber: 7}, io.Discard); got != nil {
		t.Fatalf("non-write output: got %v, want nil", got)
	}
	// revert-pr output: no pre-fetch (replies are never posted on revert runs).
	if got := prefetchPriorReviewCommentIDs(context.Background(), poster, Request{Output: OutputRevertPR, PRNumber: 7, Repo: "org/repo"}, io.Discard); got != nil {
		t.Fatalf("revert-pr output: got %v, want nil", got)
	}
	// forceWithLease (conflict-fix) round: no pre-fetch (replies are never posted there).
	if got := prefetchPriorReviewCommentIDs(context.Background(), poster, Request{Output: OutputBranchCommit, PRNumber: 7, Repo: "org/repo", ForceWithLease: true}, io.Discard); got != nil {
		t.Fatalf("forceWithLease round: got %v, want nil", got)
	}
	// No poster: no pre-fetch.
	if got := prefetchPriorReviewCommentIDs(context.Background(), nil, Request{Output: OutputBranchCommit, PRNumber: 7}, io.Discard); got != nil {
		t.Fatalf("nil poster: got %v, want nil", got)
	}
	// Poster without gh credentials (e.g. mockPoster): no pre-fetch.
	if got := prefetchPriorReviewCommentIDs(context.Background(), &mockPoster{}, Request{Output: OutputBranchCommit, PRNumber: 7, Repo: "org/repo"}, io.Discard); got != nil {
		t.Fatalf("poster without credentials: got %v, want nil", got)
	}
	// Empty token: no pre-fetch.
	emptyToken := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(emptyToken, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyPoster := &recordingGhPoster{GhPoster: &GhPoster{TokenFile: emptyToken, GHBin: ghScript}}
	if got := prefetchPriorReviewCommentIDs(context.Background(), emptyPoster, Request{Output: OutputBranchCommit, PRNumber: 7, Repo: "org/repo"}, io.Discard); got != nil {
		t.Fatalf("empty token: got %v, want nil", got)
	}
	if _, err := os.Stat(captureFile); !os.IsNotExist(err) {
		t.Fatal("gh must not be invoked for skipped pre-fetches")
	}
}

// fakeReviewGHScript builds a fake gh that logs its args and serves canned
// responses: the reviews list and the comments of any review id via a
// commentsByID map. Unmatched endpoints return [].
func fakeReviewGHScript(t *testing.T, dir, name, reviewsJSON string, commentsByID map[string]string) (string, string) {
	t.Helper()
	captureFile := filepath.Join(dir, name+".args")
	var branches strings.Builder
	for id, comments := range commentsByID {
		fmt.Fprintf(&branches, "  *\"/reviews/%s/comments?per_page=100\"*)\n", id)
		branches.WriteString("    cat <<'COMMENTS_EOF'\n" + comments + "\nCOMMENTS_EOF\n    ;;\n")
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *"/reviews?per_page=100"*)
    cat <<'REVIEWS_EOF'
` + reviewsJSON + `
REVIEWS_EOF
    ;;
` + branches.String() + `  *)
    echo '[]'
    ;;
esac
`
	return writeFakeGHScript(t, dir, name, script), captureFile
}

func TestFetchLatestReviewCommentIDsLatestCommentedReview(t *testing.T) {
	dir := t.TempDir()
	// Latest match is review 60 (state case-insensitive); the DISMISSED review
	// 50 and APPROVED review 40 must be ignored even though DISMISSED 50 has
	// inline comments and a higher recency than 51.
	reviews := `[
  {"id": 40, "state": "APPROVED"},
  {"id": 50, "state": "DISMISSED"},
  {"id": 51, "state": "CHANGES_REQUESTED"},
  {"id": 60, "state": "commented"}
]`
	ghScript, captureFile := fakeReviewGHScript(t, dir, "fake-gh.sh", reviews, map[string]string{
		"51": `[{"id": 151}, {"id": 152}]`,
		"60": `[{"id": 201}, {"id": 202}]`,
	})
	ids, err := fetchLatestReviewCommentIDs(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err != nil {
		t.Fatalf("fetchLatestReviewCommentIDs: %v", err)
	}
	if len(ids) != 2 || ids[0] != "201" || ids[1] != "202" {
		t.Fatalf("got %v, want [201 202] (comments of the latest COMMENTED review only)", ids)
	}
	argsSeen, readErr := os.ReadFile(captureFile)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(argsSeen), "api repos/org/repo/pulls/7/reviews/60/comments?per_page=100") {
		t.Fatalf("expected comments fetch for review 60, got:\n%s", argsSeen)
	}
	if strings.Contains(string(argsSeen), "/reviews/51/comments") || strings.Contains(string(argsSeen), "/reviews/50/comments") {
		t.Fatalf("must not fetch comments of older/dismissed reviews, got:\n%s", argsSeen)
	}
}

func TestFetchLatestReviewCommentIDsIgnoresStaleDismissedAndApprovedReviews(t *testing.T) {
	dir := t.TempDir()
	// No CHANGES_REQUESTED/COMMENTED review exists: the DISMISSED review's
	// inline comments and the APPROVED review's comments never enter the
	// allowlist, and no comments endpoint is ever called.
	reviews := `[
  {"id": 40, "state": "APPROVED"},
  {"id": 50, "state": "DISMISSED"}
]`
	ghScript, captureFile := fakeReviewGHScript(t, dir, "fake-gh.sh", reviews, map[string]string{
		"50": `[{"id": 151}, {"id": 152}]`,
		"40": `[{"id": 101}]`,
	})
	ids, err := fetchLatestReviewCommentIDs(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err != nil {
		t.Fatalf("fetchLatestReviewCommentIDs: %v", err)
	}
	if ids != nil {
		t.Fatalf("got %v, want nil (no CHANGES_REQUESTED/COMMENTED review)", ids)
	}
	argsSeen, readErr := os.ReadFile(captureFile)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(argsSeen), "/comments?per_page=100") {
		t.Fatalf("must not fetch any review's comments when no review matches, got:\n%s", argsSeen)
	}
}

func TestFetchLatestReviewCommentIDsEmptySelectedReview(t *testing.T) {
	dir := t.TempDir()
	// The latest CHANGES_REQUESTED review carries no inline comments: nil
	// allowlist, no error, and the comments endpoint is still queried once.
	reviews := `[{"id": 55, "state": "changes_requested"}]`
	ghScript, captureFile := fakeReviewGHScript(t, dir, "fake-gh.sh", reviews, map[string]string{
		"55": `[]`,
	})
	ids, err := fetchLatestReviewCommentIDs(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err != nil || ids != nil {
		t.Fatalf("got (%v, %v), want (nil, nil)", ids, err)
	}
	argsSeen, readErr := os.ReadFile(captureFile)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(argsSeen), "api repos/org/repo/pulls/7/reviews/55/comments?per_page=100") {
		t.Fatalf("expected comments fetch for review 55, got:\n%s", argsSeen)
	}
}

func TestFetchLatestReviewCommentIDsErrorPaths(t *testing.T) {
	dir := t.TempDir()
	ghScript, _ := fakeReviewGHScript(t, dir, "fake-gh.sh", `[{"id": 60, "state": "COMMENTED"}]`, nil)

	// Invalid repo fails closed before any API call.
	if _, err := fetchLatestReviewCommentIDs(context.Background(), ghScript, "ghs_test", "not a repo", 7); err == nil {
		t.Fatal("expected error for invalid repo")
	}

	// API failure propagates the error to the fail-open caller.
	failScript := writeFakeGHScript(t, dir, "failing-gh.sh", `#!/bin/sh
echo "gh: HTTP 500" >&2
exit 1
`)
	if _, err := fetchLatestReviewCommentIDs(context.Background(), failScript, "ghs_test", "org/repo", 7); err == nil {
		t.Fatal("expected error for failing gh call")
	}

	// Malformed reviews payload is an error, not a silent empty allowlist.
	badScript := writeFakeGHScript(t, dir, "bad-gh.sh", `#!/bin/sh
echo 'not json'
`)
	if _, err := fetchLatestReviewCommentIDs(context.Background(), badScript, "ghs_test", "org/repo", 7); err == nil {
		t.Fatal("expected error for malformed reviews response")
	}
}

func TestRequestAllowlistNeverDeserializedFromWire(t *testing.T) {
	var req Request
	if err := json.Unmarshal([]byte(`{"workspace":"/ws","instructions":"do it","priorReviewCommentIDs":["1","2"],"priorBotThreads":[{"ID":"thread-1"}]}`), &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if req.PriorReviewCommentIDs != nil {
		t.Fatalf("PriorReviewCommentIDs = %v, want nil (json:\"-\" must never deserialize)", req.PriorReviewCommentIDs)
	}
	if req.PriorBotThreads != nil {
		t.Fatalf("PriorBotThreads = %v, want nil (json:\"-\" must never deserialize)", req.PriorBotThreads)
	}

	b, err := json.Marshal(Request{
		Workspace:             "/ws",
		Instructions:          "do it",
		PriorReviewCommentIDs: []string{"1"},
		PriorBotThreads:       []ReviewThread{{ID: "thread-1"}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(b, []byte("priorReviewCommentIDs")) || bytes.Contains(b, []byte("priorBotThreads")) {
		t.Fatalf("wire body must not carry in-pod allowlist fields: %s", b)
	}
}

func TestResultThreadRepliesRoundTrip(t *testing.T) {
	res := Result{
		Status:  RunStatusNOOP,
		Title:   "chore: reply",
		Summary: "Replied to review feedback",
		ThreadReplies: []ThreadReply{
			{CommentID: "123", Body: "Fixed in the latest push."},
			{CommentID: "456", Body: "Good catch, addressed."},
		},
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(b, []byte(`"threadReplies":[{"commentID":"123","body":"Fixed in the latest push."},{"commentID":"456","body":"Good catch, addressed."}]`)) {
		t.Fatalf("unexpected wire JSON: %s", b)
	}
	var back Result
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(back.ThreadReplies) != 2 || back.ThreadReplies[0].CommentID != "123" || back.ThreadReplies[1].Body != "Good catch, addressed." {
		t.Fatalf("round-trip mismatch: %+v", back.ThreadReplies)
	}

	empty, err := json.Marshal(Result{Summary: "s"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(empty, []byte("threadReplies")) {
		t.Fatalf("threadReplies must be omitted when empty: %s", empty)
	}
}

// TestPodRequestsFromEnv pins the fail-open parsing of the
// AGENTRUNNER_POD_REQUESTS_* env triple (issue #498): unset, unparseable, or
// negative values leave PodRequests nil; an all-zero record collapses to nil;
// a valid triple parses into the archive metadata record.
func TestPodRequestsFromEnv(t *testing.T) {
	const (
		envCPU = "AGENTRUNNER_POD_REQUESTS_CPU_MILLIS"
		envMem = "AGENTRUNNER_POD_REQUESTS_MEM_BYTES"
		envEph = "AGENTRUNNER_POD_REQUESTS_EPHEMERAL_BYTES"
	)
	tests := []struct {
		name          string
		cpu, mem, eph string
		want          *PodResourceRequests
	}{
		{name: "unset", want: nil},
		{name: "partial-unset", cpu: "100", want: nil},
		{name: "garbage", cpu: "abc", mem: "1", eph: "1", want: nil},
		{name: "negative", cpu: "-5", mem: "1", eph: "1", want: nil},
		{name: "all-zero", cpu: "0", mem: "0", eph: "0", want: nil},
		{name: "full", cpu: "2275", mem: "5066719232", eph: "1409286144", want: &PodResourceRequests{CPUMillis: 2275, MemBytes: 5066719232, EphemeralBytes: 1409286144}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envCPU, tc.cpu)
			t.Setenv(envMem, tc.mem)
			t.Setenv(envEph, tc.eph)
			got := podRequestsFromEnv()
			if tc.want == nil {
				if got != nil {
					t.Fatalf("podRequestsFromEnv() = %+v, want nil", got)
				}
				return
			}
			if got == nil || *got != *tc.want {
				t.Fatalf("podRequestsFromEnv() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestRunnerArchivesCarryPodRequests pins that the pod_requests record built
// from the AGENTRUNNER_POD_REQUESTS_* env triple flows into both the repeated
// status="active" snapshots and the final status="closed" archive metadata
// (issue #498).
func TestRunnerArchivesCarryPodRequests(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")
	t.Setenv("AGENTRUNNER_POD_REQUESTS_CPU_MILLIS", "2275")
	t.Setenv("AGENTRUNNER_POD_REQUESTS_MEM_BYTES", "5066719232")
	t.Setenv("AGENTRUNNER_POD_REQUESTS_EPHEMERAL_BYTES", "1409286144")

	var mu sync.Mutex
	var activeMetas, closedMetas []SessionArchiveMetadata

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var meta SessionArchiveMetadata
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "metadata" {
					raw, _ := io.ReadAll(part)
					_ = json.Unmarshal(raw, &meta)
				}
			}
		}
		mu.Lock()
		switch meta.Status {
		case "active":
			activeMetas = append(activeMetas, meta)
		case "closed":
			closedMetas = append(closedMetas, meta)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
	}
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-session-pod-requests",
	}, nil); err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	want := &PodResourceRequests{CPUMillis: 2275, MemBytes: 5066719232, EphemeralBytes: 1409286144}
	mu.Lock()
	defer mu.Unlock()
	if len(activeMetas) == 0 {
		t.Fatal("expected at least one status=\"active\" upload")
	}
	for i, am := range activeMetas {
		if am.PodRequests == nil || *am.PodRequests != *want {
			t.Fatalf("active upload %d PodRequests = %+v, want %+v", i, am.PodRequests, want)
		}
	}
	if len(closedMetas) == 0 {
		t.Fatal("expected a final status=\"closed\" upload")
	}
	cm := closedMetas[len(closedMetas)-1]
	if cm.PodRequests == nil || *cm.PodRequests != *want {
		t.Fatalf("closed upload PodRequests = %+v, want %+v", cm.PodRequests, want)
	}
}

// TestRunnerArchivesOmitPodRequestsWhenEnvUnset pins the GitHub-hosted /
// local-run path: without the render-injected env the metadata carries no
// pod_requests at all.
func TestRunnerArchivesOmitPodRequestsWhenEnvUnset(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_REVIEW_HELPER", "1")
	t.Setenv("HELPER_MODE", "ok")

	var mu sync.Mutex
	var allMetas []SessionArchiveMetadata

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var meta SessionArchiveMetadata
		if mr, err := r.MultipartReader(); err == nil {
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "metadata" {
					raw, _ := io.ReadAll(part)
					_ = json.Unmarshal(raw, &meta)
				}
			}
		}
		mu.Lock()
		allMetas = append(allMetas, meta)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	runner := &Runner{
		Config: Config{
			PiBin:               exe,
			PiArgs:              []string{"-test.run=TestHelperPiReview"},
			SessionSinkEndpoint: server.URL,
		},
	}
	if _, err := runner.Run(context.Background(), Request{
		Workspace:    t.TempDir(),
		Instructions: "Check tests",
		Repo:         "org/repo",
		SessionID:    "test-session-no-pod-requests",
	}, nil); err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(allMetas) == 0 {
		t.Fatal("expected at least one archive upload")
	}
	for i, am := range allMetas {
		if am.PodRequests != nil {
			t.Fatalf("upload %d (status=%q) PodRequests = %+v, want nil", i, am.Status, am.PodRequests)
		}
	}
}
