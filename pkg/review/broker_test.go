package review

// EGR-15b (issue #352): tests for the in-pod gh-broker client and the
// broker-mode dispatch in GhPoster / the read-only pre-fetches. Every test
// here pins the broker-on behavior; the legacy broker-off behavior is
// pinned by the existing fake-gh tests in poster_test.go/threads_test.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestBroker(t *testing.T, handler http.HandlerFunc) (*GHBrokerClient, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c, err := NewGHBrokerClient(srv.URL)
	if err != nil {
		t.Fatalf("NewGHBrokerClient(%q): %v", srv.URL, err)
	}
	return c, srv
}

func TestNewGHBrokerClientValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"https://127.0.0.1:8585",     // plain HTTP only (pod netns boundary)
		"http://10.0.0.5:8585",       // non-loopback host
		"http://127.0.0.1:8585/base", // no path
		"http://127.0.0.1:8585/?x=1", // no query
		"ht.tp://127.0.0.1:8585",     // unparseable-ish scheme
		"http://127.0.0.1:8585#frag", // no fragment
	} {
		if _, err := NewGHBrokerClient(bad); err == nil {
			t.Errorf("NewGHBrokerClient(%q): expected error", bad)
		}
	}
	c, err := NewGHBrokerClient("http://127.0.0.1:8585")
	if err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	if got := c.GitBase(); got != "http://127.0.0.1:8585/git" {
		t.Fatalf("GitBase() = %q", got)
	}
}

func TestGHBrokerClientRESTErrorMapping(t *testing.T) {
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message": "Broker policy denies"}`, http.StatusForbidden)
	})
	_, err := c.REST(context.Background(), "GET", "repos/o/r/issues/1/comments", nil)
	if err == nil {
		t.Fatal("expected denial error")
	}
	if !strings.Contains(err.Error(), "gh-broker GET repos/o/r/issues/1/comments") ||
		!strings.Contains(err.Error(), "403") ||
		!strings.Contains(err.Error(), "Broker policy denies") {
		t.Fatalf("unexpected error shape: %v", err)
	}
}

func TestGhPosterIssueCommentViaBroker(t *testing.T) {
	var gotPath, gotMethod string
	var gotBody map[string]any
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/issues/5#issuecomment-1"}`))
	})
	// No TokenFile and no gh bin: broker mode must not touch either.
	poster := &GhPoster{Broker: c}
	res := &Result{Verdict: "COMMENT", Summary: "looks good", Body: "details"}
	err := poster.PostReview(context.Background(), Request{
		Repo:        "o/r",
		IssueNumber: 5,
		Output:      OutputIssueComment,
	}, res)
	if err != nil {
		t.Fatalf("PostReview: %v", err)
	}
	if gotMethod != "POST" || gotPath != "/repos/o/r/issues/5/comments" {
		t.Fatalf("broker call = %s %s", gotMethod, gotPath)
	}
	body, _ := gotBody["body"].(string)
	if !strings.Contains(body, "looks good") {
		t.Fatalf("body missing summary: %q", body)
	}
}

// TestGhPosterPRReviewViaBroker422Fallback pins the broker-mode 422
// inline-comment drop: GHBrokerClient.REST returns a GitHub 422 as the raw
// body in out plus a typed *BrokerError carrying the status, and an
// outdated-diff body ("Validation Failed") does not itself contain "422" —
// the fallback must fire off the typed BrokerError.StatusCode (issue #410),
// not a substring match of the error text or the body.
func TestGhPosterPRReviewViaBroker422Fallback(t *testing.T) {
	var payloads []map[string]any
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(r.URL.Path, "/reviews") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		var p map[string]any
		_ = json.Unmarshal(body, &p)
		payloads = append(payloads, p)
		if len(payloads) == 1 {
			// Outdated-diff 422: the body deliberately lacks the literal 422.
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message": "Validation Failed", "errors": [{"resource": "PullReviewComment", "code": "DONE"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/pull/7#pullrequestreview-1"}`))
	})
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:     "o/r",
		PRNumber: 7,
		Output:   OutputPRReview,
	}, &Result{
		Verdict: "COMMENT",
		Summary: "s",
		Body:    "b",
		Comments: []Comment{
			{Path: "./pkg/a.go", Line: 99, Severity: "error", Body: "Outside hunk"},
		},
	})
	if err != nil {
		t.Fatalf("expected 422 fallback to succeed, got %v", err)
	}
	if len(payloads) != 2 {
		t.Fatalf("expected 2 review POSTs (initial + 422 fallback), got %d", len(payloads))
	}
	first, _ := payloads[0]["comments"].([]any)
	if len(first) == 0 {
		t.Fatalf("first payload should carry the inline comment: %v", payloads[0])
	}
	retry, _ := payloads[1]["comments"].([]any)
	if len(retry) != 0 {
		t.Fatalf("fallback payload should drop inline comments: %v", payloads[1])
	}
}

// TestGHBrokerClientRESTTypedBrokerError pins the typed BrokerError returned
// by GHBrokerClient.REST on non-2xx responses (issue #406): the message keeps
// the "gh-broker <method> <path>: <status>: <body>" format and retryability
// is classified off StatusCode, not string matching.
func TestGHBrokerClientRESTTypedBrokerError(t *testing.T) {
	for _, tc := range []struct {
		status int
		retry  bool
	}{
		{http.StatusInternalServerError, true},
		{http.StatusBadGateway, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusUnprocessableEntity, false},
		{http.StatusBadRequest, false},
		{http.StatusUnauthorized, false},
		{http.StatusNotFound, false},
	} {
		c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"message": "boom"}`, tc.status)
		})
		_, err := c.REST(context.Background(), "POST", "repos/o/r/pulls/1/reviews", []byte(`{}`))
		var be *BrokerError
		if !errors.As(err, &be) {
			t.Fatalf("status %d: expected *BrokerError, got %v", tc.status, err)
		}
		if be.StatusCode != tc.status {
			t.Fatalf("status %d: StatusCode = %d", tc.status, be.StatusCode)
		}
		if be.Retryable() != tc.retry {
			t.Fatalf("status %d: Retryable() = %v, want %v", tc.status, be.Retryable(), tc.retry)
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("gh-broker POST repos/o/r/pulls/1/reviews: %d", tc.status)) ||
			!strings.Contains(err.Error(), "boom") {
			t.Fatalf("status %d: unexpected message shape: %v", tc.status, err)
		}
	}

	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	})
	if _, err := c.REST(context.Background(), "GET", "repos/o/r/pulls/1/reviews", nil); err != nil {
		t.Fatalf("2xx must not return a BrokerError: %v", err)
	}
}

// shortReviewPostBackoff keeps the issue-#406 retry tests fast.
func shortReviewPostBackoff(t *testing.T) {
	t.Helper()
	old := reviewPostRetryBackoff
	reviewPostRetryBackoff = time.Millisecond
	t.Cleanup(func() { reviewPostRetryBackoff = old })
}

// TestGhPosterPRReviewViaBroker5xxRetry pins the issue-#406 retry: a single
// transient 5xx (500/502/503) on the broker review POST is retried and the
// review lands; the legacy de-dup probe is skipped when the run has no
// session ID (nothing to match on).
func TestGhPosterPRReviewViaBroker5xxRetry(t *testing.T) {
	shortReviewPostBackoff(t)
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var posts, gets int
			c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					gets++
					_, _ = w.Write([]byte(`[]`))
					return
				}
				posts++
				if posts == 1 {
					http.Error(w, "gh-broker: upstream error", status)
					return
				}
				_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/pull/7#pullrequestreview-1"}`))
			})
			var logs bytes.Buffer
			poster := &GhPoster{Broker: c}
			err := poster.PostReview(context.Background(), Request{
				Repo:     "o/r",
				PRNumber: 7,
				Output:   OutputPRReview,
				LogOut:   &logs,
			}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
			if err != nil {
				t.Fatalf("expected retry after transient %d to succeed, got %v", status, err)
			}
			if posts != 2 {
				t.Fatalf("expected 2 review POSTs (transient %d + success), got %d", status, posts)
			}
			if gets != 0 {
				t.Fatalf("de-dup probe must be skipped without a session ID, got %d GETs", gets)
			}
			if !strings.Contains(logs.String(), "transient gh-broker error posting review") || !strings.Contains(logs.String(), "retrying (1/3)") {
				t.Fatalf("missing retry log line, got:\n%s", logs.String())
			}
		})
	}
}

// TestGhPosterPRReviewViaBroker5xxExhaustsRetries pins that a persistent 503
// surfaces after exactly reviewPostMaxAttempts attempts and carries the typed
// status.
func TestGhPosterPRReviewViaBroker5xxExhaustsRetries(t *testing.T) {
	shortReviewPostBackoff(t)
	var posts int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		posts++
		http.Error(w, "gh-broker: upstream error", http.StatusServiceUnavailable)
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:     "o/r",
		PRNumber: 7,
		Output:   OutputPRReview,
		LogOut:   &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	var be *BrokerError
	if !errors.As(err, &be) || be.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected surfaced *BrokerError with 503, got %v", err)
	}
	if posts != reviewPostMaxAttempts {
		t.Fatalf("expected exactly %d attempts, got %d", reviewPostMaxAttempts, posts)
	}
	if !strings.Contains(logs.String(), "retrying (1/3)") || !strings.Contains(logs.String(), "retrying (2/3)") {
		t.Fatalf("missing per-attempt retry log lines, got:\n%s", logs.String())
	}
}

// TestGhPosterPRReviewViaBroker5xxFinalAttemptLands pins the issue-#409
// final-attempt probe: when all reviewPostMaxAttempts POSTs return 503 but
// the probe before the final failure return finds the run's session footer,
// the review actually landed upstream and the poster returns success rather
// than failing the run.
func TestGhPosterPRReviewViaBroker5xxFinalAttemptLands(t *testing.T) {
	shortReviewPostBackoff(t)
	const sessionID = "sess-409"
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			w.Header().Set("Content-Type", "application/json")
			if gets < reviewPostMaxAttempts {
				// The earlier probes must not see the footer: only the last
				// POST actually landed, so the review is absent until then.
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id": 1, "body": "review\n\n<!-- agentrunner-session: sess-409 -->\n"}]`))
			return
		}
		posts++
		http.Error(w, "gh-broker: upstream error", http.StatusServiceUnavailable)
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: sessionID,
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected the landed review to count as success, got %v", err)
	}
	if posts != reviewPostMaxAttempts {
		t.Fatalf("expected exactly %d attempts, got %d", reviewPostMaxAttempts, posts)
	}
	// One probe before each of the two retries, plus the final-attempt probe.
	if gets != reviewPostMaxAttempts {
		t.Fatalf("expected %d de-dup probe GETs (one per attempt), got %d", reviewPostMaxAttempts, gets)
	}
	if !strings.Contains(logs.String(), "already landed upstream") {
		t.Fatalf("missing landed-upstream log line, got:\n%s", logs.String())
	}
}

// TestGhPosterPRReviewViaBroker5xxFinalAttemptNoFooter pins that the
// issue-#409 final-attempt probe still surfaces the original error when the
// session footer is absent: a persistent 503 with no landed review fails the
// run after exactly reviewPostMaxAttempts attempts.
func TestGhPosterPRReviewViaBroker5xxFinalAttemptNoFooter(t *testing.T) {
	shortReviewPostBackoff(t)
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		posts++
		http.Error(w, "gh-broker: upstream error", http.StatusServiceUnavailable)
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-409-missing",
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	var be *BrokerError
	if !errors.As(err, &be) || be.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected surfaced *BrokerError with 503, got %v", err)
	}
	if posts != reviewPostMaxAttempts {
		t.Fatalf("expected exactly %d attempts, got %d", reviewPostMaxAttempts, posts)
	}
	if gets != reviewPostMaxAttempts {
		t.Fatalf("expected %d de-dup probe GETs (one per attempt), got %d", reviewPostMaxAttempts, gets)
	}
}

// TestGhPosterPRReviewViaBroker4xxNoRetry pins that non-5xx statuses fail
// immediately with no status-based retry (422 keeps its inline-comment-drop
// fallback via TestGhPosterPRReviewViaBroker422Fallback).
func TestGhPosterPRReviewViaBroker4xxNoRetry(t *testing.T) {
	shortReviewPostBackoff(t)
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var posts int
			c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
				posts++
				http.Error(w, `{"message": "nope"}`, status)
			})
			var logs bytes.Buffer
			poster := &GhPoster{Broker: c}
			err := poster.PostReview(context.Background(), Request{
				Repo:     "o/r",
				PRNumber: 7,
				Output:   OutputPRReview,
				LogOut:   &logs,
			}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
			var be *BrokerError
			if !errors.As(err, &be) || be.StatusCode != status {
				t.Fatalf("expected surfaced *BrokerError with %d, got %v", status, err)
			}
			if posts != 1 {
				t.Fatalf("status %d must fail immediately, got %d POSTs", status, posts)
			}
			if strings.Contains(logs.String(), "retrying") {
				t.Fatalf("status %d must not log retries, got:\n%s", status, logs.String())
			}
		})
	}
}

// TestIsBrokerHTTP422TypedClassification pins the issue-#410 split: a typed
// *BrokerError is classified via StatusCode alone, so an error whose text/body
// merely mentions "422"/"unprocessable" (e.g. a numeric ID on a 502) is never
// misclassified as a 422 — which would fire the inline-comment-drop fallback
// and post a duplicate review. The body-based check remains only for errors
// carrying no typed status.
func TestIsBrokerHTTP422TypedClassification(t *testing.T) {
	be502 := &BrokerError{
		Method:     "POST",
		Path:       "repos/o/r/pulls/7/reviews",
		StatusCode: http.StatusBadGateway,
		Body:       `{"message": "upstream failed for resource 422"}`,
	}
	if isBrokerHTTP422(be502, []byte(be502.Body)) {
		t.Fatal("a 502 whose body mentions 422 must not classify as 422")
	}
	be422 := &BrokerError{
		Method:     "POST",
		Path:       "repos/o/r/pulls/7/reviews",
		StatusCode: http.StatusUnprocessableEntity,
		Body:       `{"message": "Validation Failed"}`,
	}
	if !isBrokerHTTP422(be422, []byte(be422.Body)) {
		t.Fatal("a 422 whose body lacks 422/unprocessable must classify as 422")
	}
	if isBrokerHTTP422(nil, nil) {
		t.Fatal("nil error must not classify as 422")
	}
	// Non-typed errors keep the body-based check: the status is unknowable
	// and the raw response is the only signal.
	if !isBrokerHTTP422(errors.New("gh: Unprocessable Entity"), []byte("gh: Unprocessable Entity")) {
		t.Fatal("body check must remain for non-typed errors")
	}
	if isBrokerHTTP422(errors.New("read tcp: broken pipe"), []byte("resource 1234")) {
		t.Fatal("unrelated body must not classify as 422")
	}
}

// TestGhPosterPRReviewViaBroker422InBodyNoFallback pins issue #410
// end-to-end: a broker error whose body merely mentions "422" must not fire
// the inline-comment-drop fallback. The 403 fails immediately (exactly one
// POST, no fallback POST); the retryable 502 exhausts the issue-#406 retry
// loop re-posting the same payload (never an inline-comment-dropped one).
// Either way the original typed error surfaces.
func TestGhPosterPRReviewViaBroker422InBodyNoFallback(t *testing.T) {
	shortReviewPostBackoff(t)
	for _, tc := range []struct {
		status    int
		wantPosts int
	}{
		{http.StatusForbidden, 1},
		{http.StatusBadGateway, reviewPostMaxAttempts},
	} {
		var inlineCounts []int
		c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			body, _ := io.ReadAll(r.Body)
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			n := 0
			if cs, ok := p["comments"].([]any); ok {
				n = len(cs)
			}
			inlineCounts = append(inlineCounts, n)
			http.Error(w, `{"message": "upstream failed for resource 422"}`, tc.status)
		})
		poster := &GhPoster{Broker: c}
		err := poster.PostReview(context.Background(), Request{
			Repo:     "o/r",
			PRNumber: 7,
			Output:   OutputPRReview,
		}, &Result{
			Verdict: "COMMENT",
			Summary: "s",
			Comments: []Comment{
				{Path: "pkg/a.go", Line: 99, Severity: "error", Body: "inline"},
			},
		})
		var be *BrokerError
		if !errors.As(err, &be) || be.StatusCode != tc.status {
			t.Fatalf("status %d: expected surfaced *BrokerError with %d, got %v", tc.status, tc.status, err)
		}
		if len(inlineCounts) != tc.wantPosts {
			t.Fatalf("status %d: expected %d review POSTs, got %d", tc.status, tc.wantPosts, len(inlineCounts))
		}
		for i, n := range inlineCounts {
			if n == 0 {
				t.Fatalf("status %d: review POST %d dropped inline comments (fallback fired off the body text)", tc.status, i)
			}
		}
	}
}

// TestGhPosterPRReviewViaBroker422FallbackNoRetry pins that a 422 on the
// fallback POST itself is not status-retried: the fallback fires exactly once
// and the 422 surfaces.
func TestGhPosterPRReviewViaBroker422FallbackNoRetry(t *testing.T) {
	shortReviewPostBackoff(t)
	var posts int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		posts++
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message": "Validation Failed"}`))
	})
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:     "o/r",
		PRNumber: 7,
		Output:   OutputPRReview,
	}, &Result{
		Verdict: "COMMENT",
		Summary: "s",
		Comments: []Comment{
			{Path: "pkg/a.go", Line: 99, Severity: "error", Body: "inline"},
		},
	})
	if err == nil {
		t.Fatal("expected the 422 to surface after the fallback")
	}
	if posts != 2 {
		t.Fatalf("expected initial POST + exactly one fallback (no status retry), got %d POSTs", posts)
	}
}

// TestGhPosterPRReviewViaBroker5xxDedupSessionFooter pins the issue-#406
// de-duplication: when the first POST returns 502 but the GET reviews probe
// already shows the run's session footer, PostReview treats the review as
// landed and returns nil without re-posting. The probe must also request the
// bounded per_page=reviewPageCommentSize page so a just-landed review (the
// newest) is on the fetched page even for PRs with more than GitHub's
// 30-per-page default.
func TestGhPosterPRReviewViaBroker5xxDedupSessionFooter(t *testing.T) {
	shortReviewPostBackoff(t)
	const sessionID = "sess-406"
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			if got := r.URL.Query().Get("per_page"); got != fmt.Sprint(reviewPageCommentSize) {
				t.Errorf("de-dup probe per_page = %q, want %d", got, reviewPageCommentSize)
			}
			if got := r.URL.Query().Get("page"); got != "1" {
				t.Errorf("de-dup probe page = %q, want 1", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id": 1, "body": "review\n\n<!-- agentrunner-session: sess-406 -->\n"}]`))
			return
		}
		posts++
		http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: sessionID,
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected de-duplicated POST to count as success, got %v", err)
	}
	if posts != 1 {
		t.Fatalf("review must not be re-posted after the footer was found, got %d POSTs", posts)
	}
	if gets != 1 {
		t.Fatalf("expected exactly one de-dup probe GET, got %d", gets)
	}
}

// TestGhPosterPRReviewViaBroker5xxDedupEscapedFooter pins that the de-dup
// probe decodes the reviews JSON before matching the session footer, so an
// upstream JSON encoder that HTML-escapes unsafe characters (\u003c instead
// of '<') does not silently defeat de-duplication.
func TestGhPosterPRReviewViaBroker5xxDedupEscapedFooter(t *testing.T) {
	shortReviewPostBackoff(t)
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id": 1, "body": "review\n\n\u003c!-- agentrunner-session: sess-esc --\u003e\n"}]`))
			return
		}
		posts++
		http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-esc",
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected de-duplicated POST to count as success, got %v", err)
	}
	if posts != 1 {
		t.Fatalf("review must not be re-posted after the escaped footer was found, got %d POSTs", posts)
	}
	if gets != 1 {
		t.Fatalf("expected exactly one de-dup probe GET, got %d", gets)
	}
}

// TestGhPosterPRReviewViaBroker5xxDedupPaginates pins that the de-dup probe
// follows pagination: GitHub serves the reviews list oldest-first, so on a PR
// with more than reviewPageCommentSize prior reviews a just-landed review is
// only visible on a later page. A full page 1 (no footer) must be followed by
// page=2, where the footer is found, without re-posting.
func TestGhPosterPRReviewViaBroker5xxDedupPaginates(t *testing.T) {
	shortReviewPostBackoff(t)
	fullPage := func(t *testing.T) []byte {
		t.Helper()
		rvs := make([]string, 0, reviewPageCommentSize)
		for i := 0; i < reviewPageCommentSize; i++ {
			rvs = append(rvs, fmt.Sprintf(`{"id": %d, "body": "older review %d"}`, i, i))
		}
		return []byte("[" + strings.Join(rvs, ",") + "]")
	}
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`[{"id": 101, "body": "review\n\n<!-- agentrunner-session: sess-page -->\n"}]`))
				return
			}
			_, _ = w.Write(fullPage(t))
			return
		}
		posts++
		http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-page",
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected de-duplicated POST to count as success, got %v", err)
	}
	if posts != 1 {
		t.Fatalf("review must not be re-posted after the footer was found on page 2, got %d POSTs", posts)
	}
	if gets != 2 {
		t.Fatalf("expected two probe GETs (page 1 full, page 2 with footer), got %d", gets)
	}
}

// TestGhPosterPRReviewViaBroker5xxDedupPageBound pins the bounded pagination
// of the de-dup probe: when reviewPostProbeMaxPages full pages carry no
// footer, the probe stops, logs a warning, and fails open so the retry
// proceeds (here the second POST succeeds).
func TestGhPosterPRReviewViaBroker5xxDedupPageBound(t *testing.T) {
	shortReviewPostBackoff(t)
	rvs := make([]string, 0, reviewPageCommentSize)
	for i := 0; i < reviewPageCommentSize; i++ {
		rvs = append(rvs, fmt.Sprintf(`{"id": %d, "body": "older review %d"}`, i, i))
	}
	fullPage := []byte("[" + strings.Join(rvs, ",") + "]")
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fullPage)
			return
		}
		posts++
		if posts == 1 {
			http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/pull/7#pullrequestreview-1"}`))
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-406",
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected retry after page-bounded probe to succeed, got %v", err)
	}
	if gets != reviewPostProbeMaxPages {
		t.Fatalf("expected %d probe GETs before failing open, got %d", reviewPostProbeMaxPages, gets)
	}
	if posts != 2 {
		t.Fatalf("posts=%d, want 2", posts)
	}
	if !strings.Contains(logs.String(), "exceeded") || !strings.Contains(logs.String(), "pages") {
		t.Fatalf("missing page-bound warning, got:\n%s", logs.String())
	}
}

// TestGhPosterPRReviewViaBroker5xxDedupProbeUnparsable pins the fail-open
// convention for an unparsable probe response: the warning is logged and the
// retry proceeds (here the second POST succeeds).
func TestGhPosterPRReviewViaBroker5xxDedupProbeUnparsable(t *testing.T) {
	shortReviewPostBackoff(t)
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`not json`))
			return
		}
		posts++
		if posts == 1 {
			http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/pull/7#pullrequestreview-1"}`))
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-406",
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected retry after unparsable probe to succeed, got %v", err)
	}
	if posts != 2 || gets != 1 {
		t.Fatalf("posts=%d gets=%d, want 2/1", posts, gets)
	}
	if !strings.Contains(logs.String(), "could not parse review de-duplication probe response") {
		t.Fatalf("missing unparsable-probe warning, got:\n%s", logs.String())
	}
}

// TestGhPosterPRReviewViaBroker5xxDedupProbeFailsOpen pins the fail-open
// probe convention: a failing GET reviews probe logs a warning and the retry
// proceeds (here the second POST succeeds).
func TestGhPosterPRReviewViaBroker5xxDedupProbeFailsOpen(t *testing.T) {
	shortReviewPostBackoff(t)
	var posts, gets int
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets++
			http.Error(w, "probe denied", http.StatusForbidden)
			return
		}
		posts++
		if posts == 1 {
			http.Error(w, "gh-broker: upstream error", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/pull/7#pullrequestreview-1"}`))
	})
	var logs bytes.Buffer
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "o/r",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-406",
		LogOut:    &logs,
	}, &Result{Verdict: "COMMENT", Summary: "s", Body: "b"})
	if err != nil {
		t.Fatalf("expected retry after fail-open probe to succeed, got %v", err)
	}
	if posts != 2 || gets != 1 {
		t.Fatalf("posts=%d gets=%d, want 2/1", posts, gets)
	}
	if !strings.Contains(logs.String(), "de-duplication probe failed") {
		t.Fatalf("missing fail-open probe warning, got:\n%s", logs.String())
	}
}

func TestGhPosterPRReviewViaBroker(t *testing.T) {
	var gotPath, gotMethod string
	var gotBody map[string]any
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"html_url": "https://github.com/o/r/pull/7#pullrequestreview-1"}`))
	})
	poster := &GhPoster{Broker: c}
	res := &Result{Verdict: "COMMENT", Summary: "s", Body: "b"}
	err := poster.PostReview(context.Background(), Request{
		Repo:     "o/r",
		PRNumber: 7,
		Output:   OutputPRReview,
	}, res)
	if err != nil {
		t.Fatalf("PostReview: %v", err)
	}
	if gotMethod != "POST" || gotPath != "/repos/o/r/pulls/7/reviews" {
		t.Fatalf("broker call = %s %s", gotMethod, gotPath)
	}
	if gotBody["event"] != "COMMENT" {
		t.Fatalf("event = %v", gotBody["event"])
	}
}

func TestFetchUnresolvedBotThreadsViaBroker(t *testing.T) {
	var gotVars map[string]any
	canned := `{
	  "data": {
	    "viewer": {"login": "review-bot"},
	    "repository": {
	      "pullRequest": {
	        "reviewThreads": {
	          "pageInfo": {"hasNextPage": false, "endCursor": null},
	          "nodes": [
	            {"id": "t1", "isResolved": false, "path": "a.go", "line": 3,
	             "comments": {"nodes": [{"author": {"login": "review-bot"}, "body": "fix"}]}}
	          ]
	        }
	      }
	    }
	  }
	}`
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		gotVars = req.Variables
		if !strings.Contains(req.Query, "reviewThreads") {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, canned)
	})
	threads, err := fetchUnresolvedBotThreadsBroker(context.Background(), c, "o/r", 7)
	if err != nil {
		t.Fatalf("fetchUnresolvedBotThreadsBroker: %v", err)
	}
	if len(threads) != 1 || threads[0].ID != "t1" || threads[0].Path != "a.go" {
		t.Fatalf("threads = %+v", threads)
	}
	if gotVars["owner"] != "o" || gotVars["name"] != "r" || gotVars["number"] != float64(7) {
		t.Fatalf("variables = %+v", gotVars)
	}
}

func TestFetchLatestReviewCommentIDsViaBroker(t *testing.T) {
	var paths []string
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/reviews") && strings.Contains(r.URL.RawQuery, "per_page"):
			_, _ = w.Write([]byte(`[{"id": 11, "state": "CHANGES_REQUESTED"}]`))
		case strings.HasSuffix(r.URL.Path, "/comments") && strings.Contains(r.URL.RawQuery, "per_page"):
			_, _ = w.Write([]byte(`[{"id": 101}, {"id": 102}]`))
		default:
			http.Error(w, "denied", http.StatusForbidden)
		}
	})
	ids, err := fetchLatestReviewCommentIDsBroker(context.Background(), c, "o/r", 7)
	if err != nil {
		t.Fatalf("fetchLatestReviewCommentIDsBroker: %v", err)
	}
	if len(ids) != 2 || ids[0] != "101" || ids[1] != "102" {
		t.Fatalf("ids = %+v", ids)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 broker GETs, got %v", paths)
	}
}

func TestResolveReviewThreadViaBroker(t *testing.T) {
	var gotPath string
	var gotVars map[string]any
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Variables map[string]any `json:"variables"`
		}
		_ = json.Unmarshal(body, &req)
		gotVars = req.Variables
		_, _ = w.Write([]byte(`{"data": {"resolveReviewThread": {"thread": {"id": "T1", "isResolved": true}}}}`))
	})
	if err := resolveReviewThread(context.Background(), c, "T1"); err != nil {
		t.Fatalf("resolveReviewThread: %v", err)
	}
	if gotPath != "/graphql" || gotVars["id"] != "T1" {
		t.Fatalf("call = %s vars=%+v", gotPath, gotVars)
	}
}

func TestFindOpenPRNumberForViaBroker(t *testing.T) {
	var gotQuery string
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`[{"number": 42}]`))
	})
	poster := &GhPoster{Broker: c}
	n, err := poster.findOpenPRNumberFor(context.Background(), "gh", "", "o/r", "bot/branch")
	if err != nil {
		t.Fatalf("findOpenPRNumberFor: %v", err)
	}
	if n != 42 {
		t.Fatalf("n = %d", n)
	}
	if !strings.Contains(gotQuery, "head=o:bot%2Fbranch") && !strings.Contains(gotQuery, "head=o:bot/branch") {
		t.Fatalf("query = %q", gotQuery)
	}
}

func TestGhPosterMaybeCreatePRViaBroker(t *testing.T) {
	var method, path string
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		if r.Method == "GET" {
			// open-PR lookup: none exists
			_, _ = w.Write([]byte(`[]`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		var got map[string]any
		_ = json.Unmarshal(body, &got)
		if got["title"] != "T" || got["base"] != "main" || got["head"] != "bot/x" {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"number": 9, "html_url": "https://github.com/o/r/pull/9"}`))
	})
	poster := &GhPoster{Broker: c}
	res := &Result{Summary: "s"}
	err := poster.maybeCreatePR(context.Background(), "gh", "", Request{
		Repo:   "o/r",
		OpenPR: true,
	}, res, "bot/x", "T")
	if err != nil {
		t.Fatalf("maybeCreatePR: %v", err)
	}
	if method != "POST" || path != "/repos/o/r/pulls" {
		t.Fatalf("call = %s %s", method, path)
	}
	if res.OpenedPRNumber != 9 {
		t.Fatalf("OpenedPRNumber = %d", res.OpenedPRNumber)
	}
}

// TestFindOpenPRNumberForViaBrokerEscapesBranch pins the query escaping in
// the broker open-PR lookup: branch metacharacters ('+', '&', '%') must be
// percent-encoded so GitHub (and the broker, which forwards RawQuery
// verbatim) parses one intact head= value instead of splitting/mis-decoding.
func TestFindOpenPRNumberForViaBrokerEscapesBranch(t *testing.T) {
	var gotRawQuery, gotHead string
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		gotRawQuery = r.URL.RawQuery
		gotHead = r.URL.Query().Get("head")
		_, _ = w.Write([]byte(`[{"number": 7}]`))
	})
	poster := &GhPoster{Broker: c}
	branch := "fix/a+b&c%d"
	n, err := poster.findOpenPRNumberFor(context.Background(), "gh", "", "o/r", branch)
	if err != nil {
		t.Fatalf("findOpenPRNumberFor: %v", err)
	}
	if n != 7 {
		t.Fatalf("n = %d, want 7", n)
	}
	// The decoded value must round-trip exactly; the raw query must not carry
	// the branch's metacharacters unescaped ('&' would split the query).
	if gotHead != "o:"+branch {
		t.Fatalf("decoded head = %q, want %q", gotHead, "o:"+branch)
	}
	for _, frag := range []string{"%2F", "%2B", "%25"} {
		if !strings.Contains(gotRawQuery, frag) {
			t.Fatalf("raw query %q missing escape %s", gotRawQuery, frag)
		}
	}
	if strings.Contains(gotRawQuery, "a+b") || strings.Contains(gotRawQuery, "&c") {
		t.Fatalf("raw query %q carries unescaped branch metacharacters", gotRawQuery)
	}
}

// TestRunGitBrokerInjectsInsteadOfOnly pins the EGR-15b git transport: the
// hardened env plus exactly one GIT_CONFIG triple rewriting
// https://github.com/ onto the broker's smart-HTTP base — and no
// credential-bearing extraHeader injection (runGit's broker-off shape).
func TestRunGitBrokerInjectsInsteadOfOnly(t *testing.T) {
	dir := t.TempDir()
	envLog := filepath.Join(dir, "env.txt")
	fakeGit := filepath.Join(dir, "git")
	script := "#!/bin/sh\nprintenv | sort > " + envLog + "\nprintf 'fake-git %s\\n' \"$*\"\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	out, err := RunGitBroker(context.Background(), dir, "http://127.0.0.1:8585/git", "push", "origin", "HEAD:refs/heads/b")
	if err != nil {
		t.Fatalf("RunGitBroker: %v", err)
	}
	if !strings.Contains(string(out), "push origin HEAD:refs/heads/b") {
		t.Fatalf("fake git output = %q", out)
	}
	envRaw, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	env := string(envRaw)
	if !strings.Contains(env, "GIT_CONFIG_COUNT=1") {
		t.Errorf("missing GIT_CONFIG_COUNT=1:\n%s", env)
	}
	if !strings.Contains(env, "GIT_CONFIG_KEY_0=url.http://127.0.0.1:8585/git/.insteadOf") {
		t.Errorf("missing insteadOf key:\n%s", env)
	}
	if !strings.Contains(env, "GIT_CONFIG_VALUE_0=https://github.com/") {
		t.Errorf("missing insteadOf value:\n%s", env)
	}
	if strings.Contains(env, "extraHeader") || strings.Contains(env, "Authorization") {
		t.Errorf("client-side credential injection leaked into broker mode:\n%s", env)
	}
	if !strings.Contains(env, "GIT_TERMINAL_PROMPT=0") {
		t.Errorf("hardened env lost GIT_TERMINAL_PROMPT=0:\n%s", env)
	}
}

func TestRunGitRemoteDispatchesToLegacyWhenNoBroker(t *testing.T) {
	dir := t.TempDir()
	envLog := filepath.Join(dir, "env.txt")
	fakeGit := filepath.Join(dir, "git")
	script := "#!/bin/sh\nprintenv | sort > " + envLog + "\necho ok\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	poster := &GhPoster{} // no Broker
	if _, err := poster.runGitRemote(context.Background(), dir, "ghs_token", "push", "origin", "HEAD:refs/heads/b"); err != nil {
		t.Fatalf("runGitRemote: %v", err)
	}
	envRaw, _ := os.ReadFile(envLog)
	env := string(envRaw)
	if !strings.Contains(env, "GIT_CONFIG_KEY_0=http.https://github.com/.extraHeader") {
		t.Errorf("legacy credential injection missing (broker-off behavior changed):\n%s", env)
	}
	if strings.Contains(env, "insteadOf") {
		t.Errorf("legacy path unexpectedly rewrote insteadOf:\n%s", env)
	}
}

func TestGhPosterReleaseDraftViaBroker(t *testing.T) {
	var calls []string
	c, _ := newTestBroker(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "GET":
			// Existing draft release.
			_, _ = w.Write([]byte(`{"id": 77, "draft": true}`))
		case r.Method == "PATCH":
			body, _ := io.ReadAll(r.Body)
			var got map[string]any
			_ = json.Unmarshal(body, &got)
			if got["draft"] != true {
				http.Error(w, "republish attempt denied", http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"id": 77, "draft": true}`))
		default:
			http.Error(w, "denied", http.StatusForbidden)
		}
	})
	poster := &GhPoster{Broker: c}
	err := poster.PostReview(context.Background(), Request{
		Repo:   "o/r",
		Tag:    "v1.2.3",
		Output: OutputReleaseDraft,
	}, &Result{Title: "v1.2.3", Summary: "notes", Body: "body"})
	if err != nil {
		t.Fatalf("PostReview release draft: %v", err)
	}
	if len(calls) != 2 || calls[0] != "GET /repos/o/r/releases/tags/v1.2.3" || calls[1] != "PATCH /repos/o/r/releases/77" {
		t.Fatalf("calls = %v", calls)
	}
	_ = fmt.Sprint() // keep fmt import stable if assertions above change
}
