package main

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/auth"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/mcp"
)

type fakeReviewer struct {
	resp *authenticationv1.TokenReview
	err  error
}

func (f *fakeReviewer) Create(_ context.Context, _ *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

func TestRunFlagValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"missing --config", []string{"--addr", ":0"}, "--config is required"},
		{"tls cert without key", []string{"--config", "c.yaml", "--tls-cert", "c.pem"}, "must be provided together"},
		{"tls key without cert", []string{"--config", "c.yaml", "--tls-key", "k.pem"}, "must be provided together"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(tt.args)
			if err == nil {
				t.Fatalf("run(%v) = nil, want error", tt.args)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("run error = %q, want it to contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		header string
		want   string
		ok     bool
	}{
		{"Bearer abc.def.ghi", "abc.def.ghi", true},
		{"bearer abc", "abc", true}, // scheme is case-insensitive per RFC 9110
		{"Basic dXNlcjpwYXNz", "", false},
		{"Bearer ", "", false},
		{"", "", false},
		{"Bearer", "", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if tt.header != "" {
			r.Header.Set("Authorization", tt.header)
		}
		got, ok := bearerToken(r)
		if ok != tt.ok || got != tt.want {
			t.Errorf("bearerToken(%q) = (%q, %v), want (%q, %v)", tt.header, got, ok, tt.want, tt.ok)
		}
	}
}

// writeTestFiles writes a minimal valid gateway config and kubeconfig
// into a temp dir, returning the flags to point serve at them.
func writeTestFiles(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("upstreams:\n  - name: hub\n    url: http://hub:80/mcp\nacl: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kubeconfig := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: http://127.0.0.1:1
contexts:
- name: c
  context:
    cluster: c
    user: u
current-context: c
users:
- name: u
  user: {}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"--config", cfgPath, "--kubeconfig", kubeconfig, "--addr", "127.0.0.1:0", "--health-addr", "127.0.0.1:0"}
}

// TestServeReturnsOnContextCancel guards the graceful-shutdown fix:
// serve() passed context.Background() into a fire-and-forget goroutine,
// so <-ctx.Done() blocked forever and the process never exited after
// SIGTERM. serve must return once its context is cancelled.
func TestServeReturnsOnContextCancel(t *testing.T) {
	args := writeTestFiles(t)
	fs := flag.NewFlagSet("mcp-gateway", flag.ContinueOnError)
	var opts runOptions
	registerRunFlags(fs, &opts)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		cancel() // the shutdown trigger under test
		done <- serve(ctx, opts)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v, want nil on context cancellation", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after context cancellation (shutdown would hang until SIGKILL)")
	}
}

// TestServeFailsFastOnBadTLS guards the fail-fast fix: with an
// unreadable/invalid --tls-cert/--tls-key, ServeTLS returns immediately;
// serve must surface that error instead of running as a zombie with a
// dead MCP port and a green /healthz.
func TestServeFailsFastOnBadTLS(t *testing.T) {
	args := writeTestFiles(t)
	args = append(args, "--tls-cert", "/nonexistent/cert.pem", "--tls-key", "/nonexistent/key.pem")
	fs := flag.NewFlagSet("mcp-gateway", flag.ContinueOnError)
	var opts runOptions
	registerRunFlags(fs, &opts)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	err := serve(context.Background(), opts)
	if err == nil {
		t.Fatal("serve with an unreadable TLS cert must return an error, got nil")
	}
	if !strings.Contains(err.Error(), "nonexistent") {
		t.Errorf("serve error = %q, want it to mention the unreadable cert path", err)
	}
}

func TestMCPHandlerFailsClosed(t *testing.T) {
	valid := &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User: authenticationv1.UserInfo{
				Username: "system:serviceaccount:runners:arc-runner",
				Extra: map[string]authenticationv1.ExtraValue{
					"authentication.kubernetes.io/pod-name": {"runner-pod"},
				},
			},
		},
	}

	tests := []struct {
		name   string
		authz  string
		body   string
		review *fakeReviewer
		want   int
	}{
		{"no token", "", "", &fakeReviewer{resp: valid}, http.StatusUnauthorized},
		{"denied token", "Bearer bad", "", &fakeReviewer{resp: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}}, http.StatusUnauthorized},
		{"apiserver error", "Bearer tok", "", &fakeReviewer{err: errors.New("down")}, http.StatusServiceUnavailable},
		{"verified token routes initialize", "Bearer tok", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, &fakeReviewer{resp: valid}, http.StatusOK},
	}
	cfg, err := config.Parse([]byte("upstreams:\n  - name: hub\n    url: http://hub.invalid/mcp\nacl: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authn := auth.NewAuthenticator(tt.review, auth.DefaultAudience, time.Minute)
			h := mcpHandler(authn, mcp.NewServer(cfg))
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(tt.body))
			if tt.authz != "" {
				req.Header.Set("Authorization", tt.authz)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tt.want, w.Body.String())
			}
			if tt.want == http.StatusOK && !strings.Contains(w.Body.String(), mcp.ProtocolVersionLatest) {
				t.Fatalf("verified initialize response missing protocolVersion (body %q)", w.Body.String())
			}
		})
	}
}
