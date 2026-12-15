package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/auth"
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
		review *fakeReviewer
		want   int
	}{
		{"no token", "", &fakeReviewer{resp: valid}, http.StatusUnauthorized},
		{"denied token", "Bearer bad", &fakeReviewer{resp: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}}, http.StatusUnauthorized},
		{"apiserver error", "Bearer tok", &fakeReviewer{err: errors.New("down")}, http.StatusServiceUnavailable},
		{"verified token (router lands later)", "Bearer tok", &fakeReviewer{resp: valid}, http.StatusNotImplemented},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authn := auth.NewAuthenticator(tt.review, auth.DefaultAudience, time.Minute)
			h := mcpHandler(authn)
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			if tt.authz != "" {
				req.Header.Set("Authorization", tt.authz)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tt.want, w.Body.String())
			}
		})
	}
}
