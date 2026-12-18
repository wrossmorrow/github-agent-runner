package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TestNewRBACDelegatorClientImpersonatesAndSkipsDiscovery covers issue #430:
// the RBAC delegator client must be constructed with the manager's Scheme and
// RESTMapper so it never issues discovery (GET /api, GET /apis) as the
// impersonated principal. The RBAC delegator ServiceAccount has no
// system:discovery access, so discovery as that principal fails on real
// clusters ("failed to get server groups: unknown"), blocking reconciliation.
func TestNewRBACDelegatorClientImpersonatesAndSkipsDiscovery(t *testing.T) {
	principal := "system:serviceaccount:agentrunner:release-rbac-delegator"

	var (
		gotPaths           []string
		gotImpersonateUser string
	)
	for _, tc := range []struct {
		name string
		in   string
	}{
		{name: "unpadded", in: principal},
		{name: "whitespace-padded", in: "  " + principal + "\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotPaths = nil
			gotImpersonateUser = ""
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPaths = append(gotPaths, r.URL.Path)
				gotImpersonateUser = r.Header.Get("Impersonate-User")
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"arc-manager","namespace":"runners"},"roleRef":{"apiGroup":"","kind":"ClusterRole","name":""},"rules":[]}`))
			}))

			scheme := runtime.NewScheme()
			if err := rbacv1.AddToScheme(scheme); err != nil {
				t.Fatalf("AddToScheme: %v", err)
			}
			mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{rbacv1.SchemeGroupVersion})
			mapper.Add(rbacv1.SchemeGroupVersion.WithKind("Role"), meta.RESTScopeNamespace)

			cl, err := newRBACDelegatorClient(tc.in, &rest.Config{Host: srv.URL}, scheme, mapper)
			if err != nil {
				t.Fatalf("newRBACDelegatorClient: %v", err)
			}

			got := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "arc-manager", Namespace: "runners"}}
			key := client.ObjectKeyFromObject(got)
			if err := cl.Get(context.Background(), key, got); err != nil {
				t.Fatalf("Get: %v", err)
			}

			if gotImpersonateUser != principal {
				t.Errorf("Impersonate-User = %q, want %q", gotImpersonateUser, principal)
			}
			if len(gotPaths) == 0 {
				t.Fatal("expected at least one API request")
			}
			for _, p := range gotPaths {
				if p == "/api" || p == "/apis" {
					t.Fatalf("delegator client issued discovery request %q as the impersonated principal", p)
				}
			}
			srv.Close()
		})
	}
}
