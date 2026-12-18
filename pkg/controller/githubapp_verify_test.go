package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

// Issue #419: the ephemeral verification Job loop. Tests cover Job spec
// hardening, termination-log JSON parsing, all five status phases, interval
// throttling, the verify-now annotation trigger, and single-active-Job
// deduplication.

const verifyCheckImage = "ghcr.io/wrossmorrow/agentrunner-github-auth:latest"

func newVerifyTestReconciler(cl client.Client, now time.Time) *GitHubAppVerifyReconciler {
	return &GitHubAppVerifyReconciler{
		Client:     cl,
		CheckImage: verifyCheckImage,
		Now:        func() time.Time { return now },
	}
}

// newVerifyApp builds an AgenticRunnerGitHubApp unstructured with the given
// verify spec and annotations.
func newVerifyApp(ns, name, intent string, verify map[string]any, annotations map[string]string) *unstructured.Unstructured {
	spec := map[string]any{
		"intent":         intent,
		"appId":          "11111",
		"installationId": "67890",
		"privateKeySecretRef": map[string]any{
			"name": name + "-key",
		},
	}
	if verify != nil {
		spec["verify"] = verify
	}
	obj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": v1alpha1.Group + "/" + v1alpha1.Version,
			"kind":       "AgenticRunnerGitHubApp",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": spec,
		},
	}
	if annotations != nil {
		obj.SetAnnotations(annotations)
	}
	return obj
}

func newVerifyFakeClient(objs ...client.Object) client.Client {
	statusTarget := &unstructured.Unstructured{}
	statusTarget.SetGroupVersionKind(GitHubAppGVK)
	return fake.NewClientBuilder().WithObjects(objs...).WithStatusSubresource(statusTarget).Build()
}

func getVerifyAppStatus(t *testing.T, cl client.Client, ns, name string) v1alpha1.AgenticRunnerGitHubAppStatus {
	t.Helper()
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, appObj); err != nil {
		t.Fatalf("get AgenticRunnerGitHubApp: %v", err)
	}
	var st v1alpha1.AgenticRunnerGitHubAppStatus
	if raw, ok := appObj.Object["status"]; ok && raw != nil {
		data, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("marshal status: %v", err)
		}
		if err := json.Unmarshal(data, &st); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
	}
	return st
}

// completeVerifyJob marks the CR's owned Job succeeded and attaches a pod
// with the given termination message, mirroring a finished check pod.
func completeVerifyJob(t *testing.T, cl client.Client, ns, name, message string) {
	t.Helper()
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected exactly 1 job, got %d", len(jobs.Items))
	}
	job := &jobs.Items[0]
	succeeded := int32(1)
	job.Status.Succeeded = succeeded
	if err := cl.Status().Update(context.Background(), job); err != nil {
		t.Fatal(err)
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      job.Name + "-pod",
			Namespace: ns,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1",
				Kind:       "Job",
				Name:       job.Name,
				UID:        job.UID,
			}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: verifyJobContainer,
				State: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						ExitCode: 0,
						Message:  message,
					},
				},
			}},
		},
	}
	if err := cl.Create(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	if err := cl.Status().Update(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
}

func verifyTestRequest(ns, name string) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}
}

func TestVerifyJobSpecHardening(t *testing.T) {
	app := newVerifyApp("actions-runners", "review-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"}, nil)
	// appId comes from a ConfigMap ref (allowed: ConfigMap data is not
	// secret-class), which must also be mounted read-only.
	_ = unstructured.SetNestedMap(app.Object,
		map[string]any{"configMapName": "review-bot-ids", "key": "app_id"},
		"spec", "appIdRef")
	delete(app.Object["spec"].(map[string]any), "appId")
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "review-bot-ids", Namespace: "actions-runners"},
		Data:       map[string]string{"app_id": "11111"},
	}

	cl := newVerifyFakeClient(app, cm)
	r := newVerifyTestReconciler(cl, time.Now())
	if _, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "review-bot")); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected exactly 1 check Job, got %d", len(jobs.Items))
	}
	job := jobs.Items[0]

	// Job-level policy.
	if job.Spec.BackoffLimit == nil || *job.Spec.BackoffLimit != verifyJobBackoffLimit {
		t.Errorf("backoffLimit = %v, want 0", job.Spec.BackoffLimit)
	}
	if job.Spec.ActiveDeadlineSeconds == nil || *job.Spec.ActiveDeadlineSeconds != verifyJobActiveDeadlineSeconds {
		t.Errorf("activeDeadlineSeconds = %v, want 60", job.Spec.ActiveDeadlineSeconds)
	}
	if job.Spec.TTLSecondsAfterFinished == nil || *job.Spec.TTLSecondsAfterFinished != verifyJobTTLSeconds {
		t.Errorf("ttlSecondsAfterFinished = %v, want 60", job.Spec.TTLSecondsAfterFinished)
	}
	if len(job.OwnerReferences) != 1 || job.OwnerReferences[0].Kind != "AgenticRunnerGitHubApp" || job.OwnerReferences[0].Name != "review-bot" {
		t.Errorf("Job must be owned by the CR, got %+v", job.OwnerReferences)
	}
	// Scheduled (non-annotation) checks must not carry a launch trigger.
	if got := job.GetAnnotations()[verifyJobTriggerAnnotation]; got != "" {
		t.Errorf("scheduled check Job trigger annotation = %q, want none", got)
	}

	podSpec := job.Spec.Template.Spec
	// Pod hardening (non-negotiable).
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		t.Errorf("automountServiceAccountToken = %v, want false", podSpec.AutomountServiceAccountToken)
	}
	if podSpec.EnableServiceLinks == nil || *podSpec.EnableServiceLinks {
		t.Errorf("enableServiceLinks = %v, want false", podSpec.EnableServiceLinks)
	}
	if podSpec.RestartPolicy != corev1.RestartPolicyNever {
		t.Errorf("restartPolicy = %q, want Never", podSpec.RestartPolicy)
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.RunAsNonRoot == nil || !*podSpec.SecurityContext.RunAsNonRoot {
		t.Errorf("pod runAsNonRoot must be true, got %+v", podSpec.SecurityContext)
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.RunAsUser == nil || *podSpec.SecurityContext.RunAsUser != verifyJobRunAsUser {
		t.Errorf("pod runAsUser = %+v, want 1000", podSpec.SecurityContext)
	}
	// fsGroup + 0440 pair: the kubelet writes Secret volumes root:root, so
	// owner-only 0400 without fsGroup EACCESes the uid-1000 check process.
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.FSGroup == nil || *podSpec.SecurityContext.FSGroup != verifyJobRunAsUser {
		t.Errorf("pod fsGroup = %+v, want %d (group-readable secret mount under fsGroup)", podSpec.SecurityContext, verifyJobRunAsUser)
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.FSGroupChangePolicy == nil || *podSpec.SecurityContext.FSGroupChangePolicy != "OnRootMismatch" {
		t.Errorf("pod fsGroupChangePolicy = %+v, want OnRootMismatch", podSpec.SecurityContext)
	}

	// Exactly one Secret volume (the CR's private-key Secret), read-only,
	// plus the referenced ConfigMap volume. No ServiceAccount token volume.
	var secretVols, cfgVols int
	for _, v := range podSpec.Volumes {
		if v.Secret != nil {
			secretVols++
			if v.Secret.SecretName != "review-bot-key" {
				t.Errorf("secret volume name = %q, want review-bot-key", v.Secret.SecretName)
			}
			if len(v.Secret.Items) != 1 || v.Secret.Items[0].Key != "private-key.pem" || v.Secret.Items[0].Path != "private-key.pem" {
				t.Errorf("secret items = %+v, want single private-key.pem", v.Secret.Items)
			}
			if v.Secret.DefaultMode == nil || *v.Secret.DefaultMode != 0o440 {
				t.Errorf("secret defaultMode = %+v, want 0440 (owner-only 0400 EACCESes uid 1000; the repo convention is 0440+fsGroup)", v.Secret.DefaultMode)
			}
		}
		if v.ConfigMap != nil {
			cfgVols++
			if v.ConfigMap.Name != "review-bot-ids" {
				t.Errorf("configmap volume = %q, want review-bot-ids", v.ConfigMap.Name)
			}
		}
		if v.Projected != nil || v.DownwardAPI != nil {
			t.Errorf("unexpected volume %q (kind %+v): only the Secret and referenced ConfigMaps may be mounted", v.Name, v)
		}
	}
	if secretVols != 1 {
		t.Errorf("secret volume count = %d, want exactly 1", secretVols)
	}
	if cfgVols != 1 {
		t.Errorf("configmap volume count = %d, want 1 (appIdRef)", cfgVols)
	}

	if len(podSpec.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(podSpec.Containers))
	}
	c := podSpec.Containers[0]
	if c.Image != verifyCheckImage {
		t.Errorf("image = %q, want %q", c.Image, verifyCheckImage)
	}
	if len(c.Command) != 1 || c.Command[0] != "/usr/local/bin/github-app-check" {
		t.Errorf("command = %v, want [/usr/local/bin/github-app-check]", c.Command)
	}
	arg := map[string]string{}
	for i := 0; i+1 < len(c.Args); i += 2 {
		arg[c.Args[i]] = c.Args[i+1]
	}
	if arg["--app-id"] != "11111" || arg["--installation-id"] != "67890" {
		t.Errorf("args missing resolved ids: %v", c.Args)
	}
	if arg["--private-key-file"] != "/etc/github-app/private-key.pem" {
		t.Errorf("--private-key-file = %q, want the mounted key path", arg["--private-key-file"])
	}
	sc := c.SecurityContext
	if sc == nil || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Errorf("container readOnlyRootFilesystem must be true, got %+v", sc)
	}
	if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot {
		t.Errorf("container runAsNonRoot must be true")
	}
	if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != verifyJobRunAsUser {
		t.Errorf("container runAsUser = %+v, want 1000", sc)
	}
	if sc == nil || sc.Capabilities == nil || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" {
		t.Errorf("container capabilities drop = %+v, want [ALL]", sc)
	}
	var keyMount *corev1.VolumeMount
	for i := range c.VolumeMounts {
		if c.VolumeMounts[i].Name == "github-app-key" {
			keyMount = &c.VolumeMounts[i]
		}
	}
	if keyMount == nil || !keyMount.ReadOnly || keyMount.MountPath != "/etc/github-app" {
		t.Errorf("secret mount = %+v, want read-only /etc/github-app", keyMount)
	}
	// No SA token mount anywhere.
	for _, m := range c.VolumeMounts {
		if m.MountPath == "/var/run/secrets/kubernetes.io/serviceaccount" {
			t.Errorf("no ServiceAccount token mount allowed, found %+v", m)
		}
	}
}

func TestVerifyStatusPhases(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	checkedAt := now.Format(time.RFC3339)

	cases := []struct {
		name       string
		intent     string
		report     string
		jobFailed  bool
		wantPhase  string
		wantExcess []string
		wantMiss   []string
	}{
		{
			name:      "Ready: permissions match the review matrix",
			intent:    "review",
			report:    `{"slug":"rev-bot","repositorySelection":"all","suspended":false,"permissions":{"issues":"read"},"checkedAt":"` + checkedAt + `"}`,
			wantPhase: "Ready",
		},
		{
			name:       "OverPrivileged: write grant under review intent",
			intent:     "review",
			report:     `{"slug":"rev-bot","repositorySelection":"all","suspended":false,"permissions":{"contents":"write"},"checkedAt":"` + checkedAt + `"}`,
			wantPhase:  "OverPrivileged",
			wantExcess: []string{"contents:write"},
		},
		{
			name:      "UnderPrivileged: author intent missing pull_requests:write",
			intent:    "author",
			report:    `{"slug":"rev-bot","repositorySelection":"all","suspended":false,"permissions":{"contents":"write"},"checkedAt":"` + checkedAt + `"}`,
			wantPhase: "UnderPrivileged",
			wantMiss:  []string{"pull_requests:write"},
		},
		{
			name:      "Suspended: installation suspended",
			intent:    "review",
			report:    `{"slug":"rev-bot","repositorySelection":"all","suspended":true,"permissions":{},"checkedAt":"` + checkedAt + `"}`,
			wantPhase: "Suspended",
		},
		{
			name:      "Error: report error payload",
			intent:    "review",
			report:    `{"error":"github api returned HTTP 404 Not Found","checkedAt":"` + checkedAt + `"}`,
			wantPhase: "Error",
		},
		{
			name:      "Error: unparseable termination message",
			intent:    "review",
			report:    `not json at all`,
			wantPhase: "Error",
		},
		{
			name:      "Error: Job failed",
			intent:    "review",
			report:    `{}`,
			jobFailed: true,
			wantPhase: "Error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newVerifyApp("actions-runners", "rev-bot", tc.intent,
				map[string]any{"enabled": true}, nil)
			cl := newVerifyFakeClient(app)
			r := newVerifyTestReconciler(cl, now)
			req := verifyTestRequest("actions-runners", "rev-bot")

			if _, err := r.Reconcile(context.Background(), req); err != nil {
				t.Fatalf("Reconcile (create job): %v", err)
			}
			if tc.jobFailed {
				jobs := &batchv1.JobList{}
				if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
					t.Fatal(err)
				}
				job := &jobs.Items[0]
				job.Status.Failed = 1
				if err := cl.Status().Update(context.Background(), job); err != nil {
					t.Fatal(err)
				}
			} else {
				completeVerifyJob(t, cl, "actions-runners", "rev-bot", tc.report)
			}
			if _, err := r.Reconcile(context.Background(), req); err != nil {
				t.Fatalf("Reconcile (process result): %v", err)
			}

			st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
			if st.Phase != tc.wantPhase {
				t.Fatalf("phase = %q, want %q (message %q)", st.Phase, tc.wantPhase, st.Message)
			}
			if !equalStrings(st.ExcessPermissions, tc.wantExcess) {
				t.Errorf("excessPermissions = %v, want %v", st.ExcessPermissions, tc.wantExcess)
			}
			if !equalStrings(st.MissingPermissions, tc.wantMiss) {
				t.Errorf("missingPermissions = %v, want %v", st.MissingPermissions, tc.wantMiss)
			}
			if st.ObservedGeneration != liveGeneration(t, cl, "actions-runners", "rev-bot") {
				t.Errorf("observedGeneration = %d, want the CR's current generation", st.ObservedGeneration)
			}
			if tc.wantPhase == "Error" && st.Message == "" {
				t.Errorf("Error phase must carry a message")
			}
			if tc.wantPhase != "Error" && st.LastVerifiedAt == "" {
				t.Errorf("non-error phases must set lastVerifiedAt")
			}
			if tc.wantPhase == "Ready" {
				if st.Slug != "rev-bot" || st.RepositorySelection != "all" || st.Suspended {
					t.Errorf("status fields = %+v, want slug/repositorySelection/suspended populated", st)
				}
				if st.Permissions["issues"] != "read" {
					t.Errorf("permissions = %v, want issues:read", st.Permissions)
				}
			}
			if tc.wantPhase == "Suspended" && !st.Suspended {
				t.Errorf("suspended must be true for Suspended phase")
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func liveGeneration(t *testing.T, cl client.Client, ns, name string) int64 {
	t.Helper()
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, appObj); err != nil {
		t.Fatal(err)
	}
	return appObj.GetGeneration()
}

func TestVerifyIntervalThrottling(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"}, nil)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	// First check runs immediately (never verified before).
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	completeVerifyJob(t, cl, "actions-runners", "rev-bot",
		`{"slug":"rev-bot","suspended":false,"permissions":{"issues":"read"},"checkedAt":"2026-12-18T11:00:00Z"}`)
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (result): %v", err)
	}
	// Let the TTL delete the finished Job.
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	for i := range jobs.Items {
		if err := cl.Delete(context.Background(), &jobs.Items[i]); err != nil {
			t.Fatal(err)
		}
	}

	// One hour later: within the 24h interval, so no new Job and the result
	// requeues at the remaining interval.
	res, err := r.Reconcile(context.Background(), req)
	if err != nil {
		t.Fatalf("Reconcile (throttled): %v", err)
	}
	if res.RequeueAfter != 23*time.Hour {
		t.Errorf("RequeueAfter = %v, want 23h (interval throttle)", res.RequeueAfter)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("expected no re-check Job within the verify interval, got %d", len(jobs.Items))
	}

	// 25 hours later: the interval elapsed, so the next check launches.
	later := now.Add(25 * time.Hour)
	r.Now = func() time.Time { return later }
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (due): %v", err)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected the scheduled re-check Job after the interval, got %d", len(jobs.Items))
	}
}

func TestVerifyNowAnnotationTrigger(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	annotations := map[string]string{VerifyNowAnnotation: "run-1"}
	// Verification disabled: only the annotation may trigger a check.
	app := newVerifyApp("actions-runners", "rev-bot", "review", nil, annotations)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (annotation trigger): %v", err)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected the verify-now annotation to launch a Job, got %d", len(jobs.Items))
	}

	// Process the result: status.lastVerifyTrigger must record the consumed
	// annotation value.
	completeVerifyJob(t, cl, "actions-runners", "rev-bot",
		`{"slug":"rev-bot","suspended":false,"permissions":{"issues":"read"},"checkedAt":"2026-12-18T12:00:05Z"}`)
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (result): %v", err)
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.LastVerifyTrigger != "run-1" {
		t.Errorf("lastVerifyTrigger = %q, want run-1", st.LastVerifyTrigger)
	}

	// The same annotation value must never fire twice. The finished Job is
	// deleted by the reconciler once folded (TTL is only a backstop); any
	// lingering copy is deleted here too, then reconcile again — no new Job.
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	for i := range jobs.Items {
		if err := cl.Delete(context.Background(), &jobs.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (consumed annotation): %v", err)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("unchanged verify-now annotation must not re-trigger, got %d Jobs", len(jobs.Items))
	}

	// A changed annotation value re-triggers immediately.
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), req.NamespacedName, appObj); err != nil {
		t.Fatal(err)
	}
	appObj.SetAnnotations(map[string]string{VerifyNowAnnotation: "run-2"})
	if err := cl.Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (new annotation): %v", err)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("changed verify-now annotation must re-trigger, got %d Jobs", len(jobs.Items))
	}
}

func TestVerifyNowAnnotationTrimmed(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	// A whitespace-padded annotation (e.g. trailing newline from
	// `kubectl annotate --from-file=-`) must still be consumed exactly once.
	annotations := map[string]string{VerifyNowAnnotation: "  run-1\n"}
	app := newVerifyApp("actions-runners", "rev-bot", "review", nil, annotations)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (padded annotation): %v", err)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected the padded verify-now annotation to launch a Job, got %d", len(jobs.Items))
	}

	completeVerifyJob(t, cl, "actions-runners", "rev-bot",
		`{"slug":"rev-bot","suspended":false,"permissions":{"issues":"read"},"checkedAt":"2026-12-18T12:00:05Z"}`)
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (result): %v", err)
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.LastVerifyTrigger != "run-1" {
		t.Errorf("lastVerifyTrigger = %q, want trimmed run-1", st.LastVerifyTrigger)
	}

	// After folding, the padded annotation must not re-fire the Job.
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	for i := range jobs.Items {
		if err := cl.Delete(context.Background(), &jobs.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (consumed padded annotation): %v", err)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("padded verify-now annotation must not re-trigger, got %d Jobs", len(jobs.Items))
	}
}

func TestVerifySingleActiveJobDedup(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "5m"},
		map[string]string{VerifyNowAnnotation: "run-1"})
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	for i := range 3 {
		if _, err := r.Reconcile(context.Background(), req); err != nil {
			t.Fatalf("Reconcile %d: %v", i, err)
		}
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("deduplication violated: %d Jobs for one CR", len(jobs.Items))
	}
}

func TestVerifyDisabledNoJob(t *testing.T) {
	app := newVerifyApp("actions-runners", "rev-bot", "review", nil, nil)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, time.Now())
	res, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot"))
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !res.IsZero() {
		t.Errorf("disabled verify must not requeue, got %+v", res)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("verify disabled must not create a Job, got %d", len(jobs.Items))
	}
}

func TestVerifyMissingConfigMapSetsError(t *testing.T) {
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true}, nil)
	_ = unstructured.SetNestedMap(app.Object,
		map[string]any{"configMapName": "missing-ids"},
		"spec", "installationIdRef")
	delete(app.Object["spec"].(map[string]any), "installationId")

	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, time.Now())
	res, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot"))
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !res.IsZero() {
		t.Errorf("config errors must not requeue, got %+v", res)
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Error" {
		t.Fatalf("phase = %q, want Error", st.Phase)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("no Job may be created on config errors, got %d", len(jobs.Items))
	}
}

// transientErrClient fails ConfigMap gets with a transport-style error,
// standing in for a transient apiserver failure (connection refused, i/o
// timeout) during ID resolution.
type transientErrClient struct{ client.Client }

func (c transientErrClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.ConfigMap); ok {
		return errors.New("connection refused")
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// TestVerifyFailedJobPreservesHistoryAndBacksOff covers the failed-Job path:
// the Error status must merge with (not wipe) the prior status history, the
// launch-time trigger must be consumed, and the attempt must reset the
// throttle clock so a persistently failing check does not spin a new Job on
// every Job-delete/TTL event.
func TestVerifyFailedJobPreservesHistoryAndBacksOff(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"},
		map[string]string{VerifyNowAnnotation: "run-1"})
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	// Seed a prior successful status: a failing Job must not wipe it.
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), req.NamespacedName, appObj); err != nil {
		t.Fatal(err)
	}
	appObj.Object["status"] = map[string]any{
		"phase":             "Ready",
		"slug":              "rev-bot",
		"lastVerifiedAt":    "2026-12-18T11:00:00Z",
		"lastVerifyTrigger": "run-0",
	}
	if err := cl.Status().Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (launch): %v", err)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected 1 check Job, got %d", len(jobs.Items))
	}
	if got := jobs.Items[0].GetAnnotations()[verifyJobTriggerAnnotation]; got != "run-1" {
		t.Errorf("job trigger annotation = %q, want run-1", got)
	}
	jobs.Items[0].Status.Failed = 1
	if err := cl.Status().Update(context.Background(), &jobs.Items[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (failure): %v", err)
	}

	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Error" {
		t.Fatalf("phase = %q, want Error", st.Phase)
	}
	if st.Slug != "rev-bot" {
		t.Errorf("failed Job wiped prior status history: slug = %q, want rev-bot preserved", st.Slug)
	}
	if st.LastVerifyTrigger != "run-1" {
		t.Errorf("lastVerifyTrigger = %q, want run-1 (the launch-time trigger must be consumed on failure)", st.LastVerifyTrigger)
	}
	if st.LastVerifiedAt != now.Format(time.RFC3339) {
		t.Errorf("lastVerifiedAt = %q, want the attempt time %q (retry backoff clock)", st.LastVerifiedAt, now.Format(time.RFC3339))
	}

	// The finished failed Job is deleted once folded, and the attempt just
	// reset the throttle clock: no immediate re-create spin loop.
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("finished failed Job must be deleted after folding, got %d", len(jobs.Items))
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (post-failure): %v", err)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("failed check must back off within the verify interval, got %d new Jobs", len(jobs.Items))
	}
}

// seedVerifyPriorStatus stamps a prior successful status onto the CR so a
// failure-path reconcile can be checked for history preservation.
func seedVerifyPriorStatus(t *testing.T, cl client.Client, ns, name string) {
	t.Helper()
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, appObj); err != nil {
		t.Fatal(err)
	}
	appObj.Object["status"] = map[string]any{
		"phase":             "Ready",
		"slug":              "rev-bot",
		"permissions":       map[string]any{"issues": "read"},
		"lastVerifiedAt":    "2026-12-18T11:00:00Z",
		"lastVerifyTrigger": "run-0",
	}
	if err := cl.Status().Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}
}

// TestVerifyInvalidSpecPreservesHistory covers the invalid-spec status path:
// the Error status must merge with the prior status instead of replacing it,
// preserving slug/permissions history, lastVerifiedAt (the interval backoff
// clock) and lastVerifyTrigger (so a consumed verify-now annotation cannot
// re-fire).
func TestVerifyInvalidSpecPreservesHistory(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"}, nil)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")
	seedVerifyPriorStatus(t, cl, "actions-runners", "rev-bot")

	// Corrupt the spec so Validate fails.
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), req.NamespacedName, appObj); err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedField(appObj.Object, "bogus-intent", "spec", "intent")
	if err := cl.Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}

	res, err := r.Reconcile(context.Background(), req)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !res.IsZero() {
		t.Errorf("invalid spec must not requeue, got %+v", res)
	}

	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Error" {
		t.Fatalf("phase = %q, want Error", st.Phase)
	}
	if st.Slug != "rev-bot" {
		t.Errorf("invalid spec wiped prior history: slug = %q, want rev-bot preserved", st.Slug)
	}
	if st.LastVerifiedAt != "2026-12-18T11:00:00Z" {
		t.Errorf("lastVerifiedAt = %q, want the prior value preserved (interval backoff clock)", st.LastVerifiedAt)
	}
	if st.LastVerifyTrigger != "run-0" {
		t.Errorf("lastVerifyTrigger = %q, want run-0 preserved (consumed annotation must not re-fire)", st.LastVerifyTrigger)
	}
}

// TestVerifyConfigErrorPreservesHistory covers the deterministic config-error
// status path (createCheckJob resolve failure): like the invalid-spec path,
// it must merge with the prior status rather than replace it.
func TestVerifyConfigErrorPreservesHistory(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	// The verify-now annotation forces the check attempt past the interval
	// throttle so the resolve/config-error path is exercised.
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"},
		map[string]string{VerifyNowAnnotation: "run-1"})
	_ = unstructured.SetNestedMap(app.Object,
		map[string]any{"configMapName": "missing-ids"},
		"spec", "installationIdRef")
	delete(app.Object["spec"].(map[string]any), "installationId")
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	seedVerifyPriorStatus(t, cl, "actions-runners", "rev-bot")

	res, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot"))
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !res.IsZero() {
		t.Errorf("config errors must not requeue, got %+v", res)
	}

	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Error" {
		t.Fatalf("phase = %q, want Error", st.Phase)
	}
	if st.Slug != "rev-bot" {
		t.Errorf("config error wiped prior history: slug = %q, want rev-bot preserved", st.Slug)
	}
	if st.LastVerifiedAt != "2026-12-18T11:00:00Z" {
		t.Errorf("lastVerifiedAt = %q, want the prior value preserved (interval backoff clock)", st.LastVerifiedAt)
	}
	if st.LastVerifyTrigger != "run-0" {
		t.Errorf("lastVerifyTrigger = %q, want run-0 preserved (consumed annotation must not re-fire)", st.LastVerifyTrigger)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("no Job may be created on config errors, got %d", len(jobs.Items))
	}
}

// TestVerifyErrorReportPreservesHistory covers the report-error path
// (rep.Error set, e.g. GitHub 5xx/404): the Error status must keep the last
// known-good slug/permissions/selection/suspended/excess/missing snapshot
// instead of zeroing it.
func TestVerifyErrorReportPreservesHistory(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"},
		map[string]string{VerifyNowAnnotation: "run-1"})
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), req.NamespacedName, appObj); err != nil {
		t.Fatal(err)
	}
	appObj.Object["status"] = map[string]any{
		"phase":               "Ready",
		"slug":                "rev-bot",
		"repositorySelection": "selected",
		"permissions":         map[string]any{"issues": "read"},
		"lastVerifiedAt":      "2026-12-18T11:00:00Z",
		"lastVerifyTrigger":   "run-0",
	}
	if err := cl.Status().Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (launch): %v", err)
	}
	completeVerifyJob(t, cl, "actions-runners", "rev-bot",
		`{"error":"github api returned HTTP 500","checkedAt":"2026-12-18T12:00:05Z"}`)
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (fold error report): %v", err)
	}

	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Error" {
		t.Fatalf("phase = %q, want Error", st.Phase)
	}
	if st.Message != "github api returned HTTP 500" {
		t.Errorf("message = %q, want the report error", st.Message)
	}
	if st.Slug != "rev-bot" || st.RepositorySelection != "selected" {
		t.Errorf("error report wiped the last known-good snapshot: %+v", st)
	}
	if st.Permissions["issues"] != "read" {
		t.Errorf("permissions = %v, want the prior issues:read preserved", st.Permissions)
	}
	if st.LastVerifyTrigger != "run-1" {
		t.Errorf("lastVerifyTrigger = %q, want run-1 (the launch-time trigger must be consumed)", st.LastVerifyTrigger)
	}
}

// TestVerifyResolveTrimsIDs covers the ID-resolution trimming: ConfigMap
// values from --from-file almost always carry a trailing newline, and must
// be trimmed before they are embedded in the Job args; blank-after-trim
// values are a config error, not an empty argument.
func TestVerifyResolveTrimsIDs(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("trims ConfigMap values", func(t *testing.T) {
		app := newVerifyApp("actions-runners", "rev-bot", "review",
			map[string]any{"enabled": true}, nil)
		_ = unstructured.SetNestedMap(app.Object,
			map[string]any{"configMapName": "rev-bot-ids"},
			"spec", "appIdRef")
		delete(app.Object["spec"].(map[string]any), "appId")
		_ = unstructured.SetNestedMap(app.Object,
			map[string]any{"configMapName": "rev-bot-ids"},
			"spec", "installationIdRef")
		delete(app.Object["spec"].(map[string]any), "installationId")
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "rev-bot-ids", Namespace: "actions-runners"},
			Data:       map[string]string{"github_app_id": "11111\n", "github_app_installation_id": "67890\n"},
		}
		cl := newVerifyFakeClient(app, cm)
		r := newVerifyTestReconciler(cl, now)
		if _, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot")); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		jobs := &batchv1.JobList{}
		if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
			t.Fatal(err)
		}
		if len(jobs.Items) != 1 {
			t.Fatalf("expected 1 check Job, got %d", len(jobs.Items))
		}
		args := map[string]string{}
		for i := 0; i+1 < len(jobs.Items[0].Spec.Template.Spec.Containers[0].Args); i += 2 {
			a := jobs.Items[0].Spec.Template.Spec.Containers[0].Args
			args[a[i]] = a[i+1]
		}
		if args["--app-id"] != "11111" {
			t.Errorf("--app-id = %q, want the trimmed value 11111", args["--app-id"])
		}
		if args["--installation-id"] != "67890" {
			t.Errorf("--installation-id = %q, want the trimmed value 67890", args["--installation-id"])
		}
	})

	t.Run("blank-after-trim ConfigMap value is a config error", func(t *testing.T) {
		app := newVerifyApp("actions-runners", "rev-bot", "review",
			map[string]any{"enabled": true}, nil)
		_ = unstructured.SetNestedMap(app.Object,
			map[string]any{"configMapName": "rev-bot-ids"},
			"spec", "installationIdRef")
		delete(app.Object["spec"].(map[string]any), "installationId")
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "rev-bot-ids", Namespace: "actions-runners"},
			Data:       map[string]string{"github_app_installation_id": "   \n"},
		}
		cl := newVerifyFakeClient(app, cm)
		r := newVerifyTestReconciler(cl, now)
		if _, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot")); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
		if st.Phase != "Error" || !strings.Contains(st.Message, "is blank") {
			t.Fatalf("phase = %q message = %q, want Error/is blank", st.Phase, st.Message)
		}
	})

	t.Run("trims literal IDs", func(t *testing.T) {
		app := newVerifyApp("actions-runners", "rev-bot", "review",
			map[string]any{"enabled": true}, nil)
		_ = unstructured.SetNestedField(app.Object, " 11111\n", "spec", "appId")
		cl := newVerifyFakeClient(app)
		r := newVerifyTestReconciler(cl, now)
		if _, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot")); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		jobs := &batchv1.JobList{}
		if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
			t.Fatal(err)
		}
		if len(jobs.Items) != 1 {
			t.Fatalf("expected 1 check Job, got %d", len(jobs.Items))
		}
		args := map[string]string{}
		for i := 0; i+1 < len(jobs.Items[0].Spec.Template.Spec.Containers[0].Args); i += 2 {
			a := jobs.Items[0].Spec.Template.Spec.Containers[0].Args
			args[a[i]] = a[i+1]
		}
		if args["--app-id"] != "11111" {
			t.Errorf("--app-id = %q, want the trimmed literal 11111", args["--app-id"])
		}
	})
}

// TestVerifyStaleJobDoesNotSwallowAnnotation covers the finished-but-not-yet-
// TTL'd Job window: bumping verify-now while the previous (finished) Job is
// still present must NOT let the stale report consume the new annotation
// value. The fold echoes the JOB's launch-time trigger, deletes the finished
// Job, and the new annotation then launches a fresh Job.
func TestVerifyStaleJobDoesNotSwallowAnnotation(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review", nil,
		map[string]string{VerifyNowAnnotation: "run-1"})
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (launch): %v", err)
	}
	completeVerifyJob(t, cl, "actions-runners", "rev-bot",
		`{"slug":"rev-bot","suspended":false,"permissions":{"issues":"read"},"checkedAt":"2026-12-18T12:00:05Z"}`)

	// Bump verify-now while the finished run-1 Job still lingers.
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), req.NamespacedName, appObj); err != nil {
		t.Fatal(err)
	}
	appObj.SetAnnotations(map[string]string{VerifyNowAnnotation: "run-2"})
	if err := cl.Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}

	// Fold the STALE report: it must consume run-1 (the job's own launch
	// trigger), never the newer run-2 value, and delete the finished Job.
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (stale fold): %v", err)
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.LastVerifyTrigger != "run-1" {
		t.Errorf("lastVerifyTrigger = %q, want run-1 (stale report must not consume the newer annotation)", st.LastVerifyTrigger)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("finished Job must be deleted after folding, got %d lingering", len(jobs.Items))
	}

	// The pending run-2 annotation now launches the fresh Job.
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (run-2): %v", err)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("changed verify-now annotation must re-trigger, got %d Jobs", len(jobs.Items))
	}
	if got := jobs.Items[0].GetAnnotations()[verifyJobTriggerAnnotation]; got != "run-2" {
		t.Errorf("new job trigger annotation = %q, want run-2", got)
	}
}

// TestVerifyDeletingSucceededJobNotFolded covers issue #436 gap 1: the
// deleteJob window. After a successful fold the finished Job lingers briefly
// (graceful deletion / cached-client staleness); a reconcile in that window
// still sees the succeeded Job — often with a deletionTimestamp — and must
// leave it alone: no re-fold into status, no new Job decision, no rewrite of
// the fresh Ready status.
func TestVerifyDeletingSucceededJobNotFolded(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "5m"}, nil)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")
	seedVerifyPriorStatus(t, cl, "actions-runners", "rev-bot")

	// Launch (due: lastVerifiedAt 11:00, interval 5m) and succeed the Job.
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (launch): %v", err)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected 1 check Job, got %d", len(jobs.Items))
	}
	jobs.Items[0].Status.Succeeded = 1
	if err := cl.Status().Update(context.Background(), &jobs.Items[0]); err != nil {
		t.Fatal(err)
	}

	// Mark the Job for deletion (finalizer keeps the object alive with a
	// deletionTimestamp, mirroring the real graceful-delete window).
	latest := &batchv1.Job{}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(&jobs.Items[0]), latest); err != nil {
		t.Fatal(err)
	}
	latest.Finalizers = append(latest.Finalizers, "agentrunner.wrossmorrow.org/test-finalizer")
	if err := cl.Update(context.Background(), latest); err != nil {
		t.Fatal(err)
	}
	if err := cl.Delete(context.Background(), latest); err != nil {
		t.Fatal(err)
	}

	// Reconcile inside the deletion window: the deleting Job must be
	// skipped entirely — no Error fold, no status rewrite, no new Job.
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (deleting job): %v", err)
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Ready" {
		t.Errorf("phase = %q (message %q), want the prior Ready status untouched", st.Phase, st.Message)
	}
	if st.LastVerifiedAt != "2026-12-18T11:00:00Z" {
		t.Errorf("lastVerifiedAt = %q, want the prior value untouched", st.LastVerifiedAt)
	}
	if st.Permissions["issues"] != "read" {
		t.Errorf("permissions = %v, want the prior snapshot preserved", st.Permissions)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 || jobs.Items[0].DeletionTimestamp.IsZero() {
		t.Fatalf("expected the single deleting Job still present, got %d jobs", len(jobs.Items))
	}
}

// TestVerifySucceededJobPodNotReadyRequeues covers issue #436 gap 2: a
// succeeded Job whose pod has not settled a terminated container status is a
// NOT-YET-READABLE condition, not a failure — reconcile must return a short
// RequeueAfter and leave status.phase=Ready (and lastVerifiedAt) intact
// instead of folding phase=Error. Once the pod settles, the real report folds
// normally.
func TestVerifySucceededJobPodNotReadyRequeues(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"}, nil)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")
	seedVerifyPriorStatus(t, cl, "actions-runners", "rev-bot")

	// verify-now launches the Job past the 24h throttle.
	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := cl.Get(context.Background(), req.NamespacedName, appObj); err != nil {
		t.Fatal(err)
	}
	appObj.SetAnnotations(map[string]string{VerifyNowAnnotation: "run-1"})
	if err := cl.Update(context.Background(), appObj); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (launch): %v", err)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected 1 check Job, got %d", len(jobs.Items))
	}
	job := &jobs.Items[0]
	job.Status.Succeeded = 1
	if err := cl.Status().Update(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	// Pod exists but its container status is still RUNNING: no terminated
	// container status yet.
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      job.Name + "-pod",
			Namespace: "actions-runners",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1",
				Kind:       "Job",
				Name:       job.Name,
				UID:        job.UID,
			}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  verifyJobContainer,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
	if err := cl.Create(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	if err := cl.Status().Update(context.Background(), pod); err != nil {
		t.Fatal(err)
	}

	// The pod is not readable yet: short requeue, status untouched.
	res, err := r.Reconcile(context.Background(), req)
	if err != nil {
		t.Fatalf("Reconcile (pod not ready): %v", err)
	}
	if res.RequeueAfter != verifyJobSettleRetry {
		t.Errorf("RequeueAfter = %v, want %v (pod settling window)", res.RequeueAfter, verifyJobSettleRetry)
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Ready" {
		t.Errorf("phase = %q (message %q), want Ready preserved while the pod settles", st.Phase, st.Message)
	}
	if st.LastVerifiedAt != "2026-12-18T11:00:00Z" {
		t.Errorf("lastVerifiedAt = %q, want the prior value untouched", st.LastVerifiedAt)
	}

	// The pod now settles with the real report: the next reconcile folds it
	// (Ready, fresh checkedAt) and deletes the Job.
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(pod), pod); err != nil {
		t.Fatal(err)
	}
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{
			ExitCode: 0,
			Message:  `{"slug":"rev-bot","suspended":false,"permissions":{"issues":"read"},"checkedAt":"2026-12-18T12:00:05Z"}`,
		},
	}
	if err := cl.Status().Update(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (settled fold): %v", err)
	}
	st = getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Ready" || st.LastVerifiedAt != "2026-12-18T12:00:05Z" {
		t.Errorf("after settle: phase = %q lastVerifiedAt = %q, want Ready / 2026-12-18T12:00:05Z", st.Phase, st.LastVerifiedAt)
	}
	if st.LastVerifyTrigger != "run-1" {
		t.Errorf("lastVerifyTrigger = %q, want run-1 (the launch-time trigger must be consumed)", st.LastVerifyTrigger)
	}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("settled Job must be deleted after folding, got %d lingering", len(jobs.Items))
	}
}

// TestVerifyNoSecondJobAfterFoldWithinInterval covers issue #436 gap 3: the
// interval throttle stays authoritative after a successful fold + delete — a
// reconcile inside spec.verify.interval must not create a second check Job,
// neither via a transient Error fold nor via the pod-not-ready requeue path.
func TestVerifyNoSecondJobAfterFoldWithinInterval(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true, "interval": "24h"}, nil)
	cl := newVerifyFakeClient(app)
	r := newVerifyTestReconciler(cl, now)
	req := verifyTestRequest("actions-runners", "rev-bot")

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (launch): %v", err)
	}
	completeVerifyJob(t, cl, "actions-runners", "rev-bot",
		`{"slug":"rev-bot","suspended":false,"permissions":{"issues":"read"},"checkedAt":"2026-12-18T12:00:05Z"}`)
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile (fold): %v", err)
	}

	// The fold deleted the Job and stamped lastVerifiedAt=12:00:05: within
	// the 24h interval no second Job may launch — just an interval requeue.
	res, err := r.Reconcile(context.Background(), req)
	if err != nil {
		t.Fatalf("Reconcile (post-fold): %v", err)
	}
	if res.RequeueAfter <= 23*time.Hour || res.RequeueAfter > 24*time.Hour+verifyJobSettleRetry {
		// elapsed may be a few seconds negative (checkedAt just stamped after
		// the fake clock), so the remaining interval is ~24h within seconds.
		t.Errorf("RequeueAfter = %v, want the remaining verify interval", res.RequeueAfter)
	}
	jobs := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobs, client.InNamespace("actions-runners")); err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 0 {
		t.Fatalf("no second check Job within the verify interval, got %d", len(jobs.Items))
	}
	st := getVerifyAppStatus(t, cl, "actions-runners", "rev-bot")
	if st.Phase != "Ready" || st.LastVerifiedAt != "2026-12-18T12:00:05Z" {
		t.Errorf("post-fold status drift: phase = %q lastVerifiedAt = %q", st.Phase, st.LastVerifiedAt)
	}
}

// TestVerifyTransientResolveErrorRetries covers the classification fix: a
// transport-style apiserver failure during ID resolution must propagate for
// the workqueue's rate-limited retry, never latch a terminal Error status.
func TestVerifyTransientResolveErrorRetries(t *testing.T) {
	app := newVerifyApp("actions-runners", "rev-bot", "review",
		map[string]any{"enabled": true}, nil)
	_ = unstructured.SetNestedMap(app.Object,
		map[string]any{"configMapName": "rev-bot-ids"},
		"spec", "appIdRef")
	delete(app.Object["spec"].(map[string]any), "appId")

	fc := newVerifyFakeClient(app)
	cl := transientErrClient{Client: fc}
	r := newVerifyTestReconciler(cl, time.Now())
	res, err := r.Reconcile(context.Background(), verifyTestRequest("actions-runners", "rev-bot"))
	if err == nil {
		t.Fatal("transient apiserver failure must propagate for a rate-limited retry, not fold a terminal Error status")
	}
	if !res.IsZero() {
		t.Errorf("transient errors use the workqueue backoff, got %+v", res)
	}
	st := getVerifyAppStatus(t, fc, "actions-runners", "rev-bot")
	if st.Phase == "Error" {
		t.Errorf("transient failure must not latch an Error status, got %+v", st)
	}
}

// TestIsConfigErrorClassification pins the permanent-vs-transient split: only
// verifyConfigError-typed problems (missing ConfigMap, missing key, missing
// literal) are permanent; message-shaped transport errors must retry.
func TestIsConfigErrorClassification(t *testing.T) {
	if isConfigError(nil) {
		t.Error("nil is not a config error")
	}
	if !isConfigError(newConfigErrorf("ConfigMap ns/ids has no key %q for spec.appId", "app_id")) {
		t.Error("missing ConfigMap key must classify as permanent")
	}
	if !isConfigError(newConfigErrorf("resolving spec.appId: ConfigMap ns/ids not found")) {
		t.Error("missing ConfigMap must classify as permanent")
	}
	if !isConfigError(newConfigErrorf("spec.appId is required (literal or ConfigMap ref)")) {
		t.Error("missing literal field must classify as permanent")
	}
	if isConfigError(fmt.Errorf("resolving spec.appId from ConfigMap ns/ids: %w", errors.New("connection refused"))) {
		t.Error("transport errors wrapped in resolving-spec messages must retry, not latch Error")
	}
	if isConfigError(errors.New("ConfigMap ns/ids has no key")) {
		t.Error("message-shaped errors alone must not classify as permanent")
	}
	// Wrapped permanent errors stay permanent through intermediate wrapping.
	if !isConfigError(fmt.Errorf("launching check: %w", newConfigErrorf("boom"))) {
		t.Error("wrapped verifyConfigError must stay permanent")
	}
}

// Issue #426: the ClusterRole grants pods get/list but pins pods "watch" off
// (issue #419 least privilege). The cached client (mgr.GetClient) lazily
// starts a pods informer on List — informer startup needs list+watch, so a
// cache read either 403s or serves an empty/stale indexer. jobTerminationMessage
// must therefore read through APIReader (the manager's direct client) when set,
// and only fall back to Client when APIReader is unset (tests with a fake).
func TestVerifyJobTerminationMessageUsesAPIReader(t *testing.T) {
	const message = `{"slug":"wrossmorrow/rev-bot","permissions":{"checks":"read"}}`

	// full holds the finished Job and its pod with the termination message;
	// cache simulates the controller-runtime cache client whose pods indexer
	// is empty/never synced (List returns no pods).
	full := newVerifyFakeClient()
	cache := newVerifyFakeClient()
	r := newVerifyTestReconciler(cache, time.Now())
	ctx := context.Background()

	// Identical Job UID on both clients so the pod's Job-owner reference
	// matches the job passed to jobTerminationMessage.
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "rev-bot-verify", Namespace: "actions-runners", UID: types.UID("job-uid-fixed")}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "rev-bot-verify-pod",
			Namespace:       "actions-runners",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: verifyJobContainer,
				State: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, Message: message},
				},
			}},
		},
	}
	for _, obj := range []client.Object{job, pod} {
		if err := full.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	// The cache client knows the Job but its pods indexer is empty.
	cachedJob := job.DeepCopyObject().(*batchv1.Job)
	cachedJob.ResourceVersion = ""
	cachedJob.Status = batchv1.JobStatus{}
	if err := cache.Create(ctx, cachedJob); err != nil {
		t.Fatal(err)
	}

	// Without APIReader the read falls back to Client (the cache client):
	// against an empty pods indexer this is exactly the issue #426 failure
	// mode — the report cannot be folded.
	got, err := r.jobTerminationMessage(ctx, job)
	if err == nil || !strings.Contains(err.Error(), "no terminated container status") {
		t.Errorf("empty-cache fallback: want 'no terminated container status' error, got %q, %v", got, err)
	}

	// With APIReader set, the one-shot read goes straight to the API server
	// and finds the terminated pod's message — no pods informer needed.
	r.APIReader = full
	got, err = r.jobTerminationMessage(ctx, job)
	if err != nil {
		t.Fatalf("APIReader read: %v", err)
	}
	if got != message {
		t.Errorf("termination message = %q, want %q", got, message)
	}
}

// TestVerifyJobTerminationMessagePropagatesAPIReaderError pins that an APIReader
// failure surfaces as a retryable error rather than being swallowed.
func TestVerifyJobTerminationMessagePropagatesAPIReaderError(t *testing.T) {
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "rev-bot-verify", Namespace: "actions-runners"}}
	r := newVerifyTestReconciler(newVerifyFakeClient(), time.Now())
	r.APIReader = fakeErrReader{err: errors.New("pods is forbidden: User cannot list resource \"pods\"")}
	if _, err := r.jobTerminationMessage(context.Background(), job); err == nil {
		t.Fatal("want error from failing APIReader, got nil")
	}
}

// fakeErrReader is a client.Reader that always fails.
type fakeErrReader struct{ err error }

func (f fakeErrReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return f.err
}
func (f fakeErrReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return f.err
}
