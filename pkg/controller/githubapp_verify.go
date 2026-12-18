package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

// The AgenticRunnerGitHubApp verification loop (issue #419) keeps the
// controller inside security invariants 1-3: it never reads Secret contents
// and never dials api.github.com itself. When spec.verify.enabled is true
// (or the verify-now annotation changes), it launches a hardened, ephemeral
// batch/v1 Job running cmd/github-app-check from the github-auth image — the
// only component allowed to talk to GitHub — and folds the Job pod's
// termination-message JSON report back into the CR's status.
const (
	// VerifyNowAnnotation is the manual re-check trigger: changing its value
	// launches one immediate verification Job regardless of
	// spec.verify.enabled or the verify interval. The processed value is
	// recorded in status.lastVerifyTrigger so the same value never fires
	// twice.
	VerifyNowAnnotation = "agentrunner.wrossmorrow.org/verify-now"

	// verifyJobTriggerAnnotation records the VerifyNowAnnotation value that
	// LAUNCHED this Job (absent for scheduled checks). Folding a finished
	// Job's report echoes THAT value into status.lastVerifyTrigger, so a
	// verify-now bump that lands while the previous (finished) Job is still
	// present is never swallowed by the stale report.
	verifyJobTriggerAnnotation = "agentrunner.wrossmorrow.org/verify-trigger"

	// verifyJobNameSuffix is appended to the CR name for the ephemeral check
	// Job (one Job per CR at a time; TTL seconds deletes it after finish).
	verifyJobNameSuffix = "-verify"

	// verifyJobCheckCommand is the baked-in cmd/github-app-check binary in
	// the github-auth image.
	verifyJobCheckCommand = "/usr/local/bin/github-app-check"

	// verifyJobKeyDir/verifyJobKeyFile are the read-only mount paths for the
	// App private-key Secret inside the check pod.
	verifyJobKeyDir    = "/etc/github-app"
	verifyJobKeyFile   = verifyJobKeyDir + "/private-key.pem"
	verifyJobCfgDir    = "/etc/github-app-config"
	verifyJobContainer = "github-app-check"

	// verifyJobDefaultSecretKey mirrors the CRD default for
	// spec.privateKeySecretRef.key.
	verifyJobDefaultSecretKey = "private-key.pem"

	// Default ConfigMap keys for the appIdRef/installationIdRef lookups,
	// matching pkg/render's resolveGitHubAppRefEnv defaults.
	verifyJobDefaultAppIDKey = "github_app_id"
	verifyJobDefaultInstID   = "github_app_installation_id"

	verifyJobBackoffLimit          = 0
	verifyJobActiveDeadlineSeconds = 60
	verifyJobTTLSeconds            = 60
	verifyJobRunAsUser             = 1000

	// verifyJobSettleRetry is the short requeue used while a finished
	// check Job's result is not yet readable/foldable: the pod of a
	// succeeded Job has not settled a terminated container status yet, or
	// the Job is still inside its graceful deletion window (issue #436).
	verifyJobSettleRetry = 5 * time.Second

	// managedByLabel identifies the controller-managed check Jobs.
	managedByLabel = "app.kubernetes.io/managed-by"
	managedByValue = "agentrunner-controller"
)

// GitHubAppVerifyReconciler reconciles AgenticRunnerGitHubApp resources: when
// spec.verify.enabled is true (or the verify-now annotation changes) it
// creates a short-lived, hardened batch/v1 Job that runs the live GitHub App
// permission check (cmd/github-app-check) and patches the CR's status from
// the Job pod's termination-message report. The reconciler itself has zero
// Secret reads and zero GitHub HTTP clients.
type GitHubAppVerifyReconciler struct {
	Client client.Client
	// APIReader is the direct (uncached) client used for the one-shot
	// check-pod read in jobTerminationMessage (issue #426). The cached
	// Client would lazily start a cluster-wide pods informer, which needs
	// pods list+watch; the ClusterRole deliberately pins pods "watch" off
	// (issue #419 least privilege), so cache reads can never fold reliably.
	// mgr.GetAPIReader() needs only pods get/list, which are granted. When
	// nil, reads fall back to Client (unit tests with a fake client).
	APIReader client.Reader
	// CheckImage is the image running /usr/local/bin/github-app-check (the
	// github-auth image by default).
	CheckImage string
	// Now is an injectable clock for tests; nil means time.Now.
	Now func() time.Time
}

func (r *GitHubAppVerifyReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// appCheckReport mirrors the compact JSON payload cmd/github-app-check
// writes to its --out file (surfaced as the Job pod's termination message).
type appCheckReport struct {
	Slug                string            `json:"slug"`
	Permissions         map[string]string `json:"permissions"`
	RepositorySelection string            `json:"repositorySelection"`
	Suspended           *bool             `json:"suspended"`
	Error               string            `json:"error"`
	CheckedAt           string            `json:"checkedAt"`
}

// Reconcile drives one AgenticRunnerGitHubApp: it processes a completed/
// failed verification Job (patching the CR status from the termination-log
// report) or, when due, creates the next ephemeral check Job. It returns a
// RequeueAfter result while a check runs or while the verify interval has
// not elapsed.
func (r *GitHubAppVerifyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	appObj := &unstructured.Unstructured{}
	appObj.SetGroupVersionKind(GitHubAppGVK)
	if err := r.Client.Get(ctx, req.NamespacedName, appObj); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	var app v1alpha1.AgenticRunnerGitHubApp
	if err := decodeUnstructured(appObj, &app); err != nil {
		return ctrl.Result{}, fmt.Errorf("decode AgenticRunnerGitHubApp: %w", err)
	}
	if err := app.Validate(); err != nil {
		logger.Info("invalid AgenticRunnerGitHubApp spec", "gitHubApp", req.NamespacedName, "error", err)
		// Merge with the existing status (like foldFailure): a bare status
		// here would wipe slug/permissions history, lastVerifiedAt (defeating
		// the interval backoff) and lastVerifyTrigger (re-firing a consumed
		// verify-now annotation).
		st := v1alpha1.AgenticRunnerGitHubAppStatus{}
		if app.Status != nil {
			st = *app.Status
		}
		st.Phase = v1alpha1.GitHubAppPhaseError
		st.ObservedGeneration = appObj.GetGeneration()
		st.Message = err.Error()
		_ = r.updateStatus(ctx, appObj, st)
		return ctrl.Result{}, nil
	}

	jobs, err := r.ownedJobs(ctx, appObj)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(jobs) > 0 {
		return r.processJobs(ctx, appObj, &app, jobs)
	}

	// No check Job exists: decide whether one is due.
	// Trim here so a whitespace-padded annotation compares equal to the
	// trimmed value stamped on the Job and recorded in status.lastVerifyTrigger.
	annotation := strings.TrimSpace(appObj.GetAnnotations()[VerifyNowAnnotation])
	manual := annotation != "" && annotation != statusField(&app, func(s *v1alpha1.AgenticRunnerGitHubAppStatus) string { return s.LastVerifyTrigger })

	if !manual {
		if app.Spec.Verify == nil || !app.Spec.Verify.Enabled {
			return ctrl.Result{}, nil
		}
		due, requeueAfter := r.checkDue(appObj, &app)
		if !due {
			if requeueAfter > 0 {
				return ctrl.Result{RequeueAfter: requeueAfter}, nil
			}
			return ctrl.Result{}, nil
		}
	}

	if err := r.createCheckJob(ctx, appObj, &app); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Lost the dedup race against a concurrent reconcile; the
			// existing Job's events will re-trigger us.
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	logger.Info("launched AgenticRunnerGitHubApp verification Job",
		"gitHubApp", req.NamespacedName, "manual", manual)
	return ctrl.Result{}, nil
}

// checkDue reports whether a scheduled verification is due, plus the
// RequeueAfter delay while throttled by spec.verify.interval.
func (r *GitHubAppVerifyReconciler) checkDue(appObj *unstructured.Unstructured, app *v1alpha1.AgenticRunnerGitHubApp) (due bool, requeueAfter time.Duration) {
	interval := r.verifyInterval(app)
	st := app.Status
	if st == nil || strings.TrimSpace(st.LastVerifiedAt) == "" {
		return true, 0
	}
	if st.ObservedGeneration != appObj.GetGeneration() {
		// Spec changed since the last verification (e.g. an intent swap):
		// re-check regardless of the interval.
		return true, 0
	}
	last, err := time.Parse(time.RFC3339, st.LastVerifiedAt)
	if err != nil {
		return true, 0
	}
	elapsed := r.now().Sub(last)
	if elapsed >= interval {
		return true, 0
	}
	return false, interval - elapsed
}

// verifyInterval parses spec.verify.interval (default 24h; the CRD enforces
// the 5m minimum, so a malformed value falls back to the default).
func (r *GitHubAppVerifyReconciler) verifyInterval(app *v1alpha1.AgenticRunnerGitHubApp) time.Duration {
	if app.Spec.Verify == nil {
		return 24 * time.Hour
	}
	interval := strings.TrimSpace(app.Spec.Verify.Interval)
	if interval == "" {
		return 24 * time.Hour
	}
	if d, err := time.ParseDuration(interval); err == nil && d >= 5*time.Minute {
		return d
	}
	return 24 * time.Hour
}

// processJobs handles the single Job owned by the CR: a completed Job is
// parsed and folded into the CR status, a failed Job yields an Error phase,
// and a still-running Job requeues until activeDeadlineSeconds. Jobs already
// marked for deletion are skipped: their report must never be folded into
// status (the deleteJob TTL/graceful window would otherwise re-fold a stale
// report and corrupt a fresh Ready status), and they must not trigger a new
// Job decision while still deleting (issue #436).
func (r *GitHubAppVerifyReconciler) processJobs(ctx context.Context, appObj *unstructured.Unstructured, app *v1alpha1.AgenticRunnerGitHubApp, jobs []*batchv1.Job) (ctrl.Result, error) {
	var job *batchv1.Job
	for _, candidate := range jobs {
		if candidate.DeletionTimestamp.IsZero() {
			job = candidate
			break
		}
	}
	if job == nil {
		// Every owned Job is inside its graceful deletion window: wait it
		// out without folding or launching anything.
		return ctrl.Result{RequeueAfter: verifyJobSettleRetry}, nil
	}
	active := job.Status.Active > 0
	succeeded := job.Status.Succeeded > 0
	failed := job.Status.Failed > 0
	if active || (!succeeded && !failed) {
		return ctrl.Result{RequeueAfter: time.Duration(verifyJobActiveDeadlineSeconds) * time.Second}, nil
	}

	gen := appObj.GetGeneration()
	// trigger is the verify-now value recorded on the Job AT LAUNCH time:
	// echoing THAT into status (never the CR's current annotation) keeps a
	// verify-now bump that lands while this finished Job is still present
	// from being consumed by the stale report.
	trigger := job.GetAnnotations()[verifyJobTriggerAnnotation]

	if job.Status.Failed > 0 {
		msg, _ := r.jobTerminationMessage(ctx, job)
		if strings.TrimSpace(msg) == "" {
			msg = fmt.Sprintf("verification Job %q failed", job.GetName())
		}
		st := r.foldFailure(app, gen, trigger, msg)
		if err := r.updateStatus(ctx, appObj, st); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.deleteJob(ctx, job)
	}

	// Succeeded: parse the termination-message report and evaluate it.
	message, err := r.jobTerminationMessage(ctx, job)
	if err != nil {
		if errors.Is(err, errVerifyPodNotReady) {
			// The check pod has not settled a terminated container status
			// yet (or is still terminating): the report is merely not
			// readable YET, not a verification failure. Keep the existing
			// status untouched and retry shortly (issue #436); the
			// interval throttle in checkDue still guards the next launch.
			log.FromContext(ctx).Info("verification Job pod not readable yet; requeueing",
				"gitHubApp", client.ObjectKeyFromObject(appObj), "job", job.GetName())
			return ctrl.Result{RequeueAfter: verifyJobSettleRetry}, nil
		}
		st := r.foldFailure(app, gen, trigger, fmt.Sprintf("reading verification Job pod termination message: %v", err))
		if uerr := r.updateStatus(ctx, appObj, st); uerr != nil {
			return ctrl.Result{}, uerr
		}
		return ctrl.Result{}, r.deleteJob(ctx, job)
	}
	rep, perr := parseAppCheckReport(message)
	if perr != nil {
		st := r.foldFailure(app, gen, trigger, fmt.Sprintf("parsing verification report: %v", perr))
		if uerr := r.updateStatus(ctx, appObj, st); uerr != nil {
			return ctrl.Result{}, uerr
		}
		return ctrl.Result{}, r.deleteJob(ctx, job)
	}

	st := r.evaluateReport(appObj, app, rep, trigger)
	if err := r.updateStatus(ctx, appObj, st); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, r.deleteJob(ctx, job)
}

// foldFailure builds the Error status for a Job that failed (or whose report
// could not be read/parsed) WITHOUT wiping the prior verification history:
// the existing status is merged in, lastVerifiedAt is stamped with the
// attempt time so spec.verify.interval throttles retries — a persistently
// failing check backs off by the interval instead of re-creating a Job on
// every Job-delete/TTL event — and the launch-time trigger is consumed.
func (r *GitHubAppVerifyReconciler) foldFailure(app *v1alpha1.AgenticRunnerGitHubApp, gen int64, trigger, msg string) v1alpha1.AgenticRunnerGitHubAppStatus {
	st := v1alpha1.AgenticRunnerGitHubAppStatus{}
	if app.Status != nil {
		// Shallow merge: only the scalar bookkeeping fields below are
		// overwritten; slug/permissions/etc. from the last successful check
		// survive until the next successful report replaces them.
		st = *app.Status
	}
	st.Phase = v1alpha1.GitHubAppPhaseError
	st.ObservedGeneration = gen
	st.Message = msg
	st.LastVerifiedAt = r.now().UTC().Format(time.RFC3339)
	if trigger != "" {
		st.LastVerifyTrigger = trigger
	}
	return st
}

// deleteJob removes a finished check Job once its result has been folded
// into the CR status: the next scheduled/manual check is no longer blocked
// by the TTL window, stale reports can never be re-folded, and
// ttlSecondsAfterFinished degrades to a crash backstop only.
func (r *GitHubAppVerifyReconciler) deleteJob(ctx context.Context, job *batchv1.Job) error {
	if err := r.Client.Delete(ctx, job); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// evaluateReport maps a parsed github-app-check report plus the intent
// permission matrix onto an AgenticRunnerGitHubAppStatus. trigger is the
// verify-now value recorded on the Job at launch ("" for scheduled checks);
// it is echoed into status.lastVerifyTrigger so the consumed value is the
// one that actually ran, never a newer annotation the user bumped while the
// Job was in flight.
func (r *GitHubAppVerifyReconciler) evaluateReport(appObj *unstructured.Unstructured, app *v1alpha1.AgenticRunnerGitHubApp, rep *appCheckReport, trigger string) v1alpha1.AgenticRunnerGitHubAppStatus {
	st := v1alpha1.AgenticRunnerGitHubAppStatus{
		Slug:                rep.Slug,
		Permissions:         rep.Permissions,
		RepositorySelection: rep.RepositorySelection,
		ObservedGeneration:  appObj.GetGeneration(),
	}
	if app.Status != nil {
		st.LastVerifyTrigger = app.Status.LastVerifyTrigger
		if strings.TrimSpace(rep.Error) != "" {
			// Error report (e.g. GitHub 5xx/404): keep the last known-good
			// verification details instead of zeroing them — the check merely
			// failed transiently, so the prior permission picture stands until
			// the next successful report replaces it (same as foldFailure).
			st.Slug = app.Status.Slug
			st.Permissions = app.Status.Permissions
			st.RepositorySelection = app.Status.RepositorySelection
			st.Suspended = app.Status.Suspended
			st.ExcessPermissions = app.Status.ExcessPermissions
			st.MissingPermissions = app.Status.MissingPermissions
		}
	}
	if trigger != "" {
		st.LastVerifyTrigger = trigger
	}
	if checkedAt := strings.TrimSpace(rep.CheckedAt); checkedAt != "" {
		st.LastVerifiedAt = checkedAt
	} else {
		st.LastVerifiedAt = r.now().UTC().Format(time.RFC3339)
	}

	if strings.TrimSpace(rep.Error) != "" {
		st.Phase = v1alpha1.GitHubAppPhaseError
		st.Message = rep.Error
		return st
	}
	if rep.Suspended != nil && *rep.Suspended {
		st.Phase = v1alpha1.GitHubAppPhaseSuspended
		st.Suspended = true
		st.Message = "GitHub App installation is suspended"
		return st
	}
	excess, missing, err := v1alpha1.EvaluateAppPermissions(app.Spec.Intent, rep.Permissions)
	if err != nil {
		st.Phase = v1alpha1.GitHubAppPhaseError
		st.Message = err.Error()
		return st
	}
	st.ExcessPermissions = excess
	st.MissingPermissions = missing
	switch {
	case len(excess) > 0:
		st.Phase = v1alpha1.GitHubAppPhaseOverPrivileged
		st.Message = fmt.Sprintf("live permissions exceed the %q least-privilege matrix", app.Spec.Intent)
	case len(missing) > 0:
		st.Phase = v1alpha1.GitHubAppPhaseUnderPrivileged
		st.Message = fmt.Sprintf("live permissions are missing entries required by the %q least-privilege matrix", app.Spec.Intent)
	default:
		st.Phase = v1alpha1.GitHubAppPhaseReady
		st.Message = fmt.Sprintf("live permissions match the %q least-privilege matrix", app.Spec.Intent)
	}
	return st
}

// parseAppCheckReport unmarshals the github-app-check termination-message
// payload. Any non-JSON or empty payload is an error (the Job transport is
// the only report channel).
func parseAppCheckReport(message string) (*appCheckReport, error) {
	message = strings.TrimSpace(message)
	if message == "" {
		return nil, fmt.Errorf("termination message is empty")
	}
	var rep appCheckReport
	if err := json.Unmarshal([]byte(message), &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// errVerifyPodNotReady marks a check pod that has not (yet) reported a
// terminated container status. It is a NOT-YET-AVAILABLE condition (issue
// #436): callers must distinguish it — by error TYPE via errors.Is, never by
// message text — from genuinely failed/unreadable Jobs so a transient pod
// settling window cannot fold a terminal Error status.
var errVerifyPodNotReady = errors.New("verification Job pod not ready")

// jobTerminationMessage reads
// pod.status.containerStatuses[0].state.terminated.message from the (single)
// pod owned by the Job. A missing/unsettled terminated container status is
// reported as errVerifyPodNotReady (wrapped); List/transport failures and
// any other terminal unreadability return plain errors.
//
// The read goes through APIReader (the manager's direct client) when set, so
// it never triggers a cluster-wide pods informer: starting an informer needs
// pods list+watch, but the ClusterRole grants pods get/list without watch
// (issue #419 least privilege, issue #426). A direct read needs only the
// granted get/list verbs.
func (r *GitHubAppVerifyReconciler) jobTerminationMessage(ctx context.Context, job *batchv1.Job) (string, error) {
	reader := r.apiReader()
	pods := &corev1.PodList{}
	if err := reader.List(ctx, pods, client.InNamespace(job.Namespace)); err != nil {
		return "", err
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		for _, ref := range pod.OwnerReferences {
			if ref.Kind != "Job" || ref.UID != job.UID {
				continue
			}
			for _, cs := range pod.Status.ContainerStatuses {
				if cs.State.Terminated != nil {
					return cs.State.Terminated.Message, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%w: no terminated container status found for pod of Job %q", errVerifyPodNotReady, job.GetName())
}

// apiReader returns the direct (uncached) reader for one-shot reads, falling
// back to Client when APIReader is unset (tests).
func (r *GitHubAppVerifyReconciler) apiReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// ownedJobs lists the namespace's Jobs and returns those owned by the CR
// (OwnerReference UID match), newest first.
func (r *GitHubAppVerifyReconciler) ownedJobs(ctx context.Context, appObj *unstructured.Unstructured) ([]*batchv1.Job, error) {
	jobs := &batchv1.JobList{}
	if err := r.Client.List(ctx, jobs, client.InNamespace(appObj.GetNamespace())); err != nil {
		return nil, err
	}
	var owned []*batchv1.Job
	for i := range jobs.Items {
		job := &jobs.Items[i]
		for _, ref := range job.OwnerReferences {
			if ref.Kind == GitHubAppGVK.Kind && ref.UID == appObj.GetUID() {
				owned = append(owned, job)
				break
			}
		}
	}
	// Deterministic order: newest creation first, then name.
	sort.Slice(owned, func(i, j int) bool {
		ti, tj := &owned[i].CreationTimestamp, &owned[j].CreationTimestamp
		if !ti.Equal(tj) {
			return ti.Unix() > tj.Unix()
		}
		return owned[i].Name < owned[j].Name
	})
	return owned, nil
}

// createCheckJob builds and creates the hardened ephemeral verification Job
// owned by the CR. On a resolve failure (e.g. a missing referenced ConfigMap)
// it records an Error status instead of creating the Job.
func (r *GitHubAppVerifyReconciler) createCheckJob(ctx context.Context, appObj *unstructured.Unstructured, app *v1alpha1.AgenticRunnerGitHubApp) error {
	ns := appObj.GetNamespace()
	appID, err := r.resolveGitHubAppID(ctx, ns, app.Spec.AppID, app.Spec.AppIDRef, verifyJobDefaultAppIDKey, "spec.appId")
	if err == nil {
		var installID string
		installID, err = r.resolveGitHubAppID(ctx, ns, app.Spec.InstallationID, app.Spec.InstallationIDRef, verifyJobDefaultInstID, "spec.installationId")
		if err == nil {
			err = r.createJobObject(ctx, appObj, app, appID, installID)
		}
	}
	if err == nil {
		return nil
	}
	// Deterministic configuration problems (verifyConfigError: missing
	// ConfigMap, missing key, missing literal field) are recorded as an
	// Error status without requeueing; anything else (e.g. transient
	// apiserver transport failures wrapped in the same messages) propagates
	// for a normal rate-limited retry.
	if isConfigError(err) {
		// Merge with the existing status (like foldFailure): replacing the
		// whole status would wipe slug/permissions history, lastVerifiedAt
		// (defeating the interval backoff) and lastVerifyTrigger (re-firing a
		// consumed verify-now annotation).
		st := v1alpha1.AgenticRunnerGitHubAppStatus{}
		if app.Status != nil {
			st = *app.Status
		}
		st.Phase = v1alpha1.GitHubAppPhaseError
		st.ObservedGeneration = appObj.GetGeneration()
		st.Message = err.Error()
		_ = r.updateStatus(ctx, appObj, st)
		return nil
	}
	return err
}

// verifyConfigError marks a deterministic configuration problem (missing
// ConfigMap, missing key, missing literal field) as opposed to a transient
// API/transport failure. Only these fold into a terminal Error status;
// transient failures must propagate so the workqueue retries them.
type verifyConfigError struct{ err error }

func (e *verifyConfigError) Error() string { return e.err.Error() }
func (e *verifyConfigError) Unwrap() error { return e.err }

func newConfigErrorf(format string, args ...any) error {
	return &verifyConfigError{err: fmt.Errorf(format, args...)}
}

// isConfigError reports whether err is a deterministic configuration problem
// (unresolvable inputs) rather than a transient API failure. It keys on the
// error TYPE, never on message text: resolveGitHubAppID also wraps transient
// apiserver failures (connection refused, i/o timeout) in "resolving spec.*
// from ConfigMap ..." messages that must retry, not latch an Error phase.
func isConfigError(err error) bool {
	var target *verifyConfigError
	return errors.As(err, &target)
}

func (r *GitHubAppVerifyReconciler) createJobObject(ctx context.Context, appObj *unstructured.Unstructured, app *v1alpha1.AgenticRunnerGitHubApp, appID, installID string) error {
	keyRef := app.Spec.PrivateKeySecretRef
	secretKey := verifyJobDefaultSecretKey
	if keyRef.Key != "" {
		secretKey = keyRef.Key
	}

	volumes := []corev1.Volume{{
		Name: "github-app-key",
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: keyRef.Name,
			// 0440 (not 0400): the kubelet writes Secret volumes root:root, and
			// the pod fsGroup below makes them group-owned by the check uid —
			// 0400 (owner-only) alone would EACCES every run for uid 1000.
			// This mirrors the repo's 0440+fsGroup convention (egress-gate).
			DefaultMode: int32Ptr(0o440),
			Items: []corev1.KeyToPath{{
				Key:  secretKey,
				Path: "private-key.pem",
			}},
		}},
	}}
	mounts := []corev1.VolumeMount{{
		Name:      "github-app-key",
		MountPath: verifyJobKeyDir,
		ReadOnly:  true,
	}}

	// Optional ConfigMap refs from the CR spec: mounted read-only alongside
	// the single Secret volume (their data is ConfigMap-class, so it may also
	// be resolved into --app-id/--installation-id args). The mounts are kept
	// intentionally so the resolved inputs can be inspected inside the
	// ephemeral check pod; nothing in cmd/github-app-check reads these files.
	cfgRefs := []*v1alpha1.ConfigMapKeyRef{app.Spec.AppIDRef, app.Spec.InstallationIDRef, app.Spec.ClientIDRef}
	seen := map[string]bool{}
	var cfgIdx int
	for _, ref := range cfgRefs {
		if ref == nil || ref.ConfigMapName == "" || seen[ref.ConfigMapName] {
			continue
		}
		seen[ref.ConfigMapName] = true
		volumes = append(volumes, corev1.Volume{
			Name:         fmt.Sprintf("github-app-config-%d", cfgIdx),
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: ref.ConfigMapName}}},
		})
		mounts = append(mounts, corev1.VolumeMount{
			Name:      fmt.Sprintf("github-app-config-%d", cfgIdx),
			MountPath: verifyJobCfgDir + "/" + ref.ConfigMapName,
			ReadOnly:  true,
		})
		cfgIdx++
	}

	// Record the verify-now value that launched THIS Job so folding its
	// report later consumes exactly that value (never a newer one bumped
	// while the Job was running).
	var jobAnnotations map[string]string
	if trigger := strings.TrimSpace(appObj.GetAnnotations()[VerifyNowAnnotation]); trigger != "" {
		jobAnnotations = map[string]string{verifyJobTriggerAnnotation: trigger}
	}

	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      verifyJobName(appObj.GetName()),
			Namespace: appObj.GetNamespace(),
			Labels: map[string]string{
				managedByLabel: managedByValue,
			},
			Annotations: jobAnnotations,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         GitHubAppGVK.GroupVersion().String(),
				Kind:               GitHubAppGVK.Kind,
				Name:               appObj.GetName(),
				UID:                appObj.GetUID(),
				Controller:         boolPtr(true),
				BlockOwnerDeletion: boolPtr(true),
			}},
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            int32Ptr(verifyJobBackoffLimit),
			ActiveDeadlineSeconds:   int64Ptr(verifyJobActiveDeadlineSeconds),
			TTLSecondsAfterFinished: int32Ptr(verifyJobTTLSeconds),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						managedByLabel: managedByValue,
					},
				},
				Spec: corev1.PodSpec{
					// Zero Kubernetes API permissions for the check pod:
					// no ServiceAccount token, no Service env injection.
					AutomountServiceAccountToken: boolPtr(false),
					EnableServiceLinks:           boolPtr(false),
					RestartPolicy:                corev1.RestartPolicyNever,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: boolPtr(true),
						RunAsUser:    int64Ptr(verifyJobRunAsUser),
						// fsGroup makes the kubelet-written root:root volume files
						// (Secret + ConfigMap mounts) group-owned by the check uid,
						// so the 0440 secret mount is readable; OnRootMismatch
						// skips the recursive chown when ownership already matches.
						FSGroup:             int64Ptr(verifyJobRunAsUser),
						FSGroupChangePolicy: &fsGroupChangePolicyOnRootMismatch,
					},
					Volumes: volumes,
					Containers: []corev1.Container{{
						Name:    verifyJobContainer,
						Image:   r.CheckImage,
						Command: []string{verifyJobCheckCommand},
						Args: []string{
							"--private-key-file", verifyJobKeyFile,
							"--app-id", appID,
							"--installation-id", installID,
						},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: boolPtr(false),
							ReadOnlyRootFilesystem:   boolPtr(true),
							RunAsNonRoot:             boolPtr(true),
							RunAsUser:                int64Ptr(verifyJobRunAsUser),
							Capabilities: &corev1.Capabilities{
								Drop: []corev1.Capability{"ALL"},
							},
						},
						VolumeMounts: mounts,
					}},
				},
			},
		},
	}
	return r.Client.Create(ctx, job)
}

// fsGroupChangePolicyOnRootMismatch is the pod-level policy paired with
// fsGroup on the verification Job (see createJobObject).
var fsGroupChangePolicyOnRootMismatch = corev1.PodFSGroupChangePolicy("OnRootMismatch")

func verifyJobName(crName string) string {
	return crName + verifyJobNameSuffix
}

// resolveGitHubAppID resolves an App/Installation ID from the literal spec
// field or the referenced ConfigMap key (defaulting to the pkg/render key
// names). ConfigMap data is ConfigMap-class (not Secret-class), so it may be
// passed through Job args; the PEM key is only ever mounted as a file.
func (r *GitHubAppVerifyReconciler) resolveGitHubAppID(ctx context.Context, ns, literal string, ref *v1alpha1.ConfigMapKeyRef, defaultKey, field string) (string, error) {
	// Trim: stray whitespace in a literal would pass Validate's blank check
	// but be embedded verbatim in the Job args, where github-app-check
	// rejects it (e.g. --installation-id must match ^[0-9]+$).
	if v := strings.TrimSpace(literal); v != "" {
		return v, nil
	}
	if ref != nil && ref.ConfigMapName != "" {
		cm := &corev1.ConfigMap{}
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.ConfigMapName}, cm); err != nil {
			if apierrors.IsNotFound(err) {
				return "", newConfigErrorf("resolving %s: ConfigMap %s/%s not found", field, ns, ref.ConfigMapName)
			}
			// Transient apiserver failure (transport, timeouts, unavailable):
			// propagate unwrapped-as-config so the reconciler retries.
			return "", fmt.Errorf("resolving %s from ConfigMap %s/%s: %w", field, ns, ref.ConfigMapName, err)
		}
		key := ref.Key
		if key == "" {
			key = defaultKey
		}
		v, ok := cm.Data[key]
		if !ok {
			return "", newConfigErrorf("ConfigMap %s/%s has no key %q for %s", ns, ref.ConfigMapName, key, field)
		}
		// Trim: ConfigMap data from --from-file almost always carries a
		// trailing newline; untrimmed values fail github-app-check's
		// ^[0-9]+$ id patterns on every run.
		value := strings.TrimSpace(v)
		if value == "" {
			return "", newConfigErrorf("ConfigMap %s/%s key %q for %s is blank", ns, ref.ConfigMapName, key, field)
		}
		return value, nil
	}
	return "", newConfigErrorf("%s is required (literal or ConfigMap ref)", field)
}

// updateStatus patches the CR's status subresource from the given status
// (idempotent: identical content produces an identical object).
func (r *GitHubAppVerifyReconciler) updateStatus(ctx context.Context, appObj *unstructured.Unstructured, st v1alpha1.AgenticRunnerGitHubAppStatus) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	var statusMap map[string]any
	if err := json.Unmarshal(raw, &statusMap); err != nil {
		return err
	}
	updated := appObj.DeepCopy()
	if len(statusMap) == 0 {
		updated.Object["status"] = map[string]any{}
	} else {
		updated.Object["status"] = statusMap
	}
	return r.Client.Status().Update(ctx, updated)
}

// SetupWithManager registers the AgenticRunnerGitHubApp (primary) and Job
// watches for the verification loop.
func (r *GitHubAppVerifyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	appWatch := &unstructured.Unstructured{}
	appWatch.SetGroupVersionKind(GitHubAppGVK)

	return ctrl.NewControllerManagedBy(mgr).
		Named("agenticrungithubappverify").
		For(appWatch).
		Watches(&batchv1.Job{}, handler.EnqueueRequestsFromMapFunc(r.appsForJob)).
		Complete(r)
}

// appsForJob maps a verification Job back to its owning
// AgenticRunnerGitHubApp.
func (r *GitHubAppVerifyReconciler) appsForJob(ctx context.Context, obj client.Object) []reconcile.Request {
	var reqs []reconcile.Request
	for _, ref := range obj.GetOwnerReferences() {
		if ref.Kind != GitHubAppGVK.Kind {
			continue
		}
		appObj := &unstructured.Unstructured{}
		appObj.SetGroupVersionKind(GitHubAppGVK)
		key := types.NamespacedName{Namespace: obj.GetNamespace(), Name: ref.Name}
		if err := r.Client.Get(ctx, key, appObj); err != nil {
			continue
		}
		if appObj.GetUID() == ref.UID {
			reqs = append(reqs, reconcile.Request{NamespacedName: key})
		}
	}
	return reqs
}

func statusField(app *v1alpha1.AgenticRunnerGitHubApp, f func(*v1alpha1.AgenticRunnerGitHubAppStatus) string) string {
	if app.Status == nil {
		return ""
	}
	return f(app.Status)
}

func int32Ptr(v int32) *int32 { return &v }

func int64Ptr(v int64) *int64 { return &v }
