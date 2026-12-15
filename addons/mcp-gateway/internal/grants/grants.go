// Package grants wires dynamic ToolGrant enforcement into the MCP
// gateway: a cluster-scoped dynamic informer caches ToolGrant CRs
// (agentrunner.wrossmorrow.org/v1alpha1), converts them fail-closed, and
// matches them against a caller's (namespace, serviceAccount) and a
// grant-gated "<server>__<tool>" name. Denied grant-gated calls are
// recorded as pending ToolGrant CRs carrying caller provenance, and — when
// the operator configures a wait — the call blocks until an approver
// flips the CR to approved (or the wait expires and the denial names the
// pending CR).
//
// Everything fails closed, mirroring egress-proctor's EgressGrant plane:
//
//   - A grant only matches when its spec.state is explicitly "approved",
//     spec.approvedBy is present, the approval timestamp is parseable and
//     not far in the future, and now < approvedAt + spec.ttl. CR-deleted,
//     pending, denied, malformed, or expired CRs all deny; the informer
//     cache is never an authority on its own (unsynced cache ⇒ error ⇒
//     deny).
//   - Watch delivery is the only update path; relist-on-reconnect is a
//     best-effort revocation mitigation, not a guarantee that a stale
//     cache cannot honor a revoked grant for a moment.
//   - The pending-CR write path is create-or-reuse: a denied call records
//     (or reuses) one pending ToolGrant per {namespace, serviceAccount,
//     tools} so repeat denials do not fan out CRs. Terminal CRs are never
//     misreported as the pending approval target: a lapsed approved CR is
//     reopened (resourceVersion-preconditioned delete + fresh commit,
//     mirroring egress-proctor's intake), while a denial is terminal and
//     is never delete-and-recreated — under ANY name in the caller's
//     namespace (mirroring egress-proctor's findDeniedCovering scan), so a
//     retry can never re-notify approvers for an explicitly denied tuple.
//
// The watched objects are read as unstructured (no generated typeset): the
// dynamic informer keeps the diff small, and the conversion re-validates
// everything the CRD schema promises, so enforcement never trusts schema
// validation alone.
package grants

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

const (
	// maxTTL mirrors the CRD's CEL cap on spec.ttl. The schema is
	// best-effort; the conversion re-validates so a bypassed admission can
	// never extend a grant past the documented maximum.
	maxTTL = 168 * time.Hour

	// approvedAtMaxSkew bounds how far spec.approvedAt may lead the local
	// clock. approvedAt is client-writable and the CEL transition rules only
	// guard updates (not creates), so a hand-committed CR can carry a
	// far-future approvedAt that would push the expiry (approvedAt + TTL)
	// arbitrarily far out and silently void the maxTTL cap. Back-dating is
	// harmless (the grant is instantly expired); only forward-dating beyond
	// this small clock-skew allowance is rejected (fail closed).
	approvedAtMaxSkew = 10 * time.Minute

	// DefaultPendingTTL is the TTL recorded on gateway-created pending
	// ToolGrant CRs: it is the duration the approver grants when flipping
	// the CR to approved (the expiry is approvedAt + spec.ttl, so this only
	// bounds how long the approval is good for, not how long the CR may sit
	// pending).
	DefaultPendingTTL = 24 * time.Hour

	// defaultPollInterval is how often an approval wait re-checks the
	// grant cache while blocked on approval.
	defaultPollInterval = 250 * time.Millisecond
)

// toolGrantGVR is the watched resource: toolgrants.agentrunner.wrossmorrow.org/v1alpha1.
var toolGrantGVR = schema.GroupVersionResource{
	Group:    "agentrunner.wrossmorrow.org",
	Version:  "v1alpha1",
	Resource: "toolgrants",
}

// ToolGrant is a validated, converted ToolGrant CR: the only shape the
// enforcement path ever sees.
type ToolGrant struct {
	// Namespace is the CR's namespace: a grant authorizes only the
	// namespace its object lives in.
	Namespace string
	// ServiceAccount narrows the grant to one ServiceAccount within the
	// namespace; empty means the whole namespace.
	ServiceAccount string
	// Tools are "<server>__<tool>" names or glob patterns the grant covers.
	Tools []string
	// ExpiresAt is approvedAt + TTL, computed at conversion time and
	// re-checked against the clock on every match.
	ExpiresAt time.Time
	// RequestedBy, Reason, and ApprovedBy are the provenance fields; the
	// conversion refuses any CR missing them.
	RequestedBy string
	Reason      string
	ApprovedBy  string
}

// Covers reports whether the grant authorizes tool at time now: the
// namespace and (when scoped) serviceAccount must match, the tool must
// match one of the grant's globs, and the grant must still be in TTL
// (now < ExpiresAt; an expired grant denies). Glob errors never match
// (fail closed).
func (g ToolGrant) Covers(namespace, serviceAccount, tool string, now time.Time) bool {
	if g.Namespace != namespace {
		return false
	}
	if g.ServiceAccount != "" && g.ServiceAccount != serviceAccount {
		return false
	}
	if !now.Before(g.ExpiresAt) {
		return false
	}
	for _, glob := range g.Tools {
		ok, err := path.Match(glob, tool)
		if err == nil && ok {
			return true
		}
	}
	return false
}

// ConvertGrant converts a ToolGrant CR (unstructured, as held by the
// dynamic informer) into a validated ToolGrant. It is fail closed: any
// missing or malformed field — no tools, missing or unparseable TTL, TTL
// over the 168h cap, a spec.state that is not explicitly "approved", a
// missing spec.approvedBy, a missing/unparseable/far-future spec.approvedAt
// (the expiry is always approvedAt + TTL: there is no creationTimestamp
// fallback because approvedAt was required from the CRD's first version),
// or a missing metadata.namespace — is an error and the caller must deny.
func ConvertGrant(u *unstructured.Unstructured) (ToolGrant, error) {
	if u == nil {
		return ToolGrant{}, errors.New("grants: nil object")
	}
	ttlRaw, found, err := unstructured.NestedString(u.Object, "spec", "ttl")
	if err != nil || !found || ttlRaw == "" {
		return ToolGrant{}, errors.New("grants: spec.ttl missing")
	}
	ttl, err := time.ParseDuration(ttlRaw)
	if err != nil || ttl <= 0 {
		return ToolGrant{}, fmt.Errorf("grants: spec.ttl %q is not a positive duration", ttlRaw)
	}
	if ttl > maxTTL {
		return ToolGrant{}, fmt.Errorf("grants: spec.ttl %q exceeds the %v cap", ttlRaw, maxTTL)
	}

	// Approval state machine: enforcement honors only a CR whose spec.state
	// is explicitly "approved". Absent (the CRD default is "pending"),
	// "pending", and "denied" all fail closed — the conversion never trusts
	// anything but an explicit approval. Schema validation is best-effort,
	// so the approvedBy/approvedAt refusals below stay as defense in depth.
	state, _, stateErr := unstructured.NestedString(u.Object, "spec", "state")
	if stateErr != nil {
		return ToolGrant{}, fmt.Errorf("grants: spec.state: %w", stateErr)
	}
	if state != "approved" {
		return ToolGrant{}, fmt.Errorf("grants: spec.state %q is not \"approved\": pending, denied, or unset CRs are never enforceable", state)
	}
	approvedBy, _, _ := unstructured.NestedString(u.Object, "spec", "approvedBy")
	if strings.TrimSpace(approvedBy) == "" {
		return ToolGrant{}, errors.New("grants: spec.approvedBy missing: pending or unapproved CR; enforcement requires an approver")
	}
	approvedAtRaw, found, aaErr := unstructured.NestedString(u.Object, "spec", "approvedAt")
	if aaErr != nil {
		return ToolGrant{}, fmt.Errorf("grants: spec.approvedAt: %w", aaErr)
	}
	if !found || strings.TrimSpace(approvedAtRaw) == "" {
		return ToolGrant{}, errors.New("grants: spec.approvedAt missing: the expiry anchor (approvedAt + TTL) is not computable")
	}
	approvedAt, err := time.Parse(time.RFC3339, approvedAtRaw)
	if err != nil {
		return ToolGrant{}, fmt.Errorf("grants: spec.approvedAt %q is not an RFC3339 timestamp: %w", approvedAtRaw, err)
	}
	if limit := time.Now().Add(approvedAtMaxSkew); approvedAt.After(limit) {
		return ToolGrant{}, fmt.Errorf("grants: spec.approvedAt %q is more than %v in the future: refusing an unbounded expiry anchor (clock skew only)", approvedAtRaw, approvedAtMaxSkew)
	}

	tools, _, toolsErr := unstructured.NestedStringSlice(u.Object, "spec", "tools")
	if toolsErr != nil {
		return ToolGrant{}, fmt.Errorf("grants: spec.tools: %w", toolsErr)
	}
	if len(tools) == 0 {
		return ToolGrant{}, errors.New("grants: spec.tools empty: a grant that covers nothing is not a grant")
	}
	for _, tool := range tools {
		if strings.TrimSpace(tool) == "" {
			return ToolGrant{}, errors.New("grants: spec.tools contains an empty entry")
		}
	}

	serviceAccount, _, saErr := unstructured.NestedString(u.Object, "spec", "scope", "serviceAccount")
	if saErr != nil {
		return ToolGrant{}, fmt.Errorf("grants: spec.scope.serviceAccount: %w", saErr)
	}
	requestedBy, _, _ := unstructured.NestedString(u.Object, "spec", "requestedBy")
	reason, _, _ := unstructured.NestedString(u.Object, "spec", "reason")

	ns := strings.TrimSpace(u.GetNamespace())
	if ns == "" {
		return ToolGrant{}, errors.New("grants: metadata.namespace missing; a grant cannot widen to all namespaces")
	}

	return ToolGrant{
		Namespace:      ns,
		ServiceAccount: serviceAccount,
		Tools:          tools,
		ExpiresAt:      approvedAt.Add(ttl),
		RequestedBy:    requestedBy,
		Reason:         reason,
		ApprovedBy:     approvedBy,
	}, nil
}

// grantCache is the minimal view of the informer store Source needs: sync
// state plus a snapshot of the cached objects (the dynamic informer stores
// them as *unstructured.Unstructured values).
type grantCache interface {
	HasSynced() bool
	List() []any
}

// Source matches ToolGrant CRs from an informer-backed cache against a
// caller and tool. It is safe for concurrent use: Matching reads the
// informer's store and converts into fresh values.
type Source struct {
	cache  grantCache
	logger *slog.Logger
}

// NewSource builds a Source over an informer-backed cache. The logger may
// be nil (slog.Default is used).
func NewSource(c grantCache, logger *slog.Logger) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	return &Source{cache: c, logger: logger}
}

// Matching returns the grants in the cache that authorizes tool for the
// (namespace, serviceAccount) caller at time now. While the cache has not
// synced it returns an error: the caller must fail closed (deny) — an
// unsynced or watch-broken cache is never treated as "no grants needed".
// Malformed objects are logged and skipped; they can never allow.
func (s *Source) Matching(namespace, serviceAccount, tool string, now time.Time) ([]ToolGrant, error) {
	if !s.cache.HasSynced() {
		return nil, errors.New("grants: informer cache has not synced yet; failing closed")
	}
	objs := s.cache.List()
	var matches []ToolGrant
	for _, obj := range objs {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok || u == nil {
			s.logger.Warn("skipping unexpected object in ToolGrant cache",
				slog.String("type", fmt.Sprintf("%T", obj)))
			continue
		}
		g, err := ConvertGrant(u)
		if err != nil {
			// Malformed CR: skip it. It can never allow; enforcement stays
			// fail closed while operators see the problem in the log.
			s.logger.Warn("skipping malformed ToolGrant",
				slog.String("namespace", u.GetNamespace()),
				slog.String("name", u.GetName()),
				slog.String("error", err.Error()))
			continue
		}
		if g.Covers(namespace, serviceAccount, tool, now) {
			matches = append(matches, g)
		}
	}
	return matches, nil
}

// informerCache adapts a client-go SharedIndexInformer to grantCache.
type informerCache struct {
	informer cache.SharedIndexInformer
}

func (c informerCache) HasSynced() bool { return c.informer.HasSynced() }
func (c informerCache) List() []any     { return c.informer.GetIndexer().List() }

// StartSource builds a cluster-scoped ToolGrant informer over the given
// dynamic client and returns a Source fed by its cache. The gateway serves
// callers from every namespace, so the informer is cluster-scoped (the
// egress-proctor informer is namespace-scoped because it only ever decides
// for its own pod's namespace). The informer runs until ctx is cancelled;
// until its first sync, Matching errors and the caller fails closed.
func StartSource(ctx context.Context, dyn dynamic.Interface, logger *slog.Logger) (*Source, error) {
	if logger == nil {
		logger = slog.Default()
	}
	// No resync period: expiry is re-evaluated against the clock at match
	// time, so TTL never depends on the cache. Revocation lags until the
	// watch delivers the delete/update; relist-on-reconnect is a
	// best-effort mitigation.
	factory := dynamicinformer.NewDynamicSharedInformerFactory(dyn, 0)
	informer := factory.ForResource(toolGrantGVR).Informer()
	go factory.Start(ctx.Done())
	return NewSource(informerCache{informer}, logger), nil
}

// PendingRequest describes one denied grant-gated tools/call to record as
// a pending ToolGrant CR.
type PendingRequest struct {
	// Namespace and ServiceAccount are the caller's verified identity.
	Namespace      string
	ServiceAccount string
	// Pod is the caller's pod name (provenance only; appended to
	// requestedBy).
	Pod string
	// Tool is the fully-qualified "<server>__<tool>" name that was denied.
	Tool string
	// Reason is an optional note appended to the CR's spec.reason.
	Reason string
}

// Escalator records denied grant-gated calls as pending ToolGrant CRs
// through the Kubernetes API (create-or-reuse per
// {namespace, serviceAccount, tools}).
type Escalator struct {
	dyn        dynamic.Interface
	logger     *slog.Logger
	pendingTTL time.Duration
	// now supplies the clock the lapse check runs against (tests pin it).
	now func() time.Time
}

// NewEscalator builds an Escalator over a dynamic client. pendingTTL is
// the TTL recorded on created CRs (DefaultPendingTTL when zero); the
// logger may be nil.
func NewEscalator(dyn dynamic.Interface, pendingTTL time.Duration, logger *slog.Logger) *Escalator {
	if logger == nil {
		logger = slog.Default()
	}
	if pendingTTL <= 0 || pendingTTL > maxTTL {
		pendingTTL = DefaultPendingTTL
	}
	return &Escalator{dyn: dyn, logger: logger, pendingTTL: pendingTTL, now: time.Now}
}

// EnsurePending creates (or reuses) a pending ToolGrant CR for req and
// returns its reference ("namespace/name") and whether it was created.
// Reuse semantics: an existing pending CR in the same namespace with the
// same scope.serviceAccount and an identical spec.tools list is returned
// as-is, so repeat denials for the same tool never fan out CRs.
//
// Denials are terminal under any name: before ANY pending CR is reused or
// a fresh CR is committed the namespace is scanned for a denied CR whose
// scope and tool globs cover the request (mirroring egress-proctor's
// findDeniedCovering), and such a denial fails the escalation closed
// instead of re-notifying approvers or handing back a pending CR whose
// approval would authorize precisely the denied tuple.
//
// A CR holding the deterministic name is only ever handed back while it
// is actually pending AND still covers the requested tool/scope — a
// terminal CR (denied, or approved) must never be misreported as the
// pending approval target, and an edited pending CR (spec.tools is
// mutable) whose approval would never authorize this call must never be
// returned as the target either; both fail closed. Mirroring
// egress-proctor's intake, a lapsed approved CR is reopened
// (resourceVersion-preconditioned delete followed by a fresh pending
// commit), while a denied CR is terminal and is never
// delete-and-recreated. The created CR carries the caller's provenance:
// requestedBy "system:serviceaccount:<ns>:<sa>" (plus the pod), the
// reason, and the single denied tool name.
func (e *Escalator) EnsurePending(ctx context.Context, req PendingRequest) (string, bool, error) {
	if strings.TrimSpace(req.Namespace) == "" || strings.TrimSpace(req.Tool) == "" {
		return "", false, errors.New("grants: namespace and tool are required to record a grant request")
	}
	sa := strings.TrimSpace(req.ServiceAccount)
	tools := []string{req.Tool}

	list, err := e.dyn.Resource(toolGrantGVR).Namespace(req.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", false, fmt.Errorf("grants: listing ToolGrant CRs for reuse: %w", err)
	}
	// Cross-door denied scan (mirrors egress-proctor's
	// findDeniedCovering): a terminal denial blocks this tuple under ANY
	// name — most notably an operator-written denied CR with a wildcard
	// entry (e.g. "hub__*") scoped to the caller — so a retry must not
	// commit a fresh pending CR (and a fresh approver notification) for
	// an explicitly rejected tuple. This scan runs BEFORE the pending
	// reuse loop below: a covering denial must also block reuse of a
	// pre-denial pending CR for this tuple, otherwise approving that
	// pending CR would authorize precisely the denied tuple and the
	// denial would be silently non-binding. The deterministic-name check
	// in reclaimSlot stays as the race-window fast path. Like
	// egress-proctor this scan is best-effort pre-commit, not
	// transactional.
	for i := range list.Items {
		item := &list.Items[i]
		if isDenied(item) && coversRequest(item, sa, req.Tool) {
			return "", false, fmt.Errorf("grants: ToolGrant %s denies tool %q: denials are terminal and are never reopened by a re-request", Ref(item), req.Tool)
		}
	}

	for i := range list.Items {
		item := &list.Items[i]
		if isPending(item) && sameScope(item, sa) && sameTools(item, tools) {
			return Ref(item), false, nil
		}
	}

	// Clear the deterministic-name slot first: a lapsed approved CR is
	// reopened, a denial is terminal, and an in-TTL approved CR is never
	// deleted or misreported.
	name := pendingCRName(req.Tool, req.Namespace, sa)
	reuseRef, proceed, err := e.reclaimSlot(ctx, req, name)
	if err != nil {
		return "", false, err
	}
	if !proceed {
		return reuseRef, false, nil
	}

	obj := pendingCR(req, sa, tools, e.pendingTTL)
	if _, err := e.dyn.Resource(toolGrantGVR).Namespace(req.Namespace).Create(ctx, obj, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Deterministic-name race with a concurrent identical request:
			// reuse the existing CR only while it is actually pending.
			// A terminal CR (denied, or approved but lapsed) must never be
			// handed back as the approvable request.
			if existing, getErr := e.dyn.Resource(toolGrantGVR).Namespace(req.Namespace).Get(ctx, obj.GetName(), metav1.GetOptions{}); getErr == nil {
				if !isPending(existing) {
					return "", false, fmt.Errorf("grants: ToolGrant %s already exists in terminal state; delete it to re-request", Ref(existing))
				}
				if !coversRequest(existing, sa, req.Tool) {
					return "", false, fmt.Errorf("grants: pending ToolGrant %s no longer covers tool %q for the caller's scope (it was edited after creation); delete it to re-request", Ref(existing), req.Tool)
				}
				return Ref(existing), false, nil
			}
			return "", false, fmt.Errorf("grants: creating pending ToolGrant %s/%s: %w (and re-reading the existing CR failed)", req.Namespace, obj.GetName(), err)
		}
		return "", false, fmt.Errorf("grants: creating pending ToolGrant: %w", err)
	}
	return Ref(obj), true, nil
}

// reclaimSlot inspects the CR holding the deterministic name and decides
// whether a fresh pending CR may be committed there. It returns
// (reuseRef, proceed, err): proceed=true means the caller should commit a
// fresh pending CR; otherwise reuseRef names the CR to report (only ever
// a pending one that still covers the request). On error the escalation
// path is failed closed — no CR is created and no terminal CR is ever
// reported as the pending approval target.
func (e *Escalator) reclaimSlot(ctx context.Context, req PendingRequest, name string) (reuseRef string, proceed bool, err error) {
	ns := req.Namespace
	sa := strings.TrimSpace(req.ServiceAccount)
	for attempt := 0; attempt < 3; attempt++ {
		existing, gerr := e.dyn.Resource(toolGrantGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
		if gerr != nil {
			if apierrors.IsNotFound(gerr) {
				return "", true, nil
			}
			return "", false, fmt.Errorf("grants: reading ToolGrant %s/%s: %w", ns, name, gerr)
		}
		switch {
		case isPending(existing):
			// The pending CR is only a valid approval target while it still
			// covers this tuple: spec.tools (and spec.scope.serviceAccount)
			// are mutable, so a CR edited after creation — narrowed,
			// rewritten, or re-scoped so its approval would never authorize
			// this call — must never be handed back as the target (the
			// caller would wait forever on a misleading grant ref). Fail
			// closed instead.
			if !coversRequest(existing, sa, req.Tool) {
				return "", false, fmt.Errorf("grants: pending ToolGrant %s no longer covers tool %q for the caller's scope (it was edited after creation); delete it to re-request", Ref(existing), req.Tool)
			}
			return Ref(existing), false, nil
		case isDenied(existing):
			// Terminal denied state: this tuple's escalation was explicitly
			// rejected — it is NOT a lapse and must never be
			// delete-and-recreated (that would re-open the escalation path
			// forever). Only an approver creating a fresh grant can re-open it.
			return "", false, fmt.Errorf("grants: ToolGrant %s was denied: denials are terminal and are never reopened by a re-request", Ref(existing))
		}
		lapsed, decidable := e.grantLapsed(existing)
		switch {
		case !decidable:
			// Fail safe: never delete an approved record whose lapse cannot
			// be established, and never reuse it as the pending request.
			return "", false, fmt.Errorf("grants: ToolGrant %s is approved but its expiry is undecidable; refusing to delete or reuse it as a pending request", Ref(existing))
		case !lapsed:
			// A live approved grant: deleting it would destroy an active
			// grant, and reporting it as pending approval would be a lie.
			return "", false, fmt.Errorf("grants: ToolGrant %s is an active approved grant, not a pending request; delete it to re-request", Ref(existing))
		}
		// Approved but lapsed: enforcement denies and no one will approve
		// this record again, so reusing it would permanently wedge
		// re-escalation for this tuple. Delete it (resourceVersion
		// precondition: a concurrent mutation — e.g. a re-approval — makes
		// the lapse decision stale, so re-read instead of destroying the
		// changed state) and commit a fresh pending escalation.
		e.logger.Info("deleting lapsed approved ToolGrant to re-open escalation path",
			slog.String("ref", Ref(existing)))
		if derr := e.deleteWithResourceVersion(ctx, ns, name, existing.GetResourceVersion()); derr != nil {
			if apierrors.IsConflict(derr) {
				continue // the CR changed under us; re-read and re-decide
			}
			return "", false, fmt.Errorf("grants: deleting lapsed approved ToolGrant %s: %w", Ref(existing), derr)
		}
		return "", true, nil
	}
	return "", false, fmt.Errorf("grants: ToolGrant %s/%s changed concurrently while re-opening; retry", ns, name)
}

// deleteWithResourceVersion deletes the CR only if its resourceVersion
// still matches what was observed (an empty observed RV deletes without a
// precondition: there is nothing to guard).
func (e *Escalator) deleteWithResourceVersion(ctx context.Context, ns, name, resourceVersion string) error {
	opts := metav1.DeleteOptions{}
	if resourceVersion != "" {
		opts.Preconditions = &metav1.Preconditions{ResourceVersion: &resourceVersion}
	}
	err := e.dyn.Resource(toolGrantGVR).Namespace(ns).Delete(ctx, name, opts)
	if err != nil && apierrors.IsNotFound(err) {
		return nil // already gone: the slot is free
	}
	return err
}

// grantLapsed reports whether an approved CR's grant has lapsed
// (now >= approvedAt + spec.ttl). The second result is false when the
// expiry cannot be established (missing or malformed approvedAt/ttl): an
// undecidable lapse must never trigger a delete (fail safe — never destroy
// a record whose lapse cannot be established).
func (e *Escalator) grantLapsed(u *unstructured.Unstructured) (lapsed, decidable bool) {
	ttlRaw, found, err := unstructured.NestedString(u.Object, "spec", "ttl")
	if err != nil || !found {
		return false, false
	}
	ttl, err := time.ParseDuration(ttlRaw)
	if err != nil || ttl <= 0 {
		return false, false
	}
	approvedAtRaw, _, err := unstructured.NestedString(u.Object, "spec", "approvedAt")
	if err != nil {
		return false, false
	}
	approvedAt, err := time.Parse(time.RFC3339, approvedAtRaw)
	if err != nil {
		return false, false
	}
	return !e.now().Before(approvedAt.Add(ttl)), true
}

// Ref returns the canonical CR reference "namespace/name" used in
// denials and approval provenance.
func Ref(u *unstructured.Unstructured) string {
	if u == nil {
		return ""
	}
	return u.GetNamespace() + "/" + u.GetName()
}

// pendingCRName derives a deterministic CR name from the dedup key
// {tool, namespace, serviceAccount} so repeated denials for the same tuple
// reuse one open CR instead of fanning out unbounded CRs. The name is a
// DNS-1123 label (prefix + 16 hex chars of the SHA-256).
func pendingCRName(tool, namespace, serviceAccount string) string {
	sum := sha256.Sum256([]byte(tool + "\x00" + namespace + "\x00" + serviceAccount))
	return "toolgrant-" + hex.EncodeToString(sum[:])[:16]
}

// pendingCR builds the pending ToolGrant CR for a denied call. state is
// left unset so the CRD default (pending) applies.
func pendingCR(req PendingRequest, sa string, tools []string, ttl time.Duration) *unstructured.Unstructured {
	reason := fmt.Sprintf("mcp-gateway denied tools/call for tool %q (no approved ToolGrant)", req.Tool)
	if extra := strings.TrimSpace(req.Reason); extra != "" {
		reason += ": " + extra
	}
	requestedBy := fmt.Sprintf("system:serviceaccount:%s:%s", req.Namespace, req.ServiceAccount)
	if pod := strings.TrimSpace(req.Pod); pod != "" {
		requestedBy += fmt.Sprintf(" (pod %s)", pod)
	}
	spec := map[string]any{
		"ttl":         ttl.String(),
		"requestedBy": requestedBy,
		"reason":      reason,
		"tools":       toAnySlice(tools),
	}
	if sa != "" {
		spec["scope"] = map[string]any{"serviceAccount": sa}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "agentrunner.wrossmorrow.org/v1alpha1",
		"kind":       "ToolGrant",
		"metadata": map[string]any{
			"name":      pendingCRName(req.Tool, req.Namespace, sa),
			"namespace": req.Namespace,
		},
		"spec": spec,
	}}
}

// isPending reports whether the CR is in the pending state (spec.state
// absent — the CRD default — or explicitly "pending"). Only pending CRs
// are reusable escalation records; approved/denied CRs are terminal.
func isPending(u *unstructured.Unstructured) bool {
	state, _, err := unstructured.NestedString(u.Object, "spec", "state")
	if err != nil {
		return false
	}
	return state == "" || state == "pending"
}

// isDenied reports whether the CR has been explicitly denied
// (spec.state == "denied"). Denial is terminal and is never reopened by a
// re-request.
func isDenied(u *unstructured.Unstructured) bool {
	state, _, err := unstructured.NestedString(u.Object, "spec", "state")
	if err != nil {
		return false
	}
	return state == "denied"
}

// sameScope reports whether the CR's scope.serviceAccount matches the
// caller's serviceAccount (both empty = whole-namespace scope).
func sameScope(u *unstructured.Unstructured, sa string) bool {
	got, _, err := unstructured.NestedString(u.Object, "spec", "scope", "serviceAccount")
	if err != nil {
		return false
	}
	return got == sa
}

// sameTools reports whether the CR's spec.tools is exactly the requested
// tool set (order-insensitive): "identical namespace/SA/tools" reuse.
func sameTools(u *unstructured.Unstructured, tools []string) bool {
	got, _, err := unstructured.NestedStringSlice(u.Object, "spec", "tools")
	if err != nil || len(got) != len(tools) {
		return false
	}
	seen := map[string]int{}
	for _, t := range tools {
		seen[t]++
	}
	for _, t := range got {
		seen[t]--
		if seen[t] < 0 {
			return false
		}
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

// coversRequest reports whether the CR's scope and spec.tools globs cover
// the caller: spec.scope.serviceAccount either equals the caller's
// serviceAccount or is empty (whole-namespace scope), and at least one
// spec.tools glob matches the tool. Invalid globs never match (fail
// closed, mirroring ToolGrant.Covers). It backs the cross-door denied
// scan and the pending-CR edit guard.
func coversRequest(u *unstructured.Unstructured, sa, tool string) bool {
	scopedSA, _, err := unstructured.NestedString(u.Object, "spec", "scope", "serviceAccount")
	if err != nil {
		return false
	}
	if scopedSA != "" && scopedSA != sa {
		return false
	}
	tools, _, err := unstructured.NestedStringSlice(u.Object, "spec", "tools")
	if err != nil {
		return false
	}
	for _, glob := range tools {
		if ok, err := path.Match(glob, tool); err == nil && ok {
			return true
		}
	}
	return false
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// pendingRecorder is the escalation hook Gate uses (the production
// implementation is *Escalator; tests substitute a stub).
type pendingRecorder interface {
	EnsurePending(ctx context.Context, req PendingRequest) (string, bool, error)
}

// grantMatcher is the approval-check hook Gate uses (the production
// implementation is *Source).
type grantMatcher interface {
	Matching(namespace, serviceAccount, tool string, now time.Time) ([]ToolGrant, error)
}

// Decision is the outcome of dynamic grant enforcement for one
// grant-gated tools/call.
type Decision struct {
	// Allowed is true only when an approved, in-TTL ToolGrant covers the
	// tool for the caller.
	Allowed bool
	// GrantRef is the "namespace/name" reference of the pending ToolGrant
	// CR created or reused for this denial ("" when allowed or when the
	// escalation itself failed).
	GrantRef string
	// Reason is a human-readable explanation of the denial (safe to return
	// to the caller: no internal hostnames or credentials).
	Reason string
}

// Gate enforces grant-gated tools/call dynamically: it allows only on an
// approved, in-TTL grant; otherwise it records the denial as a pending
// ToolGrant CR and, when approvalWait > 0, blocks (polling the grant
// cache) until an approver flips the CR or the wait expires. Every path
// except an explicit match denies.
type Gate struct {
	matcher      grantMatcher
	recorder     pendingRecorder
	approvalWait time.Duration
	pollInterval time.Duration
	now          func() time.Time
	logger       *slog.Logger
}

// NewGate builds a Gate. The logger may be nil.
func NewGate(matcher grantMatcher, recorder pendingRecorder, approvalWait time.Duration, logger *slog.Logger) *Gate {
	if logger == nil {
		logger = slog.Default()
	}
	if approvalWait < 0 {
		approvalWait = 0
	}
	return &Gate{
		matcher:      matcher,
		recorder:     recorder,
		approvalWait: approvalWait,
		pollInterval: defaultPollInterval,
		now:          time.Now,
		logger:       logger,
	}
}

// Check decides one grant-gated tools/call. On allow it returns
// Decision{Allowed: true}. On deny it records (or reuses) the pending
// ToolGrant CR, optionally waits up to the configured approval wait for
// an approver (re-checking the grant cache on each poll), and returns the
// denial with the CR reference so the agent/human can find and approve it.
// Check never returns an error: every failure mode is a denial (fail
// closed).
func (g *Gate) Check(ctx context.Context, namespace, serviceAccount, pod, tool string) Decision {
	if ok, _ := g.match(namespace, serviceAccount, tool); ok {
		return Decision{Allowed: true}
	}
	ref, created, err := g.recorder.EnsurePending(ctx, PendingRequest{
		Namespace:      namespace,
		ServiceAccount: serviceAccount,
		Pod:            pod,
		Tool:           tool,
	})
	if err != nil {
		// Detailed cause (API resource names, gateway identity, RBAC
		// messages) goes to the server log only; callers get a generic
		// reason, matching the gateway's convention elsewhere.
		g.logger.Warn("grant request could not be recorded",
			slog.String("namespace", namespace), slog.String("tool", tool), slog.String("error", err.Error()))
		return Decision{Reason: "tool call denied: the pending grant request could not be recorded"}
	}
	if !created {
		g.logger.Info("reused pending ToolGrant for denied call",
			slog.String("grant", ref), slog.String("tool", tool))
	}
	if g.approvalWait > 0 {
		if allowed := g.waitForApproval(ctx, namespace, serviceAccount, tool); allowed {
			return Decision{Allowed: true}
		}
	}
	return Decision{
		GrantRef: ref,
		Reason:   fmt.Sprintf("tool call denied: ToolGrant %s is pending approval", ref),
	}
}

// waitForApproval blocks until the grant cache reports an approved,
// in-TTL grant for the tool (an approver flipped the CR mid-wait) or the
// approval wait / caller context expires.
func (g *Gate) waitForApproval(ctx context.Context, namespace, serviceAccount, tool string) bool {
	timeout := time.NewTimer(g.approvalWait)
	defer timeout.Stop()
	interval := g.pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timeout.C:
			return false
		case <-ticker.C:
			if ok, _ := g.match(namespace, serviceAccount, tool); ok {
				return true
			}
		}
	}
}

// match consults the grant cache, reporting whether a grant covers the
// tool now and why a non-match is not decisive (cache error). Cache errors
// never allow: the caller fails closed.
func (g *Gate) match(namespace, serviceAccount, tool string) (allowed bool, err error) {
	matches, err := g.matcher.Matching(namespace, serviceAccount, tool, g.now())
	if err != nil {
		return false, err
	}
	return len(matches) > 0, nil
}
