// Package v1alpha1 defines the Kubernetes CRD schema for AgenticRunnerToolchain,
// AgenticRunnerDeployment, AgenticRunnerMCPServer, AgenticRunnerBuildCache, and
// AgenticRunnerGitHubApp.
package v1alpha1

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	Group   = "agentrunner.wrossmorrow.org"
	Version = "v1alpha1"

	AgentModeReadOnly    = "read-only"
	AgentModeSuggest     = "suggest"
	AgentModeWriteBranch = "write-branch"

	// Broker capability mode selections for spec.agent.githubBrokerMode /
	// GH_BROKER_MODE (cmd/gh-broker's ParseMode is the single vocabulary):
	// read-only allows read endpoints only; write adds git-receive-pack and
	// PR creation; release adds the draft-release endpoints on top of write
	// (legacy write-superset); release-draft adds the draft-release endpoints
	// on top of read-only only — the least-privilege choice for release-notes
	// runners.
	GHBrokerModeReadOnly     = "read-only"
	GHBrokerModeWrite        = "write"
	GHBrokerModeRelease      = "release"
	GHBrokerModeReleaseDraft = "release-draft"

	// Egress mode selections for spec.agent.egress.mode: static renders the
	// always-on Envoy forward proxy with an allowlist baked into its route
	// config (the default); dynamic additionally runs the decision-point
	// ext_proc sidecar for centrally-managed EgressGrants (opt-in).
	EgressModeStatic  = "static"
	EgressModeDynamic = "dynamic"

	// Egress backend selections for the deprecated spec.agent.egress.backend
	// field: "envoy" is a deprecated alias for mode: dynamic, "squid" was
	// removed with Squid (EGR-00) and is rejected by Validate().
	EgressBackendSquid = "squid"
	EgressBackendEnvoy = "envoy"

	// Security intent selections for AgenticRunnerGitHubApp.spec.intent:
	// the least-privilege vocabulary implemented by EvaluateAppPermissions.
	GitHubAppIntentReview     = "review"
	GitHubAppIntentAuthor     = "author"
	GitHubAppIntentRelease    = "release"
	GitHubAppIntentMerge      = "merge"
	GitHubAppIntentController = "controller"

	// Status phase values for AgenticRunnerGitHubApp.status.phase.
	GitHubAppPhasePending         = "Pending"
	GitHubAppPhaseReady           = "Ready"
	GitHubAppPhaseOverPrivileged  = "OverPrivileged"
	GitHubAppPhaseUnderPrivileged = "UnderPrivileged"
	GitHubAppPhaseSuspended       = "Suspended"
	GitHubAppPhaseError           = "Error"

	// defaultGitHubAppPrivateKeyKey is the Secret key assumed for the App
	// private-key PEM when spec.privateKeySecretRef.key is unset.
	defaultGitHubAppPrivateKeyKey = "private-key.pem"

	// verify interval bounds for AgenticRunnerGitHubApp.spec.verify.interval:
	// unset selects the default, anything shorter than the minimum is rejected
	// by Validate().
	defaultGitHubAppVerifyInterval = "24h"
	minGitHubAppVerifyInterval     = 5 * time.Minute
)

// TypeMeta mirrors Kubernetes metav1.TypeMeta.
type TypeMeta struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
}

// ObjectMeta mirrors the subset of Kubernetes metav1.ObjectMeta needed for
// CRD composition and manifest rendering.
type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// AgenticRunnerToolchain is a cluster-scoped resource defining a prebuilt
// container image, compute profile, egress allowlist, and AGENTS.md guidance.
type AgenticRunnerToolchain struct {
	TypeMeta `json:",inline"`
	Metadata ObjectMeta                 `json:"metadata"`
	Spec     AgenticRunnerToolchainSpec `json:"spec"`
}

// AgenticRunnerToolchainSpec configures a toolchain container image.
type AgenticRunnerToolchainSpec struct {
	Image           string               `json:"image"`
	Resources       ResourceRequirements `json:"resources,omitempty"`
	EgressAllowlist []string             `json:"egressAllowlist,omitempty"`
	AgentsMD        string               `json:"agentsMd,omitempty"`
}

// ResourceRequirements specifies CPU and memory requests and limits.
type ResourceRequirements struct {
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
}

// AgenticRunnerDeployment is a namespace-scoped resource composing an ARC v2
// AutoscalingRunnerSet with a toolchain and pi runtime configuration.
type AgenticRunnerDeployment struct {
	TypeMeta `json:",inline"`
	Metadata ObjectMeta                  `json:"metadata"`
	Spec     AgenticRunnerDeploymentSpec `json:"spec"`
}

// AgenticRunnerDeploymentSpec defines the composed runner and agent settings.
type AgenticRunnerDeploymentSpec struct {
	Runner        RunnerSpec     `json:"runner"`
	ToolchainRef  LocalRef       `json:"toolchainRef"`
	BuildCacheRef *BuildCacheRef `json:"buildCacheRef,omitempty"`
	Agent         AgentSpec      `json:"agent"`
}

// BuildCacheRef references a namespace-scoped AgenticRunnerBuildCache resource
// and optionally scopes or read-only overrides how it is mounted into this deployment.
type BuildCacheRef struct {
	Name     string `json:"name"`
	SubPath  string `json:"subPath,omitempty"`
	ReadOnly *bool  `json:"readOnly,omitempty"`
}

// AgenticRunnerBuildCache is a namespace-scoped resource defining shared build
// cache storage mounted at /home/runner/_work/_cache inside the agent container.
type AgenticRunnerBuildCache struct {
	TypeMeta `json:",inline"`
	Metadata ObjectMeta                  `json:"metadata"`
	Spec     AgenticRunnerBuildCacheSpec `json:"spec"`
}

// AgenticRunnerBuildCacheSpec configures the volume and/or remote HTTP backend
// for a shared build cache. At least one of PersistentVolumeClaim, HostPath, or
// Remote.HTTP must be set; PersistentVolumeClaim and HostPath remain mutually
// exclusive, while Remote.HTTP may be used standalone (pure remote) or alongside
// a volume backend (hybrid: PVC/hostPath for GOMODCACHE/CARGO_HOME, remote HTTP
// for GOCACHEPROG).
type AgenticRunnerBuildCacheSpec struct {
	PersistentVolumeClaim *PVCBuildCacheSpec      `json:"persistentVolumeClaim,omitempty"`
	HostPath              *HostPathBuildCacheSpec `json:"hostPath,omitempty"`
	Remote                *RemoteBuildCacheSpec   `json:"remote,omitempty"`
	SubPath               string                  `json:"subPath,omitempty"`
	ReadOnly              bool                    `json:"readOnly,omitempty"`
}

// RemoteBuildCacheSpec configures opt-in platform-injected remote object caching
// (e.g. Go GOCACHEPROG against bazel-remote).
type RemoteBuildCacheSpec struct {
	HTTP *RemoteHTTPBuildCacheSpec `json:"http,omitempty"`
}

// RemoteHTTPBuildCacheSpec configures an HTTP CAS/AC remote cache (bazel-remote
// compatible: GET/PUT /cas/<sha256> and /ac/<sha256>).
type RemoteHTTPBuildCacheSpec struct {
	// Endpoint is the base HTTP(S) URL of the remote cache (e.g.
	// http://bazel-remote.infra.svc:8080).
	Endpoint string `json:"endpoint"`
	// Prefix optionally namespaces remote action keys.
	Prefix string `json:"prefix,omitempty"`
	// Protocol selects which cache protocol the remote endpoint speaks and
	// therefore which toolchain-specific env injection applies:
	// "" (default) selects "bazel-remote" (Go GOCACHEPROG, current
	// behavior); "webdav" enables Rust sccache WebDAV env injection;
	// "http" enables Java/Gradle HttpBuildCache env injection.
	Protocol string `json:"protocol,omitempty"`
	// AuthSecretRef optionally references a Secret in the same namespace
	// holding the write/auth credential (key defaults to "token"). On
	// read-write deployments the Secret mounts into the Envoy sidecar only and
	// is injected via the :10001 credential proxy; on read-only deployments the
	// Secret is omitted so reviewers never hold write credentials.
	AuthSecretRef *SecretRef `json:"authSecretRef,omitempty"`
	// AuthScheme selects the Authorization header prefix injected by Envoy when
	// AuthSecretRef is set: "bearer" (default, "Bearer "), "basic" ("Basic ",
	// for bazel-remote --htpasswd_file), or "raw" (no prefix).
	AuthScheme string `json:"authScheme,omitempty"`
}

// PVCBuildCacheSpec configures either an existing PVC (ClaimName) or a
// controller-provisioned PVC (Size + optional StorageClassName and AccessModes).
type PVCBuildCacheSpec struct {
	ClaimName        string   `json:"claimName,omitempty"`
	StorageClassName string   `json:"storageClassName,omitempty"`
	Size             string   `json:"size,omitempty"`
	AccessModes      []string `json:"accessModes,omitempty"`
}

// HostPathBuildCacheSpec configures a node-local hostPath directory backend.
type HostPathBuildCacheSpec struct {
	Path string `json:"path"`
	Type string `json:"type,omitempty"`
}

// RunnerSpec maps to ARC v2 AutoscalingRunnerSet configuration.
type RunnerSpec struct {
	GitHubConfigURL    string `json:"githubConfigUrl"`
	GitHubConfigSecret string `json:"githubConfigSecret,omitempty"`
	RunnerScaleSetName string `json:"runnerScaleSetName"`
	MinRunners         int    `json:"minRunners,omitempty"`
	MaxRunners         int    `json:"maxRunners,omitempty"`
	RunnerImage        string `json:"runnerImage,omitempty"`
	ServiceAccountName string `json:"serviceAccountName,omitempty"`

	// ListenerResources optionally overrides the resources block rendered on
	// the ARC v2 AutoscalingRunnerSet's spec.listenerTemplate `listener`
	// container (e.g. for clusters with different Autopilot machine-family
	// constraints). Unset, the small fixed default from pkg/render applies.
	// When set, requests/limits pass through verbatim as map[string]string
	// (toolchain-pass-through style): no defaults are invented and a
	// partially specified block renders as given (on GKE Autopilot the
	// platform fills omitted keys).
	ListenerResources *ResourceRequirements `json:"listenerResources,omitempty"`
}

// LocalRef references another resource by name.
type LocalRef struct {
	Name string `json:"name"`
}

// AgentSpec configures the pi harness, mode, model gateway, execution limits, and prompts.
type AgentSpec struct {
	Harness               string                `json:"harness,omitempty"`
	Mode                  string                `json:"mode,omitempty"`
	Model                 string                `json:"model"`
	AllowedModels         []string              `json:"allowedModels,omitempty"`
	Provider              string                `json:"provider,omitempty"`
	Gateway               GatewaySpec           `json:"gateway"`
	Limits                LimitsSpec            `json:"limits,omitempty"`
	EgressAllowlist       []string              `json:"egressAllowlist,omitempty"`
	ProtectedBranches     *[]string             `json:"protectedBranches,omitempty"`
	SessionSink           *SessionSinkSpec      `json:"sessionSink,omitempty"`
	MCPServerRefs         []LocalRef            `json:"mcpServerRefs,omitempty"`
	MCPServers            []InlineMCPServerSpec `json:"mcpServers,omitempty"`
	SystemPromptRef       *ConfigMapKeyRef      `json:"systemPromptRef,omitempty"`
	AgentsMD              string                `json:"agentsMd,omitempty"`
	GitHubAppSecretRef    *SecretRef            `json:"githubAppSecretRef,omitempty"`
	GitHubAppConfigMapRef *ConfigMapKeyRef      `json:"githubAppConfigMapRef,omitempty"`
	GitHubAppID           string                `json:"githubAppId,omitempty"`
	GitHubInstallID       string                `json:"githubAppInstallationId,omitempty"`

	// GitHubAppRef references a namespace-scoped AgenticRunnerGitHubApp that
	// carries the GitHub App credentials (PEM Secret ref, App/Client/
	// Installation IDs) and the least-privilege security intent (issue #416).
	// Mutually exclusive with the inline githubAppSecretRef,
	// githubAppConfigMapRef, githubAppId, and githubAppInstallationId fields
	// above (enforced in Validate() and by a CEL admission rule on
	// spec.agent in the CRDs).
	GitHubAppRef *LocalRef   `json:"githubAppRef,omitempty"`
	Egress       *EgressSpec `json:"egress,omitempty"`

	// RunAuthSecretRef optionally requires callers to present a shared bearer
	// token on POST /run and POST /review requests to agentrunnerd. The Secret
	// key is mounted read-only into both the `agent` and `runner` containers
	// and exposed as AGENTRUNNER_RUN_TOKEN_FILE so the render also lets the
	// composite action authenticate automatically. When unset, the endpoints
	// remain protected only by the 127.0.0.1 bind and the pod network boundary
	// (legacy behavior).
	RunAuthSecretRef *SecretRef `json:"runAuthSecretRef,omitempty"`

	// GitHubBroker opts the deployment into the EGR-15b GitHub broker
	// rewiring (issue #352): the render drops the agent container's gh-token
	// mount, points the agent at the in-pod gh-broker over loopback
	// (AGENTRUNNER_GH_BROKER_URL), and wires GH_BROKER_MODE into the
	// github-auth sidecar so gh/git traffic is brokered instead of carrying a
	// minted token file into the agent container. Opt-in only: with the field
	// unset (and the controller --gh-broker flag off) the render is
	// byte-identical to the pre-broker shape.
	GitHubBroker *bool `json:"githubBroker,omitempty"`

	// GitHubBrokerMode optionally overrides the broker capability mode
	// (GH_BROKER_MODE, see cmd/gh-broker's ParseMode): read-only, write,
	// release, or release-draft. Unset (the default) selects the mode derived
	// from the effective agent mode (write for write-branch, read-only
	// otherwise). Modes are cumulative: write adds git-receive-pack/PR
	// creation on top of read-only; release adds draft-release endpoints on
	// top of write (a legacy write-superset kept unchanged for existing
	// deployments); release-draft adds the draft-release endpoints on top of
	// read-only only, so a release-notes runner can create draft releases
	// without broker-mediated pushes or PR creation. Anything else is
	// rejected by Validate().
	//
	// This field is only honored when the broker rewiring is enabled for the
	// deployment (spec.agent.githubBroker: true or the controller/render
	// --gh-broker flag): with the broker off, GH_BROKER_MODE is never wired
	// into the github-auth sidecar and the field is inert (the render is the
	// legacy token-mount shape regardless of this setting).
	GitHubBrokerMode string `json:"githubBrokerMode,omitempty"`
}

// GitHubBrokerEnabled reports whether the deployment opts into the GitHub
// broker render (spec.agent.githubBroker: true). Unset and explicit false
// both select the byte-identical legacy render.
func (s AgentSpec) GitHubBrokerEnabled() bool {
	return s.GitHubBroker != nil && *s.GitHubBroker
}

// EgressSpec selects the agent egress mode rendered alongside the runner.
type EgressSpec struct {
	// Mode selects the Envoy egress mode: "static" (default) renders the
	// always-on Envoy forward proxy with the merged allowlist enforced in
	// its route config; "dynamic" additionally renders the decision-point
	// ext_proc sidecar for centrally-managed EgressGrants.
	Mode string `json:"mode,omitempty"`

	// Backend is deprecated (EGR-00): the legacy squid/envoy selector.
	// backend: envoy is a deprecated alias for mode: dynamic; backend: squid
	// was removed with Squid and is rejected by Validate().
	Backend string `json:"backend,omitempty"`

	// ExtProcUnixSocket selects the decision-point's ext_proc transport.
	// The default (nil/unset) is the pod-private Unix domain socket
	// (/var/run/decision-point/extproc.sock): the same-pod agent container
	// has no loopback TCP ext_proc listener to reach (EGR-07b posture,
	// matching upstream agentrunner-envoyegress v0.1.0+ deploy/decision-point.yaml,
	// which always passes --extproc-unix-socket). Only an explicit false
	// opts back into the legacy loopback TCP listener (127.0.0.1:8443),
	// which exposes an unauthenticated h2c ext_proc surface to any
	// same-pod container. Any explicit value (true or false) requires
	// mode: dynamic — static renders have no decision-point sidecar and
	// are rejected by Validate() and Render(). In socket mode
	// options.yaml's extproc_port is ignored (it only configures the SDK
	// TCP path).
	ExtProcUnixSocket *bool `json:"extProcUnixSocket,omitempty"`
}

// ExtProcTCPEnabled reports whether the egress spec explicitly opts back
// into the legacy loopback TCP ext_proc transport. The pod-private Unix
// domain socket transport is the default: nil (unset) and true both
// select UDS, so only an explicit false selects the TCP shape.
func (s EgressSpec) ExtProcTCPEnabled() bool {
	return s.ExtProcUnixSocket != nil && !*s.ExtProcUnixSocket
}

// EgressMode returns the selected egress mode. Resolution order: an explicit
// spec.agent.egress.mode wins; otherwise the deprecated backend: envoy maps
// to EgressModeDynamic; otherwise the default is EgressModeStatic.
func (s AgentSpec) EgressMode() string {
	if s.Egress != nil {
		if mode := strings.TrimSpace(s.Egress.Mode); mode != "" {
			return mode
		}
		if strings.TrimSpace(s.Egress.Backend) == EgressBackendEnvoy {
			return EgressModeDynamic
		}
	}
	return EgressModeStatic
}

// AgenticRunnerMCPServer is a namespace-scoped resource defining a reusable MCP server
// configuration (remote HTTP URL or pre-baked stdio command) referenced by deployments.
type AgenticRunnerMCPServer struct {
	TypeMeta `json:",inline"`
	Metadata ObjectMeta                 `json:"metadata"`
	Spec     AgenticRunnerMCPServerSpec `json:"spec"`
}

// AgenticRunnerMCPServerSpec configures either a remote HTTP MCP server (preferred)
// or a stdio subprocess command pre-baked into the toolchain image.
type AgenticRunnerMCPServerSpec struct {
	URL           string            `json:"url,omitempty"`
	Command       string            `json:"command,omitempty"`
	Args          []string          `json:"args,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	AuthSecretRef *SecretRef        `json:"authSecretRef,omitempty"`
	// ProjectedToken optionally authenticates the MCP endpoint with a kubelet
	// projected ServiceAccount token (short-lived, audience-bound) instead of
	// a static Secret. Mutually exclusive with AuthSecretRef; only valid when
	// url is set (issue #381).
	ProjectedToken  *ProjectedTokenSpec `json:"projectedToken,omitempty"`
	EgressAllowlist []string            `json:"egressAllowlist,omitempty"`
	AgentsMD        string              `json:"agentsMd,omitempty"`
}

// InlineMCPServerSpec embeds a named MCP server configuration directly inside AgentSpec.
type InlineMCPServerSpec struct {
	Name                       string `json:"name"`
	AgenticRunnerMCPServerSpec `json:",inline"`
}

// GatewaySpec points pi at an external Model Gateway / Agent Router.
type GatewaySpec struct {
	Endpoint      string     `json:"endpoint"`
	AuthSecretRef *SecretRef `json:"authSecretRef,omitempty"`
	// ProjectedToken optionally authenticates the endpoint with a kubelet
	// projected ServiceAccount token (short-lived, audience-bound) instead of
	// a static Secret. Mutually exclusive with AuthSecretRef; the token rides
	// the :10001 credential proxy exactly like an authSecretRef bearer
	// (issue #381).
	ProjectedToken *ProjectedTokenSpec `json:"projectedToken,omitempty"`
}

// SessionSinkSpec configures an optional HTTP endpoint for fail-open session transcript archival.
type SessionSinkSpec struct {
	Endpoint      string     `json:"endpoint"`
	AuthSecretRef *SecretRef `json:"authSecretRef,omitempty"`
	// ProjectedToken optionally authenticates the endpoint with a kubelet
	// projected ServiceAccount token (short-lived, audience-bound) instead of
	// a static Secret. Mutually exclusive with AuthSecretRef (issue #381).
	ProjectedToken *ProjectedTokenSpec `json:"projectedToken,omitempty"`
	// AttachDirtyPatch opts in to attaching a gzipped dirty-workdir patch to
	// the status="closed" upload on failed write-branch runs. Default false.
	AttachDirtyPatch bool `json:"attachDirtyPatch,omitempty"`
	// MaxPatchBytes caps the uncompressed patch size in bytes. Zero selects the
	// default (2 MiB); negative values are rejected by Validate().
	MaxPatchBytes int `json:"maxPatchBytes,omitempty"`
	// FlushIntervalSeconds sets the cadence (in seconds) between incremental
	// status="active" transcript flushes. Must be zero (default 5s) or within
	// [1, 60]; values outside that range are rejected by Validate(). Rendered as the agent
	// container env AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS.
	FlushIntervalSeconds int `json:"flushIntervalSeconds,omitempty"`
}

// AgenticRunnerGitHubApp is a namespace-scoped resource declaring one GitHub
// App per namespace: the App private-key PEM Secret, the App/Client/
// Installation identifiers, convenience URLs, and the least-privilege security
// intent the App's live permissions are checked against. AgenticRunnerDeployment
// resources reference it via spec.agent.githubAppRef instead of repeating the
// inline githubApp* credential fields. The status subresource is written by
// the ephemeral verification loop in pkg/controller (GitHubAppVerifyReconciler),
// which launches a hardened github-app-check Job and never reads Secret
// contents or dials api.github.com from the controller itself.
type AgenticRunnerGitHubApp struct {
	TypeMeta `json:",inline"`
	Metadata ObjectMeta                    `json:"metadata"`
	Spec     AgenticRunnerGitHubAppSpec    `json:"spec"`
	Status   *AgenticRunnerGitHubAppStatus `json:"status,omitempty"`
}

// AgenticRunnerGitHubAppSpec declares a GitHub App's identity, credentials,
// and security intent.
type AgenticRunnerGitHubAppSpec struct {
	// Intent is the required least-privilege security intent of this App:
	// one of review, author, release, merge, or controller (see
	// EvaluateAppPermissions for the permission matrix each intent enforces).
	Intent string `json:"intent"`

	// AppID is the numeric GitHub App ID. Required unless AppIDRef is set;
	// the two are mutually exclusive (enforced in Validate() and by CEL).
	AppID string `json:"appId,omitempty"`
	// AppIDRef references the ConfigMap key carrying the App ID.
	AppIDRef *ConfigMapKeyRef `json:"appIdRef,omitempty"`

	// ClientID is the GitHub App's OAuth client ID (optional convenience).
	ClientID string `json:"clientId,omitempty"`
	// ClientIDRef references the ConfigMap key carrying the client ID.
	ClientIDRef *ConfigMapKeyRef `json:"clientIdRef,omitempty"`

	// InstallationID is the GitHub App installation ID. Required unless
	// InstallationIDRef is set; the two are mutually exclusive (enforced in
	// Validate() and by CEL).
	InstallationID string `json:"installationId,omitempty"`
	// InstallationIDRef references the ConfigMap key carrying the installation ID.
	InstallationIDRef *ConfigMapKeyRef `json:"installationIdRef,omitempty"`

	// PrivateKeySecretRef references the Secret carrying the App private-key
	// PEM. Key is optional and defaults to "private-key.pem".
	PrivateKeySecretRef *SecretRef `json:"privateKeySecretRef"`

	// URLs optionally records the GitHub settings/installation base URLs the
	// App points at (each an http(s) URL without userinfo).
	URLs *GitHubAppURLsSpec `json:"urls,omitempty"`

	// Verify optionally configures live-permission re-verification cadence.
	Verify *GitHubAppVerifySpec `json:"verify,omitempty"`
}

// GitHubAppURLsSpec records the convenience URLs of a GitHub App.
type GitHubAppURLsSpec struct {
	// Settings is the GitHub App settings URL
	// (e.g. https://github.com/settings/apps/<slug>).
	Settings string `json:"settings,omitempty"`
	// Installation is the installation-selection URL
	// (e.g. https://github.com/apps/<slug>/installations/new).
	Installation string `json:"installation,omitempty"`
}

// GitHubAppVerifySpec configures live GitHub App permission re-verification.
// Interval defaults to "24h" when unset and must be at least "5m".
type GitHubAppVerifySpec struct {
	// Enabled toggles live verification for this App.
	Enabled bool `json:"enabled,omitempty"`
	// Interval is the minimum spacing between verification runs (a Go
	// duration string; default "24h", minimum "5m").
	Interval string `json:"interval,omitempty"`
}

// AgenticRunnerGitHubAppStatus records the verified state of a GitHub App.
type AgenticRunnerGitHubAppStatus struct {
	// Phase is the verification lifecycle phase: one of Pending, Ready,
	// OverPrivileged, UnderPrivileged, Suspended, or Error.
	Phase string `json:"phase,omitempty"`
	// Slug is the GitHub App slug reported by the live verification.
	Slug string `json:"slug,omitempty"`
	// RepositorySelection is the installation's repository selection mode
	// (e.g. "all" or "selected").
	RepositorySelection string `json:"repositorySelection,omitempty"`
	// Suspended records whether the installation is currently suspended.
	Suspended bool `json:"suspended,omitempty"`
	// Permissions maps GitHub permission names (e.g. "contents") to their
	// granted levels (e.g. "write") as reported by the App.
	Permissions map[string]string `json:"permissions,omitempty"`
	// ExcessPermissions lists "<permission>:<level>" entries that exceed the
	// least-privilege matrix for spec.intent (see EvaluateAppPermissions).
	ExcessPermissions []string `json:"excessPermissions,omitempty"`
	// MissingPermissions lists "<permission>:<level>" entries required by the
	// matrix for spec.intent but not granted (see EvaluateAppPermissions).
	MissingPermissions []string `json:"missingPermissions,omitempty"`
	// ObservedGeneration is the .metadata.generation this status reflects.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// LastVerifiedAt is the RFC 3339 timestamp of the last verification.
	LastVerifiedAt string `json:"lastVerifiedAt,omitempty"`
	// LastVerifyTrigger is the last processed
	// "agentrunner.wrossmorrow.org/verify-now" annotation value. A changed
	// annotation value re-triggers the live check even when
	// spec.verify.enabled is false or the verify interval has not elapsed;
	// the same value never fires twice.
	LastVerifyTrigger string `json:"lastVerifyTrigger,omitempty"`
	// Message carries a human-readable detail about the last verification.
	Message string `json:"message,omitempty"`
}

// SecretRef references a Kubernetes Secret.
type SecretRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

// ProjectedTokenSpec configures kubelet-projected ServiceAccount token
// authentication (issue #381) for a credentialed endpoint: the Envoy :10001
// credential proxy injects a short-lived, audience-bound projected token
// instead of a static Secret bearer. Projected tokens identify the pod's
// ServiceAccount, so deployments sharing a ServiceAccount are indistinguishable
// to the upstream (agentrunner-doctor warns on the shared "default" SA).
type ProjectedTokenSpec struct {
	// Audience is the JWT audience the projected token is bound to (the
	// token's expected `aud` claim). Must be non-empty and free of whitespace.
	Audience string `json:"audience"`
	// ExpirationSeconds is the requested token lifetime in seconds. 0 selects
	// the 3600s default at render time; any nonzero value must be within
	// [600, 86400] (the kubelet-bound ServiceAccountTokenRequest shape).
	ExpirationSeconds int32 `json:"expirationSeconds,omitempty"`
}

// ConfigMapKeyRef references a ConfigMap containing base prompt files.
type ConfigMapKeyRef struct {
	ConfigMapName string `json:"configMapName"`
	Key           string `json:"key,omitempty"`
}

// LimitsSpec bounds agent execution per review step and model request.
type LimitsSpec struct {
	MaxTurns            int     `json:"maxTurns,omitempty"`
	MaxDuration         string  `json:"maxDuration,omitempty"`
	MaxCostUSD          float64 `json:"maxCostUsd,omitempty"`
	ContextWindow       int     `json:"contextWindow,omitempty"`
	MaxTokens           int     `json:"maxTokens,omitempty"`
	MaxTransportRetries *int    `json:"maxTransportRetries,omitempty"`
}

// Validate checks required fields and invariants on AgenticRunnerToolchain.
func (t *AgenticRunnerToolchain) Validate() error {
	var errs []error
	if strings.TrimSpace(t.Metadata.Name) == "" {
		errs = append(errs, errors.New("metadata.name is required"))
	}
	if strings.TrimSpace(t.Spec.Image) == "" {
		errs = append(errs, errors.New("spec.image is required"))
	}
	errs = append(errs, validateEgressAllowlist("spec.egressAllowlist", t.Spec.EgressAllowlist)...)
	return errors.Join(errs...)
}

func validateEgressAllowlist(field string, hosts []string) []error {
	var errs []error
	for _, host := range hosts {
		trimmed := strings.TrimSpace(host)
		if trimmed == "" || strings.ContainsAny(host, " \t\n\r/") {
			errs = append(errs, fmt.Errorf("invalid %s entry %q", field, host))
			continue
		}
		if strings.HasPrefix(trimmed, ".") {
			errs = append(errs, fmt.Errorf("invalid %s entry %q: leading-dot entries are not supported; use the wildcard form %q", field, host, "*"+trimmed))
			continue
		}
		if trimmed == "*" {
			errs = append(errs, fmt.Errorf("invalid %s entry %q: bare wildcard \"*\" is not allowed", field, host))
			continue
		}
		if strings.Contains(trimmed, ":") {
			errs = append(errs, fmt.Errorf("invalid %s entry %q: ports and schemes are not allowed (specify hostname only)", field, host))
			continue
		}
		lower := strings.ToLower(trimmed)
		if rest, ok := strings.CutPrefix(lower, "*."); ok {
			if !strings.Contains(rest, ".") || !isDNS1123Subdomain(rest) {
				errs = append(errs, fmt.Errorf("invalid %s wildcard entry %q: must be \"*.<domain>\" with a multi-label DNS domain", field, host))
			}
			continue
		}
		if !isDNS1123Subdomain(lower) {
			errs = append(errs, fmt.Errorf("invalid %s entry %q: must be a valid DNS hostname or \"*.<domain>\" wildcard", field, host))
		}
	}
	return errs
}

var dns1123SubdomainRegex = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
var mcpServerNameRegex = regexp.MustCompile(`^[a-z0-9]([-a-z0-9_]*[a-z0-9])?$`)
var resourceQuantityRegex = regexp.MustCompile(`^[1-9][0-9]*([EPTGMK]i?|[eE][+-]?[0-9]+)?$`)

func isDNS1123Subdomain(name string) bool {
	return len(name) > 0 && len(name) <= 253 && dns1123SubdomainRegex.MatchString(name)
}

func isValidMCPServerName(name string) bool {
	return len(name) > 0 && len(name) <= 63 && mcpServerNameRegex.MatchString(name)
}

func normalizeMCPServerKey(name string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(name), "-", "_"))
}

func validateRelativeSubPath(field, subPath string) error {
	if subPath == "" {
		return nil
	}
	if strings.ContainsAny(subPath, " \t\n\r") {
		return fmt.Errorf("%s must not contain whitespace", field)
	}
	// Quotes would break the shell command string built from these paths
	// (e.g. the rendered `gocacheprog --endpoint ... --prefix <prefix>`
	// GOCACHEPROG command line must never contain quotes).
	if strings.ContainsAny(subPath, "\"'") {
		return fmt.Errorf("%s must not contain quote characters", field)
	}
	if strings.HasPrefix(subPath, "/") {
		return fmt.Errorf("%s must be a relative path", field)
	}
	for _, seg := range strings.Split(subPath, "/") {
		if seg == ".." {
			return fmt.Errorf("%s must not contain '..' segments", field)
		}
	}
	cleaned := path.Clean(subPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("%s resolves outside cache root: %q", field, subPath)
	}
	return nil
}

// ResolvedClaimName returns the PVC name to mount for PVC-backed caches.
func (c *AgenticRunnerBuildCache) ResolvedClaimName() string {
	if c == nil || c.Spec.PersistentVolumeClaim == nil {
		return ""
	}
	if c.Spec.PersistentVolumeClaim.ClaimName != "" {
		return c.Spec.PersistentVolumeClaim.ClaimName
	}
	return c.Metadata.Name
}

// IsManagedPVC reports whether the controller should create and own the PVC.
func (c *AgenticRunnerBuildCache) IsManagedPVC() bool {
	return c != nil &&
		c.Spec.PersistentVolumeClaim != nil &&
		c.Spec.PersistentVolumeClaim.ClaimName == "" &&
		c.Spec.PersistentVolumeClaim.Size != ""
}

// Validate checks required fields and invariants on AgenticRunnerBuildCache.
func (c *AgenticRunnerBuildCache) Validate() error {
	var errs []error
	if !isDNS1123Subdomain(c.Metadata.Name) {
		errs = append(errs, fmt.Errorf("invalid metadata.name %q: must be a lowercase RFC 1123 subdomain", c.Metadata.Name))
	}
	hasPVC := c.Spec.PersistentVolumeClaim != nil
	hasHost := c.Spec.HostPath != nil
	hasRemote := c.Spec.Remote != nil
	hasRemoteHTTP := hasRemote && c.Spec.Remote.HTTP != nil
	if hasPVC && hasHost {
		errs = append(errs, errors.New("spec must not set both persistentVolumeClaim and hostPath"))
	}
	if !hasPVC && !hasHost && !hasRemoteHTTP {
		errs = append(errs, errors.New("spec must set at least one of persistentVolumeClaim, hostPath, or remote.http"))
	}
	if hasRemote && !hasRemoteHTTP {
		errs = append(errs, errors.New("spec.remote must set http"))
	}
	if hasPVC {
		pvc := c.Spec.PersistentVolumeClaim
		hasClaim := pvc.ClaimName != ""
		hasSize := pvc.Size != ""
		if hasClaim == hasSize {
			errs = append(errs, errors.New("spec.persistentVolumeClaim must set exactly one of claimName or size"))
		}
		if hasClaim {
			if !isDNS1123Subdomain(pvc.ClaimName) {
				errs = append(errs, fmt.Errorf("invalid spec.persistentVolumeClaim.claimName %q: must be a lowercase RFC 1123 subdomain", pvc.ClaimName))
			}
			if pvc.StorageClassName != "" || len(pvc.AccessModes) > 0 {
				errs = append(errs, errors.New("spec.persistentVolumeClaim.storageClassName and accessModes are only valid when size is set instead of claimName"))
			}
		}
		if hasSize {
			if !resourceQuantityRegex.MatchString(pvc.Size) {
				errs = append(errs, fmt.Errorf("invalid spec.persistentVolumeClaim.size %q", pvc.Size))
			}
			for i, mode := range pvc.AccessModes {
				switch mode {
				case "ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod":
				default:
					errs = append(errs, fmt.Errorf("invalid spec.persistentVolumeClaim.accessModes[%d] %q", i, mode))
				}
			}
		}
	}
	if hasHost {
		hp := c.Spec.HostPath
		if strings.TrimSpace(hp.Path) == "" || !strings.HasPrefix(hp.Path, "/") || strings.ContainsAny(hp.Path, " \t\n\r") {
			errs = append(errs, fmt.Errorf("invalid spec.hostPath.path %q: must be a non-empty absolute path without whitespace", hp.Path))
		} else {
			for _, seg := range strings.Split(hp.Path, "/") {
				if seg == ".." {
					errs = append(errs, fmt.Errorf("invalid spec.hostPath.path %q: must not contain '..'", hp.Path))
					break
				}
			}
		}
		switch hp.Type {
		case "", "Directory", "DirectoryOrCreate":
		default:
			errs = append(errs, fmt.Errorf("invalid spec.hostPath.type %q (supported: Directory, DirectoryOrCreate)", hp.Type))
		}
	}
	if hasRemoteHTTP {
		rh := c.Spec.Remote.HTTP
		if strings.ContainsAny(rh.Endpoint, " \t\n\r") {
			errs = append(errs, errors.New("spec.remote.http.endpoint must not contain whitespace"))
		} else if err := validateURL(rh.Endpoint, "spec.remote.http.endpoint"); err != nil {
			errs = append(errs, err)
		} else {
			if u, err := url.Parse(rh.Endpoint); err == nil {
				if u.Hostname() == "" {
					errs = append(errs, errors.New("spec.remote.http.endpoint must include a hostname"))
				}
				if u.User != nil {
					errs = append(errs, errors.New("spec.remote.http.endpoint must not contain userinfo (use authSecretRef instead)"))
				}
				if u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
					errs = append(errs, errors.New("spec.remote.http.endpoint must not contain a query string or fragment"))
				}
			}
		}
		if err := validateRelativeSubPath("spec.remote.http.prefix", rh.Prefix); err != nil {
			errs = append(errs, err)
		}
		switch rh.Protocol {
		case "", "bazel-remote", "webdav", "http":
		default:
			errs = append(errs, fmt.Errorf("unsupported spec.remote.http.protocol %q (supported: bazel-remote, webdav, http)", rh.Protocol))
		}
		if rh.AuthSecretRef != nil {
			if !isDNS1123Subdomain(rh.AuthSecretRef.Name) {
				errs = append(errs, fmt.Errorf("invalid spec.remote.http.authSecretRef.name %q: must be a lowercase RFC 1123 subdomain", rh.AuthSecretRef.Name))
			}
			if rh.AuthSecretRef.Key != "" && strings.ContainsAny(rh.AuthSecretRef.Key, " \t\n\r/") {
				errs = append(errs, fmt.Errorf("invalid spec.remote.http.authSecretRef.key %q: must not contain whitespace or '/'", rh.AuthSecretRef.Key))
			}
		}
		switch rh.AuthScheme {
		case "", "bearer", "basic", "raw":
			if rh.AuthScheme != "" && rh.AuthSecretRef == nil {
				errs = append(errs, errors.New("spec.remote.http.authScheme requires spec.remote.http.authSecretRef"))
			}
		default:
			errs = append(errs, fmt.Errorf("unsupported spec.remote.http.authScheme %q (supported: bearer, basic, raw)", rh.AuthScheme))
		}
	}
	if err := validateRelativeSubPath("spec.subPath", c.Spec.SubPath); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Validate checks required fields and invariants on AgenticRunnerMCPServer.
func (m *AgenticRunnerMCPServer) Validate() error {
	var errs []error
	if !isValidMCPServerName(m.Metadata.Name) {
		errs = append(errs, fmt.Errorf("invalid metadata.name %q: must match [a-z0-9]([-a-z0-9_]*[a-z0-9])?", m.Metadata.Name))
	}
	errs = append(errs, validateMCPServerSpec("spec", m.Spec)...)
	return errors.Join(errs...)
}

func validateMCPServerSpec(field string, spec AgenticRunnerMCPServerSpec) []error {
	var errs []error
	hasURL := strings.TrimSpace(spec.URL) != ""
	hasCmd := strings.TrimSpace(spec.Command) != ""
	if hasURL == hasCmd {
		errs = append(errs, fmt.Errorf("%s must set exactly one of url or command", field))
	}
	if hasURL {
		if err := validateURL(spec.URL, field+".url"); err != nil {
			errs = append(errs, err)
		}
	}
	if hasCmd && strings.ContainsAny(strings.TrimSpace(spec.Command), " \t\n\r") {
		errs = append(errs, fmt.Errorf("%s.command must be a binary name or path without whitespace (use args)", field))
	}
	if spec.AuthSecretRef != nil {
		if strings.TrimSpace(spec.AuthSecretRef.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.authSecretRef.name is required", field))
		}
		if !hasURL {
			errs = append(errs, fmt.Errorf("%s.authSecretRef is only valid when url is set", field))
		}
	}
	errs = append(errs, validateProjectedTokenAuth(field, spec.AuthSecretRef != nil, hasURL, "url", spec.ProjectedToken)...)
	errs = append(errs, validateEgressAllowlist(field+".egressAllowlist", spec.EgressAllowlist)...)
	return errs
}

// validateProjectedTokenAuth validates a ProjectedTokenSpec on a credentialed
// endpoint (MCP server, gateway, or session sink; issue #381). It enforces the
// shared invariants:
//   - projectedToken is mutually exclusive with authSecretRef on the same spec,
//   - projectedToken requires the endpoint to be set (mirrors the
//     "authSecretRef is only valid when url is set" pattern),
//   - audience is non-empty and free of whitespace,
//   - expirationSeconds is 0 (defaults to 3600 at render time) or within
//     [600, 86400].
//
// hasEndpoint must be true when the endpoint (url/endpoint) is set on the
// owning spec; endpointLabel is the spec's field name ("url" for MCP servers,
// "endpoint" for gateways/session sinks) interpolated into the
// "only valid when <label> is set" message, mirroring the authSecretRef
// pattern.
func validateProjectedTokenAuth(field string, hasAuthSecretRef, hasEndpoint bool, endpointLabel string, pt *ProjectedTokenSpec) []error {
	if pt == nil {
		return nil
	}
	var errs []error
	if hasAuthSecretRef {
		errs = append(errs, fmt.Errorf("%s: authSecretRef and projectedToken are mutually exclusive", field))
	}
	if !hasEndpoint {
		errs = append(errs, fmt.Errorf("%s.projectedToken is only valid when %s is set", field, endpointLabel))
	}
	if strings.TrimSpace(pt.Audience) == "" {
		errs = append(errs, fmt.Errorf("%s.projectedToken.audience is required", field))
	} else if strings.ContainsAny(pt.Audience, " \t\n\r") {
		errs = append(errs, fmt.Errorf("invalid %s.projectedToken.audience %q: must not contain whitespace", field, pt.Audience))
	}
	if exp := pt.ExpirationSeconds; exp != 0 && (exp < 600 || exp > 86400) {
		errs = append(errs, fmt.Errorf("invalid %s.projectedToken.expirationSeconds %d: must be 0 (default 3600) or between 600 and 86400", field, exp))
	}
	return errs
}

// Validate checks required fields and invariants on AgenticRunnerDeployment.
func (d *AgenticRunnerDeployment) Validate() error {
	var errs []error
	if strings.TrimSpace(d.Metadata.Name) == "" {
		errs = append(errs, errors.New("metadata.name is required"))
	}
	if err := validateURL(d.Spec.Runner.GitHubConfigURL, "spec.runner.githubConfigUrl"); err != nil {
		errs = append(errs, err)
	}
	if strings.TrimSpace(d.Spec.Runner.RunnerScaleSetName) == "" {
		errs = append(errs, errors.New("spec.runner.runnerScaleSetName is required"))
	}
	if sa := d.Spec.Runner.ServiceAccountName; sa != "" && !isDNS1123Subdomain(sa) {
		errs = append(errs, fmt.Errorf("invalid spec.runner.serviceAccountName %q: must be a lowercase RFC 1123 subdomain", sa))
	}
	if d.Spec.Runner.MinRunners < 0 {
		errs = append(errs, errors.New("spec.runner.minRunners must be >= 0"))
	}
	if d.Spec.Runner.MaxRunners < 0 {
		errs = append(errs, errors.New("spec.runner.maxRunners must be >= 0"))
	}
	if d.Spec.Runner.MaxRunners > 0 && d.Spec.Runner.MaxRunners < d.Spec.Runner.MinRunners {
		errs = append(errs, errors.New("spec.runner.maxRunners must be >= spec.runner.minRunners"))
	}
	if strings.TrimSpace(d.Spec.ToolchainRef.Name) == "" {
		errs = append(errs, errors.New("spec.toolchainRef.name is required"))
	}
	if d.Spec.BuildCacheRef != nil {
		if !isDNS1123Subdomain(d.Spec.BuildCacheRef.Name) {
			errs = append(errs, fmt.Errorf("invalid spec.buildCacheRef.name %q: must be a lowercase RFC 1123 subdomain", d.Spec.BuildCacheRef.Name))
		}
		if err := validateRelativeSubPath("spec.buildCacheRef.subPath", d.Spec.BuildCacheRef.SubPath); err != nil {
			errs = append(errs, err)
		}
	}
	if h := d.Spec.Agent.Harness; h != "" && h != "pi" {
		errs = append(errs, fmt.Errorf("unsupported spec.agent.harness %q (only \"pi\" is supported)", h))
	}
	switch d.Spec.Agent.Mode {
	case "", AgentModeReadOnly, AgentModeSuggest, AgentModeWriteBranch:
	default:
		errs = append(errs, fmt.Errorf("unsupported spec.agent.mode %q", d.Spec.Agent.Mode))
	}
	switch d.Spec.Agent.GitHubBrokerMode {
	case "", GHBrokerModeReadOnly, GHBrokerModeWrite, GHBrokerModeRelease, GHBrokerModeReleaseDraft:
	default:
		errs = append(errs, fmt.Errorf("unsupported spec.agent.githubBrokerMode %q (supported: %s, %s, %s, %s)",
			d.Spec.Agent.GitHubBrokerMode, GHBrokerModeReadOnly, GHBrokerModeWrite, GHBrokerModeRelease, GHBrokerModeReleaseDraft))
	}
	errs = append(errs, validateEgressAllowlist("spec.agent.egressAllowlist", d.Spec.Agent.EgressAllowlist)...)
	if egress := d.Spec.Agent.Egress; egress != nil {
		if mode := strings.TrimSpace(egress.Mode); mode != "" {
			switch mode {
			case EgressModeStatic, EgressModeDynamic:
			default:
				errs = append(errs, fmt.Errorf("unsupported spec.agent.egress.mode %q (supported: %q, %q)",
					mode, EgressModeStatic, EgressModeDynamic))
			}
		}
		switch backend := strings.TrimSpace(egress.Backend); backend {
		case "":
		case EgressBackendSquid:
			errs = append(errs, fmt.Errorf("spec.agent.egress.backend: %q is no longer supported (Squid was removed; EGR-00): remove spec.agent.egress.backend to use the default %q Envoy mode, or set mode: %q",
				EgressBackendSquid, EgressModeStatic, EgressModeStatic))
		case EgressBackendEnvoy:
			if mode := strings.TrimSpace(egress.Mode); mode != "" && mode != EgressModeDynamic {
				errs = append(errs, fmt.Errorf("conflicting spec.agent.egress settings: backend: %q maps to mode: %q but mode is set to %q",
					EgressBackendEnvoy, EgressModeDynamic, mode))
			}
		default:
			errs = append(errs, fmt.Errorf("unsupported spec.agent.egress.backend %q (deprecated; only %q remains, as an alias for mode: %q)",
				backend, EgressBackendEnvoy, EgressModeDynamic))
		}
		// The ext_proc transport field only exists in dynamic mode: either
		// explicit value selects a transport (UDS vs. loopback TCP), and
		// static renders have no decision-point sidecar to carry one.
		if egress.ExtProcUnixSocket != nil && d.Spec.Agent.EgressMode() != EgressModeDynamic {
			errs = append(errs, fmt.Errorf("spec.agent.egress.extProcUnixSocket: only valid with spec.agent.egress.mode: %q (static mode renders no decision-point sidecar, so the ext_proc transport cannot be selected)",
				EgressModeDynamic))
		}
	}
	if d.Spec.Agent.ProtectedBranches != nil {
		for _, b := range *d.Spec.Agent.ProtectedBranches {
			if strings.TrimSpace(b) == "" || strings.ContainsAny(b, " \t\n\r") {
				errs = append(errs, fmt.Errorf("invalid spec.agent.protectedBranches entry %q", b))
			}
		}
	}
	if d.Spec.Agent.RunAuthSecretRef != nil && strings.TrimSpace(d.Spec.Agent.RunAuthSecretRef.Name) == "" {
		errs = append(errs, errors.New("spec.agent.runAuthSecretRef.name is required"))
	}
	if d.Spec.Agent.GitHubAppRef != nil {
		if !isDNS1123Subdomain(strings.TrimSpace(d.Spec.Agent.GitHubAppRef.Name)) {
			errs = append(errs, fmt.Errorf("invalid spec.agent.githubAppRef.name %q: must be a lowercase RFC 1123 subdomain", d.Spec.Agent.GitHubAppRef.Name))
		}
		var inline []string
		if d.Spec.Agent.GitHubAppSecretRef != nil {
			inline = append(inline, "spec.agent.githubAppSecretRef")
		}
		if d.Spec.Agent.GitHubAppConfigMapRef != nil {
			inline = append(inline, "spec.agent.githubAppConfigMapRef")
		}
		if strings.TrimSpace(d.Spec.Agent.GitHubAppID) != "" {
			inline = append(inline, "spec.agent.githubAppId")
		}
		if strings.TrimSpace(d.Spec.Agent.GitHubInstallID) != "" {
			inline = append(inline, "spec.agent.githubAppInstallationId")
		}
		if len(inline) > 0 {
			errs = append(errs, fmt.Errorf("spec.agent.githubAppRef is mutually exclusive with %s", strings.Join(inline, ", ")))
		}
	}
	if strings.TrimSpace(d.Spec.Agent.Model) == "" {
		errs = append(errs, errors.New("spec.agent.model is required"))
	}
	for _, m := range d.Spec.Agent.AllowedModels {
		if strings.TrimSpace(m) == "" || strings.HasPrefix(m, "-") || strings.ContainsAny(m, " \t\n\r") {
			errs = append(errs, fmt.Errorf("invalid spec.agent.allowedModels entry %q: must be non-blank, not start with a hyphen, and not contain whitespace", m))
		}
	}
	if err := validateURL(d.Spec.Agent.Gateway.Endpoint, "spec.agent.gateway.endpoint"); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, validateProjectedTokenAuth("spec.agent.gateway",
		d.Spec.Agent.Gateway.AuthSecretRef != nil,
		strings.TrimSpace(d.Spec.Agent.Gateway.Endpoint) != "",
		"endpoint",
		d.Spec.Agent.Gateway.ProjectedToken)...)
	if d.Spec.Agent.SessionSink != nil {
		if err := validateURL(d.Spec.Agent.SessionSink.Endpoint, "spec.agent.sessionSink.endpoint"); err != nil {
			errs = append(errs, err)
		}
		errs = append(errs, validateProjectedTokenAuth("spec.agent.sessionSink",
			d.Spec.Agent.SessionSink.AuthSecretRef != nil,
			strings.TrimSpace(d.Spec.Agent.SessionSink.Endpoint) != "",
			"endpoint",
			d.Spec.Agent.SessionSink.ProjectedToken)...)
		if d.Spec.Agent.SessionSink.MaxPatchBytes < 0 {
			errs = append(errs, errors.New("spec.agent.sessionSink.maxPatchBytes must be >= 0"))
		}
		if fi := d.Spec.Agent.SessionSink.FlushIntervalSeconds; fi != 0 && (fi < 1 || fi > 60) {
			errs = append(errs, fmt.Errorf("spec.agent.sessionSink.flushIntervalSeconds must be 0 (default) or between 1 and 60"))
		}
	}
	normToName := map[string]string{}
	for i, ref := range d.Spec.Agent.MCPServerRefs {
		if !isValidMCPServerName(ref.Name) {
			errs = append(errs, fmt.Errorf("invalid spec.agent.mcpServerRefs[%d].name %q", i, ref.Name))
			continue
		}
		norm := normalizeMCPServerKey(ref.Name)
		if prev, dup := normToName[norm]; dup {
			if prev == ref.Name {
				errs = append(errs, fmt.Errorf("duplicate spec.agent.mcpServerRefs name %q", ref.Name))
			} else {
				errs = append(errs, fmt.Errorf("spec.agent.mcpServerRefs[%d].name %q collides with %q after token-env normalization", i, ref.Name, prev))
			}
			continue
		}
		normToName[norm] = ref.Name
	}
	seenInlineMCP := map[string]struct{}{}
	for i, srv := range d.Spec.Agent.MCPServers {
		if !isValidMCPServerName(srv.Name) {
			errs = append(errs, fmt.Errorf("invalid spec.agent.mcpServers[%d].name %q", i, srv.Name))
		} else if _, dup := seenInlineMCP[srv.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate spec.agent.mcpServers name %q", srv.Name))
		} else {
			norm := normalizeMCPServerKey(srv.Name)
			if prev, dup := normToName[norm]; dup && prev != srv.Name {
				errs = append(errs, fmt.Errorf("spec.agent.mcpServers[%d].name %q collides with %q after token-env normalization", i, srv.Name, prev))
			} else {
				seenInlineMCP[srv.Name] = struct{}{}
				normToName[norm] = srv.Name
			}
		}
		errs = append(errs, validateMCPServerSpec(fmt.Sprintf("spec.agent.mcpServers[%d]", i), srv.AgenticRunnerMCPServerSpec)...)
	}
	if d.Spec.Agent.Limits.MaxTurns < 0 {
		errs = append(errs, errors.New("spec.agent.limits.maxTurns must be >= 0"))
	}
	if d.Spec.Agent.Limits.MaxCostUSD < 0 {
		errs = append(errs, errors.New("spec.agent.limits.maxCostUsd must be >= 0"))
	}
	if d.Spec.Agent.Limits.ContextWindow < 0 {
		errs = append(errs, errors.New("spec.agent.limits.contextWindow must be >= 0"))
	}
	if d.Spec.Agent.Limits.MaxTokens < 0 {
		errs = append(errs, errors.New("spec.agent.limits.maxTokens must be >= 0"))
	}
	if d.Spec.Agent.Limits.ContextWindow > 0 && d.Spec.Agent.Limits.MaxTokens > d.Spec.Agent.Limits.ContextWindow {
		errs = append(errs, errors.New("spec.agent.limits.maxTokens must be <= spec.agent.limits.contextWindow"))
	}
	if d.Spec.Agent.Limits.MaxTransportRetries != nil && *d.Spec.Agent.Limits.MaxTransportRetries < 0 {
		errs = append(errs, errors.New("spec.agent.limits.maxTransportRetries must be >= 0"))
	}
	if dur := d.Spec.Agent.Limits.MaxDuration; dur != "" {
		parsed, err := time.ParseDuration(dur)
		if err != nil || parsed <= 0 {
			errs = append(errs, fmt.Errorf("invalid spec.agent.limits.maxDuration %q", dur))
		}
	}
	return errors.Join(errs...)
}

func validateURL(raw, field string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http(s) URL", field)
	}
	return nil
}

// Validate checks required fields and invariants on AgenticRunnerGitHubApp.
func (a *AgenticRunnerGitHubApp) Validate() error {
	var errs []error
	if strings.TrimSpace(a.Metadata.Name) == "" {
		errs = append(errs, errors.New("metadata.name is required"))
	}
	switch a.Spec.Intent {
	case GitHubAppIntentReview, GitHubAppIntentAuthor, GitHubAppIntentRelease, GitHubAppIntentMerge, GitHubAppIntentController:
	default:
		errs = append(errs, fmt.Errorf("unsupported spec.intent %q (supported: %s, %s, %s, %s, %s)",
			a.Spec.Intent, GitHubAppIntentReview, GitHubAppIntentAuthor, GitHubAppIntentRelease, GitHubAppIntentMerge, GitHubAppIntentController))
	}
	errs = append(errs, validateGitHubAppIDField("spec.appId", a.Spec.AppID, "spec.appIdRef", a.Spec.AppIDRef)...)
	errs = append(errs, validateGitHubAppIDField("spec.installationId", a.Spec.InstallationID, "spec.installationIdRef", a.Spec.InstallationIDRef)...)
	if ref := a.Spec.ClientIDRef; ref != nil {
		errs = append(errs, validateConfigMapKeyRef("spec.clientIdRef", ref)...)
	}
	if a.Spec.PrivateKeySecretRef == nil {
		errs = append(errs, errors.New("spec.privateKeySecretRef is required"))
	} else if strings.TrimSpace(a.Spec.PrivateKeySecretRef.Name) == "" {
		errs = append(errs, errors.New("spec.privateKeySecretRef.name is required"))
	}
	if u := a.Spec.URLs; u != nil {
		if err := validateGitHubAppURL(u.Settings, "spec.urls.settings"); err != nil {
			errs = append(errs, err)
		}
		if err := validateGitHubAppURL(u.Installation, "spec.urls.installation"); err != nil {
			errs = append(errs, err)
		}
	}
	if v := a.Spec.Verify; v != nil {
		interval := strings.TrimSpace(v.Interval)
		if interval == "" {
			interval = defaultGitHubAppVerifyInterval
		}
		d, err := time.ParseDuration(interval)
		if err != nil || d < minGitHubAppVerifyInterval {
			errs = append(errs, fmt.Errorf("invalid spec.verify.interval %q: must be a duration of at least %s (unset defaults to %q)",
				v.Interval, minGitHubAppVerifyInterval, defaultGitHubAppVerifyInterval))
		}
	}
	return errors.Join(errs...)
}

// validateGitHubAppIDField enforces the "exactly one of literal or ConfigMap
// ref" shape shared by spec.appId/appIdRef and spec.installationId/
// installationIdRef, and validates the ConfigMap key ref when set.
func validateGitHubAppIDField(literalField, literal, refField string, ref *ConfigMapKeyRef) []error {
	var errs []error
	hasLiteral := strings.TrimSpace(literal) != ""
	switch {
	case !hasLiteral && ref == nil:
		errs = append(errs, fmt.Errorf("%s or %s is required", literalField, refField))
	case hasLiteral && ref != nil:
		errs = append(errs, fmt.Errorf("%s and %s are mutually exclusive", literalField, refField))
	}
	if ref != nil {
		errs = append(errs, validateConfigMapKeyRef(refField, ref)...)
	}
	return errs
}

func validateConfigMapKeyRef(field string, ref *ConfigMapKeyRef) []error {
	var errs []error
	if strings.TrimSpace(ref.ConfigMapName) == "" {
		errs = append(errs, fmt.Errorf("%s.configMapName is required", field))
	}
	if ref.Key != "" && strings.ContainsAny(ref.Key, " \t\n\r/") {
		errs = append(errs, fmt.Errorf("invalid %s.key %q: must not contain whitespace or '/'", field, ref.Key))
	}
	return errs
}

// validateGitHubAppURL validates an optional AgenticRunnerGitHubApp URL: blank
// is allowed (both URLs are optional), but any set value must be an http(s)
// URL with a host and no userinfo (credentials belong in a Secret).
func validateGitHubAppURL(raw, field string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http(s) URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("invalid %s %q: userinfo is not allowed (put credentials in a Secret instead)", field, raw)
	}
	return nil
}

// githubAppPermissionTier orders the GitHub App permission levels from least
// to most privileged. Any level string outside this table (e.g. "admin" or a
// malformed value) is treated as unrecognized and reported as excess.
var githubAppPermissionTier = map[string]int{"read": 1, "write": 2}

// githubAppIntentPolicy is one row of the intent permission matrix.
type githubAppIntentPolicy struct {
	// required maps permission names to the minimum tier each intent needs.
	required map[string]string
	// maxTier is the highest tier allowed for ANY granted permission: grants
	// above it are excess (e.g. review caps at read, so every write-tier grant
	// — including contents:write and workflows:write — is excess, with the
	// narrow allowedWrites exception below).
	maxTier string
	// forbidden lists "<permission>:<tier>" pairs that are excess even when
	// within maxTier (e.g. workflows:write for intents that may write).
	forbidden []string
	// allowedWrites lists "<permission>:<tier>" pairs that are exempt from
	// the maxTier excess test (e.g. pull_requests:write for review, which
	// needs it to post PR reviews via gh-broker while every other write-tier
	// grant stays excess).
	allowedWrites []string
}

// githubAppIntentPolicies is the least-privilege matrix implemented by
// EvaluateAppPermissions.
var githubAppIntentPolicies = map[string]githubAppIntentPolicy{
	GitHubAppIntentReview: {
		required:      map[string]string{},
		maxTier:       "read",
		allowedWrites: []string{"pull_requests:write"},
	},
	GitHubAppIntentAuthor: {
		required:  map[string]string{"contents": "write", "pull_requests": "write"},
		maxTier:   "write",
		forbidden: []string{"workflows:write"},
	},
	GitHubAppIntentRelease: {
		required:  map[string]string{"contents": "write"},
		maxTier:   "write",
		forbidden: []string{"workflows:write"},
	},
	GitHubAppIntentMerge: {
		required:  map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "actions": "read"},
		maxTier:   "write",
		forbidden: []string{"workflows:write"},
	},
	GitHubAppIntentController: {
		required: map[string]string{"actions": "read", "administration": "read"},
		maxTier:  "read",
	},
}

// EvaluateAppPermissions evaluates a GitHub App's live permissions (a
// permission-name to level map as reported by GitHub, e.g.
// {"contents": "write"}) against the least-privilege matrix for the given
// security intent.
//
// The chosen matrix:
//   - review: read-tier triage and review only, with one exception:
//     pull_requests:write is allowed because posting PR reviews and inline
//     review comments (via gh-broker) requires it. Requires no specific
//     permissions; every other write-tier grant (including contents:write
//     and workflows:write) is excess because review needs read-tier
//     permissions otherwise.
//   - author: opens and pushes pull requests. Requires contents:write and
//     pull_requests:write; forbids workflows:write so the App cannot amend
//     the CI pipelines it is being reviewed/produced by; write is the maximum
//     tier for every permission.
//   - release: drafts and publishes releases. Requires contents:write;
//     forbids workflows:write; write is the maximum tier for every permission.
//   - merge: merges approved pull requests. Requires contents:write,
//     pull_requests:write, issues:write, and actions:read; forbids
//     workflows:write; write is the maximum tier for every permission.
//   - controller: the agentrunner-controller's scale-set plumbing. Requires
//     the ARC scale-set basics — actions:read and administration:read, the
//     ARC GitHub App baseline covering runner registration and scale-set
//     lifecycle inspection — and read is the maximum tier for every
//     permission: the controller never needs write-tier App access.
//
// Tiers are ordered read < write (githubAppPermissionTier); any unrecognized
// level string is itself reported as excess. Returned slices contain
// deterministic, sorted "permission:tier" entries (excess) and
// "permission:requiredTier" entries (missing). Unknown intents return an
// error and nil slices.
func EvaluateAppPermissions(intent string, perms map[string]string) (excess, missing []string, err error) {
	policy, ok := githubAppIntentPolicies[intent]
	if !ok {
		return nil, nil, fmt.Errorf("unknown GitHub App intent %q (supported: %s, %s, %s, %s, %s)",
			intent, GitHubAppIntentReview, GitHubAppIntentAuthor, GitHubAppIntentRelease, GitHubAppIntentMerge, GitHubAppIntentController)
	}
	capTier := githubAppPermissionTier[policy.maxTier]
	forbidden := make(map[string]struct{}, len(policy.forbidden))
	for _, f := range policy.forbidden {
		forbidden[f] = struct{}{}
	}
	allowedWrites := make(map[string]struct{}, len(policy.allowedWrites))
	for _, a := range policy.allowedWrites {
		allowedWrites[a] = struct{}{}
	}
	excessSet := map[string]struct{}{}
	names := make([]string, 0, len(perms))
	for name := range perms {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		level := perms[name]
		key := name + ":" + level
		tier, known := githubAppPermissionTier[level]
		switch {
		case !known:
			excessSet[key] = struct{}{}
		default:
			if _, allowed := allowedWrites[key]; allowed {
				continue
			}
			if _, bad := forbidden[key]; bad || tier > capTier {
				excessSet[key] = struct{}{}
			}
		}
	}
	for key := range excessSet {
		excess = append(excess, key)
	}
	sort.Strings(excess)
	reqNames := make([]string, 0, len(policy.required))
	for name := range policy.required {
		reqNames = append(reqNames, name)
	}
	sort.Strings(reqNames)
	for _, name := range reqNames {
		want := policy.required[name]
		got, known := perms[name]
		gotTier, knownTier := githubAppPermissionTier[got]
		wantTier := githubAppPermissionTier[want]
		if !known || !knownTier || gotTier < wantTier {
			missing = append(missing, name+":"+want)
		}
	}
	return excess, missing, nil
}
