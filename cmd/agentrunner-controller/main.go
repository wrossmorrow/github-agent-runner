// Command agentrunner-controller runs the Kubernetes controller watching
// AgenticRunnerDeployment and AgenticRunnerToolchain CRDs and reconciling them
// into ARC v2 AutoscalingRunnerSets and supporting resources.
package main

import (
	"flag"
	"os"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/wrossmorrow/github-agent-runner/pkg/controller"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

func main() {
	var (
		metricsAddr              string
		probeAddr                string
		leaderElect              bool
		arcVersion               string
		arcControllerNS          string
		arcControllerSA          string
		githubAuthImage          string
		githubAppCheckImage      string
		imagePullPolicy          string
		envoyImage               string
		decisionPointImage       string
		egressProxyPort          int
		egressProctorAddress     string
		egressProctorCAConfigMap string
		egressProctorTokenAud    string
		kubernetesAPIEgressCIDRs string
		egressDNSAllowCIDRs      string
		egressPrivateAllowCIDRs  string
		egressStrictPrivateBlock bool
		egressGateAddress        string
		egressGateNamespace      string
		egressGateCAConfigMap    string
		egressGateAudience       string
		egressSinkAddress        string
		egressSinkNamespace      string
		ghBroker                 bool
		rbacImpersonateAs        string
	)

	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "Address the metrics endpoint binds to.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address the health probe endpoint binds to.")
	flag.BoolVar(&leaderElect, "leader-elect", false, "Enable leader election for controller manager.")
	flag.StringVar(&arcVersion, "arc-version", "", "ARC controller version override (empty = auto-detect from arc-systems).")
	flag.StringVar(&arcControllerNS, "arc-controller-namespace", render.DefaultARCControllerNamespace, "Namespace of the ARC controller ServiceAccount.")
	flag.StringVar(&arcControllerSA, "arc-controller-sa", render.DefaultARCControllerSA, "ARC controller ServiceAccount name.")
	flag.StringVar(&githubAuthImage, "github-auth-image", render.DefaultGitHubAuthImage, "Image used for the github-auth sidecar.")
	flag.StringVar(&githubAppCheckImage, "github-app-check-image", "", "Image running /usr/local/bin/github-app-check for the ephemeral AgenticRunnerGitHubApp verification Jobs (issue #419). Empty (default) falls back to --github-auth-image, which bakes the binary in.")
	flag.StringVar(&imagePullPolicy, "image-pull-policy", render.DefaultImagePullPolicy, "ImagePullPolicy applied to agentrunner sidecars.")
	flag.StringVar(&envoyImage, "envoy-image", render.DefaultEnvoyImage, "Image used for the Envoy egress forward proxy sidecar (all egress modes).")
	flag.StringVar(&decisionPointImage, "decision-point-image", render.DefaultDecisionPointImage, "Image used for the decision-point ext_proc sidecar when spec.agent.egress.mode=dynamic.")
	flag.IntVar(&egressProxyPort, "egress-proxy-port", render.DefaultEgressProxyPort, "Port the Envoy egress forward proxy listens on (must stay 10000: the rendered bootstrap hard-codes its loopback listener).")
	flag.StringVar(&egressProctorAddress, "egress-proctor-address", render.DefaultEgressProctorAddress, "host:port of the central Envoy egress proctor the decision-point sidecar reports to (dynamic mode only).")
	flag.StringVar(&egressProctorCAConfigMap, "egress-proctor-ca-configmap", render.DefaultEgressProctorCAConfigMap, "ConfigMap name (in each runner namespace) carrying the proctor TLS CA bundle (ca.crt) the decision-point pins when dialing the proctor over TLS (agentrunner-envoyegress >= v0.2.0; required — the plaintext fallback is gone).")
	flag.StringVar(&egressProctorTokenAud, "egress-proctor-token-audience", render.DefaultEgressProctorTokenAudience, "Projected ServiceAccount token audience for decision-point -> proctor TokenReview auth (must match the proctor's --auth-audience).")
	flag.StringVar(&kubernetesAPIEgressCIDRs, "kubernetes-api-egress-cidrs", "", "Comma-separated CIDRs allowed for Kubernetes API server egress in dynamic-mode deployments.")
	flag.StringVar(&egressDNSAllowCIDRs, "egress-dns-allow-cidrs", "", "Comma-separated CIDRs allowed for DNS (port 53) egress on top of cluster DNS (kube-dns + GKE NodeLocal DNSCache 169.254.20.10/32).")
	flag.StringVar(&egressPrivateAllowCIDRs, "egress-private-allow-cidrs", "", "Comma-separated CIDRs allowed for internet :443/endpoint-port egress despite strict mode (escape hatch for non-K8s private endpoints: private-VPC gateways, .internal hostnames on NO_PROXY). No-op with --egress-strict-private-block=false; cloud-metadata CIDRs are never carved out. Invalid entries are ignored (fail-closed: the corresponding ranges stay blocked).")
	flag.BoolVar(&egressStrictPrivateBlock, "egress-strict-private-block", true, "Block private egress (default on, EGR-05b): RFC1918, link-local 169.254.0.0/16 (including 169.254.169.254/32 cloud metadata), and CGNAT 100.64.0.0/10 are excluded from the internet egress rule. Pass --egress-strict-private-block=false only as an explicit opt-out; prefer --egress-private-allow-cidrs to re-allow specific private ranges. Behavior changes for existing deployments: dynamic mode with empty --kubernetes-api-egress-cidrs renders the fail-closed 192.0.2.1/32 placeholder (set the API CIDRs), and strict mode with a non-cluster DNS proctor address renders no proctor egress path.")
	flag.StringVar(&egressGateAddress, "egress-gate-address", "", "host:port of the cluster egress-gate Service (1B-Gate / EGR-01). Empty disables egress gating (default off).")
	flag.StringVar(&egressGateNamespace, "egress-gate-namespace", render.DefaultEgressGateNamespace, "Namespace hosting the egress-gate Service, used for the NetworkPolicy egress rule and the UpstreamTlsContext SNI (egress-gate.<ns>.svc). A namespace embedded in a cluster-scoped --egress-gate-address (<svc>.<ns>.svc) wins over this flag for both.")
	flag.StringVar(&egressGateCAConfigMap, "egress-gate-ca-configmap", "", "ConfigMap name (in each runner namespace) containing the ca.crt key trusted by in-pod Envoy when dialing egress-gate over TLS.")
	flag.StringVar(&egressGateAudience, "egress-gate-audience", render.DefaultEgressGateAudience, "Projected ServiceAccount token audience for egress-gate TokenReview auth (must match egress-gate --audience).")
	var egressGateDNSServers string
	flag.StringVar(&egressGateDNSServers, "egress-gate-dns-servers", "", "Comma-separated cluster DNS resolver IPs (e.g. the kube-dns/CoreDNS Service ClusterIP and/or the GKE NodeLocal DNSCache link-local address 169.254.20.10) pinned as dnsConfig.nameservers on gated runner pods (EGR-03). Required when egress gating is enabled: dnsPolicy None has no node-resolver fallback, so the render fails closed without explicit nameservers.")
	flag.StringVar(&egressSinkAddress, "egress-sink-address", "", "host:port of the optional Envoy ALS (AccessLogService) egress sink (docs/notes/future-addons.md §3.4). Empty disables the sink (default off). Fail-open: Envoy drops ALS logs when the sink is unreachable; egress is never blocked by sink health.")
	flag.StringVar(&egressSinkNamespace, "egress-sink-namespace", render.DefaultEgressSinkNamespace, "Namespace hosting the egress-sink, used for the NetworkPolicy sink egress rule. A namespace embedded in a cluster-scoped --egress-sink-address (<svc>.<ns>.svc) wins over this flag.")
	flag.BoolVar(&ghBroker, "gh-broker", false, "Opt every rendered deployment into the EGR-15b GitHub broker rewiring (issue #352): the agent container's gh-token mount is dropped, the agent is pointed at the in-pod gh-broker loopback URL (AGENTRUNNER_GH_BROKER_URL), and GH_BROKER_MODE is wired into the github-auth sidecar. Off by default: broker-off renders stay byte-identical. Deployments can also opt in individually via spec.agent.githubBroker.")
	flag.StringVar(&rbacImpersonateAs, "rbac-impersonate-as", "", "Identity to impersonate when applying the bundle's namespace-scoped Role/RoleBinding objects (issue #428), e.g. system:serviceaccount:<namespace>:<release>-rbac-delegator. The controller ServiceAccount must not hold secrets read verbs (issue #417), so it cannot itself grant the arc-manager Role's secrets [get list]; the chart installs the RBAC delegator ServiceAccount plus a resourceNames-scoped impersonate grant for it. Empty (default) keeps the single-identity behavior and every object is applied as the controller's own ServiceAccount.")

	zapOpts := zap.Options{Development: true}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOpts)))
	setupLog := ctrl.Log.WithName("setup")

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Metrics:                metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         leaderElect,
		LeaderElectionID:       "agentrunner-controller.agentrunner.wrossmorrow.org",
	})
	if err != nil {
		setupLog.Error(err, "unable to create manager")
		os.Exit(1)
	}

	var rbacClient client.Client
	if principal := strings.TrimSpace(rbacImpersonateAs); principal != "" {
		rbacClient, err = newRBACDelegatorClient(principal, ctrl.GetConfigOrDie(), mgr.GetScheme(), mgr.GetRESTMapper())
		if err != nil {
			setupLog.Error(err, "unable to create RBAC delegator client", "impersonate", principal)
			os.Exit(1)
		}
		setupLog.Info("arc-manager RBAC objects will be applied as the RBAC delegator", "impersonate", principal)
	}

	reconciler := &controller.DeploymentReconciler{
		Client:               mgr.GetClient(),
		RBACClient:           rbacClient,
		AutoDetectARCVersion: true,
		RenderOptions: render.Options{
			ARCVersion:                  arcVersion,
			ARCControllerNamespace:      arcControllerNS,
			ARCControllerServiceAccount: arcControllerSA,
			DefaultGitHubAuthImage:      githubAuthImage,
			ImagePullPolicy:             imagePullPolicy,
			DefaultEnvoyImage:           envoyImage,
			DefaultDecisionPointImage:   decisionPointImage,
			EgressProxyPort:             egressProxyPort,
			EgressProctorAddress:        egressProctorAddress,
			EgressProctorCAConfigMap:    egressProctorCAConfigMap,
			EgressProctorTokenAudience:  egressProctorTokenAud,
			KubernetesAPIEgressCIDRs:    splitCSV(kubernetesAPIEgressCIDRs),
			EgressDNSAllowCIDRs:         splitCSV(egressDNSAllowCIDRs),
			EgressPrivateAllowCIDRs:     splitCSV(egressPrivateAllowCIDRs),
			EgressStrictPrivateBlock:    &egressStrictPrivateBlock,
			EgressGateAddress:           egressGateAddress,
			EgressGateNamespace:         egressGateNamespace,
			EgressGateCAConfigMap:       egressGateCAConfigMap,
			EgressGateAudience:          egressGateAudience,
			EgressGateDNSServers:        splitCSV(egressGateDNSServers),
			EgressSinkAddress:           egressSinkAddress,
			EgressSinkNamespace:         egressSinkNamespace,
			GitHubBroker:                ghBroker,
		},
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller")
		os.Exit(1)
	}

	checkImage := strings.TrimSpace(githubAppCheckImage)
	if checkImage == "" {
		checkImage = githubAuthImage
	}
	verifyReconciler := &controller.GitHubAppVerifyReconciler{
		Client: mgr.GetClient(),
		// Read check pods via the direct API reader, not the cache client:
		// a cache read would start a pods informer, and informer startup
		// requires pods watch, which the ClusterRole deliberately omits
		// (issues #419/#426).
		APIReader:  mgr.GetAPIReader(),
		CheckImage: checkImage,
	}
	if err := verifyReconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create GitHub App verification controller")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting agentrunner-controller")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// newRBACDelegatorClient builds the client used to apply the bundle's
// namespace-scoped Role/RoleBinding objects as the --rbac-impersonate-as
// principal (issue #428). It must reuse the manager's Scheme and RESTMapper:
// a bare client.Options{} would make controller-runtime construct a fresh
// discovery-backed RESTMapper, issuing GET /api and GET /apis as the
// impersonated principal. The RBAC delegator ServiceAccount has no
// system:discovery access, so that discovery fails ("failed to get server
// groups: unknown") and blocks reconciliation. The manager's mapper is built
// from the controller's own credentials, which do pass discovery. Reusing the
// manager's scheme is behaviorally inert here: the delegator client only
// applies unstructured Role/RoleBinding objects.
func newRBACDelegatorClient(principal string, baseCfg *rest.Config, sch *runtime.Scheme, mapper meta.RESTMapper) (client.Client, error) {
	// Trim defensively so a whitespace-padded --rbac-impersonate-as value
	// cannot make the logged identity and the impersonated identity diverge.
	principal = strings.TrimSpace(principal)
	rbacCfg := rest.CopyConfig(baseCfg)
	rbacCfg.Impersonate = rest.ImpersonationConfig{UserName: principal}
	return client.New(rbacCfg, client.Options{Scheme: sch, Mapper: mapper})
}

// splitCSV splits a comma-separated flag value into trimmed non-empty entries.
func splitCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
