---
layout: home

hero:
  name: agentrunner
  text: Self-hosted agentic GitHub Actions runners on Kubernetes
  tagline: Declarative ARC v2 runner scale sets, native sidecar isolation, and a policy-gated 5-stage autonomous PR loop with auditable per-stage status timelines and near-live session logs.
  image:
    src: /logo.svg
    alt: agentrunner logo
  actions:
    - theme: brand
      text: Start Here (Tutorials)
      link: /tutorials/00-prerequisites
    - theme: alt
      text: Quickstart
      link: /guide/quickstart
    - theme: alt
      text: Reusable Workflows
      link: /docs/REUSABLE_WORKFLOWS
    - theme: alt
      text: GitHub
      link: https://github.com/wrossmorrow/github-agent-runner

features:
  - title: Declarative Kubernetes CRDs
    details: Compose toolchains (AgenticRunnerToolchain), GitHub Apps with live permission checks (AgenticRunnerGitHubApp), MCP servers (AgenticRunnerMCPServer), remote build caches (AgenticRunnerBuildCache), and ARC v2 deployments (AgenticRunnerDeployment) from versioned manifests.
  - title: Native Sidecar Isolation
    details: Keeps the stock actions/actions-runner container unmodified while running agentrunnerd + pi, github-auth tmpfs tokens, and the Envoy egress proxy in Kubernetes 1.29+ native sidecars.
  - title: 5-Stage Autonomous Loop
    details: Issue solve (/solve) → PR review → automated fix (/fix) with consecutive-kill circuit breaker & opt-in escalation → default-branch policy gate & audit → merge-bot squash-merge — with auditable per-stage sticky timelines and near-live session logs.
  - title: Strict Separation of Powers
    details: Enforces distinct read-only review, write-branch author, and isolated merge GitHub App identities — never allowing self-approval or author bypass.
  - title: Reusable Workflows & Doctor CLI
    details: Drop 4 thin workflow_call callers into any repo and verify settings, rulesets, secrets, and K8s runners in seconds with agentrunner-doctor.
  - title: Local Models & Agent Router
    details: Run self-hosted and open-weight models (Qwen, Inkling, flint) or multiplex across providers via an Agent Router — zero upstream LLM keys inside runner pods, with allowlisted per-run overrides (allowedModels) and fail-open MCP/session telemetry.
---

<div class="ag-section">
  <div class="ag-grid">
    <div class="ag-card">
      <div>
        <h2>Pod Security &amp; Sidecar Boundary</h2>
        <p class="ag-muted">Gateway, session-sink, MCP, and remote build-cache credentials (static Secrets or 1h kubelet <code>projectedToken</code> JWTs) mount into <code>envoy</code> only (<code>:10001</code>), opt-in <code>--gh-broker</code> removes <code>/tokens</code> from <code>agent</code> completely, and outbound traffic traverses Envoy + <code>NetworkPolicy</code> (plus optional <code>1B-Gate</code>, <code>egress-proctor</code>, and <code>mcp-gateway</code>).</p>
        <svg class="ag-diagram" viewBox="0 0 960 448" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="agentrunner pod sidecar isolation and tiered egress security architecture">
          <!-- Tier 1: Ephemeral ARC v2 Runner Pod -->
          <rect x="8" y="8" width="944" height="218" rx="12" fill="var(--vp-c-bg)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="24" y="30" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="11.5" font-weight="600">Tier 1 · Ephemeral ARC v2 Runner Pod (default-deny NetworkPolicy · zero LLM/MCP/cache secrets in runner or agent)</text>

          <!-- runner (stock) -->
          <rect x="24" y="46" width="196" height="72" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="38" y="68" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="13" font-weight="600">runner (stock ARC)</text>
          <text x="38" y="87" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10.5">actions/checkout</text>
          <text x="38" y="104" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10.5">thin composite action</text>

          <!-- runner -> agent arrow -->
          <path d="M222 82 H296" stroke="var(--vp-c-brand-1)" stroke-width="2" />
          <polygon points="300,82 292,77 292,87" fill="var(--vp-c-brand-1)" />
          <text x="228" y="72" fill="var(--vp-c-brand-1)" font-family="var(--vp-font-family-mono)" font-size="10">:8788 /run</text>
          <text x="239" y="99" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">_work</text>

          <!-- agent (AgenticRunnerToolchain) -->
          <rect x="304" y="46" width="632" height="72" rx="8" fill="var(--vp-c-brand-soft)" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <text x="320" y="68" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="13" font-weight="600">agent (AgenticRunnerToolchain native sidecar)</text>
          <text x="320" y="88" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10.5">agentrunnerd + pi --mode rpc · zero LLM / MCP / cache secrets mounted</text>
          <text x="320" y="105" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10.5">HTTP_PROXY -&gt; envoy :10000 · creds via :10001 · gh-broker :8585 (no /tokens)</text>

          <!-- agent -> sidecars arrows -->
          <path d="M416 118 V142" stroke="var(--vp-c-text-2)" stroke-width="1.5" />
          <polygon points="416,146 412,139 420,139" fill="var(--vp-c-text-2)" />
          <path d="M636 118 V142" stroke="var(--vp-c-text-2)" stroke-width="1.5" />
          <polygon points="636,146 632,139 640,139" fill="var(--vp-c-text-2)" />
          <path d="M844 118 V142" stroke="var(--vp-c-text-2)" stroke-width="1.5" />
          <polygon points="844,146 840,139 848,139" fill="var(--vp-c-text-2)" />

          <!-- envoy sidecar -->
          <rect x="304" y="148" width="234" height="64" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <text x="318" y="168" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12.5" font-weight="600">envoy (egress + cred proxy)</text>
          <text x="318" y="185" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">:10000 allowlist · :10001 cred injector</text>
          <text x="318" y="200" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">Secrets / 1h projectedToken · ALS sink</text>

          <!-- decision-point sidecar (optional) -->
          <rect x="550" y="148" width="176" height="64" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.5" stroke-dasharray="5 3" />
          <text x="564" y="168" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12.5" font-weight="600">decision-point</text>
          <text x="564" y="185" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">optional dynamic mode</text>
          <text x="564" y="200" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">UDS ext_proc -&gt; proctor</text>

          <!-- envoy <-> decision-point UDS link -->
          <path d="M538 180 H550" stroke="var(--vp-c-text-2)" stroke-width="1.5" stroke-dasharray="3 2" />

          <!-- github-auth / gh-broker sidecar -->
          <rect x="738" y="148" width="198" height="64" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="752" y="168" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12.5" font-weight="600">github-auth / gh-broker</text>
          <text x="752" y="185" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">AgenticRunnerGitHubApp</text>
          <text x="752" y="200" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">least-priv App token :8585</text>

          <!-- Tier 1 -> Tier 2 arrows (all originating from agent/envoy/sidecars, never stock runner) -->
          <path d="M326 226 V246 H132 V266" stroke="var(--vp-c-brand-1)" stroke-width="1.5" fill="none" />
          <polygon points="132,270 128,263 136,263" fill="var(--vp-c-brand-1)" />
          <text x="142" y="241" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">:10001 (RW) · EGR-06 direct (RO)</text>

          <path d="M366 226 V266" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="366,270 362,263 370,263" fill="var(--vp-c-brand-1)" />
          <text x="374" y="250" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">1h SA JWT</text>

          <path d="M510 226 V266" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="510,270 506,263 514,263" fill="var(--vp-c-brand-1)" />
          <text x="518" y="250" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">TLS H2 CONNECT · JWT</text>

          <path d="M684 226 V266" stroke="var(--vp-c-text-2)" stroke-width="1.5" stroke-dasharray="4 3" />
          <polygon points="684,270 680,263 688,263" fill="var(--vp-c-text-2)" />
          <text x="692" y="250" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">mTLS + SA JWT</text>

          <path d="M844 226 V374" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="844,378 840,371 848,371" fill="var(--vp-c-brand-1)" />

          <!-- Tier 2: Cluster Gateways & Add-on Services -->
          <rect x="8" y="272" width="768" height="78" rx="12" fill="var(--vp-c-bg)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="24" y="292" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="11" font-weight="600">Tier 2 · Cluster Security Gateways &amp; Shared Services (in-cluster NetworkPolicy hops)</text>

          <rect x="24" y="302" width="214" height="38" rx="7" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" />
          <text x="36" y="319" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="11.5" font-weight="600">Build Cache (Go / Rust / Java)</text>
          <text x="36" y="333" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">bazel-remote · WebDAV · HTTP</text>

          <rect x="250" y="302" width="186" height="38" rx="7" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-brand-1)" stroke-width="1.2" />
          <text x="262" y="319" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="11.5" font-weight="600">mcp-gateway</text>
          <text x="262" y="333" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">TokenReview · ToolGrant · /mcp</text>

          <rect x="448" y="302" width="166" height="38" rx="7" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-brand-1)" stroke-width="1.2" />
          <text x="460" y="319" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="11.5" font-weight="600">egress-gate :8443</text>
          <text x="460" y="333" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">1B-Gate · zero direct net</text>

          <rect x="626" y="302" width="136" height="38" rx="7" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" stroke-dasharray="4 3" />
          <text x="638" y="319" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="11.5" font-weight="600">egress-proctor</text>
          <text x="638" y="333" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">EgressGrant CRDs</text>

          <!-- Tier 2 -> Tier 3 arrows -->
          <path d="M343 350 V374" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="343,378 339,371 347,371" fill="var(--vp-c-brand-1)" />
          <path d="M531 350 V374" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="531,378 527,371 535,371" fill="var(--vp-c-brand-1)" />

          <!-- Tier 3: Upstream & External Targets -->
          <text x="24" y="401" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10.5" font-weight="600">Tier 3 · Upstream Targets</text>
          <text x="24" y="419" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">dashed = optional add-on</text>

          <rect x="250" y="380" width="212" height="54" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" />
          <text x="264" y="401" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="600">Internal &amp; SaaS MCPs</text>
          <text x="264" y="419" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">config-validator · test-proof · hub</text>

          <rect x="474" y="380" width="286" height="54" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" />
          <text x="488" y="401" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="600">Model Gateway &amp; Allowlisted Web</text>
          <text x="488" y="419" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">Agent Router · registries · EgressGrant</text>

          <rect x="772" y="380" width="180" height="54" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" />
          <text x="786" y="401" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="600">GitHub API</text>
          <text x="786" y="419" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="9.5">review / author / merge Apps</text>
        </svg>
      </div>
    </div>
    <div class="ag-card">
      <div>
        <h2>Get Running in Two Commands</h2>
        <p class="ag-muted">Install the controller chart into Kubernetes, deploy your runner manifests, and run the preflight doctor against any repository.</p>
        <pre class="ag-code"><code>helm upgrade --install agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --create-namespace
&#10;git clone https://github.com/wrossmorrow/github-agent-runner.git && cd github-agent-runner
&#10;go run ./cmd/agentrunner-doctor \
  --repo owner/name</code></pre>
      </div>
      <div>
        <div class="ag-stages">
          <span class="ag-pill">1. /solve</span>
          <span class="ag-pill">2. Review</span>
          <span class="ag-pill">3. /fix</span>
          <span class="ag-pill">4. Policy + Audit</span>
          <span class="ag-pill">5. Automerge</span>
        </div>
      </div>
    </div>
  </div>
</div>
