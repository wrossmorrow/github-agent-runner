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
        <svg class="ag-diagram" viewBox="0 0 640 310" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="agentrunner pod sidecar isolation architecture">
          <rect x="8" y="8" width="624" height="222" rx="12" fill="var(--vp-c-bg)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="24" y="32" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="12" font-weight="600">Ephemeral ARC v2 Runner Pod (NetworkPolicy enforced)</text>
          <rect x="28" y="54" width="210" height="82" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="44" y="78" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="13" font-weight="600">runner (stock)</text>
          <text x="44" y="98" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="11">actions/checkout</text>
          <text x="44" y="116" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="11">thin action step</text>
          <path d="M244 95 H310" stroke="var(--vp-c-brand-1)" stroke-width="2" />
          <polygon points="310,95 302,90 302,100" fill="var(--vp-c-brand-1)" />
          <text x="251" y="84" fill="var(--vp-c-brand-1)" font-family="var(--vp-font-family-mono)" font-size="10">localhost</text>
          <text x="255" y="112" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">_work</text>
          <rect x="316" y="54" width="292" height="82" rx="8" fill="var(--vp-c-brand-soft)" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <text x="332" y="78" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="13" font-weight="600">agent (AgenticRunnerToolchain)</text>
          <text x="332" y="98" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="11">agentrunnerd + pi --mode rpc</text>
          <text x="332" y="116" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="11">/etc/agentrunner &amp; /tokens:ro</text>
          <path d="M390 138 V158" stroke="var(--vp-c-text-2)" stroke-width="1.5" />
          <polygon points="390,162 386,155 394,155" fill="var(--vp-c-text-2)" />
          <path d="M534 138 V158" stroke="var(--vp-c-text-2)" stroke-width="1.5" />
          <polygon points="534,162 530,155 538,155" fill="var(--vp-c-text-2)" />
          <rect x="316" y="164" width="144" height="50" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="330" y="186" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="600">envoy</text>
          <text x="330" y="203" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">allowlist egress proxy</text>
          <rect x="472" y="164" width="136" height="50" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.5" />
          <text x="486" y="186" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="600">github-auth</text>
          <text x="486" y="203" fill="var(--vp-c-text-2)" font-family="var(--vp-font-family-mono)" font-size="10">App RBAC -&gt; /tokens</text>
          <path d="M388 230 V254" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="388,258 384,251 392,251" fill="var(--vp-c-brand-1)" />
          <path d="M540 230 V254" stroke="var(--vp-c-brand-1)" stroke-width="1.5" />
          <polygon points="540,258 536,251 544,251" fill="var(--vp-c-brand-1)" />
          <rect x="310" y="260" width="156" height="38" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" />
          <text x="324" y="283" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="500">Model Gateway / MCP</text>
          <rect x="478" y="260" width="136" height="38" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-divider)" stroke-width="1.2" />
          <text x="510" y="283" fill="var(--vp-c-text-1)" font-family="var(--vp-font-family-base)" font-size="12" font-weight="500">GitHub API</text>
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
