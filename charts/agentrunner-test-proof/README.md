# agentrunner-test-proof Helm chart

Installs the verifiable test-proof claims service (`addons/test-proof`,
`test-proofd`): a SQLite-backed DSSE claim store exposing the `v1/claims`
read + pre-signed-write HTTP contract, the `/.well-known/test-proof-keys.json`
trusted-key set, and `/healthz` (design: `docs/notes/test-proofs.md`).

Named with the `agentrunner-` prefix to match the newest charts
(`agentrunner-mcp-gateway`, `agentrunner-egress-proctor`) and the
`agentrunner-*` container image names; template structure follows
`charts/usage-sink`. The chart ships **zero RBAC** (the service never
touches the Kubernetes API — token auth for `/mcp` callers is handled
upstream by `addons/mcp-gateway` TokenReview), `automountServiceAccountToken:
false`, and a hardened container (nonroot 65532, `readOnlyRootFilesystem`,
ALL capabilities dropped, RuntimeDefault seccomp).

## Data storage: emptyDir by default, optional PVC

The service runs with `readOnlyRootFilesystem: true`; SQLite needs a writable
directory for the DB file plus its `-wal`/`-shm` sidecars, so the chart mounts
a writable volume at `/tmp` (the default `TESTPROOF_DB_PATH` is
`/tmp/test-proof/claims.db`; the binary creates the parent directory).

- **Default: `emptyDir`.** Claims carry a 6–24h TTL and every consumer fails
  open on a miss (a cold store just means suites re-run once), so losing the
  DB on a pod restart is acceptable. Caveat: with multiple replicas each pod
  gets its own private DB — run `replicas: 1` or enable persistence.
- **Opt-in persistence** via `persistence.existingClaim` (mount an existing
  ReadWriteOnce PVC) or `persistence.size` (chart creates the PVC, e.g.
  `1Gi`). With either set the chart **forces `replicas: 1` and
  `strategy: Recreate`** — SQLite does not support multi-writer, and Recreate
  avoids two pods racing on the volume during a rollout (both are asserted in
  `chart_test.go`).

## Keys: Secret references only

Key material is **never** rendered from plaintext values:

- `trustedKeys.existingSecret` (+ `existingSecretKey`, default
  `trusted-keys`) wires `TESTPROOF_TRUSTED_KEYS` through a `secretKeyRef`.
  Unset (the default) omits the env entirely and the service rejects every
  pre-signed `POST /v1/claims` with 4xx — a read-only claims store until the
  key set is configured.
  `kubectl -n <ns> create secret generic test-proof-keys --from-literal=trusted-keys='ed25519:<hex>=<base64-pubkey>,...'`
- `signingKey.existingSecret` (+ `existingSecretKey`, default `signing-key`)
  wires `TESTPROOF_SIGNING_KEY` through a `secretKeyRef`. Required whenever
  `oidc.enabled: true` — the render fails without it.

### Read-only MCP surface (`mcp.*`)

The binary's read-only MCP surface (`/mcp`: `list_verified_claims` /
`check_claim`) is authenticated via a bearer token read from the file named
by `TESTPROOF_MCP_AUTH_TOKEN_FILE` (`addons/test-proof/README.md`,
Configuration — the binary contract reference for the env table). The chart
wires it through a Secret reference only, mirroring `trustedKeys` /
`signingKey`:

- `mcp.existingSecret` (+ `existingSecretKey`, default `token`) mounts the
  Secret read-only at `/var/run/test-proof/mcp` (`defaultMode: 0440` — group
  read only, paired with `fsGroup: 65532`; 0400 would EACCES the nonroot
  container and fail `/mcp` closed). Only the `existingSecretKey` is
  projected (`items`-scoped, least privilege) and the chart
  sets `TESTPROOF_MCP_AUTH_TOKEN_FILE=/var/run/test-proof/mcp/<key>` as a
  plain env value — never the token itself.
  `kubectl -n <ns> create secret generic test-proof-mcp --from-literal=token='<bearer-token>'`
- **Default fail closed:** with `mcp.existingSecret` unset (the default) the
  chart renders no volume, no mount, and no env, so the binary never
  registers the `/mcp` route — disabled by omission.
- **Rotation:** the binary re-reads the credential file per request, and the
  projected Secret volume re-syncs on Secret updates, so a rotated token
  takes effect without a restart; a missing/empty file fails `/mcp` requests
  closed with 503.
- **Topology:** the surface is inbound on the already-permitted `httpPort`
  (no NetworkPolicy change needed; no egress is involved). When aggregating
  behind `addons/mcp-gateway`, the gateway's TokenReview remains the
  caller-auth layer and it forwards its own credential upstream — **runner
  pods hold zero secrets** and never see the test-proof token.

## OIDC notary mode (`oidc.enabled`)

When enabled, the allowlist values (`oidc.repositories`,
`oidc.jobWorkflowRefs`, `oidc.refs`, `oidc.events`) render into the
`TESTPROOF_OIDC_*` config envs (comma-joined; an empty allowlist rejects
every attestation — fail-closed), along with `TESTPROOF_LEASE_TTL`
(default `10m`, the documented lease TTL) and the Secret-sourced signing
key. (The notary backend is the pending follow-up on `addons/test-proof`;
the chart renders the documented contract ahead of it.)

The NetworkPolicy is **not** a verbatim copy of `charts/usage-sink`'s
posture — egress is deny-all by default (`egress: []`, pre-signed-only
deployments) and gains rules only under `oidc.enabled`:

- DNS (`:53` UDP/TCP) to kube-dns / NodeLocal DNSCache in `kube-system`,
- a single-port TCP `:443` rule so the notary can fetch GitHub's JWKS
  (`https://token.actions.githubusercontent.com/.well-known/jwks`).

**Trade-off:** NetworkPolicy cannot match hostnames, and GitHub's JWKS
endpoint sits behind rotating CDN IPs — so unless `oidc.jwksCidrs` pins an
operator-configured mirror, the `:443` destination stays unrestricted;
port-scoping is the tightest the policy supports. The pod mounts no
ServiceAccount token, so even clusters whose API servers listen on `:443`
offer it nothing to authenticate with; Kubernetes API egress is never
granted (no rule, no token).

## Ingress

TCP `:8080` (`httpPort`) from any caller: reads are unauthenticated by
design (consumers verify DSSE signatures cryptographically) and writes
carry their own credentials (DSSE signatures / OIDC JWT) checked at the
application layer.

## Configuration

Defaults reproduce the documented binary defaults from
`addons/test-proof/README.md`: `httpPort: 8080` (`TESTPROOF_HTTP_ADDR`),
`dbPath: /tmp/test-proof/claims.db` (`TESTPROOF_DB_PATH`), `claimTtl: 24h`
(`TESTPROOF_CLAIM_TTL`), `leaseTtl: 10m` (documented lease TTL, rendered in
notary mode only). Full knob list: `values.yaml`.

Build the image with `just containerize-test-proof tag=<tag>`; replace the
`:latest` default with a versioned tag or digest before production use.

## Tests

```bash
go test ./charts/agentrunner-test-proof/...
helm lint charts/agentrunner-test-proof
```

The Go tests are structural (identity, zero-RBAC, values defaults,
Secret-only key wiring, emptyDir/PVC + `Recreate` invariants, conditional
JWKS egress) and run `helm lint`/`template`/`package` when `helm` is on
PATH, skipping cleanly otherwise.