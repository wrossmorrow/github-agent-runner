# Agent Instructions (`github-agent-runner`)

## Verification & Tooling
- **Go changes:** run `just check` (or targeted `go test -race ./...` for localized changes; run full `just check` for shared/cross-package changes).
- **Workflow helper (`actions/workflow-helper/`):** run `python3 -m unittest discover -s actions/workflow-helper`.
- **Docs (`docs/`, `site/`, `README.md`):** run `python3 -m unittest discover -s actions/workflow-helper -p 'test_docs_accuracy.py'` and `go test ./docs/...`.
- **Do NOT run `npm install`, `npm ci`, `npx`, or `cd site && npm run build` inside agent runners:** `registry.npmjs.org` is intentionally blocked on agent runners and `site/node_modules` is not pre-installed. Attempting `npm install` will hang until timeout. Leave VitePress builds to the PR's CI `site` job.

## Repository Guardrails
- **CRD parity:** CRDs in `config/crd/` and their copies in `charts/*/crds/` must remain byte-identical (enforced by CI and chart tests).
- **Workflows:** Do not edit files under `.github/workflows/` unless the task explicitly asks for workflow changes (the author bot App intentionally lacks `workflows: write`).
- **Workspace hygiene:** Never commit `metrics.jsonl` (runtime telemetry artifact written by `agentrunnerd`).
