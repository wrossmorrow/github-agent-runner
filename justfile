image_repository := "ghcr.io/wrossmorrow"
image_name_prefix := "agentrunner"

# list targets and exit
default:
    just --list

# format all Go files
fmt:
    gofmt -w .

# fail if any Go files are not formatted
fmt-check:
    test -z "$(gofmt -l .)"

# run go vet across all packages
vet:
    go vet ./...

# build all packages and binaries
build:
    go build ./...

# run all tests with race detection and shuffling
test:
    go test -race -shuffle=on -count=1 ./...

# run all tests verbosely
test-v:
    go test -race -shuffle=on -count=1 -v ./...

# run the workflow-helper Python action tests
test-workflows:
    python3 -m unittest discover -s actions/workflow-helper -v

alias validate := check

# run all formatting, static, build, and test validations
check: fmt-check vet build test

# render the built-in Go reviewer example manifests as JSON
render-example:
    go run ./cmd/agentrunner-render --example | jq .

# print kind/name summary for the rendered Go reviewer example
render-summary:
    go run ./cmd/agentrunner-render --example | jq -r '.[] | "\(.kind)/\(.metadata.name)"'

# build a toolchain sidecar image stage (agent, python, golang, rust, java); minor tags auto-apply matrix build args
containerize toolchain="agent" tag="latest" *args="":
    #!/usr/bin/env bash
    set -euo pipefail
    build_args=()
    while IFS= read -r arg; do
        [ -n "${arg}" ] && build_args+=(--build-arg "${arg}")
    done < <(jq -r --arg name "{{ toolchain }}" --arg minor "{{ tag }}" \
        '.[] | select(.name == $name and .minor == $minor) | .build_args[]?' \
        images/toolchains/matrix.json)
    docker build -f images/toolchains/Dockerfile \
        --target "{{ toolchain }}" \
        "${build_args[@]+"${build_args[@]}"}" \
        {{ args }} \
        -t "{{ image_repository }}/{{ image_name_prefix }}-{{ toolchain }}:{{ tag }}" .

# build the github-auth token-minter + gh-broker sidecar image
containerize-github-auth tag="latest":
    docker build -f images/github-auth/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-github-auth:{{ tag }} .

# build the Kubernetes controller image
containerize-controller tag="latest":
    docker build -f images/controller/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-controller:{{ tag }} .

# run formatting, static, build, and test checks for the optional usage-sink add-on
check-usage-sink:
    cd addons/usage-sink && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the optional Envoy ALS usage-sink add-on image
containerize-usage-sink tag="latest":
    docker build -f addons/usage-sink/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-usage-sink:{{ tag }} \
        addons/usage-sink

# run formatting, static, build, and test checks for the config-validator-mcp add-on
check-config-validator:
    cd addons/config-validator-mcp && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the config-validator MCP add-on image (build context is the repo root so CRDs can be baked into /schemas)
containerize-config-validator tag="latest":
    docker build -f addons/config-validator-mcp/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-config-validator-mcp:{{ tag }} \
        .

# run formatting, static, build, and test checks for the optional egress-sink add-on
check-egress-sink:
    cd addons/egress-sink && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the optional egress-sink add-on image
containerize-egress-sink tag="latest":
    docker build -f addons/egress-sink/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-egress-sink:{{ tag }} \
        addons/egress-sink

# run formatting, static, build, and test checks for the optional test-proof add-on
check-test-proof:
    cd addons/test-proof && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the optional test-proof claims service image
containerize-test-proof tag="latest":
    docker build -f addons/test-proof/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-test-proof:{{ tag }} \
        addons/test-proof

# run formatting, static, build, and test checks for the optional egress-gate add-on
check-egress-gate:
    cd addons/egress-gate && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the optional egress-gate add-on image
containerize-egress-gate tag="latest":
    docker build -f addons/egress-gate/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-egress-gate:{{ tag }} \
        addons/egress-gate

# run formatting, static, build, and test checks for the optional egress-proctor add-on
check-egress-proctor:
    cd addons/egress-proctor && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the optional egress-proctor control-plane image
containerize-egress-proctor tag="latest":
    docker build -f addons/egress-proctor/Dockerfile --target proctor \
        -t {{ image_repository }}/{{ image_name_prefix }}-egress-proctor:{{ tag }} \
        addons/egress-proctor

# build the optional egress-decision-point sidecar image
containerize-egress-decision-point tag="latest":
    docker build -f addons/egress-proctor/Dockerfile --target decision-point \
        -t {{ image_repository }}/{{ image_name_prefix }}-egress-decision-point:{{ tag }} \
        addons/egress-proctor

# run formatting, static, build, and test checks for the mcp-gateway add-on
check-mcp-gateway:
    cd addons/mcp-gateway && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# build the mcp-gateway add-on image
containerize-mcp-gateway tag="latest":
    docker build -f addons/mcp-gateway/Dockerfile \
        -t {{ image_repository }}/{{ image_name_prefix }}-mcp-gateway:{{ tag }} \
        addons/mcp-gateway

# run formatting, static, build, and test checks for the vendored egresswire module (copied from agentrunner-envoyegress v0.2.2)
check-egresswire:
    cd pkg/egresswire && test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test -race -shuffle=on -count=1 ./...

# copy canonical CRDs into the Helm chart crds/ directories
sync-chart-crds:
    cp config/crd/agenticrunnerdeployments.yaml charts/agentrunner-controller/crds/agenticrunnerdeployments.yaml
    cp config/crd/agenticrunnertoolchains.yaml charts/agentrunner-controller/crds/agenticrunnertoolchains.yaml
    cp config/crd/agenticrunnermcpservers.yaml charts/agentrunner-controller/crds/agenticrunnermcpservers.yaml
    cp config/crd/agenticrunnerbuildcaches.yaml charts/agentrunner-controller/crds/agenticrunnerbuildcaches.yaml
    cp config/crd/agenticrunnergithubapps.yaml charts/agentrunner-controller/crds/agenticrunnergithubapps.yaml
    cp config/crd/egressgrants.yaml charts/agentrunner-egress-proctor/crds/egressgrants.yaml
    cp config/crd/toolgrants.yaml charts/agentrunner-mcp-gateway/crds/toolgrants.yaml

# cut a tagged release off main with pinned reusable-workflow refs (dry-run by default; pass --push to tag and push)
release version *args="":
    ./scripts/release.sh "{{ version }}" {{ args }}
