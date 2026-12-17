# Image URL to use all building/pushing image targets
IMG ?= controller:latest
# YEAR defines the year value used for substituting the YEAR placeholder in the boilerplate header.
YEAR ?= $(shell date +%Y)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt",year=$(YEAR) paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: manifests generate fmt vet setup-envtest kustomize ## Run tests.
# kustomize is a dependency because several contract tests render
# config/default, and without the binary they call t.Skip. `go test` prints
# nothing for a skip, so on a clean checkout - which is every CI run - the job
# went green while the rendered-manifest security checks never executed. A
# silent skip is worse than a failure: it looks like coverage.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test $$(go list ./... | grep -v /e2e) -coverprofile cover.out

.PHONY: test-investigation
test-investigation: ## Run the end-to-end investigation test against a deployed Trawl (T056).
# Not part of `make test`: it needs a deployed Trawl with sensors observing real
# traffic, and it writes into the cluster's shared Loki. Set TRAWL_E2E_LOKI to
# address Loki directly instead of letting the test port-forward to it.
# -count=1 because Go's test cache keys on the build and the environment, and
# neither changes when the cluster does. A cached pass here reports on a cluster
# state that may be hours gone.
	go test -tags=investigation -count=1 ./test/e2e/ -v -timeout 15m $(ARGS)

.PHONY: test-acceptance
test-acceptance: ## Run the NetworkTap cluster acceptance suite against a deployed Trawl (T034).
# Not part of `make test`: it creates and deletes real NetworkTaps in the
# installation's namespace and schedules real sensor pods to do it. Every tap it
# creates binds the loopback interface, so it cannot disturb what the production
# tap observes. Set TRAWL_E2E_LEDGER_OUTAGE=1 to include the fail-closed spec,
# which stops the audit ledger and so refuses mutations installation-wide for as
# long as it runs.
	go test -tags=acceptance -count=1 ./test/e2e/ -v -timeout 45m $(ARGS)

.PHONY: verify-tools
verify-tools: ## Verify build tools match the versions pinned in hack/tools.mk.
	hack/verify-tools.sh

.PHONY: verify
verify: verify-tools fmt vet ## Verify tool pins and fail on generated-artifact drift.
	hack/verify-drift.sh

.PHONY: test-integration
test-integration: manifests generate fmt vet setup-envtest kustomize ## Run integration tests that need real service containers.
# kustomize for the same reason `test` needs it: TestUndeployingDoesNotTakeThe
# CustomResourceDefinitionsWithIt runs hack/undeploy-manifests.sh, which renders
# config/default. Adding it to `test` and not here was the same oversight twice
# in one session.
# -count=1 for the same reason test-acceptance uses it, and the reason is not
# obvious here: envtest reads config/crd/bases at *runtime*, so editing a CRD
# changes nothing the Go test cache keys on. A cached pass then reports on a
# schema that is no longer installed. This was not theoretical - it served four
# consecutive stale passes while a CRD under test was being deliberately broken,
# which is precisely the case these tests exist to catch.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" \
		go test -count=1 ./test/integration/... -timeout 20m

.PHONY: test-race
test-race: manifests generate fmt vet ## Run unit tests under the race detector.
	# cmd/ is included: cmd/trawlctl's fixture serves an artifact from one
	# goroutine while the test inspects the filesystem from another, and a
	# package the race detector never sees is a package whose races surface as
	# unexplained CI failures.
	go test -race ./internal/... ./api/... ./cmd/...

.PHONY: docker-build-content-init
docker-build-content-init: ## Build the analyzer content-init image.
	$(CONTAINER_TOOL) build --build-arg BINARY=content-init \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--target builder -t trawl-content-builder .
	$(CONTAINER_TOOL) create --name trawl-content-extract trawl-content-builder
	$(CONTAINER_TOOL) cp trawl-content-extract:/workspace/trawl-binary images/content-init/trawl-content
	$(CONTAINER_TOOL) rm trawl-content-extract
	$(CONTAINER_TOOL) build -f images/content-init/Containerfile \
		-t $(IMAGE_REPO)/content-init:$(VERSION) images/content-init
	rm -f images/content-init/trawl-content

.PHONY: docker-build-dataset-pilot
docker-build-dataset-pilot: ## Build the tokenless offline dataset worker image.
	$(CONTAINER_TOOL) build --build-arg BINARY=dataset-pilot \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		-t $(IMAGE_REPO)/dataset-pilot:$(VERSION) .

.PHONY: manifest-security
manifest-security: ## Fail on manifests that grant more than Trawl needs.
	hack/verify-manifests.sh

.PHONY: supply-chain
supply-chain: ## Assemble dist/supply-chain/manifest.json for this build.
# Sections that cannot be produced here - SBOMs need syft and built images,
# provenance needs a CI run - are recorded as unavailable with a reason rather
# than omitted. A manifest missing a section looks exactly like one whose
# section was never generated.
	OUT_DIR=dist/supply-chain hack/supply-chain-manifest.sh

.PHONY: security
security: manifest-security ## Run the release-blocking security checks that do not need a container runtime.
# govulncheck was pinned in hack/tools.mk and version-verified for months
# without anything ever running it. A pinned scanner nobody invokes is a
# supply-chain control on paper only.
	hack/verify-suppressions.sh
	hack/verify-tools.sh --install
	"$(LOCALBIN)/govulncheck" ./...

.PHONY: docker-build-all
docker-build-all: ## Build every Trawl binary image from the shared Dockerfile.
	@for binary in $$(ls cmd); do \
		echo "building $$binary"; \
		$(CONTAINER_TOOL) build \
			--build-arg BINARY=$$binary \
			--build-arg VERSION=$(VERSION) \
			--build-arg COMMIT=$(COMMIT) \
			-t $(IMAGE_REPO)/$$binary:$(VERSION) . || exit 1; \
	done

# Build identification stamped into images. VERSION must not be a mutable tag;
# telemetry.NewBuildInfo rejects one at startup.
VERSION ?= v0.0.0-dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
# Must match NAMESPACE in .github/workflows/images.yml. A default that names a
# repository nothing publishes to produces manifests that cannot pull.
IMAGE_REPO ?= ghcr.io/shart-cloud/trawl

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	"$(GOLANGCI_LINT)" run
# The cluster suites are behind build tags, so the run above cannot see them and
# they would rot unlinted. Each tag needs its own pass: golangci-lint builds one
# configuration at a time, so a single pass would leave the other suite unread.
	"$(GOLANGCI_LINT)" run --build-tags=investigation ./test/e2e/... ./test/integration/...
	"$(GOLANGCI_LINT)" run --build-tags=acceptance ./test/e2e/...

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager ./cmd/controller-manager

.PHONY: trawlctl
trawlctl: fmt vet ## Build the trawlctl client binary into bin/.
	go build -o bin/trawlctl ./cmd/trawlctl

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/controller-manager

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name trawl-builder
	$(CONTAINER_TOOL) buildx use trawl-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm trawl-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	# No `kustomize edit set image` here. The scaffold's version wrote an
	# images: transformer into the tracked config/manager/kustomization.yaml on
	# every run, naming a "controller" image that does not match Trawl's
	# reference and carrying a floating tag. It was a no-op that dirtied the
	# working tree and read as though release manifests pinned by tag, which
	# the constitution forbids. manager.yaml pins a real digest directly, which
	# is refreshed for the commit being deployed.
	"$(KUSTOMIZE)" build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs. DESTRUCTIVE: deleting a CRD deletes every NetworkTap, CaptureJob and CapturePolicy in the cluster, including the records that say where collected evidence is stored. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy the controller, leaving the CRDs and every stored capture record intact. Call with ignore-not-found=true to ignore resource not found errors during deletion.
# Deliberately not `build config/default | kubectl delete`. That renders the
# CRDs too, and deleting a CRD deletes every object of that kind - so the tidy
# uninstall silently takes every CaptureJob with it: the trigger snapshot, the
# retention deadline, and the artifact key that says where the packets are. The
# pcap survives in the bucket with nothing left that knows it exists.
#
# `make uninstall` still removes the CRDs. It is just no longer something that
# happens to you while you are removing a Deployment.
	KUSTOMIZE="$(KUSTOMIZE)" hack/undeploy-manifests.sh | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin

## Tool versions are pinned in hack/tools.mk and asserted by hack/verify-tools.sh.
include hack/tools.mk
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint

## Tool Versions

#ENVTEST_VERSION is the controller-runtime version to use for setup-envtest, derived from go.mod
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v")

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))
	@test -f .custom-gcl.yml && { \
		echo "Building custom golangci-lint with plugins..." && \
		$(GOLANGCI_LINT) custom --destination $(LOCALBIN) --name golangci-lint-custom && \
		mv -f $(LOCALBIN)/golangci-lint-custom $(GOLANGCI_LINT); \
	} || true

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef
