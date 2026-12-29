.DEFAULT_GOAL := help
VERSION ?= $(shell cat build/VERSION 2>/dev/null)
LDFLAGS ?=
export VERSION LDFLAGS
DOCKER_VERSION = $${VERSION:-$$(git rev-parse HEAD 2>/dev/null || true)}
.PHONY: frontend help deps build test test-race test-ui test-shell integration vet lint fmt check docker docker-awg docker-master compose-check

help:
	@awk -F ':.*## ' '/^[a-z-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' Makefile

deps: ## Download Go dependencies
	go list -tags nofrontend -deps ./cmd/netaro >/dev/null

frontend: ## Build the React console embedded by the master
	pnpm --dir frontend install --frozen-lockfile
	pnpm --dir frontend run build

build: frontend ## Build the master, agent and embedded admin panel
	@set -e; pins=build/release-bin/pins-$$(go env GOARCH); \
	if [ -s "$$pins" ]; then LDFLAGS="$$LDFLAGS -X github.com/wireguild/netaro/internal/domain.enginePins=$$(cat "$$pins")"; fi; \
	go build -trimpath -ldflags="$$LDFLAGS -X github.com/wireguild/netaro/internal/buildinfo.buildVersionOverride=$$VERSION" -o bin/netaro ./cmd/netaro

test: ## Run Go tests without the React console
	go test -tags nofrontend ./...

test-race: ## Run Go tests with the race detector
	go test -tags nofrontend -race -count=1 ./...

test-ui: frontend ## Test the master panel and profile downloads
	pnpm --dir frontend test
	go test -count=1 -run 'Test(Admin|Panel|Profile|Download|Formats|ConsoleAssets)' ./internal/master ./internal/agent ./internal/domain

TEST_BASH := $(or $(wildcard /opt/homebrew/bin/bash),$(shell command -v bash))
integration: ## Run isolated Linux network and reboot tests (Docker and QEMU)
	PATH="$(dir $(TEST_BASH)):$$PATH" $(TEST_BASH) tests/integration.sh

test-shell: ## Test the clean installer
	PATH="$(dir $(TEST_BASH)):$$PATH" $(TEST_BASH) tests/install_test.sh
	$(TEST_BASH) tests/update_test.sh
	$(TEST_BASH) tests/rollout_test.sh
	$(TEST_BASH) tests/engines_test.sh
	$(TEST_BASH) tests/engine_pins_test.sh
	$(TEST_BASH) tests/acme.sh
	$(TEST_BASH) tests/fixture_setup_test.sh

vet: ## Run go vet
	go vet -tags nofrontend ./...

lint: ## Validate the configuration and run Go linters
	golangci-lint run --build-tags nofrontend -v --config .golangci.yml ./...

fmt: ## Format Go code
	golangci-lint fmt ./...

check: vet test-race test-shell compose-check ## Run the main checks without building images

docker: ## Build the master image
	docker build -f build/Dockerfile --build-arg VERSION="$(DOCKER_VERSION)" -t netaro:ci .

docker-master: ## Build the master image
	docker build -f build/Dockerfile --build-arg VERSION="$(DOCKER_VERSION)" --target master -t netaro-master:ci .

docker-awg: ## Build the AWG image
	docker build -f build/awg.Dockerfile -t netaro-awg:ci .

compose-check: ## Validate the master service
	docker compose -f build/compose.yml --project-directory . config --quiet
	NETARO_DATA_DIR=/mnt/netaro docker compose -f build/compose.yml -f build/compose.storage.yml --project-directory . config --quiet
	docker compose -f tests/volume-pressure/compose.yml config --quiet

.PHONY: orbstack-discard-async
orbstack-discard-async: ## Set global OrbStack discard to async without restarting it
	@set -eu; mode=$$(orbctl config get data.discard); \
	case "$$mode" in \
	  sync) orbctl config set data.discard async; \
	        test "$$(orbctl config get data.discard)" = async ;; \
	  async) echo "Async discard already configured." ;; \
	  *) echo "Leaving data.discard=$$mode unchanged." >&2; exit 1 ;; \
	esac; \
	echo "No restart performed. Restart OrbStack during maintenance to apply a changed setting."
