.DEFAULT_GOAL := help
VERSION ?= $(shell cat build/VERSION 2>/dev/null)
LDFLAGS ?=
export VERSION LDFLAGS
DOCKER_VERSION = $${VERSION:-$$(git rev-parse HEAD 2>/dev/null || true)}
.PHONY: help deps frontend build test test-race test-ui test-shell integration vet lint fmt check docker docker-awg docker-master compose-check

help:
	@awk -F ':.*## ' '/^[a-z-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' Makefile

deps: ## Install dependencies
	go mod download
	pnpm --dir frontend install --frozen-lockfile

frontend: ## Build the panel for go:embed
	pnpm --dir frontend run build

build: frontend ## Build bin/netaro with the embedded panel
	go build -trimpath -ldflags="$$LDFLAGS -X github.com/wireguild/netaro/internal/panel.buildVersionOverride=$$VERSION" -o bin/netaro ./cmd/netaro

test: frontend ## Run Go tests
	go test ./...

test-race: frontend ## Run Go tests with the race detector
	go test -race -count=1 ./...

test-ui: frontend ## Test the panel and console
	node --test tests/*_test.cjs
	pnpm --dir frontend test

# macOS ships Bash 3.2, but the installer uses [[ -v ]].
TEST_BASH := $(or $(wildcard /opt/homebrew/bin/bash),$(shell command -v bash))
integration: frontend ## Run isolated Linux integration, load and reboot tests (Docker and QEMU)
	PATH="$(dir $(TEST_BASH)):$$PATH" $(TEST_BASH) tests/integration.sh

test-shell: ## Test the installer and AWG startup
	PATH="$(dir $(TEST_BASH)):$$PATH" $(TEST_BASH) tests/install_test.sh
	PATH="$(dir $(TEST_BASH)):$$PATH" $(TEST_BASH) build/awg/start_test.sh

vet: ## Run go vet
	go vet ./...

lint: ## Validate the configuration and run Go linters
	golangci-lint run -v --config .golangci.yml ./...

fmt: ## Format Go code
	golangci-lint fmt ./...

check: vet test-race test-ui test-shell compose-check ## Run the main checks without building images

docker: ## Build the manager image
	docker build -f build/Dockerfile --build-arg VERSION="$(DOCKER_VERSION)" -t netaro:ci .

docker-master: ## Build the master image
	docker build -f build/Dockerfile --build-arg VERSION="$(DOCKER_VERSION)" --target master -t netaro-master:ci .

docker-awg: ## Build the AWG image
	docker build -f build/awg.Dockerfile -t netaro-awg:ci .

compose-check: ## Validate all Compose profiles
	docker compose -f build/compose.yml --project-directory . --profile master --profile vpn --profile create-awg config --quiet
