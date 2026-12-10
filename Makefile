# Tool versions, pinned so local runs and CI agree. GOLANGCI_LINT_VERSION
# must match .github/workflows/ci.yaml.
GOLANGCI_LINT_VERSION := 2.16.0
GOVULNCHECK_VERSION   := v1.11.0

.DEFAULT_GOAL := help

.PHONY: help build test cover lint fmt fmt-check vuln tidy check hooks clean

help: ## List the targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Compile every package (a library: there are no binaries)
	go build ./...

test: ## Run the tests (PostgreSQL/RabbitMQ tests need Docker)
	go test -race -shuffle=on ./...

cover: ## Write a coverage profile to coverage.out and print the total
	go test -race -shuffle=on -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint: ## Run golangci-lint
	@golangci-lint --version | grep -q "version $(GOLANGCI_LINT_VERSION) " || \
		echo "warning: golangci-lint is not v$(GOLANGCI_LINT_VERSION) (the version CI uses)" >&2
	golangci-lint run

fmt: ## Format the Go code
	golangci-lint fmt

fmt-check: ## Fail on unformatted Go code
	golangci-lint fmt --diff

vuln: ## Check for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

tidy: ## Tidy go.mod and go.sum
	go mod tidy

check: lint vuln test ## What CI and the pre-commit hook check

hooks: ## Enable the versioned git hooks in .githooks/ for this clone
	git config core.hooksPath .githooks
	@echo "git hooks enabled (.githooks)"

clean: ## Remove coverage output
	rm -rf bin dist coverage.out
