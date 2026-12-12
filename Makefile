.PHONY: build dist test race fuzz lint e2e e2e-mock live

GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty)

build:
	$(GO) build -ldflags "-X main.version=$(VERSION)" -o bin/ssh-mcp ./cmd/ssh-mcp

# Release archives + SHA256SUMS in dist/ (what the Release workflow publishes).
dist:
	VERSION=$(VERSION) ./scripts/dist.sh

test:
	$(GO) test -count=1 ./...

race:
	$(GO) vet ./...
	$(GO) test -race -count=1 ./...

# FUZZTIME=2m make fuzz  (default 30s per target)
fuzz:
	./scripts/fuzz.sh

lint:
	golangci-lint run ./...

# The real binary (server, CLI, MCP) against the in-process SSH emulator; no
# docker. Also part of `make test` (skipped with -short).
e2e-mock:
	$(GO) test -count=1 -v ./test/e2emock/...

# Needs docker; builds an ubuntu sshd image and drives the real binary.
e2e:
	$(GO) test -tags e2e -count=1 -v ./test/e2e/...

# Real host: SSH_MCP_LIVE_HOST=user@addr SSH_MCP_LIVE_KEY=~/.ssh/key make live
live:
	$(GO) test -tags live -count=1 -v ./internal/livetest/...
