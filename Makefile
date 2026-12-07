.PHONY: build test race fuzz lint e2e live

GO ?= go

build:
	$(GO) build -o bin/ssh-mcp ./cmd/ssh-mcp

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

# Needs docker; builds an ubuntu sshd image and drives the real binary.
e2e:
	$(GO) test -tags e2e -count=1 -v ./test/e2e/...

# Real host: SSH_MCP_LIVE_HOST=user@addr SSH_MCP_LIVE_KEY=~/.ssh/key make live
live:
	$(GO) test -tags live -count=1 -v ./internal/livetest/...
