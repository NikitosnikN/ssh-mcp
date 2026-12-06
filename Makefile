.PHONY: build test race fuzz lint e2e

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
