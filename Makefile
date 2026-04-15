# qplex-porter Makefile
# Requires: Go 1.22+, Docker (for enclave image), golangci-lint

MODULE   := github.com/qplex/porter
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  := -s -w \
	-X main.version=$(VERSION) \
	-X main.commit=$(COMMIT) \
	-X main.date=$(DATE)

BIN_DIR  := bin
HUB_BIN  := $(BIN_DIR)/hub
AGENT_BIN := $(BIN_DIR)/agent

.PHONY: all build hub agent test lint clean docker sign verify-deps help

all: build

## build: Compile hub and agent binaries
build: hub agent

hub:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(HUB_BIN) ./cmd/hub

agent:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(AGENT_BIN) ./cmd/agent

## test: Run unit and integration tests
test:
	go test -race -count=1 -timeout 120s ./...

## test-short: Run tests without integration tests
test-short:
	go test -short -race -count=1 ./...

## lint: Run golangci-lint
lint:
	golangci-lint run ./...

## tidy: Tidy and verify go modules
tidy:
	go mod tidy
	go mod verify

## verify-deps: Check all dependency hashes
verify-deps:
	go mod verify
	@echo "All dependency hashes verified."

## docker: Build all Docker images
docker: docker-hub docker-agent docker-enclave

docker-hub:
	docker build -f docker/hub.Dockerfile -t ghcr.io/qplex/porter-hub:$(VERSION) .

docker-agent:
	docker build -f docker/agent.Dockerfile -t ghcr.io/qplex/porter-agent:$(VERSION) .

docker-enclave:
	docker build -f docker/enclave.Dockerfile -t ghcr.io/qplex/porter-enclave:$(VERSION) .

## sign: Sign binaries with ECDSA-SHA3-256
sign: build
	@echo "Signing binaries..."
	@scripts/sign.sh $(HUB_BIN)
	@scripts/sign.sh $(AGENT_BIN)

## audit-verify: Verify audit log integrity
audit-verify:
	go run ./cmd/hub verify-audit --log $(AUDIT_LOG)

## clean: Remove build artefacts
clean:
	rm -rf $(BIN_DIR)
	go clean -cache

## install: Install Go dependencies
install:
	go mod download
	go mod verify

## dev: Run hub in development mode (no TLS, verbose logging)
dev: build
	$(HUB_BIN) --config configs/hub.yaml

help:
	@grep -E '^## ' Makefile | sed 's/## /  /'
