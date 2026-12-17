VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/tylers3666/vigil/internal/version.Version=$(VERSION)
TARGETS := linux/amd64 linux/arm64 windows/amd64 windows/arm64

.PHONY: build test lint fmt up down cross

build:            ## Build agent and ingest for this machine into bin/
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/...

test:             ## Run unit tests with the race detector
	go test -race ./...

lint:             ## Run golangci-lint
	golangci-lint run

fmt:
	gofmt -w .

up:               ## Start the local dev stack
	docker compose -f deploy/docker-compose.yml up --build -d

down:
	docker compose -f deploy/docker-compose.yml down

cross:            ## Build the agent for every supported OS/arch into dist/
	@for target in $(TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; ext=""; \
		if [ "$$os" = windows ]; then ext=.exe; fi; \
		echo "building agent $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/vigil-agent-$$os-$$arch$$ext ./cmd/agent || exit 1; \
	done
