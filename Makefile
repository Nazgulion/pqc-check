# Build, test and release tasks for pqc-check. Run `make help` for a list.

GIT_VERSION := $(shell git describe --tags --dirty 2>/dev/null | sed 's/^v//')
VERSION     ?= $(if $(GIT_VERSION),$(GIT_VERSION),dev)
LDFLAGS     := -s -w -X github.com/Nazgulion/pqc-check/internal/scan.Version=$(VERSION)

.PHONY: help build test lint lab lab-down dist clean

help: ## list the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

build: ## build bin/pqc-check for this machine
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/pqc-check ./cmd/pqc-check

test: ## vet (Linux and Windows) and run the tests; no network needed
	go vet ./...
	GOOS=windows go vet ./cmd/...
	go test ./...

lint: ## run staticcheck
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...

lab: build ## test against Docker servers with known PQC setups
	./testlab/run.sh

lab-down: ## stop the test lab
	cd testlab && docker compose down -v

dist: ## release archives for every platform into dist/, e.g. make dist VERSION=1.0.0
	./scripts/dist.sh $(VERSION)

clean: ## remove build output
	rm -rf bin dist
