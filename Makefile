GO ?= go
GOBIN_DIR := $(shell $(GO) env GOPATH)/bin

.PHONY: all build vet fmt fmt-check test test-short race cover lint vuln check clean

all: check

build:
	$(GO) build ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(git ls-files '*.go')

fmt-check:
	@out="$$(gofmt -l $$(git ls-files '*.go'))"; \
	if [ -n "$$out" ]; then echo "gofmt needed for:"; echo "$$out"; exit 1; fi

# Unit tests that do not need a real browser (mirrors the CI "-short" run).
test-short:
	$(GO) test -count=1 -short ./...

test:
	$(GO) test -count=1 ./...

# Requires CGO and a C compiler (same as CI on ubuntu-latest).
race:
	CGO_ENABLED=1 $(GO) test -race -count=1 -short ./...

cover:
	$(GO) test -count=1 -short -coverprofile=cover.out ./...
	$(GO) tool cover -func=cover.out | tail -n 1

lint:
	$(GOBIN_DIR)/staticcheck ./...

vuln:
	$(GOBIN_DIR)/govulncheck ./...

check: fmt-check vet build test-short

clean:
	rm -f cover.out
