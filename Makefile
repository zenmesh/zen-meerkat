# zen-meerkat — developer entry points (CI mirrors these).

.PHONY: build test race coverage lint chart-lint chart-template image verify qualify fmt

GO=go

build:
	$(GO) build ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

# Coverage over the unit battery (mirrors the CI coverage report).
coverage: race
	$(GO) test -race -coverprofile=coverage.out -covermode=atomic ./...
	$(GO) tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run --timeout=5m

chart-lint:
	helm lint deploy/helm/zen-meerkat

chart-template:
	helm template zen-meerkat deploy/helm/zen-meerkat --namespace zen-meerkat

image:
	docker build --build-arg VCS_REVISION=$$(git rev-parse HEAD) -t zen-meerkat:local .

# The product-owned deterministic qualifier: the battery runs against the
# REAL handlers over the fixture store (zero dependencies).
verify qualify:
	$(GO) run ./cmd qualify --in-process

fmt:
	gofmt -w .
