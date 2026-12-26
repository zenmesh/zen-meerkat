# zen-meerkat — standalone multi-stage build (repo root context).
# The generation string is stamped from the committing HEAD via VCS_REVISION
# (the builder context has no .git, so automatic VCS stamping cannot fire —
# a plain build would report unknown-generation; the runbook law requires
# the receipt/binary to carry the commit identity).
# The builder is DIGEST-PINNED (supply-chain law: the released binary's
# toolchain is the pinned image, not a floating tag; security.yml verifies
# the pinned builder's Go version is never older than go.mod's directive).
# Bump deliberately, by digest.
ARG BUILDER_IMAGE="golang@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d" # golang:1.27-alpine
ARG ALPINE_VERSION=3.21

FROM ${BUILDER_IMAGE} AS builder
RUN apk add --no-cache git
WORKDIR /src

# Dependency layers first: go.mod/go.sum alone cache the module download.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VCS_REVISION=unknown-generation
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X github.com/zenmesh/zen-meerkat/internal/qualify.stampedGeneration=${VCS_REVISION}" \
    -o /out/zen-meerkat ./cmd


# The OPTIONAL correlation module (correlate.enabled=true in the chart):
# the plugin loader uses dlopen, which requires CGO — the correlate binary
# builds CGO_ENABLED=1 (musl) and ships beside the core server. The core
# install never runs it (zero behavior change); the chart's correlate
# workload mounts the digest-pinned adapter library and runs this binary.
FROM ${BUILDER_IMAGE} AS correlate-builder
RUN apk add --no-cache git gcc musl-dev     && adduser -D -s /bin/sh zenuser
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY plugin/ ./plugin/
# THE PLUGIN UNIFICATION LAW: the host binary and the plugin must compile
# the shared packages with IDENTICAL fingerprints - the -tags flag is part
# of every package's build context in an invocation, so BOTH builds pass
# the same tag (an unused tag still changes the fingerprint and breaks the
# type unification across dlopen).
RUN CGO_ENABLED=1 go build -tags correlateplugin -trimpath -o /out/zen-meerkat-correlate ./cmd/zen-meerkat-correlate \
    && CGO_ENABLED=1 go build -tags correlateplugin -buildmode=plugin -trimpath -o /out/trivy-adapter.so ./plugin/trivy

FROM alpine:${ALPINE_VERSION}
# Upgrade base packages to the latest patched point releases within the
# pinned minor (the floating base tag can lag a fix by one busybox patch;
# the vulnerability scan gate fails the build on HIGH+CRITICAL).
RUN apk --no-cache upgrade \
    && apk --no-cache add ca-certificates tzdata \
    && adduser -D -s /bin/sh zenuser
WORKDIR /home/zenuser
COPY --from=builder /out/zen-meerkat ./zen-meerkat
# the OPTIONAL correlation module artifacts (the chart's correlate workload
# runs the correlate binary; the adapter .so is digest-pinned by the values
# and the loader refuses unpinned loads)
COPY --from=correlate-builder /out/zen-meerkat-correlate ./zen-meerkat-correlate
COPY --from=correlate-builder /out/trivy-adapter.so ./adapters/trivy-adapter.so
USER zenuser
EXPOSE 8080 9090
ENTRYPOINT ["/home/zenuser/zen-meerkat"]
