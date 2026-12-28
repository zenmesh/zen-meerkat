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

# The OPTIONAL Grafana datasource plugin (the dashboards' action-queue
# tables): a SEPARATE artifact — the meerkat image below does not carry
# it. Two install paths: the signed plugin zip attached to the release
# (GF_INSTALL_PLUGINS from a URL, or unpacked into the plugins dir), and
# this image variant — Grafana with the plugin pre-installed — for
# clusters that pull from a private registry. Same recipe both ways
# (esbuild module + gpx backend per arch), so the zip and the image
# cannot drift.
FROM node:26-alpine AS grafana-ds-frontend
WORKDIR /build
COPY grafana-plugin/package.json grafana-plugin/package-lock.json ./
# the lockfile pins the frontend dependency tree (supply-chain law: the
# module bundle is built from the locked versions, not whatever npm
# resolves today)
RUN npm ci
COPY grafana-plugin/build.mjs grafana-plugin/tsconfig.json ./grafana-plugin/
COPY grafana-plugin/src/ ./grafana-plugin/src/
RUN cd grafana-plugin && node build.mjs && mkdir -p /dist && cp dist/module.js /dist/module.js

FROM ${BUILDER_IMAGE} AS grafana-ds-backend
# TARGETARCH is a buildx-provided arg (multi-arch builds override it per
# platform); the default covers plain single-arch builds
ARG TARGETARCH=amd64
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
# CGO off: the datasource speaks plain HTTP (no dlopen, no plugin builds)
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags '-s -w' \
    -o /dist/gpx_zenmesh-zenmeerkat-datasource_linux_${TARGETARCH} ./cmd/zenmeerkat-grafana-ds

# The base is DIGEST-PINNED (the same supply-chain law as the builder
# image): the released grafana variant is exactly this Grafana build.
FROM grafana/grafana:13.3.2@sha256:81556409ba48b2b922e0adb69a2511337d8ba7578f11962eefa6149a2d815101 AS grafana-ds
# TARGETARCH must be re-declared per stage (ARG scope); buildx overrides
ARG TARGETARCH=amd64
# The plugin lives at /opt/grafana-plugins, NOT /var/lib/grafana/plugins:
# chart-managed grafana deployments mount a data volume over
# /var/lib/grafana, which would shadow anything baked into the image.
# Point grafana at this directory with GF_PATHS_PLUGINS (the chart's
# env); grafana's uid needs write access for GF_INSTALL_PLUGINS.
ENV GF_PATHS_PLUGINS=/opt/grafana-plugins
# the whole prep runs as root (the grafana image's passwd entry breaks
# USER 472 for RUN in this build); the runtime user is restored after
USER root
RUN mkdir -p /opt/grafana-plugins && chown -R 472:472 /opt/grafana-plugins
COPY --from=grafana-ds-frontend /dist/module.js /opt/grafana-plugins/zenmesh-zenmeerkat-datasource/module.js
COPY --from=grafana-ds-backend /dist/gpx_zenmesh-zenmeerkat-datasource_linux_${TARGETARCH} /opt/grafana-plugins/zenmesh-zenmeerkat-datasource/gpx_zenmesh-zenmeerkat-datasource_linux_${TARGETARCH}
COPY grafana-plugin/plugin.json /opt/grafana-plugins/zenmesh-zenmeerkat-datasource/plugin.json
COPY grafana-plugin/img/ /opt/grafana-plugins/zenmesh-zenmeerkat-datasource/img/
COPY grafana-plugin/README.md /opt/grafana-plugins/zenmesh-zenmeerkat-datasource/README.md
COPY LICENSE /opt/grafana-plugins/zenmesh-zenmeerkat-datasource/LICENSE
# THE SEED STEP: chart-managed grafana deployments mount a data volume
# over /var/lib/grafana (and often run a read-only root filesystem), so
# the plugin baked at /opt/grafana-plugins is seeded into the runtime
# plugins dir at every start, then grafana's normal entrypoint runs. The
# seed is idempotent; GF_INSTALL_PLUGINS keeps installing into the same
# writable dir.
RUN printf '#!/bin/sh\nmkdir -p /var/lib/grafana/plugins 2>/dev/null\ncp -r /opt/grafana-plugins/. /var/lib/grafana/plugins/ 2>/dev/null\nexec /run.sh "$@"\n' \
    > /zenmesh-plugin-seed.sh && chmod +x /zenmesh-plugin-seed.sh && chown 472:472 /zenmesh-plugin-seed.sh
USER 472
ENTRYPOINT ["/bin/sh", "/zenmesh-plugin-seed.sh"]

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
