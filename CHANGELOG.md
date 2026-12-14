# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] — 2026-12-14

### Dependencies (modernization)
- **The Kubernetes stack modernized**: controller-runtime v0.19.3 → v0.22+,
  k8s.io api/apimachinery/client-go v0.31.x → v0.37.4, with the structured-
  merge-diff v6 and the updated sigs.k8s.io support libraries. The coordinated
  bump compiles and passes the full test suite without API changes — the
  CRD store, the webhook, and the reconcilers use the stable client APIs.
- github.com/prometheus/client_golang v1.25.0.
- golang.org/x/tools v0.54.0 (the govulncheck tool directive's dependency).

### Security
- govulncheck runs through a Go tool directive (x/vuln v1.11.0 pinned in
  go.mod): the analyzer version updates with the module toolchain instead
  of the workflow's install pin. The scan is clean on go1.27.5.

## [Unreleased]

### Dependencies (modernization)
- **The Kubernetes stack modernized**: controller-runtime v0.19.3 → v0.22+,
  k8s.io api/apimachinery/client-go v0.31.x → v0.37.4, with the structured-
  merge-diff v6 and the updated sigs.k8s.io support libraries. The coordinated
  bump compiles and passes the full test suite without API changes — the
  CRD store, the webhook, and the reconcilers use the stable client APIs.
- golang.org/x/tools v0.54.0 (the govulncheck tool directive's dependency).


## [0.2.1] — 2026-12-10

### Fixed
- **Security**: bumped `golang.org/x/net` v0.62.0 → v0.64.0, clearing
  CVE-2026-97044 and CVE-2026-97047 flagged in the 0.2.0 image by Artifact
  Hub's public security report (both unscored/UNKNOWN severity, fix
  available). The module's dependency set now scans clean with no
  unfixed vulnerabilities.

## [0.2.0] — 2026-12-10

### Changed
- **Storage**: durable state now persists as Kubernetes custom resources
  (`meerkat.zen-mesh.io/v1alpha1` ThreatEvent / CollectorRun); SQL/Postgres
  storage is retired. Outside Kubernetes the service runs an honest
  in-memory store (events lost on restart, logged loudly). The chart
  installs the CRDs and least-privilege RBAC — no external database.
- **Redis is optional**: without `REDIS_URL` it is never contacted (in-process
  caches only); it remains available for shared caching across replicas and
  the opt-in invalidation grant.
- **Search**: `total` is the honest global matched-count for the filter; the
  returned page is the `limit+offset` window of the match set (both stores).
- **Dependencies**: `golang.org/x/net` bumped through 0.57.0 → 0.60.0 →
  0.62.0 (GO-2026-6617 HPACK encoder race; CVE-2026-78661 HTML DoS, HIGH,
  reachable via the HTTP client's HTML parsing path).
- **Documentation**: AUTHORITY.md rewritten as a public scope/authority
  document; internal program vocabulary removed from public surfaces.

### Security
- Dependency bumps above were driven by the CI security gates
  (govulncheck + trivy).

## [0.1.0] — 2026-12-08

First public release.

### Added
- Threat-intelligence collection: NVD 2.0, CISA KEV, GitHub Security
  Advisories; EPSS enrichment (official bulk dataset first, paginated API
  fallback with partial-coverage labeling).
- Read-only HTTP API + bounded MCP surface (JSON-RPC 2.0) + CLI
  (`serve`, `qualify`, `events`, `event`, `version`).
- Deterministic qualifier: 30-check battery (API battery + 27-probe
  injection battery) against the real handlers, generation-bound
  `qualreceipt/v1` receipts with a canonical digest bound to the
  operation-registry surface.
- CockroachDB/PostgreSQL store with embedded idempotent migrations;
  SQL-side search filtering with real pagination and honest global counts.
- Opt-in least-privilege cache invalidation (disabled by default;
  explicit pattern allowlist; bounded effects; atomic rate-limit
  acquisition).
- CI: build/vet/gofmt/race tests, qualifier-receipt gate, govulncheck,
  image build + in-container battery, SPDX SBOM.
- Gated release automation (tag-triggered; candidate-bound receipts;
  GHCR provenance + SBOM; anonymous verification steps).

### Security
- Standalone-safe defaults: cache invalidation disabled (zero deletes on
  the configured Redis), demo ports loopback-bound, request/response
  bounds everywhere, parameterized SQL with escaped terms.
- Contract compatibility of the qualification receipt proven by an
  offline differential harness (refusal parity, canonical digest/bytes
  equality, migration parity).
