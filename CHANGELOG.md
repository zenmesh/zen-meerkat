# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.11] — 2026-12-27

### Added

- **The Grafana datasource plugin** (`grafana-plugin/` + `internal/grafanads/`): the action queues as Grafana tables, served from the correlation module's canonical queue API. Scanner-agnostic by design — the plugin speaks the versioned queue schema only; Trivy, Grype, or Kubescape adapters all feed the same contract and the plugin does not change. The query editor takes three enumerated selectors (queue, severity buckets, EPSS buckets) and no free-form input. Empty renders empty; unreachable renders an error; a not-ready module renders empty with its state named; counts-vs-tables disagreements are named in the frame. The optional bearer token lives in Grafana's encrypted secure JSON store.
- **The canonical queue schema is versioned and golden-pinned** — the `/v1` API stamps `schema_version` and the scanner identity on every response (`internal/correlate/testdata/canonical-queue-schema-v1.json` is the contract artifact; the datasource consumes it in CI). A breaking schema change is a version bump with a new golden, never a silent drift.
- **The release chain covers the plugin**: the release publishes the plugin zip (sha256, keyless cosign signature + certificate, SPDX SBOM) and the `zen-meerkat-grafana` image variant (Grafana with the plugin pre-installed, multi-arch, keyless-signed); `scripts/verify-release.sh` verifies the zip, its signature, and its SBOM anonymously.

### Changed

- **The dashboard's action-queue tables render through the datasource plugin** — the Infinity JSON datasource path is kept as the documented legacy fallback (its backend JSON parser is a stub in current Grafana releases and cannot render the tables on Grafana 13+). The `# Grafana datasource` README documents both install paths.

## [0.2.10] — 2026-12-25

### Added

- **`kev list --no-fix`** — the "in KEV, no fix reported for the scanned artifacts" operational set (vendor workaround + revisit date, not an upgrade ticket). An empty `FixedIn` is a scanner-sourced fact, never feed data. (#53)
- **`kev list --fixable`** — the complement: the actionable urgent set (a fix exists — the upgrade ticket goes out now). Composable with `--fail-on-kev`: the CI gate then fires on the fixable rows only — page when there is something actionable, stay silent on the unfixable set. Mutual exclusivity enforced at usage (#54).
- **The honest-scope notes in the kev report** — the footer and the JSON (`KevReport.Notes`) now carry: the undetected-package boundary ("a CVE missing from the list can also mean an undetected package, never that none exist") and the fix-data boundary ("the FIXED IN column is scanner-sourced; meerkat's enrichment does not carry fix data"). (#53)

### Fixed

- **The FIXED IN cell states the absence**: an empty fixed version now renders `no fix listed` instead of a blank that reads as not-applicable. (#53)

### Credit

- The set was proposed with disclosure by a Runtimez engineer on the discuss.k8s.io thread — field reports from real clusters shaped this release.

## [0.2.9] — 2026-12-23

### Added

- **The MCP flagship tools for agents** (#51): `kev_events_ranked` — the CISA KEV-listed advisories in the store, ordered by the composite risk score (highest first), honest about absence (an empty list means none were collected yet, never that none exist; the workload cross-reference stays in the `kev list` CLI, which walks Trivy Operator VulnerabilityReports client-side) — and `collectors_status` — the per-collector freshness receipts (status, events collected vs stored, duration) that answer "how current is meerkat's view" before any advisory answer is trusted. Every tool's description now states what it answers, its bounds and the honest-absence posture.

- **The MCP protocol version 2025-03-26** (from 2024-11-05) — the same JSON-RPC methods, the current wire version.

- **`ThreatEventSummary.riskScore`** — the composite risk score now rides the summary views (backward-compatible new JSON field), the ranking key the ranked views need.

### Fixed

- The MCP battery exercises the REAL degraded mode (the empty in-memory store — the same shape the server runs when the CRD store is unavailable) instead of a nil-store fiction; a description-quality law (every catalog entry ≥ 80 chars) is enforced by test.

## [0.2.8] — 2026-12-23

### Added

- **The last-seen retention clock** — every stored `ThreatEvent` upsert stamps `metadata.annotations["meerkat.zen-mesh.io/last-seen-at"]` (RFC3339, refreshed on every collection cycle, both the create and the update path). ThreatEvents are idempotent upserts per advisory ID, so `metadata.creationTimestamp` is FIRST-SEEN — retention that lets still-fed advisories live and ages them out only once the feed stops carrying them keys off this annotation, never off creation age. The clock is unit-tested for refresh on both paths.

- **The retention examples** (`examples/zen-cleaner/`): ready-made `ZenCleanerPolicy` profiles bounding the CRD store's growth — CollectorRun history bound (age, 30d), flat ThreatEvent bounds, per-severity windows measured from last sighting (critical 180d → low/unknown 14d, KEV excluded), the explicit KEV window (365d since last sighting), and the CEL conditional-retention profile (NOT KEV ∧ risk score < 70 ∧ unseen 90 days). All dry-run first; validated on a disposable cluster with real deletions and controller log receipts. Plus `examples/trivy/` (the Trivy Operator pairing walkthrough) and the `examples/zen-cleaner/README.md` retention guide.

- **The README Retention section + the Configuration rows**: `MEERKAT_NAMESPACE` and `MEERKAT_EVENT_TTL_SECONDS` documented in the main README; the growth model (idempotent upserts vs per-cycle CollectorRun records) and the `meerkat.zen-mesh.io/last-seen-at` / `ttl-seconds` annotations stated explicitly.

- **The Trivy pairing walkthrough** (`examples/trivy/`): install → `kubectl zen-meerkat kev list` → the read identity → the `--fail-on-kev` CI gate → honest absence.

## [0.2.7] — 2026-12-19

### Added
- **The one-command path: `kubectl zen-meerkat kev list` with just a
  kubeconfig.** The plugin discovers the zen-meerkat Service by its chart
  label (`app.kubernetes.io/name=zen-meerkat`; a name-contains fallback
  covers non-helm installs) and reaches the API through the Kubernetes
  API server's service-proxy subresource with the kubeconfig identity —
  no port-forward, no `--server` in the common path. `--server` stays as
  the explicit override; the ThreatEvent CR fallback stays; the footer
  still names the source. Discovery failure names exactly what was
  searched and the install command — absence is not a pass. RBAC
  honesty: a forbidden Services list or services/proxy create says so
  in-band and falls back to the CRs where readable. The README documents
  the exact permissions the one-command path needs.

## [0.2.6] — 2026-12-18

### Fixed
- **The plugin archives carry the LICENSE** (found by the krew-index
  submission): the index validator installs each archive and refuses one
  that does not extract a license file ("could not find license file
  among [zen-meerkat]"). Every platform tarball now ships LICENSE beside
  the binary; the release smoke asserts it.

## [0.2.5] — 2026-12-18
### Fixed
- **EPSS enrichment rebuilt on the per-CVE query path** (found by the
  0.2.4 cluster validation): the bulk scores host moved
  (epss.cyentia.com → epss.empiricalsecurity.com) and the new host refuses
  every client, so the bulk fetch died silently on every deployment; the
  fallback fetched the API's first id-ordered slice — an arbitrary CVE
  window that covered effectively none of the CVEs consumers ask about —
  and the enrich response presented the missing scores as `epss: 0`.
  Enrichment now queries the FIRST API for exactly the requested CVEs
  (`?cve=` lists, ≤100 per query); coverage is the answer set, never a
  slice. A query failure keeps scores honestly unobserved.
- **The enrich response's absence law**: `epss` is `null` when no EPSS
  observation exists — never a measured zero. The wire distinguishes
  "unobserved" from "0.0 observed" end to end (the API, the `kev list`
  CLI's nil handling, the min-epss filter).
## [0.2.4] — 2026-12-18

### Fixed
- **THE KEV ENRICHMENT CATALOG (the PG-244 correctness fix)**: every
  released chart (0.2.0–0.2.3) shipped a KEV store that never loaded —
  the enrich returned `is_kev: false` for actively-exploited CVEs.
  Disclosed plainly: **if you installed zen-meerkat 0.2.0–0.2.3 in
  Kubernetes, your KEV enrichment has been silently incomplete**. The
  catalog now loads from the collector's full CISA KEV fetch (1,850+
  entries) instead of the deduplicated store events; the enrich response
  carries `kev_catalog {entries, source}` so absence is checkable.
- **The CISA_KEV collector run row**: the collector name's underscore made
  its CollectorRun CR RFC 1123-invalid — the run row never recorded. The
  name is sanitized at the single mint site (the canonical mapping).
- The qualifier battery grew 30 → 33 checks (the collector run-name
  validity gate); the in-container smoke asserts the pass and a floor.
- The `kev list` CLI: the fallback reads the KEV-classified events by the
  honest label; the numeric score extraction accepts int64 and float64.

## [0.2.4] — 2026-12-18
### Added
- **Surface-registry conformance** (`c00c56f`): the unified operations law
  applied to this repo's operation table — unique names, method+path
  coherence, the mutation-truth law (a GET is never Mutable), unique MCP
  tools, and the CLI-without-API-binding refusal — with the conformance
  document (`surface-schema-v1.json`) pinned locally (this repo is PUBLIC;
  the SDK is PRIVATE — zero dependency preserved) and a **golden vector**:
  the local canonical form (recursive sorted-keys JSON, HTML-escape off,
  sha256) reproduces the SDK's pinned bytes and digest byte-exactly — three
  implementations (the SDK, zen-cleaner, zen-meerkat) provably share one
  digest algorithm.
- **The docs drift gates**: retired-token refuse (denylist as data,
  `scripts/retired-tokens.txt`; retirement-notes exempt and reported
  CHECKED), the inversion form (`guard_doc_tokens.py` — documented tokens
  must derive from the source and the chart: env vars, state names,
  Dockerfile args, values.yaml key paths), and the **defaults-truth
  check** (getEnv/getEnvInt second arguments vs every config table's
  Default column). Both gates ride CI (`published-docs`) and chart
  packaging; red-green proven.

### Fixed
- The RUNBOOK, the /oss card, and the docs overview no longer describe the
  retired SQL generation (the 12-15 five-surface sweep).

### Verified
- **The Kubernetes-stack modernization (0.2.2: client-go v0.31.x →
  v0.37.4) re-proven live at `c00c56f`** on a disposable cluster: the CRD
  store wrote and served **1,349 events** through the upgraded client
  (API count == kubectl count — independent paths agree), collector run
  rows recorded, label-selector queries correct, `/health` real store
  query, the in-pod qualifier **30/30**.

## [0.2.3] — 2026-12-15

### Fixed
- **Chart README**: the install example carried a leftover
  `--set database.existingSecret=zen-meerkat-db` from the SQL era — the
  flag matches nothing in this chart (storage is CRD-backed since 0.2.0,
  no external database). The example now reflects the plain install and
  states the retirement explicitly. Docs-only chart patch; the packaged
  README ships to Artifact Hub with this version.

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
