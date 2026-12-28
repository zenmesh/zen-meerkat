<p align="center"><img src="docs/assets/zen-meerkat-logo.png" alt="Zen Meerkat logo" width="90"></p>

# zen-meerkat

[![Release](https://img.shields.io/github/v/release/zenmesh/zen-meerkat)](https://github.com/zenmesh/zen-meerkat/releases/latest)
[![CI](https://github.com/zenmesh/zen-meerkat/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zenmesh/zen-meerkat/actions/workflows/ci.yml?query=branch%3Amain)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/zenmesh/zen-meerkat)](go.mod)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-CRD--native-326CE5)](docs/assets/zen-meerkat-demo.gif)

Threat intelligence that reads the feeds so you don't have to: **NVD CVEs,
CISA KEV, GitHub Security Advisories, EPSS exploit-probability scores** —
normalized, deduplicated, risk-scored, and served over a read-only HTTP API,
MCP, and CLI. Runs as a Kubernetes controller with CRD-native storage —
**no database, no operator, no accounts**.

![zen-meerkat demo — real terminal recording on a disposable kind cluster: threat events stored as CRs, health check, live KEV search, real CISA KEV enrichment, the 33-check qualifier passing from inside the pod, and the cluster deleted](docs/assets/zen-meerkat-demo.gif)
*Real terminal recording (~27s): a disposable kind cluster running Trivy Operator and zen-meerkat from the published chart (0.2.7). Trivy Operator scanned every workload and found **890 distinct CVEs**; zen-meerkat's collectors ran against the live NVD, CISA KEV and GitHub Advisory feeds. Typed commands, live outputs: the VulnerabilityReports, one command — `kubectl zen-meerkat kev list`, just a kubeconfig — and its ranked table of the actively-exploited subset with the affected workloads and fixed-in versions, closing with the footer that names the enrichment source and the collector freshness. Cut from the recording (and disclosed here): the cluster, Trivy Operator and chart setup, and the scan and collector waits. Nothing else is staged — every row and number is the live output of the released 0.2.7 binaries.*

**Status: 0.2.11, released (Apache-2.0).** The code is real and tested
(deterministic qualifier, 33-check battery, adversarial injection probes,
contract-differential receipt law, live-feed-tested ingestion). Verify the
qualifier receipt of the release you pull before relying on it — see
[LIMITATIONS](#limitations-and-honest-scope) first.

zen-meerkat is developed as part of [Zen Mesh](https://zen-mesh.io) and ships
as an independent OSS component. It reports **facts and observations**
about vulnerabilities — it is deliberately **not** a vulnerability-policy or
remediation engine (see [AUTHORITY.md](AUTHORITY.md)).

## What it does

| Capability | Sources / behavior |
|---|---|
| CVE collection | NVD 2.0 API — recent CVEs with CVSS v3.1 scores (retry + rate-limit handling; API key optional) |
| Known exploitation | CISA KEV catalog — actively-exploited flags, required action metadata |
| Ecosystem advisories | GitHub Security Advisories (token optional, higher rate limits) |
| EPSS enrichment | FIRST.org EPSS scores (official bulk dataset; paginated API fallback with partial coverage labeled), refreshed daily, cached in-process. Scores are observations — `epss: 0` means *no EPSS observation*, not a measured zero |
| Normalization | Deduplication by source checksum, severity/categorization normalization |
| Risk scoring | Composite score: CVSS base × KEV override × EPSS weighting (deterministic, explainable) |
| Storage | Kubernetes CRDs — `meerkat.zen-mesh.io` `ThreatEvent` / `CollectorRun` resources (the CRDs ship with the chart); no external database |
| Caching | In-process caches (KEV catalog + EPSS dataset); Redis optional (shared caching across replicas / the opt-in invalidation grant) |
| Surfaces | HTTP API, MCP (JSON-RPC 2.0 — six read-only tools incl. the ranked KEV answer and the collector freshness receipts), CLI (`serve`, `qualify`, `kev list`, `events`, `event`, `version`) |
| Observability | Prometheus metrics (`:9090/metrics`), structured zap logging, health endpoint |

**Feed currentness posture:** every collector records its OWN run row
(status, counts, duration, error) — a failing feed is visible per-feed on
`GET /api/v1/collectors/status`, and a cycle with any failed feed reports
`partial` naming the feeds. The `internal/currentness` law (CURRENT / STALE
/ UNAVAILABLE / AUTH_BLOCKED / RATE_LIMITED / UNKNOWN) is implemented and
unit-tested as the state vocabulary; resolving per-feed rows into these
states on the API is on the roadmap — today a feed failure surfaces as run
status and metrics, not as a per-feed state field.

## Requirements

- **Durable mode (`serve` in Kubernetes):** a Kubernetes cluster — that's all. Events are stored as `meerkat.zen-mesh.io` `ThreatEvent` / `CollectorRun` custom resources (the CRDs ship with the chart; `kubectl get threatevents` works out of the box). No databases, no operators, no accounts, no hosted service.
- **Local demo (compose / `go run`):** an honest **in-memory store** — everything works, but events are lost on restart (logged loudly at startup).
- Redis is **optional** (shared caching across replicas or the opt-in invalidation grant); not contacted unless configured.

## Quickstart

### 1. Zero-dependency fixture qualification (30 seconds)

Runs the REAL API handlers in-process against the qualification fixture store
(no database, no feeds, no network):

```console
$ go run ./cmd qualify --in-process
{
  "version": "qualreceipt/v1",
  "product": "zen-meerkat",
  "generation": "f7e4ea9…",
  "environment": "in-process",
  "checks": [ … 33 checks … ],
  "pass": true
}
```

Exit code 0 only on pass. The receipt is generation-bound (built from the
committing HEAD) and carries a semantic digest of the operation surface, so a
stale receipt can never green a new generation.

### 2. Disposable local demo (real server, in-memory store, offline feeds)

```console
$ docker compose up -d --build        # meerkat only — no databases needed
$ go run ./cmd qualify --api http://localhost:28080
… battery against the REAL running deployment …
$ curl -s http://localhost:28080/health
$ docker compose down
```

Outside Kubernetes the demo runs the **in-memory store** (events are lost
when the container stops — logged loudly at startup); the durable store is
the CRD store, deployed by the chart inside Kubernetes.

`COLLECTORS_ENABLED=false` (the demo default) serves the API, MCP surface and
store with **zero outbound feed calls** — fixture-style qualification against
the real service path. Set `COLLECTORS_ENABLED=true` to run live collection.

### 3. Run in Docker — the published image (no Kubernetes needed)

Kubernetes is only required for **durable** CRD storage. The published
image runs the full service standalone on the honest in-memory store —
no cluster, no databases, no Redis:

```console
$ docker run --name meerkat --rm -p 127.0.0.1:8080:8080 \
    -e COLLECTORS_ENABLED=false ghcr.io/zenmesh/zen-meerkat:0.2.11
# startup logs the storage mode loudly:
#   WARN No in-cluster identity: durable CRD storage unavailable —
#   running with the IN-MEMORY store (events are lost on restart).
$ curl -s localhost:8080/health | jq .status
$ docker exec meerkat ./zen-meerkat qualify --api http://localhost:8080
# exit 0 — the 33-check battery against the REAL running deployment
```

Add `-e COLLECTORS_ENABLED=true` to collect live feeds (a first cycle
pulls ~2,000 events in seconds; they live only while the container
runs). Keep the port loopback-bound — the surfaces are unauthenticated
by design. For durable storage, deploy the chart (below).

### 4. Run with live feeds

**In Kubernetes (durable CRD storage):** install the chart (see below) —
the deployment collects live feeds by default and stores events as
`ThreatEvent` resources.

**Outside Kubernetes (local `serve`, live feeds):** no in-cluster identity
means the honest **in-memory store** (events are lost on restart — logged
loudly at startup):

```bash
export COLLECTORS_ENABLED=true
export LISTEN_ADDR=127.0.0.1:8080            # bind loopback by default; see Security
export METRICS_LISTEN_ADDR=127.0.0.1:9090
# optional, higher feed rate limits:
export NVD_API_KEY=...
export GITHUB_TOKEN=...
go run ./cmd serve
```

### Kubernetes (Helm chart)

A digest-pinned chart ships with each release. The chart installs the CRDs
and the least-privilege RBAC — there is nothing else to provision:

```console
helm upgrade --install zen-meerkat oci://ghcr.io/zenmesh/charts/zen-meerkat \
  --version 0.2.11 --namespace zen-meerkat --create-namespace
```

The chart references every credential from an existing Secret (never
renders them), keeps the Service `ClusterIP`, runs non-root with a
read-only root filesystem, and leaves cache invalidation disabled unless
you explicitly grant patterns. An HTTP chart index ships on every GitHub
release (`index.yaml`), and the chart metadata carries Artifact Hub
annotations.

### Verifying release artifacts (cosign, keyless)

Release images are signed keylessly (Sigstore OIDC, identity constrained
to this repository's release workflow); the release fails if the
signature is missing, and an SPDX SBOM is attested to the published
digest. Verify before installing:

```console
cosign verify \
  --certificate-identity-regexp '^https://github\.com/zenmesh/zen-meerkat/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/zenmesh/zen-meerkat@<digest>
```

Chart versions from 0.2.12 on are also PGP-signed: the provenance file
ships beside the chart on the OCI artifact and the release assets, and
`helm pull --verify` checks it against the published signing key. See
[docs/security/chart-signing.md](docs/security/chart-signing.md) for the
fingerprint and the verification commands.

See [docs/security/supply-chain.md](docs/security/supply-chain.md) for the
full artifact inventory and verification steps.

### Docker image

```bash
docker build --build-arg VCS_REVISION=$(git rev-parse HEAD) -t zen-meerkat:local .
docker run --rm zen-meerkat:local version          # prints the stamped generation
docker run --rm zen-meerkat:local qualify --in-process
```

The image is multi-stage (`golang:1.27-alpine` builder, non-root
`alpine:3.20` runtime, `zenuser`), builds with `-trimpath` and stamps the
generation from the committing HEAD via `VCS_REVISION` (container builds have
no `.git`; a plain build would honestly report `unknown-generation`).

## The Grafana dashboard — KEV action queues

A ready-made Grafana dashboard + a small backend datasource plugin ship
with the repo: the three `kev list` queues (KEV ranked / **no-fix —
workaround** / **fixable — upgrade**) as tables, joined from Trivy
Operator VulnerabilityReports against the CISA KEV catalog and EPSS by
the optional correlation module.

```bash
# the datasource plugin: unpack the release zip into the plugins dir
# (or run the pre-installed image ghcr.io/zenmesh/zen-meerkat-grafana:<version>)
python3 scripts/verify_release.py <version>     # verify the zip + signature + SBOM anonymously
# then import examples/observability/grafana-zen-meerkat-overview.json
# and point the Zen Meerkat datasource at the correlation module's API
```

The dashboard is honest about its state (an empty queue renders empty;
an unreachable module errors; a not-ready module names its state), and
the SCOPE panel carries the boundaries: a CVE missing can mean an
undetected package — never that none exist; FIXED IN is scanner-sourced;
the collector freshness is the trust gate. Full details:
[grafana-plugin/README.md](grafana-plugin/README.md) and
[examples/observability/README.md](examples/observability/README.md).

## Configuration

| Variable | Default | Description |
|---|---|---|
| `REDIS_URL` | — (empty = disabled) | Optional Redis address (shared caching / the opt-in invalidation grant); never contacted when unset |
| `REDIS_PASSWORD` | — | Redis password (optional) |
| `LISTEN_ADDR` | `:8080` | HTTP API + MCP listen address (set `127.0.0.1:8080` locally) |
| `METRICS_LISTEN_ADDR` | `:9090` | Prometheus metrics listen address |
| `COLLECTORS_ENABLED` | `true` | `false` = serve API/store with zero outbound feed calls |
| `POLL_INTERVAL_HOURS` | `1` | Collection cadence (values < 1 are corrected to 1 with a warning) |
| `NVD_API_KEY` | — | NVD API key (higher rate limits) |
| `GITHUB_TOKEN` | — | GitHub token (higher rate limits) |
| `MEERKAT_NAMESPACE` | `default` | Namespace for the CRD store (the chart sets it to the release namespace) |
| `MEERKAT_EVENT_TTL_SECONDS` | `0` (off) | Retention hint label on stored ThreatEvents — see [Retention](#retention-crd-storage) |

> The legacy `PORT`/`METRICS_PORT`/`TLS_ENABLED` variables **do not exist** — <!-- retired-token-exempt -->
> older documentation listed them; the actual knobs are the listen addresses
> above, and TLS is expected to terminate at a fronting proxy.

### Retention (CRD storage)

`ThreatEvent` resources are **idempotent upserts per advisory ID**
(CVE-…/GHSA-…): a re-collected advisory updates its resource in place, so
the store grows with *distinct advisories*, not with collection cycles.
Because of the upsert, `metadata.creationTimestamp` is **first-seen** —
never treat it as a retention clock. Every write stamps a last-seen
annotation instead:

```
meerkat.zen-mesh.io/last-seen-at: "<RFC3339 timestamp>"
```

`CollectorRun` records are **one per collection cycle per collector**
(~72/day at the default cadence with three collectors) and always need an
explicit bound.

Setting `MEERKAT_EVENT_TTL_SECONDS` (default `0` = off) stamps each
`ThreatEvent` with an additional retention hint label:

```
meerkat.zen-mesh.io/ttl-seconds: "<seconds>"
```

zen-meerkat **never deletes its own records** — both annotations are
machine-readable input for a cleanup controller. The ready-made
[zen-cleaner retention profiles](examples/zen-cleaner) turn them into
concrete, dry-run-first policies: age-based bounds for the run history,
per-severity windows measured from **last sighting** (an advisory still
being fed never ages out), and an explicit KEV window. A record without
the last-seen annotation is collected by nothing — fail closed.

### Cache invalidation (opt-in, least privilege)

By default this service **never deletes** anything on the configured Redis.
Enabling invalidation requires an explicit pattern allowlist you own:

| Variable | Default | Description |
|---|---|---|
| `CACHE_INVALIDATION_ENABLED` | `false` | Master gate; `false` = zero deletes |
| `CACHE_INVALIDATION_PATTERNS` | — | Comma-separated glob allowlist (required when enabled). `{component}` substitutes the event's components. Each pattern must have a literal non-wildcard prefix — bare `*` grants are refused at startup |

Behavior: ≤ 3 purges/hour/pattern (KEV events bypass), ≤ 1000 deletes per
cycle (bounded), failures propagate (a failed purge marks the collection run
`partial`).

The Zen-internal profile (deleting the internal consumer's `ai:*`
namespaces on critical events) is reproducible with exactly:

```bash
CACHE_INVALIDATION_ENABLED=true
CACHE_INVALIDATION_PATTERNS=ai:retrieval:cve:{component}:*,ai:retrieval:security:*,ai:answers:remediation:*
```

Only set this on a Redis where those namespaces are yours to delete.

## API

All endpoints are **unauthenticated** by design for internal deployment; do
not expose them beyond loopback/cluster-internal without an authenticating
proxy (see Security).

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | GET | Health + storage connectivity check (200 healthy / 503 degraded) |
| `/api/v1/threat-events` | GET | Recent events (`limit` ≤ 1000, `severity` filter) |
| `/api/v1/threat-events/search` | GET | Filtered search (`cve`, `severity`, `source`, `is_kev`, `q`, `limit`, `offset`) |
| `/api/v1/threat-events/{id}` | GET | Full event by ID (description, references, raw data) |
| `/api/v1/collectors/status` | GET | Collector run history + severity counts (24h window) |
| `/api/v1/collectors/run` | POST | Trigger a real collection run (one pending run; 429 if busy; 409 when collectors are disabled) |
| `/api/v1/enrich/cves` | POST | Batch CVE enrichment (EPSS + KEV + metadata, ≤ 1000 CVEs, 1 MiB body bound) |
| `/mcp` | POST | MCP JSON-RPC 2.0 (read-only tools: `health_get`, `threat_events_list`, `threat_events_search`, `threat_event_get`, `kev_events_ranked`, `collectors_status`) |
| `/metrics` | GET | Prometheus metrics |

Example:

```console
$ curl -s 'http://127.0.0.1:8080/api/v1/threat-events/search?q=log4j&limit=5'
{"events":[{"id":"CVE-2021-44228","title":"…","severity":"critical","cvss":10,"is_kev":true,…}],
 "count":1,"limit":5,"offset":0,"total":1}
```

`total` is the honest **global matched-count** for the filter — it is not
bounded by the page; only the returned `events` are (the window
`offset..offset+limit` of the match set).

The enrich response carries the same honesty: `epss` is `null` when no
EPSS observation exists — never a measured zero — and `kev_catalog`
names the entries count and the source so a consumer can check the
catalog loaded before trusting `is_kev` verdicts.

## Verify this release

One command, anonymously — no account, no clone:

```bash
python3 scripts/verify_release.py 0.2.11           # human-readable summary
python3 scripts/verify_release.py 0.2.11 --json    # machine-readable (per-check pass/fail)
```

The released artifacts prove themselves: archive hashes against
`checksums.txt`, the chart archive against its published sha256, the
image digest the tag resolves to against the digest pinned in the
release notes, the keyless signature (identity constrained to this
repository's release workflow), the SPDX SBOM attestation bound to the
image digest, and the source commit the release was built from.

Exit 0 only when every check passed. A missing tool (cosign, for
example) is reported as PARTIAL with the skipped checks named — absence
of a check is never a pass.

## Qualification law

`zen-meerkat qualify` is the product-owned deterministic qualifier:

- `--in-process` runs the 33-check battery (API battery + 3 API-semantic + 27-probe injection
  battery) against the REAL handlers over the fixture store — zero
  dependencies;
- `--api URL` runs the same battery against a RUNNING deployment over HTTP;
- the receipt (`qualreceipt/v1` envelope) is generation-bound, carries the
  operation-registry digest, and is emitted only after passing the envelope
  validation law (an invalid receipt can never print as `pass: true`).

Fixture qualification proves surface semantics; it is NOT live-feed or
live-cluster evidence and is never presented as such.

## Architecture notes

- **One mux law**: the API route table lives in exactly one place and is
  shared verbatim by `serve`, the MCP transport (synthetic requests to the
  real handlers — backend parity by construction) and the in-process
  qualifier — the surfaces cannot drift.
- **Bounded outbound posture**: the shared HTTP client enforces timeouts, a
  TLS 1.2 floor, optional rate limiting, and retry (429/5xx/transport only,
  body-replayability-aware). Feed response decodes are byte-bounded.
- **Event IDs** (`CVE-…`, `GHSA-…`) are the primary keys; deduplication uses
  per-source checksums; storage is an idempotent upsert (a re-collected
  event updates its resource in place).

## Security

- The service carries **no authentication layer**: it is designed for
  cluster-internal / loopback deployment behind an authenticating front.
  For any shared or semi-public exposure, put an authenticating reverse
  proxy in front and bind loopback (`LISTEN_ADDR=127.0.0.1:8080`).
- `POST /api/v1/collectors/run` and `/api/v1/enrich/cves` are
  mutation-shaped endpoints (collection/enrichment of Meerkat's OWN store —
  never external effects); they are unauthenticated like the rest of the API.
- Secrets (`NVD_API_KEY`, `GITHUB_TOKEN`, `REDIS_PASSWORD`) are read from the
  environment; nothing is logged at any level. In Zen-managed profiles,
  credentials live in governed secrets custody — this standalone profile uses
  plain environment variables and says so.
- Please report vulnerabilities privately — see
  [SECURITY.md](SECURITY.md) (no public issue for security reports).

## Limitations and honest scope

- **Early 0.x**: 0.2.11 is current; expect API and storage changes between
  0.x releases (see [CHANGELOG.md](CHANGELOG.md)). Licensed
  [Apache-2.0](LICENSE).
- **No per-feed currentness on the API yet** (the law library exists; the
  exposure is roadmap — see above).
- **Search pagination is windowed per request**: the returned page is
  bounded by `limit+offset`; `total` is the global matched-count for the
  filter.
- **Risk scores are deterministic heuristics** (CVSS/KEV/EPSS composition) —
  they are observations to inform triage, not policy decisions.
- **Redis is optional**: without `REDIS_URL` the service never contacts it
  (KEV/EPSS caches are in-process); Redis only adds shared caching across
  replicas or the opt-in invalidation grant.
- **Cache invalidation is opt-in and least-privilege** (see below): the
  default deletes NOTHING on the configured Redis. A Redis this service
  shares with other applications is never touched unless you grant an
  explicit pattern allowlist you own.
- **Search filters apply in the query** with real pagination and an honest
  global `total`.
- Feed coverage follows the sources' own terms and rate limits; enrichment
  facts are observations, not a completeness guarantee.

## MCP — the agent surface

The MCP server rides the same process: `POST /mcp` speaks JSON-RPC 2.0
and exposes six read-only tools. No generic fetch/shell/SQL tool exists;
every tool call is a synthetic request to the same handlers the HTTP API
serves — one implementation, two transports.

| Tool | What it answers |
|------|-----------------|
| `health_get` | the service health and the storage mode (CRD-backed vs in-memory) |
| `threat_events_list` | the most recent advisories held, with the composite risk score |
| `threat_events_search` | the advisory slice by CVE, severity, source or KEV membership |
| `threat_event_get` | one full advisory: references, components, timestamps, actions |
| `kev_events_ranked` | **the actively-exploited answer**: the CISA KEV-listed advisories in the store, ordered by the composite risk score (highest first). Honest absence: an empty list means none were collected yet, never that none exist. The store events do NOT carry fixed-version state — the fix/no-fix split (scanner-sourced, the `--no-fix` filter) lives in the `kev list` CLI command, which walks Trivy Operator VulnerabilityReports client-side |
| `collectors_status` | **the collector freshness receipts**: per collector — status (success/partial/failed), events collected vs stored, duration — read this before trusting any advisory answer |

Client config (any MCP client):

```json
{"mcpServers": {"zen-meerkat": {"url": "http://127.0.0.1:8080/mcp"}}}
```

**Read-only in this slice**: there is no delete/patch/apply path in the
MCP surface; the agent's authority is exactly the operator's RBAC — the
server adds no privilege of its own. Unlistable state is honest
(`skipped`/empty answers, never a clean-looking zero).

> **Release note:** the full six-tool surface ships in 0.2.9 —
> `kev_events_ranked`, `collectors_status` and the 2025-03-26 protocol
> version included. The prior releases (0.2.8 and earlier) serve the four
> core tools over 2024-11-05.

## Related documentation

- [AUTHORITY.md](AUTHORITY.md) — what Meerkat is and is not (facts-only authority)
- [docs/RUNBOOK.md](docs/RUNBOOK.md) — operations, qualification, building
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)

## One-command cluster KEV report

```bash
kubectl zen-meerkat kev list          # the one command — just your kubeconfig
kubectl zen-meerkat kev list --no-fix   # the "in KEV, no fix reported" set (vendor workaround + revisit date, not an upgrade ticket)
kubectl zen-meerkat kev list --fixable  # the actionable urgent set (a fix exists — the upgrade ticket goes out now); with --fail-on-kev it gates on the fixable rows only
```

The plugin discovers the zen-meerkat Service by its chart label and
reaches the API through the Kubernetes API server's service-proxy
subresource with your kubeconfig identity — no port-forward, no flags.
The same binary also runs standalone (`zen-meerkat kev list`) and
through the zen dispatcher (`zen meerkat kev list`); `--server URL`
overrides discovery for non-standard installs.

The one-command path needs, on the zen-meerkat Service's namespace, the
read identity to have: `services` `get`/`list`, and `create` on
`services/proxy` (the API server forwards your request to the Service).
Without those permissions the plugin says so in-band and falls back to
reading the ThreatEvent CRs directly (needs `threatevents` read); the
footer always names which source it used.

Walks every Trivy Operator VulnerabilityReport in the cluster, enriches the
CVEs with zen-meerkat (CISA KEV status, EPSS, composite risk score), and
prints the actively-exploited subset ranked by composite score:

```
CVE                CVSS   EPSS    SCORE  KEV SINCE              FIXED IN           WORKLOADS  NAMESPACES
----------------------------------------------------------------------------------------------------------------------
CVE-2022-0342      9.8    -       100.0  2022-02-15             1.1                2          2

2 CVEs scanned · 1 KEV-listed · 8 namespaces scanned · 0 skipped · 2 Trivy reports · enrichment source: threatevent-crs · meerkat data: fresh
```

Read-only: nothing is written to the cluster or to meerkat. Requires Trivy
Operator (the scan reports) and a reachable zen-meerkat (the enrichment —
`--server URL`, the in-cluster Service discovery, or the ThreatEvent CRs as
the offline fallback; the source used is always stated in the footer).
Honest absence: no Trivy reports is reported as exactly that — never as "no
vulnerabilities". `--fail-on-kev` turns the report into a CI gate (exit 1
when a KEV CVE is present). The Kyverno enforcement companion:
[examples/kyverno](examples/kyverno).
