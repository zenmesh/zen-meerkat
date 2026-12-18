# zen-meerkat RUNBOOK

Operator-facing runbook for the threat-intelligence event bus. Grounded in
`cmd/main.go` at HEAD; the authority boundary this service operates under is
[../AUTHORITY.md](../AUTHORITY.md) (security-observability data plane — never
policy, remediation, or custody authority).

## Commands

```
meerkat serve                        # the API + pollers (default when no args)
meerkat qualify --api URL            # generation-bound qualification against a RUNNING instance
meerkat qualify --in-process         # the same battery over the REAL handlers + the fixture store (zero deps)
zen meerkat threat-events list [--q TERM] [--limit N] # bounded read-only search over threat events (typed remote read; the ZEN GRAMMAR)
zen meerkat kev list [-A] [-n NS] [--all] [--fail-on-kev] [--server URL]  # THE CLUSTER KEV REPORT: Trivy scan reports in, zen-meerkat-judged KEV subset out (read-only client over the kube API + the enrich API)
zen meerkat threat-events get ID                     # one threat event by id
meerkat events [--q TERM] [--limit N]                # the legacy aliases (compat; the same reads)
meerkat version            # the build stamps the generation via -ldflags (see Building below)
```

## Configuration (environment)

| Variable | Default | Notes |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | HTTP API + MCP listener |
| `METRICS_LISTEN_ADDR` | `:9090` | Prometheus metrics listener |
| `COLLECTORS_ENABLED` | `true` | `false` = serve API/store with zero outbound feed calls |
| `POLL_INTERVAL_HOURS` | `1` | collection cadence (values < 1 are corrected to 1 with a warning) |
| `NVD_API_KEY` | — | raises NVD to 2000 req/10min (anon: 10 req/30sec) |
| `GITHUB_TOKEN` | — | raises GH advisories to 5000 req/hour |
| `REDIS_URL` | — (empty = disabled) | optional shared caching / opt-in invalidation; never contacted when unset |
| `REDIS_PASSWORD` | — | set when Redis requires auth |
| `MEERKAT_NAMESPACE` | `default` | namespace for the CRD store (in-cluster only) |
| `MEERKAT_EVENT_TTL_SECONDS` | `0` (none) | TTL label applied to stored events |

> The legacy `PORT`/`METRICS_PORT`/`TLS_ENABLED`/`CRDB_DSN` variables **do <!-- retired-token-exempt -->
> not exist** — the SQL generation used them; that design is retired.

## Storage modes (startup law)

Storage is CRD-backed or in-memory, never a database:

- **In-cluster** (a Kubernetes service identity present): the durable
  **CRD store** — `meerkat.zen-mesh.io` `ThreatEvent` / `CollectorRun`
  resources in `MEERKAT_NAMESPACE` (the CRDs ship with the chart).
- **Outside a cluster** (plain Docker, `go run`): the honest
  **in-memory store** — startup logs a loud WARN (`durable CRD storage
  unavailable — running with the IN-MEMORY store`) and a `Storage mode:
  memory` line, every time.

Redis is optional in both modes: unset `REDIS_URL` means it is never
contacted. There is no startup dependency to fail closed on.

## Data sources

NVD (CVEs, CVSS v3.1, CWE), CISA KEV (actively exploited — auto-critical),
GitHub Security Advisories (ecosystem-scoped). All collection honors the
per-source token buckets in `internal/httpclient` (TLS 1.2 floor, bounded
timeout, bounded exponential retry).

## Feed currentness (operator semantics)

`internal/currentness` publishes a closed vocabulary: `CURRENT`, `STALE`,
`UNAVAILABLE`, `AUTH_BLOCKED`, `RATE_LIMITED`, `UNKNOWN`. A FAILED refresh is
`UNAVAILABLE` with last-success preserved for honest aging — stale threat
data can never present as current. When triaging an alert, read the
currentness label FIRST: it is the truth about the feed, not the timestamp.

## Qualification

The qualifier battery (33 checks) rides every receipt: the 3 API semantic
checks, the 27-probe injection battery (the 9 canonical PI-SC-001 payloads
asserted INERT across the real input boundaries under the differential
baseline law), and the 3 collector run-name validity checks (the PG-244
gate). `--in-process` runs it with zero dependencies;
exit 1 on any check failure. The search boundary additionally carries a
fuzz target (`FuzzSearchTerm`) seeded with the injection payloads.

## Migrations

`migrations/001_threat_events.sql` belonged to the retired SQL store (pre-0.2.0) — removed with it. <!-- retired-token-exempt --> Durable state is CRD-backed; there is no schema of record to apply.

## Local sweep hygiene

The repo keeps no generated artifacts: `.gitignore` covers build output
(`/bin/`, binaries), coverage files, logs, and `.env` (credentials live in
the deployment secret store, never in the tree).

## Building

```
go build -ldflags "-X main.generation=$(git rev-parse --short HEAD)" -o meerkat ./cmd
```

A plain `go build` (no ldflags) reports `version` as `unknown-generation` —
the generation string is stamped at build time from the committing HEAD.
