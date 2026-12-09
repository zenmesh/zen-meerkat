# zen-meerkat — Scope and Authority

## What Meerkat IS
A **security-observability data plane**: it collects public threat
intelligence (NVD CVEs, CISA KEV, GitHub Security Advisories), enriches it
(EPSS), normalizes it into threat events, and serves them over a read API.

## Authority owners
| Object | Authority | Mutation |
|---|---|---|
| Threat events | Meerkat (its own store) | create/collect only — never mutated by consumers |
| External intel | NVD / CISA / GitHub / FIRST (upstream) | observed, never owned |
| Enrichment facts | Meerkat | derived, reproducible |
| Vulnerability POLICY | NOT Meerkat (external policy engines) | Meerkat reports facts; policy engines decide |
| Remediation | NOT Meerkat (external remediation/orchestration tooling) | Meerkat emits facts, no effect authority |

## What Meerkat must NEVER own
- vulnerability policy authority (what counts as "must patch")
- remediation/execution authority
- secret custody (external secrets-custody domain)
- fleet-monitoring facts (a separate monitoring domain)

## Integrations
- consumers read the events API (dashboards, support tooling, future
  security tooling)
- qualification → product-owned deterministic qualifier (`meerkat.qualify`),
  machine-consumable later without a runtime dependency

## Surfaces
- HTTP API (exists): `GET /api/v1/threat-events`, `GET /api/v1/threat-events/{id}`,
  `GET /health`, enrichment trigger
- CLI (`cmd/meerkat`): serve | events | event | enrich | qualify | version
- MCP (bounded, read-only): threat_events_list, threat_event_get, health,
  meerkat_qualify — no arbitrary fetch, no generic execution
- UI: deferred until operator demand exists (the read API serves dashboards;
  a UI would duplicate existing monitoring surfaces). Documented N/A, not fake-passed.

## State
Stateful. Durable state is stored as Kubernetes custom resources
(`meerkat.zen-mesh.io/v1alpha1` ThreatEvent / CollectorRun) when running in
Kubernetes; SQL/Postgres storage was retired during pre-release
engineering. Outside Kubernetes the service runs an honest in-memory store
(events lost on restart, logged loudly). Redis is optional: cache
invalidation is opt-in and least-privilege (the default deletes nothing on
the configured Redis). Backup/restore follows the cluster, not the process.

## Feed currentness
Every feed (NVD, CISA KEV, GHSA, EPSS) resolves to exactly one honest state
via `internal/currentness`: CURRENT / STALE / UNAVAILABLE / AUTH_BLOCKED /
RATE_LIMITED / UNKNOWN. Failure always wins over fresh data (a failed
refresh is UNAVAILABLE even with a fresh prior success); stale threat data
is never presented as current.

## Current status (honest)
The project is pre-1.0: legacy "production-ready" claims from earlier
iterations are treated as UNPROVEN until the deterministic qualifier and
packaging exist as evidence. The `meerkat.qualify` envelope is an owned,
emission-side implementation of a stable receipt contract
(`internal/qualreceipt`): fixed wire version, JSON field set, bounds law
and canonical-digest domain. The module builds standalone with public
dependencies only.
