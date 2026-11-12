# zen-meerkat — Semantic Authority (Program 15)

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
| Vulnerability POLICY | NOT Meerkat (Trust/domain policy owners) | Meerkat reports facts; policy engines decide |
| Remediation | NOT Meerkat (Remediator/Maestro domains) | Meerkat emits facts, no effect authority |

## What Meerkat must NEVER own
- vulnerability policy authority (what counts as "must patch")
- remediation/execution authority
- secret custody (Lock domain)
- estate facts (Mon/Collector domain)

## Integrations (scalable product law: no Control coupling)
- enrollment → Identity; capability → Trust; connectivity → generic Fabric
- consumers read the events API (Mon dashboards, Support context, future
  security tooling)
- qualification → product-owned deterministic qualifier (`meerkat.qualify`),
  Maestro-consumable later without a runtime dependency

## Surfaces (Program 16 target state)
- HTTP API (exists): `GET /api/v1/threat-events`, `GET /api/v1/threat-events/{id}`,
  `GET /health`, enrichment trigger
- CLI (`cmd/meerkat`): serve | events | event | enrich | qualify | version
- MCP (bounded, read-only): threat_events_list, threat_event_get, health,
  meerkat_qualify — no arbitrary fetch, no generic execution
- UI: deferred until operator demand exists (the read API serves dashboards;
  a UI would duplicate Mon). Documented N/A, not fake-passed.

## State
Stateful (Postgres/CockroachDB store + Redis cache). Migrations exist
(`migrations/`). Backup/restore follows the DB, not the process.

## Feed currentness (H262 item 18)
Every feed (NVD, CISA KEV, GHSA, EPSS) resolves to exactly one honest state
via `internal/currentness`: CURRENT / STALE / UNAVAILABLE / AUTH_BLOCKED /
RATE_LIMITED / UNKNOWN. Failure always wins over fresh data (a failed
refresh is UNAVAILABLE even with a fresh prior success); stale threat data
is never presented as current.

## Current status (honest)
Imported from the kube-zenold archive; the lane treats legacy
"production-ready" README claims as UNPROVEN until the qualifier and
packaging exist as evidence. 2026-11-12 (owner decision): the
`github.com/zenmesh/zen-sdk` dependency was REMOVED — the qualification
envelope is now Meerkat-owned (`internal/qualreceipt`, wire-compatible
with the qualreceipt/v1 shared envelope; canonical-digest domain
`zenmesh/qualreceipt/v1`). The module builds standalone with public
dependencies only.
