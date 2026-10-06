# zen-meerkat RUNBOOK

Operator-facing runbook for the threat-intelligence event bus. Grounded in
`cmd/main.go` at HEAD; the authority boundary this service operates under is
[../AUTHORITY.md](../AUTHORITY.md) (security-observability data plane — never
policy, remediation, or custody authority).

## Commands

```
meerkat serve              # the API + pollers (default when no args)
meerkat qualify --api URL  # generation-bound qualification against a running instance
meerkat version
```

## Configuration (environment)

| Variable | Default | Notes |
|---|---|---|
| `PORT` | `8080` | API listener |
| `METRICS_PORT` | `9090` | Prometheus metrics listener |
| `CRDB_DSN` | — (required) | CockroachDB DSN; startup FAILS CLOSED without it |
| `REDIS_URL` | `redis-saas:6379` | cache/rate-limit backend |
| `REDIS_PASSWORD` | — | set when Redis requires auth |
| `NVD_API_KEY` | — | raises NVD to 2000 req/10min (anon: 10 req/30sec) |
| `GITHUB_TOKEN` | — | raises GH advisories to 5000 req/hour |
| `POLL_INTERVAL_HOURS` | `1` | collection cadence |

Startup law: Redis is pinged and CockroachDB is required before serve —
a dependency that is down is a startup failure, never a degraded silent run.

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

## Migrations

`migrations/001_threat_events.sql` is the schema of record for
threat events; apply before first serve against a fresh database.

## Local sweep hygiene

The repo keeps no generated artifacts: `.gitignore` covers build output
(`/bin/`, binaries), coverage files, logs, and `.env` (credentials live in
the deployment secret store, never in the tree).
