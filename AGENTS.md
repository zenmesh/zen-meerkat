# zen-meerkat — rules for AI assistants and contributors

The short list that keeps generations consistent. The README and
[AUTHORITY.md](AUTHORITY.md) are the authority documents; this file only
repeats what has drifted before.

## STORAGE LAW — CRD-only, no external database

Durable state lives exclusively as Kubernetes custom resources:
`meerkat.zen-mesh.io/v1alpha1` `ThreatEvent` / `CollectorRun` (the CRDs ship
with the Helm chart). Outside Kubernetes the honest in-memory store applies
(events lost on restart — logged loudly at startup).

- **Never re-introduce a database for storage** — no Postgres, CockroachDB, <!-- retired-token-exempt -->
  SQL migrations, `database.*` chart values, or connection-string secrets.
  Versions before 0.2.0 shipped SQL storage; that was retired by design,
  not by accident.
- Search `total` is the honest **global** matched-count; the returned page
  is the `limit+offset` window. Both store backends must keep this
  contract.
- `/health` must come from a real store query (the `HealthReporter`
  capability) — never a hardcoded healthy/zero fallback on a durable
  deployment.

## Redis is optional, never required

Redis adds shared caching across replicas and the opt-in invalidation
grant. No feature may require it; unset `REDIS_URL` means never contacted.

## Public surfaces say what, not how

Operator interface only: commands, flags, endpoints, field names, limits.
No internals beyond what this public repository already documents.
