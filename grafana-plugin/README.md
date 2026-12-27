# Zen Meerkat — Grafana datasource

The datasource plugin renders zen-meerkat's **action queues** as Grafana
tables: the KEV-listed queue (act now), the no-fix queue (workaround),
and the fixable queue (upgrade the artifact). It reads the correlation
module's read-only API — the same rows the CLI prints, as a table.

**Scanner-agnostic by design.** The plugin speaks the canonical queue
schema (versioned, stamped `schema_version` on every response) and knows
nothing about which scanner produced the rows. Trivy is the first
adapter; a Grype or Kubescape adapter feeds the same schema and the
datasource does not change. The scanner that produced the data is named
in the response and displayed — it is a piece of data, never a query
dimension.

## What it queries

Exactly two endpoints of the correlation module's read-only API, nothing
else:

- `GET /v1/queues?variant=kev|no-fix|fixable` — the row-level queue
- `GET /v1/state` — the module's health (the datasource health check)

The query editor offers three enumerated selectors and no free-form
input:

| Selector | Values |
|---|---|
| Queue | `kev` / `no-fix` / `fixable` |
| Severity | `any` / `critical` / `high` / `medium` / `low` / `unknown` |
| EPSS | `any` / `≥ 0.1` / `≥ 0.25` / `≥ 0.5` / `≥ 0.75` |

The EPSS filter keeps rows with an **observed** EPSS at or above the
bucket; a row with no EPSS observation is never treated as low — absence
is not a zero.

## What the tables are honest about

- **Empty is empty.** A queue with no rows renders an empty table — no
  error, no invented data.
- **Broken is broken.** The module being unreachable renders an error.
  A stale or not-ready module renders empty **with the state named** in
  the frame ("kev queue — state: stale") and in the datasource health.
- **Schema mismatches fail visibly.** The API's schema is versioned; a
  module that speaks a version this plugin does not recognize is an
  error, never a silent parse of an unknown shape.
- **Counts-vs-tables disagreements are named.** The API carries the
  recompute receipt; when the table's row count disagrees with the
  recompute's queue size (and no truncation or filter explains it), the
  frame says so — investigate before trusting either.
- **The fix-state boundary is in the panel text** (the shipped
  dashboard): FIXED IN is scanner-sourced — an empty cell means no fix
  listed for the scanned artifacts, not "no fix exists". A CVE missing
  from a queue can mean an undetected package, never that none exist.

## Install

**From a release zip (public registries):**

```bash
unzip zenmesh-zenmeerkat-datasource-<version>.zip -d /var/lib/grafana/plugins/zenmesh-zenmeerkat-datasource
# restart Grafana, then configure the datasource (type: zenmesh-zenmeerkat-datasource)
```

Verify the zip first (anonymous, no clone):

```bash
python3 scripts/verify_release.py <version>   # includes the plugin checks
```

**Grafana image variant (private registries):** the release also
publishes `ghcr.io/zenmesh/zen-meerkat-grafana:<version>` — Grafana with
the plugin pre-installed (multi-arch, keyless-signed). For clusters that
cannot fetch release assets, point your Grafana deployment at that image.

**Unsigned in dev:** a self-built zip carries no Grafana catalog
signature; add the plugin id to `GF_PLUGINS_ALLOW_UNSIGNED_PLUGINS` <!-- retired-token-exempt: a Grafana platform env var, not a meerkat token -->
in your own environment.

## Configuration

- **URL**: the correlation module's base URL (the chart's correlate
  service; the shipped default points at the in-cluster DNS name).
- **Bearer token** (optional): sent as the `Authorization` header on
  every call. Stored in Grafana's encrypted secure JSON store — it is
  never materialized in dashboard JSON, exported models, or panel
  queries.

## Building from source

```bash
cd grafana-plugin && npm ci && npm run build   # dist/module.js (AMD bundle)
go build -o dist/gpx_zenmesh-zenmeerkat-datasource ./cmd/zenmeerkat-grafana-ds
```

The frontend bundle is built from the lockfile (`package-lock.json`)
pinned dependency tree. The backend is CGO-off, plain HTTP.

## Compatibility

- Grafana `>= 11.0.0` (backend datasource; tables render from frames).
- Queue schema `v1` (the plugin refuses other versions visibly).
- The correlation module must be running (`correlate.enabled=true` in
  the chart) — without it the datasource health names the failure.
