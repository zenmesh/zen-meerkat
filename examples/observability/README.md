# zen-meerkat observability examples

Prometheus alert rules and a Grafana dashboard for the metrics meerkat
serves on `:9090/metrics`. The wiring of every metric below shipped in the
same change that added this directory — a metric named here is a metric
that is actually emitted.

## The metric surface

| Metric | Type | What it tells you |
|---|---|---|
| `meerkat_threat_events_kev_total` | gauge | The current CISA KEV catalog size meerkat holds |
| `meerkat_threat_events_by_severity{severity}` | gauge | Stored-event counts by severity (this cycle's stored batch) |
| `meerkat_threat_events_stored_total{source,severity}` | counter | Events stored, per source and severity |
| `meerkat_collector_last_run_timestamp_seconds{collector}` | gauge | **The freshness alert target** — `time() - this` is the feed's silence age |
| `meerkat_collector_runs_total{collector,status}` | counter | Runs by collector and status (success/failed/partial) |
| `meerkat_collector_duration_seconds{collector}` | histogram | Per-collector run duration |
| `meerkat_collector_events_collected_total{collector}` | counter | Events collected per feed |
| `meerkat_collector_errors_total{collector,error_type}` | counter | Collection errors |
| `meerkat_api_requests_total{method,route,status}` | counter | The read-only API surface |
| `meerkat_api_request_duration_seconds{method,route}` | histogram | API latency |
| `meerkat_enrichment_requests_total{status}` / `_cache_hits_total` / `_errors_total` | counters | The EPSS/KEV enrichment path |
| `meerkat_epss_cache_size` / `_enriched_total` / `_fetch_duration_seconds` | gauge/counter/histogram | The EPSS cache and fetch path |
| `meerkat_health_check_status{component}` | gauge | 1 = healthy, 0 = unhealthy |

## What to alert on

`prometheus-alerts.yml` — 7 rules in 4 groups:

1. **Freshness (the one that matters most)** — meerkat's value is judgment
   (KEV/EPSS enrichment); judgment on stale feeds is not honest judgment.
   `meerkat_collector_last_run_timestamp_seconds` vs the feed cadence:
   warning at 26h, critical at 50h.
2. **Collection failures** — repeated failed runs, and the full-cycle
   failure (`collector="all", status="failed"`).
3. **KEV catalog movement** — an informational delta on the KEV count;
   additions usually mean active exploitation in the wild.
4. **API/enrichment errors** — sustained 5xx rates and enrichment failures.

## The Grafana dashboard

`grafana-zen-meerkat-overview.json` — nine panels: KEV exposure stat, the
stored total, collector freshness with thresholds, the severity bar chart,
per-feed collection rates, run status rates, the API request/latency
panels, and the EPSS enrichment rate + cache size.

Import: Grafana → Dashboards → Import → the JSON file → pick your
Prometheus datasource. The dashboard uid is pinned
(`zen-meerkat-overview`) so provisioned setups stay stable.

## Files

- `prometheus-alerts.yml` — drop into your `rule_files` path.
- `grafana-zen-meerkat-overview.json` — import or drop into
  `/var/lib/grafana/dashboards` (provisioning).
