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


## Grafana dashboard — question-first (zen-meerkat overview)

`grafana-zen-meerkat-overview.json` is built **panel-per-on-call-question**, not as a wall of graphs. The order is deliberate:

1. **SCOPE text panel (top, always visible)** — what this dashboard shows and what it can never show: a CVE missing here can mean an undetected package (a runtime unpacked from a tarball), never that none exist. FIXED IN state is scanner-sourced; meerkat enrichment carries no fix data.
2. **Collector freshness row (trust first)** — one stat per collector (NVD, CISA KEV, GitHub Advisory): seconds since the last completed run, red beyond 2x the cadence you set in the `$poll_hours` variable. A green board fed by dead collectors must be impossible to misread.
3. **The KEV answer** — the KEV slice held, the severity distribution, the new-KEV arrivals over 24h. The per-advisor ranking (composite score, EPSS, fix state) is `kubectl zen-meerkat kev list` — per-CVE labels are excluded from metrics by the cardinality law, so no metric panel can honestly rank advisories.
4. **The collection flow** — the stored events by source/severity and the runs by status: failed/partial runs here are why the freshness row goes red.
5. **The Trivy correlation row (side by side)** — meerkat says what is exploited, Trivy says where it runs. Two independent sources, the join in the query layer, never faked inside one server. The metric names vary by Trivy Operator version (`trivy_image_vulnerabilities` older; `trivy_operator_*` newer, per-resource labels opt-in via `metrics.resourceLabels`) — set the `$trivy_vuln_metric` variable to YOUR operator's metric, verified against the operator pod's `/metrics`. If your operator exposes none, the panels stay empty honestly: the `kev list` CLI cross-reference is the reliable join.

**Import**: Grafana → Dashboards → Import → the JSON file (provision via the sidecar label `grafana_dashboard: "1"` if you run the Grafana operator). The datasource variable picks your Prometheus.

**Release status**: the question-first dashboard ships with the repo (the examples import into any Grafana against your meerkat's :9090/metrics). The 0.2.9 release notes do not reference this file — the dashboard is examples-shipped, not chart-packaged; import manually or provision by sidecar.

**No-data states say why**: the descriptions distinguish "no data — collectors not running" from honest zero. Blank panels are a defect; report them.

### Alert rules

`prometheus-alerts.yml` carries the freshness trust gate (26h/50h stale), the failed-run detector, and **MeerkatKevNewEvent** — a new KEV-listed advisory entered the store in the last hour. The score ranking of the new arrival is NOT metric-expressible (no per-CVE labels — the cardinality law): the rule's description points at `kev list` and `--no-fix` for the follow-up. Awareness, not a page — the actionable urgent queue is the `--fixable --fail-on-kev` CI gate. Validate changes with `promtool check rules` (the negative control: the stale rule fires on an old timestamp, silent on fresh — proven in the fixture data below).
