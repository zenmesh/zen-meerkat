# The KEV action-queue exporter — the dashboard's table data source

**What this is:** a scheduled `zen-meerkat kev list` JSON export (the three
queue variants) served as files, so the Grafana dashboard's **Action queues**
row can display real, workload-joined tables: CVE, CVSS/EPSS, fixed-in, and
the affected workloads.

**Why an export and not metrics:** the action queue needs the
CVE × image × fixed-in join. Meerkat's metrics deliberately carry no per-CVE
labels (label cardinality: thousands of CVEs × images), and fix-state is
scanner-sourced — meerkat knows threats, Trivy Operator knows your images,
the CLI joins them deterministically. This exporter runs that join on a
schedule and ships the result as files; Grafana displays it. The health
panels work standalone with metrics alone.

## Install

```bash
kubectl apply -f kev-exporter.yaml
kubectl -n observability rollout status deploy/kev-exporter
```

The kit creates (all in the `observability` namespace — edit the namespace
fields if your grafana lives elsewhere):

- a read-only ServiceAccount + ClusterRole (Trivy VulnerabilityReports,
  namespaces, the meerkat Service discovery, the CR-store fallback);
- the exporter Deployment: one pod, two containers — the exporter loop
  (`zen-meerkat kev list -o json` × 3 variants + a `generated_at.txt`
  timestamp, hourly by default; `KEV_EXPORT_INTERVAL_SECONDS` (retired-token-exempt: defined in kev-exporter.yaml, not the chart values) tunes it) and
  an nginx serving `/exports` read-only on port 8080;
- the `kev-exports` Service (port 80).

First export lands within seconds; check it:

```bash
kubectl -n observability run probe --rm -i --restart=Never \
  --image=curlimages/curl:latest -- \
  curl -s http://kev-exports/kev-ranked.json | head -c 300
```

## Grafana side

The dashboard's Action-queues tables render through the **Zen Meerkat
datasource plugin** — the primary path. The Infinity datasource below is
the LEGACY fallback for environments where the plugin cannot be
installed (current Grafana releases route every panel query through the
backend, and Infinity's backend JSON parser is a stub — its tables
render no data on Grafana 13+).

1. **Install the datasource plugin** on your grafana instance
   (`zenmesh-zenmeerkat-datasource`, shipped with the releases):
   - the release zip unpacked into the plugins dir, or the
     `ghcr.io/zenmesh/zen-meerkat-grafana:<version>` image (Grafana with
     the plugin pre-installed) — see [grafana-plugin/README.md](../../../grafana-plugin/README.md),
   - a self-built copy is unsigned: add the plugin id to
     `GF_PLUGINS_ALLOW_UNSIGNED_PLUGINS` <!-- retired-token-exempt: a Grafana platform env var, not a meerkat token -->.
2. **Configure the datasource** — the correlate module's API base URL
   (the chart's correlate service; the plugin's health check names the
   failure when it is wrong). No allowlist, no proxy hop: the plugin
   backend fetches `/v1/queues` and `/v1/state` server-side.
3. **Import the dashboard** — on import, grafana prompts for BOTH
   datasources: the **Zen Meerkat datasource** (the tables' primary
   path) and your Prometheus (the Health row).

**The Infinity fallback (legacy):** install
`yesoreyeram-infinity-datasource`, provision the datasource (uid
`kev-exports`) with the module's API as its base and the allowlist
covering the base's host, and select it in the dashboard's Infinity
variable. On Grafana 13+ its tables render no data (the stub parser) —
it is kept for older grafana versions and plugin-less environments.

Without the exporter, the plugin, or the module, the Action-queues
panels show their honest no-data state — the **Health** row (freshness,
severity, collector runs, Trivy correlation) works standalone on metrics
alone. That split is the boundary: meerkat knows threats, Trivy knows
your images, the CLI joins them, Grafana displays.

## What the queues answer

| File | Panel | The operational question |
|---|---|---|
| `kev-ranked.json` | KEV ranked | what is actively exploited and where, ranked by risk score |
| `kev-nofix.json` | --no-fix (workaround queue) | KEV findings with NO fixed version reported — vendor workaround + revisit date, not an upgrade ticket |
| `kev-fixable.json` | --fixable (upgrade/eCAB queue) | findings WITH a fixed version — the actionable urgent set |

Each report is the versioned `zen-meerkat.kev/v1` document (freshness,
summary, the honest-scope notes, and the CVE rows with `cve`, `cvss`,
`epss`, `risk_score`, `fixed_in`, `workloads`, `namespaces`). The
exporter's files remain useful for the scripted consumers (the cron
pipelines, the CI gates) — but the dashboard's tables read the
CORRELATE MODULE's API instead (the same rows, event-driven — see the
provisioning above). The queue-freshness trust stamp on the dashboard
comes from the module's recompute metric.
