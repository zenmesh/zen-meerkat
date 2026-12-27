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

1. **Install the Infinity datasource plugin** on your grafana instance
   (`yesoreyeram-infinity-datasource`):
   - env var on the grafana pod: `GF_INSTALL_PLUGINS=yesoreyeram-infinity-datasource`
     (the plugin downloads at startup — grafana needs egress to the plugin
     catalog), or
   - `grafana cli plugins install yesoreyeram-infinity-datasource` on the pod.
2. **Provision the datasource** (uid `kev-exports`, the URL the exporter
   serves):

   ```yaml
   apiVersion: 1
   datasources:
     - name: KEV exports
       uid: kev-exports
       type: yesoreyeram-infinity-datasource
       access: proxy
       url: http://kev-exports.observability.svc.cluster.local
       isDefault: false
       jsonData:
         auth_method: none
   ```

   Drop it into your grafana provisioning (`provisioning/datasources/`) or
   create it through the UI (name it anything; the dashboard references the
   **uid** `kev-exports` — set it explicitly).
3. **Import the dashboard** — the Action-queues row reads
   `kev-ranked.json`, `kev-nofix.json`, `kev-fixable.json`, and
   `generated_at.txt` through that datasource.

Without the exporter or the plugin, the Action-queues panels show their
honest no-data state — the **Health** row (freshness, severity, collector
runs, Trivy correlation) works standalone on metrics alone. That split is
the boundary: meerkat knows threats, Trivy knows your images, the CLI joins
them, Grafana displays.

## What the queues answer

| File | Panel | The operational question |
|---|---|---|
| `kev-ranked.json` | KEV ranked | what is actively exploited and where, ranked by risk score |
| `kev-nofix.json` | --no-fix (workaround queue) | KEV findings with NO fixed version reported — vendor workaround + revisit date, not an upgrade ticket |
| `kev-fixable.json` | --fixable (upgrade/eCAB queue) | findings WITH a fixed version — the actionable urgent set |

Each report is the versioned `zen-meerkat.kev/v1` document (freshness,
summary, the honest-scope notes, and the CVE rows with `cve`, `cvss`,
`epss`, `risk_score`, `fixed_in`, `workloads`, `namespaces`). The
`generated_at.txt` panel is the trust stamp: the queues are only as fresh
as the export — if it is stale, trust the Health row's freshness verdict
instead.

## The Infinity datasource's known limitation (2026-12-26)

The row-level tables in the dashboard read the correlate module's API
through the **grafana proxy path** (`/api/datasources/proxy/uid/kev-exports/...`)
— same-origin, auth'd, no CORS. Two Infinity-plugin realities to know:

- the 4.1.9 **backend** JSON parser is not implemented ("This feature is
  not available for this type of query yet" — the plugin's roadmap item);
  the queries run in the FRONTEND (the browser fetches the grafana proxy
  path — the same-origin relative URL works on the standard grafana
  distributions);
- the VM-stack's **distroless** grafana image strips the libraries the
  frontend fetch machinery needs — on such images the tables show their
  honest no-data state while the size stats (the metrics path) render
  everywhere. The standard `grafana/grafana` image (non-distroless)
  serves the tables.

The alternative backend-first datasource (marcusolsson-json-datasource)
is the noted option if the Infinity's frontend handling still blocks a
deployment.
