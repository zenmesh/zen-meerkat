# zen-meerkat + Trivy Operator — the one-command cluster KEV report (example)

**What this is:** a walkthrough pairing Trivy Operator (the scanner) with
zen-meerkat (the enrichment) to produce a ranked report of the
actively-exploited CVEs that affect *your* workloads — one command, no
dashboard. **What this is not:** a scan. Trivy Operator does the finding;
zen-meerkat adds CISA KEV status, EPSS, and a composite risk score, and
cross-references the advisories against the VulnerabilityReports Trivy
already wrote. Each tool does its own job.

For enforcement, see the [Kyverno admission-gate example](../kyverno) —
it uses this same pairing to block pods carrying actively-exploited CVEs.

## The architecture

```
 Trivy Operator            zen-meerkat
 (finds)                   (judges)
 scans images/workloads →  collects NVD/CISA KEV/GitHub advisories
 writes                    into ThreatEvent CRs, enriches the
 VulnerabilityReport CRs   Trivy findings with KEV + EPSS
```

## Walkthrough

### 1. Install Trivy Operator (the scanner)

Follow the [official Trivy Operator install](https://trivy-operator.dev)
for your cluster. It writes one `VulnerabilityReport` per scanned
workload.

### 2. Install zen-meerkat (the enrichment)

```bash
helm upgrade --install zen-meerkat oci://ghcr.io/zenmesh/charts/zen-meerkat \
  --version 0.2.7 --namespace zen-meerkat --create-namespace
```

The chart installs the CRDs and the least-privilege RBAC. Collectors run
on the default cadence (`POLL_INTERVAL_HOURS=1`); the first cycle fills
the store, so give the pods a few minutes before step 3.

### 3. The one command

```bash
kubectl zen-meerkat kev list
```

```
CVE                CVSS   EPSS    SCORE  KEV SINCE              FIXED IN           WORKLOADS  NAMESPACES
-----------------------------------------------------------------------------------------------------------------------
CVE-2022-0342      9.8    -       100.0  2022-02-15             1.1                2          2

2 CVEs scanned · 1 KEV-listed · 8 namespaces scanned · 0 skipped · 2 Trivy reports · enrichment source: threatevent-crs · meerkat data: fresh
```

The plugin walks every Trivy Operator `VulnerabilityReport` in the
cluster, enriches the CVEs with zen-meerkat, and prints the
actively-exploited subset ranked by composite score — with the affected
workloads and fixed-in versions.

**Read identity** (on the zen-meerkat Service's namespace): `services`
`get`/`list`, and `create` on `services/proxy`. Without those permissions
the plugin says so in-band and falls back to reading the ThreatEvent CRs
directly (needs `threatevents` read). The footer always names which
source it used and how fresh the meerkat data is.

### 4. The CI gate (optional)

```bash
kubectl zen-meerkat kev list --fail-on-kev
```

Exit 1 when a KEV CVE is present — the report becomes a gate. Keep it
read-only: nothing is written to the cluster or to meerkat.

## Honest absence

No Trivy reports is reported as exactly that — never as "no
vulnerabilities". A namespace your identity cannot list shows up in the
`skipped` count. Enrichment facts are observations, not a completeness
guarantee (see [LIMITATIONS](../../README.md#limitations-and-honest-scope)).

## Bound the history this produces

The pairing produces `CollectorRun` records per collection cycle and a
growing advisory corpus in `ThreatEvent` CRs. The
[zen-cleaner retention profiles](../zen-cleaner) bound both — age-based,
risk-tiered, KEV-pinned — with dry-run-first policies.
