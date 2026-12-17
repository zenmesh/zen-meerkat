# zen-meerkat + Kyverno — an exploitability admission gate (example)

**What this is:** a working admission gate that blocks pods carrying CVEs
zen-meerkat classifies as actively exploited. **What this is not:** a
zen-meerkat feature. zen-meerkat is a facts-only service (see
[AUTHORITY.md](../../AUTHORITY.md)) — it observes and reports; it has no
policy engine and it never blocks anything. **Kyverno enforces;
zen-meerkat only informs.**

Tested Kyverno version: **1.20** (the CEL-only policy engine — legacy
`kyverno.io/v1` policy kinds no longer execute on 1.20; this example uses
`ValidatingPolicy` from `policies.kyverno.io/v1` exclusively). State and
pin your own version before installing.

## The architecture — each tool does its own job

```
 Trivy Operator      zen-meerkat               Kyverno
 (finds)             (judges)                  (enforces)
 scans images   →    CVEs + KEV + EPSS    →    admission decision
 writes              composite risk score,     deny / audit, per the
 VulnerabilityReport CRs   honesty about absence   configured posture
```

Trivy already blocks critical CVEs on its own (VulnerabilityReport
`criticalCount`). zen-meerkat's value here is **prioritization**: the gate
denies only CVEs that are actually exploited (CISA KEV) or likely exploited
(EPSS, composite score) — so teams can leave the gate on, because it does
not fire on every noisy CVSS 9.0 with no exploitation evidence. The
enforcement lives in Kyverno, where it belongs.

## The honest limits (read before installing)

1. **Policy A (Trivy Operator reports) gates redeploys, not first
   deployments.** Trivy's VulnerabilityReports exist only after a workload
   is admitted and scanned. The first deployment of a never-scanned image
   cannot be judged by Policy A.
2. **Policy B (attestation) is the true first-deployment gate** — with the
   corrected premise: an SBOM lists components, not CVEs; the CVE-bearing
   artifact is a **vulnerability attestation** (Trivy `--format cosign-vuln`
   attested with `cosign attest --type vuln`). The spike result and the
   honest design (CI attests the verdict, Kyverno verifies it) are in
   [policies/40-policy-b-attestation-design.md](policies/40-policy-b-attestation-design.md).
3. **Admission policies evaluate CREATE/UPDATE only.** A running pod with a
   newly-exploited CVE is never evicted; Trivy Operator's background
   rescans + PolicyReports flag it.
4. **zen-meerkat's per-feed currentness is not on the API yet** (see the
   repository LIMITATIONS). The gate's freshness guard is built from what
   `/api/v1/collectors/status` actually returns: collector run rows with
   status and completion timestamps — a successful run inside the
   configured window counts as fresh.

## The threshold — one place, explicit

`policies/00-meerkat-gate-config.yaml` (a ConfigMap the policy reads with
`resource.Get()`):

| Key | Default | Meaning |
|---|---|---|
| `posture` | `closed` | stale observations → **closed**: deny with a message saying so; **open**: admit (fail-open) |
| `kev-cvss-threshold` | `9.0` | deny when a CVE is in CISA KEV **and** CVSS ≥ this |
| `composite-threshold` | `99` | deny when the composite risk score (0–100) ≥ this — set it ABOVE the plain-CVSS ceiling so the gate fires on exploitability evidence, not on every high-CVSS CVE |
| `fresh-window` | `30m` | a successful collector run inside this window = fresh |

The denial message names the reason, not a count: each denied CVE with its
KEV status and KEV add-date, EPSS probability, CVSS, and composite score.

## Fail posture — the two paths, stated separately

- **Soft path (zen-meerkat reachable, observations stale)** — governed by
  the ConfigMap `posture`: `closed` denies with the explicit stale message;
  `open` admits.
- **Hard path (zen-meerkat down — the HTTP calls error)** — the OBSERVED
  semantics varied across fixture runs: one run DENIED with the policy
  error (failurePolicy=Fail honored), another ADMITTED the same scenario.
  Do not rely on either direction: validate the hard path in your own
  cluster as part of installation, keep `spec.failurePolicy: Fail` (the
  deny-leaning setting), and treat the ConfigMap `posture` (the soft,
  deterministic path) as the primary control.
- The fixture records the actual observed behavior of both paths.

## Start in Audit, then Enforce

`policies/31-meerkat-gate-audit.yaml` denies nothing — findings land in
Kyverno PolicyReports. Tune the thresholds against your fleet's reality,
then apply `policies/30-meerkat-gate-deny.yaml`. Exceptions: a
`PolicyException` (policies.kyverno.io) with an expiry.

## Prerequisites

- **Kyverno ≥ 1.20** (CEL-only execution; the example was verified on
  1.20 — pin and state yours).
- **Cluster-scoped policy**: the CEL `http` library is disabled by default
  in namespaced policies; `ValidatingPolicy` is cluster-scoped and carries
  it without extra flags (this example's scope).
- RBAC: the aggregated ClusterRole
  (`policies/10-...yaml`, label
  `rbac.kyverno.io/aggregate-to-admission-controller`) grants Kyverno read
  on the VulnerabilityReport CRDs.
- The digest-pin policy (`policies/20-...yaml`) — Policy A matches reports
  to pods by image digest.
- Trivy Operator (writes the reports; the example verifies the CRD shape
  `report.artifact.digest` + `report.vulnerabilities[]`).
- zen-meerkat reachable in-cluster (chart defaults:
  `zen-meerkat-zen-meerkat.zen-meerkat.svc:8080`) with collectors enabled —
  the KEV/EPSS judgment needs fresh observations. It is unauthenticated by
  design and cluster-internal only: keep it that way, scope who can reach
  it (NetworkPolicy), and do not expose it.

## Files

| File | What |
|---|---|
| `policies/00-meerkat-gate-config.yaml` | thresholds, posture, freshness window (the one place) |
| `policies/10-clusterrole-vulnerabilityreport-readonly.yaml` | aggregated ClusterRole: Kyverno read on the reports |
| `policies/20-require-digest-pinned-images.yaml` | prerequisite: digest-pinned images |
| `policies/30-meerkat-gate-deny.yaml` | the gate (validationActions: [Deny]) |
| `policies/31-meerkat-gate-audit.yaml` | the gate (Audit — start here) |
| `policies/40-policy-b-attestation-design.md` | Policy B: the spike result + the verdict-attestation design |
| `fixture/` | kind acceptance fixture (Kyverno 1.20; see `fixture/README.md`) |
