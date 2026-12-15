# zen-meerkat chart

Threat-intelligence collection and enrichment for Kubernetes: aggregates
NVD CVEs, the CISA KEV catalog and GitHub Security Advisories, enriches
events with EPSS exploit-probability scores, and serves them over a
read-only HTTP API and a bounded MCP surface.

## Prerequisites

- Kubernetes 1.22+ — that's all.

Storage is CRD-backed: the chart installs the `meerkat.zen-mesh.io`
`ThreatEvent` / `CollectorRun` CRDs, and the service stores events as
resources in its own namespace (deduplicated by idempotent upsert, queryable
via `kubectl get threatevents`). No external databases. Redis is optional
(shared caching across replicas / the opt-in invalidation grant) — leave it
unconfigured and nothing contacts it.

## Installing

```console
helm upgrade --install zen-meerkat oci://ghcr.io/zenmesh/charts/zen-meerkat \
  --version 0.2.2 \
  --namespace zen-meerkat --create-namespace
```

There is nothing else to provision: the chart installs the CRDs and the
least-privilege RBAC itself. (The `database.*` values some older instructions
mention do not exist in this chart — versions before 0.2.0 shipped a SQL
store; that design is retired.)

The released chart pins the exact published image **digest** (rebound at
package time), so an install resolves to precisely the released, Sigstore-
signed image. Verify a signature before installing:

```console
cosign verify \
  --certificate-identity-regexp '^https://github\.com/zenmesh/zen-meerkat/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/zenmesh/zen-meerkat@<digest>
```

## Security posture

- The API, MCP and metrics surfaces are **unauthenticated by design** —
  keep the Service `ClusterIP` (default) and front it with an
  authenticating proxy for any exposure beyond the cluster.
- Cache invalidation on the configured Redis is **disabled by default**;
  the service deletes nothing unless you configure an explicit pattern
  allowlist you own (`config.cacheInvalidation*`).
- The container runs non-root, read-only-rootfs, all capabilities dropped.

## Values

See [values.yaml](values.yaml) — every credential is referenced from an
existing Secret, never rendered by the chart.

## Feed currentness

Every collector records its own run row; failed feeds are visible
per-feed on the collectors status endpoint and mark the collection cycle
`partial`. See the repository README for the full currentness posture.
