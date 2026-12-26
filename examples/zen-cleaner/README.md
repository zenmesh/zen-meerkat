# zen-meerkat + zen-cleaner — retention profiles for the CRD store (example)

**What this is:** ready-made [zen-cleaner](https://github.com/zenmesh/zen-cleaner)
policy profiles that bound the growth of zen-meerkat's CRD storage —
`CollectorRun` history and `ThreatEvent` records — from age-only to
risk-tiered, with every event window measured from **last sighting**.
**What this is not:** a zen-meerkat feature. zen-meerkat is a facts-only
service (see [AUTHORITY.md](../../AUTHORITY.md)) — it never deletes its
own records. zen-cleaner does the pruning, under policies you review,
dry-run first.

## What grows, and what does not

| Resource | Growth model | Bound needed? |
|---|---|---|
| `ThreatEvent` | **Idempotent upsert per advisory ID** (CVE-…/GHSA-…): a re-collected advisory updates its resource in place. The count grows with *distinct advisories*, not with collection cycles | Yes — the advisory corpus itself grows over time |
| `CollectorRun` | **One record per collection cycle per collector**. At the default `POLL_INTERVAL_HOURS=1` with three collectors, that is ~72 records/day | Yes — always |

## The clock matters: last-seen, not creation age

ThreatEvents are upserts — `metadata.creationTimestamp` is **first-seen**,
and it never changes. A retention policy that measures creation age would
eventually delete advisories that are still being collected every hour
(KEV included), only for them to reappear next cycle with a new
creation time and a gap in the record.

zen-meerkat therefore stamps every stored `ThreatEvent` with an annotation
the collector **refreshes on every upsert**:

```
meerkat.zen-mesh.io/last-seen-at: "<RFC3339 timestamp>"
```

The event profiles below key their windows off this annotation: an
advisory still being fed never ages out; one the feed stops carrying
ages out after its window. This is also the concrete form of the
`MEERKAT_EVENT_TTL_SECONDS` retention hint (`meerkat.zen-mesh.io/ttl-seconds`,
off by default — a hint label the service never acts on itself).

**Fail closed by design:** a `ThreatEvent` without the annotation is
never collected by the event profiles — an inert policy beats a wrong
deletion. The stamp ships in **zen-meerkat 0.2.8**; on released builds
before it (0.2.7 and earlier) the event profiles are inert by design.

## The profiles

| Profile | File | Shape |
|---|---|---|
| 1 — run-history bound | [`01-collector-run-history-30d.yaml`](01-collector-run-history-30d.yaml) | `CollectorRun` records older than 30 days (creation age — the right clock for per-cycle records) |
| 2 — flat event bound | [`02-threat-events-age-90d.yaml`](02-threat-events-age-90d.yaml) | any `ThreatEvent` unseen for 90 days |
| 3 — risk-tiered, KEV excluded | [`03-threat-events-risk-tiered.yaml`](03-threat-events-risk-tiered.yaml) | one policy per severity class (critical 180d → high 90d → medium 30d → low/unknown 14d, all since last sighting); KEV-listed events excluded from every policy |
| 4 — KEV window | [`04-threat-events-kev-window-365d.yaml`](04-threat-events-kev-window-365d.yaml) | KEV events: an explicit 365-day window **since last sighting** (delisted/remediated advisories age out a year after the feed stops carrying them) |
| 5 — CEL conditional | [`05-threat-events-cel-conditional.yaml`](05-threat-events-cel-conditional.yaml) | one predicate expressing the intent: NOT KEV **and** risk score < 70 **and** unseen for 90 days (requires zen-cleaner ≥ 0.1.29 — the release that ships the CEL TTL mode) |

Severity windows in profile 3 (the label values are lowercase — the same
values the `meerkat.zen-mesh.io/severity` label carries). One policy per
severity class instead of a single mapped-TTL policy: the mapped mode
reads a fixed field mapping while the last-seen clock needs `relativeTo`,
and the two cannot combine in one policy.

Pick **one** profile per resource class — overlapping policies on the same
resources are legitimate (each policy evaluates independently), but most
clusters want profile 3 + profile 4: recent risk kept long, KEV on an
explicit window, noise bounded early. Profile 5 is the single-predicate
alternative: the same intent expressed as one CEL rule (KEV excluded,
score-gated, last-seen clock) — pick it when the conditional logic reads
better as one sentence than as four selector-split policies.

## Validated behavior (disposable cluster, 2026-12-22)

The profiles were validated end-to-end on a disposable k3d cluster
against the real `ThreatEvent` CRD and a real zen-cleaner controller —
the pairing closes the "kinds beyond the validated set" gap for
`ThreatEvent`/`CollectorRun` specifically:

| Control | Fixture | Observed |
|---|---|---|
| expired-by-last-seen deletes | `expired-low` (severity `low`, last-seen backdated 30 days) | **deleted** (the 14-day window, real deletion) |
| recent-last-seen survives | `fresh-low` (severity `low`, last-seen now — created seconds apart from `expired-low`) | **survived** — same creation age, opposite verdicts: the clock is last-seen, not creation age |
| KEV inside its window survives | `fresh-kev` (`kev=true`, last-seen now) | **survived** (the 365-day window) |
| KEV past its window deletes | `expired-kev` (`kev=true`, last-seen backdated 370 days) | **deleted** (real deletion) |
| fail-closed | `no-annotation-low` (severity `low`, **no** last-seen annotation) | **survived** through the real-deletion phase |

The controller's own deletion receipts (the same methodology as the
zen-cleaner validated-behavior matrix):

```text
{"msg":"Deleted resource","resource":"zen-meerkat/expired-low","reason":"ttl_expired","policy":"zen-meerkat/meerkat-events-low-unknown-14d"}
{"msg":"Deleted resource","resource":"zen-meerkat/expired-kev","reason":"ttl_expired","policy":"zen-meerkat/meerkat-threat-events-kev-365d"}
```

Dry-run first: the same fixtures under `behavior.dryRun: true` reported
matched/pending without any deletion (the low-unknown policy matched 3,
the KEV policy matched 2, zero deletions until the reviewed flip).

## Install (dry-run first)

Every policy in this directory ships with `behavior.dryRun: true` — the
controller reports matches and deletes nothing. The flip to real deletion
is your reviewed change:

```bash
# 0. install zen-cleaner (the controller that enforces these policies) —
#    Helm, with the RBAC the meerkat CRDs need (see the note below)
helm install zen-cleaner oci://ghcr.io/zenmesh/charts/zen-cleaner --version 0.1.29 \
  --namespace zen-cleaner-system --create-namespace \
  --values - <<'VALUES'
rbac:
  targetKinds:
    - group: meerkat.zen-mesh.io
      resource: threatevents
    - group: meerkat.zen-mesh.io
      resource: collectorruns
  deleteNamespaces:
    - zen-meerkat
VALUES

# 1. preview what WOULD be collected, before installing anything
#    (the zen-cleaner CLI ships in the release archives; scan is read-only)
zen-cleaner scan -n zen-meerkat --older-than 720h --emit-policy > preview.yaml

# 2. apply the profiles you picked
kubectl apply -f examples/zen-cleaner/01-collector-run-history-30d.yaml
kubectl apply -f examples/zen-cleaner/03-threat-events-risk-tiered.yaml
kubectl apply -f examples/zen-cleaner/04-threat-events-kev-window-365d.yaml

# 3. watch the dry-run verdicts (resourcesMatched / resourcesPending in status)
kubectl get zencleanerpolicies -n zen-meerkat -w

# 4. flip dryRun: true -> false per policy, one reviewed commit at a time
```

**Why the RBAC values are not optional:** the Helm chart authorizes only the
kinds you list in `rbac.targetKinds` (default: `batch/jobs`) and deletes only
in the namespaces you list in `rbac.deleteNamespaces`. A Helm-installed
cleaner without these values has no grant for the meerkat CRDs — the profiles
apply, but the controller cannot read or delete the records. Reads are always
cluster-wide; deletion lands in the namespaces you list. Pin the chart version
to the latest [zen-cleaner release](https://github.com/zenmesh/zen-cleaner/releases)
and read its notes when upgrading: `helm upgrade` does not upgrade CRDs from
`crds/`, so apply them explicitly first:

```bash
helm show crds oci://ghcr.io/zenmesh/charts/zen-cleaner --version <version> | kubectl apply -f -
```

The Helm path runs without the validating admission webhook (policy
validation comes from the CRD schema and the controller's compile-time
checks); the cert-manager webhook is the optional hardening path, documented
in the zen-cleaner repository. If you pass the values with `--set` flags
instead of the values block above, beware: a `--set` index beyond the
current list length creates a null entry — set every index explicitly.

The policies must live in the same namespace as the records — the chart
runs zen-meerkat (and its CRD store) in the release namespace
(`MEERKAT_NAMESPACE` defaults to it). The examples assume `zen-meerkat`;
adjust `metadata.namespace` and `spec.targetResource.namespace` to yours.

To pin a record you want kept regardless of any policy, label it:

```
zen-cleaner.zen-mesh.io/exclude: "true"
```

zen-cleaner counts excluded objects separately and never deletes them.

## What zen-cleaner guarantees here

- **Read-only scan, dry-run policies**: `zen-cleaner scan` never writes;
  emitted policies always ship `dryRun: true`.
- **Protection is first-class**: the exclusion label, per-policy label
  selectors, and the fail-closed rule (unknown classes are ignored) —
  "eligible" and "safe to delete" are not the same decision.
- **Age is one input, not the authority**: the event profiles key the
  window to severity and last sighting; a KEV event never sweeps with the
  noise.

Related: the [Kyverno admission-gate example](../kyverno) covers the other
end of the lifecycle — blocking risky workloads at admission rather than
bounding stored facts — and the [Trivy pairing walkthrough](../trivy)
covers the scan/enrichment flow these records come from.
