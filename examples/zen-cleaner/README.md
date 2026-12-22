# zen-meerkat + zen-cleaner — retention profiles for the CRD store (example)

**What this is:** three ready-made [zen-cleaner](https://github.com/zenmesh/zen-cleaner)
policy profiles that bound the growth of zen-meerkat's CRD storage —
`CollectorRun` history and aged `ThreatEvent` records — from age-only to
risk-tiered. **What this is not:** a zen-meerkat feature. zen-meerkat is a
facts-only service (see [AUTHORITY.md](../../AUTHORITY.md)) — it never
deletes its own records. zen-cleaner does the pruning, under policies you
review, dry-run first.

## What grows, and what does not

| Resource | Growth model | Bound needed? |
|---|---|---|
| `ThreatEvent` | **Idempotent upsert per advisory ID** (CVE-…/GHSA-…): a re-collected advisory updates its resource in place. The count grows with *distinct advisories*, not with collection cycles | Yes — the advisory corpus itself grows over time |
| `CollectorRun` | **One record per collection cycle per collector**. At the default `POLL_INTERVAL_HOURS=1` with three collectors, that is ~72 records/day | Yes — always |

## The built-in TTL hint

Setting `MEERKAT_EVENT_TTL_SECONDS` (default `0` = off) stamps each stored
`ThreatEvent` with a hint label:

```
meerkat.zen-mesh.io/ttl-seconds: "<seconds>"
```

zen-meerkat **never acts on this label itself** — nothing in the service
deletes records. The label is a machine-readable retention hint for a
cleanup controller. zen-cleaner is that controller; profile 3 below
implements the hint concretely, per risk class. (`CollectorRun` records
carry no TTL label — bound them by age, profile 1.)

## The profiles

| Profile | File | Shape |
|---|---|---|
| 1 — run-history bound | [`01-collector-run-history-30d.yaml`](01-collector-run-history-30d.yaml) | `CollectorRun` records older than 30 days |
| 2 — flat event age | [`02-threat-events-age-90d.yaml`](02-threat-events-age-90d.yaml) | every `ThreatEvent` older than 90 days |
| 3 — risk-tiered, KEV pinned | [`03-threat-events-risk-tiered.yaml`](03-threat-events-risk-tiered.yaml) | per-severity windows via mapped TTL; KEV-listed events excluded from deletion |
| 4 — KEV window | [`04-threat-events-kev-window-365d.yaml`](04-threat-events-kev-window-365d.yaml) | a long, explicit window for KEV events (they are pinned by omission in profile 3) |

Severity windows in profile 3 (the label values are lowercase — the same
values the `meerkat.zen-mesh.io/severity` label carries):

| Severity | Window |
|---|---|
| `critical` | 180 days |
| `high` | 90 days |
| `medium` | 30 days |
| `low`, `unknown` | 14 days |
| missing label | 30 days (the policy `default`) |

Pick **one** profile per resource class — overlapping policies on the same
resources are legitimate (each policy evaluates independently), but most
clusters want exactly one `ThreatEvent` policy. Profile 3 + profile 4 is
the recommended pair: recent risk kept long, KEV kept on an explicit
window, noise bounded early.

## Install (dry-run first)

Every policy in this directory ships with `behavior.dryRun: true` — the
controller reports matches and deletes nothing. The flip to real deletion
is your reviewed change:

```bash
# 0. install zen-cleaner (the controller that enforces these policies)
kubectl apply -f https://github.com/zenmesh/zen-cleaner/releases/latest/download/zen-cleaner.yaml

# 1. preview what WOULD be collected, before installing anything
zen-cleaner scan -n zen-meerkat --older-than 720h --emit-policy > preview.yaml

# 2. apply the profiles you picked
kubectl apply -f examples/zen-cleaner/01-collector-run-history-30d.yaml
kubectl apply -f examples/zen-cleaner/03-threat-events-risk-tiered.yaml
kubectl apply -f examples/zen-cleaner/04-threat-events-kev-window-365d.yaml

# 3. watch the dry-run verdicts (resourcesMatched / resourcesPending in status)
kubectl get zencleanerpolicies -n zen-meerkat -w

# 4. flip dryRun: true -> false per policy, one reviewed commit at a time
```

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
- **Age is one input, not the authority**: profile 3 keys the window to
  the advisory's severity; a KEV event is never swept by an age rule
  aimed at noise.

Related: the [Kyverno admission-gate example](../kyverno) covers the other
end of the lifecycle — blocking risky workloads at admission rather than
bounding stored facts.
