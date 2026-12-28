# zen-meerkat — rules for AI assistants and contributors

The short list that keeps generations consistent. The README and
[AUTHORITY.md](AUTHORITY.md) are the authority documents; this file only
repeats what has drifted before.

## STORAGE LAW — CRD-only, no external database

Durable state lives exclusively as Kubernetes custom resources:
`meerkat.zen-mesh.io/v1alpha1` `ThreatEvent` / `CollectorRun` (the CRDs ship
with the Helm chart). Outside Kubernetes the honest in-memory store applies
(events lost on restart — logged loudly at startup).

- **Never re-introduce a database for storage** — no Postgres, CockroachDB, <!-- retired-token-exempt -->
  SQL migrations, `database.*` chart values, or connection-string secrets.
  Versions before 0.2.0 shipped SQL storage; that was retired by design,
  not by accident.
- Search `total` is the honest **global** matched-count; the returned page
  is the `limit+offset` window. Both store backends must keep this
  contract.
- `/health` must come from a real store query (the `HealthReporter`
  capability) — never a hardcoded healthy/zero fallback on a durable
  deployment.

## Redis is optional, never required

Redis adds shared caching across replicas and the opt-in invalidation
grant. No feature may require it; unset `REDIS_URL` means never contacted.

## Public surfaces say what, not how

Operator interface only: commands, flags, endpoints, field names, limits.
No internals beyond what this public repository already documents.

## The datasource and the dashboard are scanner-agnostic

The Grafana datasource plugin (`grafana-plugin/`, `internal/grafanads/`)
speaks ONLY the correlate module's canonical queue schema — the versioned
`/v1` API (`schema_version` stamped on every response). Trivy is the
first adapter, not the design center:

- Every scanner (Trivy now, Grype, Kubescape later) reaches Grafana
  through a dyn-lib adapter into the correlate module; the datasource and
  the dashboard never learn a scanner's vocabulary.
- Scanner identity is DATA — the `scanner` field on every API response,
  displayed by the consumers — never a query dimension the user selects.
- The query surface is enumerated (variant + fixed severity/EPSS
  buckets); no free-form URL, path, or query input anywhere.
- A breaking change to the canonical schema bumps `APIVersion` with a
  regenerated golden (`internal/correlate/testdata/`); consumers refuse
  an unknown version VISIBLY instead of parsing blind.
- New scanner support = a new adapter library + the conformance pass
  against the same golden; zero datasource or dashboard changes.

## The naming law — prefix on surfaces, underscore only in the filename

Anything that lands on PATH or in kubectl's plugin namespace carries the
full prefix: `zen-meerkat`, `zen-cleaner`, and the same shape for future
products. The short token (`zen meerkat kev list`) belongs ONLY inside
the `zen` dispatcher's grammar — never as a standalone binary or
documentation lead.

Kubectl plugin filenames use the underscore (`kubectl-zen_meerkat` is
the correct `bin:`/filename form); kubectl maps underscores in plugin
filenames to dashes in invocation, so the user-facing invocation is
ALWAYS written `kubectl zen-meerkat kev list`. Documentation leads with
the full prefixed binary (`zen-meerkat kev list`) — a bare `meerkat`
command form is not a surface and never appears in public docs.
Metric names (`zen_meerkat_*`, if any) follow the Prometheus naming law
and are part of the published metric API.

Do not "fix" the underscore filename in a future sweep — this law is
the record of why it is correct.

## No internal process language on public surfaces

This repository is public; internal process vocabulary never appears in
code comments, YAML comments, docs, READMEs, or examples. Every artifact
carries RATIONALE, not attribution:

- No names of maintainers, reviewers, or anyone from the wider internal
  workspace; no "owner decision", "per the ticket", "tranche", "lane",
  "stop rule", "report-back", or references to internal coordination
  documents or directories.
- Replace WHO decided with WHY it is the way it is: "(X, someone's
  decision)" becomes the reason X is the default — the constraint it
  satisfies, the failure it prevents.
- History stays in git history and the CHANGELOG's factual release
  records; governance files (MAINTAINERS and similar) are where a name
  legitimately belongs.
- Every new comment/doc passes the same test before it lands: could a
  first-time external reader understand it with zero internal context?
  If not, rewrite it until they can.

## Public demo recordings — the standard

Every public demo GIF follows the zen-cleaner GIF:

- **An anonymous prompt**: a bare `$` in every frame — no user, host,
  or working directory from the recording host.
- **The one-command path, no plumbing**: the demo shows the command a
  user would run — no port-forwards, no `--server` overrides, no
  localhost endpoints, no setup plumbing on screen. If the feature
  needs an endpoint, the demo proves the path that works without one.
- **The shared closing card**: `scripts/demo-endcard.py` renders it —
  the same layout, the enso logo treatment, the tagline line, and
  zen-mesh.io in every product; only the name, the logo asset, and the
  install line differ.
- **Real data only**: real clusters, real feeds, live outputs. Any cut
  (setup, long waits) is disclosed in the caption. A demo that shows
  port-forwards or personal hostnames does not ship.

## Chart signing — the release-critical configuration

The chart publication is PGP-signed (automated; the steps live in the
release/chart workflows and are load-bearing — removing them publishes
unsigned charts and drops the Artifact Hub signed badge):

- **Secrets**: `SIGNING_KEY` (armored private key) + `SIGNING_PASSPHRASE`.
  A missing secret fails the workflow at the import step — it is never a
  reason to skip signing.
- **The key**: RSA 4096 sign-only, uid `Zen Mesh Chart Signing <zen@zen-mesh.io>`,
  fingerprint `19C422DFAAEC28CCFFAB80E04ABB38503623CC46` (fleet-wide — the
  same key signs the sibling OSS chart). Public half: committed
  `docs/chart-signing-public.asc`, keyserver.ubuntu.com, and
  https://www.zen-mesh.io/chart-signing-public.asc. The private half lives
  in encrypted custody outside CI — never commit it, never print it.
- **The gotchas** (they fail confusingly when "simplified"): helm reads a
  BINARY legacy keyring (`gpg --export-secret-keys` — not the armored
  export, not the keybox); `helm package --key` matches uid strings, not
  hex ids; helm must be >= 3.18 for the OCI provenance push.
- **Verify a release**: `helm pull --verify` per
  `docs/security/chart-signing.md`; the workflows already gate on it.
- Full mechanics and the rotation procedure: RELEASING.md "Chart signing".
