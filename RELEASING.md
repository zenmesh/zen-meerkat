# Release Process

This document describes the release process for zen-meerkat.

## Release Types

**A `0.x` version is an EARLY-DEVELOPMENT version, not automatically a
prerelease.** Per SemVer 2.0 §4, anything before `1.0.0` signals that the
API may still change; whether an individual `0.x` release is *published*
as a prerelease is a separate, deliberate choice made at release time.

## How a release happens

Releases are fully automated and gated — there is no manual publish path:

1. Push a version tag (`0.1.0` or `v0.1.0`) to `main`.
2. The `Release` workflow runs the gate job at the tagged commit:
   build, vet, race tests, and the deterministic qualifier battery
   (`qualify --in-process`) must pass.
3. The gate additionally verifies the receipt's `generation` equals the
   tagged commit — a receipt that is not candidate-bound cannot publish.
4. On pass, the publish job pushes the image to GHCR with provenance and
   SBOM attestations (image tags: the version + the commit SHA) and
   creates the GitHub Release with anonymous verification steps.
5. The release body then carries the version's CHANGELOG.md section,
   extracted structurally — a breaking change recorded in the changelog
   reaches the release page by construction, not by memory. A tag whose
   version has no CHANGELOG.md section REFUSES.
6. The chart job packages the chart PGP-signed (`helm package --sign`),
   pushes the provenance file beside the chart (the OCI artifact
   `zen-meerkat:<version>.prov`), attaches `zen-meerkat-<version>.tgz.prov`
   to the release assets, and verifies the published signature with a fresh
   keyring built from the committed public key (`helm pull --verify`) before
   the run reports success. Active from chart 0.2.12.

## Two drift gates ride every release

- **Retired tokens** (`scripts/guard_retired_tokens.py`, list in
  `scripts/retired-tokens.txt`): vocabulary of retired designs (the SQL
  store, the legacy env names) must not appear in any published doc —
  README, chart README (which ships verbatim to Artifact Hub), runbooks,
  examples. The gate runs in CI on every push and again in the release
  pipeline before chart packaging. A line that intentionally names a
  retirement (the law, a legacy-note) carries `retired-token-exempt` and
  is reported as CHECKED, never silent.
- **CHANGELOG discipline**: every released version has a CHANGELOG.md
  section; record breaking changes there (`### Breaking` or the entry
  text) — the release body inherits them automatically.

## Versioning

- SemVer 2.0. The API surface is the HTTP/MCP route table (pinned by the
  operation-registry digest in every qualification receipt) plus the
  configuration variables documented in the README.
- Breaking changes bump the minor version while `0.x`; the operation
  registry digest change in a receipt is itself the surface-change signal.

## Rollback

Images are immutable and digest-addressable: redeploy the previous
version tag or digest. Durable state is CRD-only (no database, no
schema migrations since 0.2.0); rolling back the binary requires no
storage rollback.

## Nothing publishes before its gate

## Chart signing (automated since chart 0.2.12)

Every published chart version is PGP-signed at packaging time. The signing
steps in the release workflow's `chart` job are load-bearing: removing them
publishes unsigned charts and the Artifact Hub listing loses its signed badge.

**Configuration (what makes it work):**

- GitHub Actions secrets: `SIGNING_KEY` (the armored private key) and
  `SIGNING_PASSPHRASE`. Both must exist before a release; a missing secret
  fails the workflow at the import step.
- The signing key: RSA 4096 sign-only, uid `Zen Mesh Chart Signing <zen@zen-mesh.io>`,
  fingerprint `19C422DFAAEC28CCFFAB80E04ABB38503623CC46` — the same fleet-wide
  chart-signing key the zen-cleaner chart uses. The public half is committed at
  `docs/chart-signing-public.asc`, published on keyserver.ubuntu.com and at
  https://www.zen-mesh.io/chart-signing-public.asc; Chart.yaml's
  `artifacthub.io/signKey` annotation points Artifact Hub at it.
- The private half is held outside CI in encrypted custody (a zen-lock
  AGE-sealed artifact held by the maintainers). It is never committed, never
  printed, and never appears in logs.
- helm must be >= 3.18 (the workflow pins v3.20.0): the OCI provenance upload
  rides `helm push`, and `helm pull --verify` fetches the `.prov` on pull.

**Mechanics the workflow depends on (do not "simplify" these):**

- helm's provenance loader reads a BINARY legacy keyring — the import step
  runs `gpg --export-secret-keys <fingerprint> > secring.gpg` after the import;
  the armored export and the gpg keybox both fail with "private key not found".
- `helm package --key` matches against uid strings (contains-match) — the
  workflow passes `--key "zen@zen-mesh.io"`, not a hex id or fingerprint.
- The passphrase reaches helm only through a 0600 temp file deleted before the
  step returns — never argv, never an env exposed to child processes.

**Key rotation:** generate the successor, update both repos'
`artifacthub.io/signKey` annotations and their committed public key copies,
push the new public key to keyserver.ubuntu.com and the website, rotate the
repo secrets, re-seal the custody artifact, and cut a new chart version. Old
chart versions remain verifiable with the old key only if the old public key
stays reachable (the keyserver retains it; keyservers do not delete).

Full verification instructions for operators: `docs/security/chart-signing.md`.

A failed gate leaves no image, no release, no tag mutation. The tag
itself stays; fix forward and push the tag's commit again (delete and
re-push a tag is discouraged — re-tagging rewrites release provenance).
