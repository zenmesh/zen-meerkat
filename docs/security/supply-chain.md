# Supply Chain

Every release produces the following artifacts, all bound to the tagged
commit:

| Artifact | Where | Binding |
|---|---|---|
| Multi-arch image (`linux/amd64`, `linux/arm64`) | `ghcr.io/zenmesh/zen-meerkat:<version>` | digest-pinned; OCI labels carry revision + version |
| Keyless Sigstore signature | same image, by digest | identity constrained to `^https://github\.com/zenmesh/zen-meerkat/`, OIDC issuer `token.actions.githubusercontent.com`; the release fails if signing or verification does not land |
| SPDX SBOM | attached to the GitHub release (`sbom.spdx.json`) | generated **from the published digest** and attested keylessly to that digest |
| Helm chart | `oci://ghcr.io/zenmesh/charts/zen-meerkat:<version>` + `index.yaml` on the release | values rebound at package time to the exact image digest — an install resolves to precisely the released image |
| Chart checksum | `<chart>.tgz.sha256` on the release | — |
| Chart provenance (PGP) | `<chart>.tgz.prov` beside the chart (OCI artifact `<chart>:<version>.prov` + the release asset), from 0.2.12 on | signature verified in-workflow (`helm pull --verify`) against the published key — [chart signing](chart-signing.md) |
| Build provenance | GHCR attestations (buildx provenance) | tagged commit |

## Toolchain law

The builder image is **digest-pinned** in the Dockerfile; the Security
workflow fails if the pinned builder's Go version is older than the
module's `go` directive (a stdlib advisory fixed in go.mod must not ship
vulnerable in the image). The runtime base is a supported alpine minor
with base packages upgraded at build time; the CI container scan fails
the build on any HIGH/CRITICAL finding with an available fix.

## Verifying (anonymous)

```console
docker run --rm ghcr.io/zenmesh/zen-meerkat:<version> version
# prints the tagged commit — generation == release provenance
docker run --rm ghcr.io/zenmesh/zen-meerkat:<version> qualify --in-process
# exit 0, "pass": true, 33 checks (zero dependencies, no network)

cosign verify \
  --certificate-identity-regexp '^https://github\.com/zenmesh/zen-meerkat/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/zenmesh/zen-meerkat@<digest>
```

## Dependency law

The module resolves from the public proxy only: no `replace` directives,
no vendored tree, no private modules (the `test/repo` guard battery
enforces this on every CI run, inside a credential-free cold build).
