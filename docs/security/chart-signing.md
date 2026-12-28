# Chart signing

Every zen-meerkat chart version published from 0.2.12 on carries a Helm
provenance file (`.prov`) with a PGP signature. The provenance file is
published on both distribution surfaces:

- **OCI artifact**: pushed to `ghcr.io/zenmesh/charts/zen-meerkat` alongside the
  chart (the artifact `zen-meerkat:<version>.prov`) — `helm pull --verify`
  fetches and checks it automatically.
- **Release assets**: `zen-meerkat-<version>.tgz.prov` beside the chart tarball
  on each GitHub release.

## The signing key

| | |
|---|---|
| Fingerprint | `19C422DFAAEC28CCFFAB80E04ABB38503623CC46` |
| Identity | `Zen Mesh Chart Signing <zen@zen-mesh.io>` |
| Key type | RSA 4096, sign-only |
| In this repository | [docs/chart-signing-public.asc](../chart-signing-public.asc) |
| On keyserver.ubuntu.com | `gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 19C422DFAAEC28CCFFAB80E04ABB38503623CC46` |

The private key never appears in the repository or in release artifacts. It is
held as a GitHub Actions secret (used only by the chart publication workflows)
and kept in encrypted custody outside CI.

Artifact Hub reads the same key through the chart's `artifacthub.io/signKey`
annotation and marks the chart signed once the provenance file verifies.

## Verify a chart before installing

From the OCI registry (what `helm install` would fetch):

```console
$ gpg --import docs/chart-signing-public.asc     # or --recv-keys from keyserver.ubuntu.com
$ gpg --export 19C422DFAAEC28CCFFAB80E04ABB38503623CC46 > pubring.gpg
$ helm pull --verify --keyring pubring.gpg oci://ghcr.io/zenmesh/charts/zen-meerkat --version 0.2.12
Pulled: ghcr.io/zenmesh/charts/zen-meerkat:0.2.12
Digest: sha256:…
Signed by: Zen Mesh Chart Signing <zen@zen-mesh.io>
Using Key With Fingerprint: 19C422DFAAEC28CCFFAB80E04ABB38503623CC46
Chart Hash Verified: sha256:…
```

From a release asset:

```console
$ helm verify --keyring pubring.gpg zen-meerkat-0.2.12.tgz
```

`helm verify` and `helm pull --verify` exit non-zero when the provenance file
is missing, the signature does not match the published key, or the chart hash
does not match the signature. A chart version that fails verification should
not be installed.
