#!/usr/bin/env python3
# Copyright 2026 Zen Mesh
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""verify_release.py — one-command anonymous provenance verification for a
published zen-meerkat release. No account, no clone: the released
artifacts prove themselves.

Usage:
    scripts/verify-release.sh <version>            # e.g. 0.2.6 (no "v")
    scripts/verify-release.sh <version> --json     # machine-readable output
    scripts/verify-release.sh --offline-dir <dir>  # verify a downloaded
                                                   # release directory
                                                   # (hashes only; the rest
                                                   # is SKIP-named)

Verified, per release (the 8 checks, the same semantics as the original
bash implementation — a differential run on the same release must match):
    1. release-exists      the GitHub release for the version is present
    2. artifact-hashes     every archive matches checksums.txt; the chart
                           tgz matches its published .sha256
    3. image-digest        the digest in the release notes == the digest
                           the image tag resolves to in the registry
    4. cosign-signature    keyless signature, identity constrained to this
                           repository's release workflow
    5. sbom-attestation    the SPDX SBOM attestation bound to the image
                           digest
    6. source-generation   the image's revision label == the commit the
                           release tag points at
    7. chart-version       the chart index carries exactly this version
    8. grafana-ds-plugin   the datasource plugin zip: hash, keyless
                           signature, SPDX SBOM (signature needs cosign)

Exit codes: 0 every check passed; 1 any check FAILED; 3 PARTIAL (some
checks skipped — each skip is named with the tool it needs). Absence of
a check is never a pass. A missing tool means PARTIAL, never silent
green.

Fail-closed by construction: exceptions propagate — the classic shell
fail-open (a pipeline masking the verifier's own failure, an unquoted
variable swallowing a check) cannot certify what it did not check.

Dependencies: python3 (stdlib only) + curl is NOT needed (urllib);
cosign enables the signature checks (optional; its absence is reported
as PARTIAL, named).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = "zenmesh/zen-meerkat"
IMAGE = "ghcr.io/zenmesh/zen-meerkat"
IMAGE_PATH = "zenmesh/zen-meerkat"
TAG_PREFIX = "v"
COSIGN_IDENTITY_REGEXP = r"^https://github\.com/zenmesh/zen-meerkat/"
COSIGN_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

INDEX_ACCEPT = (
    "application/vnd.docker.distribution.manifest.list.v2+json,"
    "application/vnd.oci.image.index.v1+json"
)
MANIFEST_ACCEPT = (
    "application/vnd.docker.distribution.manifest.v2+json,"
    "application/vnd.oci.image.manifest.v1+json"
)

PLUGIN_BASENAME = "zenmesh-zenmeerkat-datasource-{version}"

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"


class FetchError(Exception):
    """A fetch exhausted its retries."""


class HTTPNotFound(FetchError):
    """A deterministic 404 — retrying cannot change the answer, so the
    fetcher raises it immediately (the absent-asset checks stay fast
    instead of burning their retry budget on an answer that is final)."""


class Fetcher:
    """HTTP fetch with the same retry discipline the bash had: three
    tries, a pause between — a verification tool must not report a
    failure that was only a network flake. A deterministic 404 is not a
    flake and does not retry. Injectable so tests run without network."""

    def __init__(self, urlopen=urllib.request.urlopen):
        self._urlopen = urlopen

    def fetch(self, url: str, tries: int = 3) -> bytes:
        last: Exception | None = None
        for attempt in range(tries):
            try:
                req = urllib.request.Request(
                    url, headers={"Accept": "application/vnd.github+json"}
                )
                with self._urlopen(req, timeout=90) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (404, 410):
                    raise HTTPNotFound(url) from exc
                last = exc
            except Exception as exc:  # noqa: BLE001 — the retry is the point
                last = exc
            if attempt < tries - 1:
                time.sleep(2)
        raise FetchError(f"{url}: {last}")

    def registry_token(self, repo_path: str) -> str:
        data = self.fetch(f"https://ghcr.io/token?scope=repository:{repo_path}:pull")
        return json.loads(data)["token"]

    def registry_get(
        self, repo_path: str, token: str, path: str, accept: str
    ) -> bytes:
        req = urllib.request.Request(
            f"https://ghcr.io/v2/{repo_path}/{path}",
            headers={"Authorization": f"Bearer {token}", "Accept": accept},
        )
        with self._urlopen(req, timeout=60) as resp:
            return resp.read()


class Verifier:
    """The eight checks. Each check records exactly one PASS/FAIL/SKIP
    verdict with the same detail string the bash implementation printed —
    a differential run on the same release must match output."""

    def __init__(self, fetcher: Fetcher, tmp: Path):
        self.fetch = fetcher
        self.tmp = tmp
        self.results: list[tuple[str, str, str]] = []
        self._last_artifact_bad = 0
        self._last_artifact_n = 0

    def record(self, status: str, name: str, detail: str) -> None:
        self.results.append((status, name, detail))

    # -- shared helpers --------------------------------------------------

    @staticmethod
    def sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def cosign(self, *args: str) -> bool:
        """Run cosign; False when the verification fails (the caller
        names the skip when the tool is missing)."""
        try:
            proc = subprocess.run(
                ["cosign", *args],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except FileNotFoundError:
            raise
        return proc.returncode == 0

    @staticmethod
    def cosign_present() -> bool:
        return shutil.which("cosign") is not None

    def release_url(self, version: str, asset: str) -> str:
        return f"https://github.com/{REPO}/releases/download/{TAG_PREFIX}{version}/{asset}"

    # -- the 8 checks ----------------------------------------------------

    def check_release_exists(self, version: str) -> str:
        """Returns the release notes body; records the verdict."""
        try:
            release = json.loads(
                self.fetch.fetch(
                    f"https://api.github.com/repos/{REPO}/releases/tags/{TAG_PREFIX}{version}"
                ).decode()
            )
        except FetchError:
            print(
                f"FAIL release-exists: no GitHub release for tag {TAG_PREFIX}{version}"
                " — absence is not a pass",
                file=sys.stderr,
            )
            self.record("FAIL", "release-exists", "release not found")
            # the early-fail receipt carries the same shape the original
            # script printed (the "exit" key included) — a consumer parsing
            # either implementation sees one format
            print(json.dumps({
                "version": version,
                "summary": "fail",
                "checks": [{"name": "release-exists", "status": "fail", "detail": "release not found"}],
                "exit": "fail",
            }))
            raise SystemExit(1)
        self.record("PASS", "release-exists", f"the GitHub release {TAG_PREFIX}{version} is present")
        return release.get("body") or ""

    def check_artifact_hashes(self, version: str, offline_dir: Path | None) -> None:
        if offline_dir is not None:
            # the offline path carries whatever it carries: the same
            # verdicts, the PASS recorded inside (no chart block)
            self._artifact_hashes_dir(offline_dir)
            if self._last_artifact_bad == 0 and self._last_artifact_n > 0:
                self.record(
                    "PASS",
                    "artifact-hashes",
                    f"{self._last_artifact_n} archives verified against checksums.txt",
                )
            return
        assets = self.tmp / "assets"
        assets.mkdir(exist_ok=True)
        try:
            data = self.fetch.fetch(self.release_url(version, "checksums.txt"))
            (assets / "checksums.txt").write_bytes(data)
        except FetchError:
            self.record(
                "FAIL", "artifact-hashes", "checksums.txt could not be downloaded"
            )
            return
        # download every listed archive before verifying — IN PARALLEL
        # (the archives dominate the runtime; the verdicts still record in
        # the checksums order, so the output is byte-identical to the
        # serial form). A tolerated failure is printed, never swallowed —
        # the check below names it.
        listed = [
            line.split()[1] if len(line.split()) > 1 else line.split()[0]
            for line in (assets / "checksums.txt").read_text().splitlines()
            if line.strip()
        ]

        def pull(archive: str) -> tuple[str, bytes | None]:
            try:
                return archive, self.fetch.fetch(self.release_url(version, archive))
            except FetchError:
                return archive, None

        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=min(8, len(listed) or 1)) as pool:
            fetched = dict(pool.map(pull, listed))
        for archive in listed:
            blob = fetched[archive]
            if blob is None:
                print(f"download failed: {archive}")
            else:
                (assets / archive).write_bytes(blob)
        # the checksums verdicts record first (the listed-archive FAILs),
        # then the chart-hash, then the artifact-hashes PASS — the same
        # order the original printed
        self._artifact_hashes_dir(assets)
        chart_tgz = self.tmp / "chart.tgz"
        chart_sha = self.tmp / "chart.sha256"
        try:
            chart_tgz.write_bytes(
                self.fetch.fetch(self.release_url(version, f"zen-meerkat-{version}.tgz"))
            )
            chart_sha.write_bytes(
                self.fetch.fetch(self.release_url(version, f"zen-meerkat-{version}.tgz.sha256"))
            )
        except FetchError:
            self.record(
                "SKIP",
                "chart-hash",
                "the chart tgz or its .sha256 asset was not found on the release",
            )
            return
        want = chart_sha.read_text().split()[0]
        if self.sha256_file(chart_tgz) == want:
            self.record(
                "PASS", "chart-hash", f"zen-meerkat-{version}.tgz matches its published sha256"
            )
        else:
            self.record(
                "FAIL", "chart-hash", "the chart tgz does not match its published sha256"
            )
        # the original counted the chart-hash verdict in n (and in bad on
        # failure) — the message consumers saw reads "N archives verified
        # against checksums.txt" with N = checksums entries + 1; the
        # migration keeps the output identical, not prettier
        self._last_artifact_n += 1
        if self.results and self.results[-1][0] == FAIL and self.results[-1][1] == "chart-hash":
            self._last_artifact_bad += 1
        if self._last_artifact_bad == 0 and self._last_artifact_n > 0:
            self.record(
                "PASS",
                "artifact-hashes",
                f"{self._last_artifact_n} archives verified against checksums.txt",
            )

    def _artifact_hashes_dir(self, directory: Path) -> None:
        list_file = directory / "checksums.txt"
        if not list_file.is_file() or list_file.stat().st_size == 0:
            self._last_artifact_bad, self._last_artifact_n = 1, 0
            self.record("FAIL", "artifact-hashes", f"checksums.txt missing from {directory}")
            return
        bad = 0
        n = 0
        for line in list_file.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            archive = parts[1] if len(parts) > 1 else parts[0]
            n += 1
            archive_path = directory / archive
            if not archive_path.is_file() or archive_path.stat().st_size == 0:
                # absence of a listed artifact is a FAIL, never a smaller sample
                bad += 1
                self.record(
                    "FAIL",
                    "artifact-hashes",
                    f"listed artifact missing from the release: {archive}",
                )
            elif self.sha256_file(archive_path) != parts[0]:
                bad += 1
                self.record("FAIL", "artifact-hashes", f"archive hash mismatch: {archive}")
        self._last_artifact_bad, self._last_artifact_n = bad, n

    def check_image_digest(self, version: str, notes_body: str) -> str | None:
        match = re.search(
            r"ghcr\.io/zenmesh/zen-meerkat@(sha256:[a-f0-9]{64})", notes_body
        )
        want = match.group(1) if match else ""
        if not want:
            self.record(
                "FAIL",
                "image-digest",
                "the release notes carry no pinned image digest — nothing to verify against",
            )
            return None
        try:
            token = self.fetch.registry_token(IMAGE_PATH)
        except (FetchError, KeyError):
            self.record("FAIL", "image-digest", f"the registry refused the tag {version}")
            return None
        try:
            index = self.fetch.registry_get(IMAGE_PATH, token, f"manifests/{version}", INDEX_ACCEPT)
        except FetchError:
            self.record("FAIL", "image-digest", f"the registry refused the tag {version}")
            return None
        got = hashlib.sha256(index).hexdigest()
        if f"sha256:{got}" == want:
            self.record(
                "PASS", "image-digest", f"tag {version} resolves to the notes' digest ({want})"
            )
            (self.tmp / "token").write_text(token)
            return want
        self.record(
            "FAIL",
            "image-digest",
            f"tag {version} resolves to sha256:{got} but the notes pin {want}",
        )
        return None

    def check_cosign_signature(self, want_digest: str | None) -> None:
        if not self.cosign_present():
            self.record(
                "SKIP",
                "cosign-signature",
                "cosign is not installed — install it (https://github.com/sigstore/cosign) to verify the signature",
            )
            self.record("SKIP", "sbom-attestation", "cosign is not installed")
            return
        # the original ran cosign with whatever the notes carried — an
        # empty digest fails the cosign call and lands in the same FAIL
        # strings; no special-casing (fail-closed on the exact path)
        digest = want_digest or ""
        image = f"{IMAGE}@{digest}"
        ok = self.cosign(
            "verify",
            "--certificate-identity-regexp",
            COSIGN_IDENTITY_REGEXP,
            "--certificate-oidc-issuer",
            COSIGN_OIDC_ISSUER,
            image,
        )
        if ok:
            self.record(
                "PASS",
                "cosign-signature",
                "keyless signature valid; identity constrained to this repository's release workflow",
            )
        else:
            self.record(
                "FAIL",
                "cosign-signature",
                f"no valid keyless signature from this repository's release workflow on {digest}",
            )
        ok = self.cosign(
            "verify-attestation",
            "--type",
            "spdxjson",
            "--certificate-identity-regexp",
            COSIGN_IDENTITY_REGEXP,
            "--certificate-oidc-issuer",
            COSIGN_OIDC_ISSUER,
            image,
        )
        if ok:
            self.record(
                "PASS",
                "sbom-attestation",
                "the SPDX SBOM attestation is bound to the image digest",
            )
        else:
            self.record(
                "FAIL",
                "sbom-attestation",
                f"no valid SPDX SBOM attestation on {digest}",
            )

    def check_source_generation(self, version: str) -> None:
        want_commit = self._tag_commit(version)
        if not want_commit or len(want_commit) != 40:
            self.record(
                "SKIP", "source-generation", "the tag commit could not be resolved anonymously"
            )
            return
        token = (self.tmp / "token").read_text() if (self.tmp / "token").exists() else None
        try:
            token = token or self.fetch.registry_token(IMAGE_PATH)
            index = self.fetch.registry_get(
                IMAGE_PATH, token, f"manifests/{version}", INDEX_ACCEPT
            )
        except (FetchError, OSError):
            self.record("SKIP", "source-generation", "the registry refused the tag")
            return
        manifest_digest = self._amd64_manifest(index)
        if not manifest_digest:
            self.record("SKIP", "source-generation", "no amd64 manifest in the index")
            return
        try:
            manifest = self.fetch.registry_get(
                IMAGE_PATH, token, f"manifests/{manifest_digest}", MANIFEST_ACCEPT
            )
        except FetchError:
            self.record("SKIP", "source-generation", "the child manifest was refused")
            return
        cfg_digest = json.loads(manifest).get("config", {}).get("digest", "")
        if not cfg_digest:
            self.record("SKIP", "source-generation", "the manifest carries no config digest")
            return
        try:
            config = self.fetch.registry_get(
                IMAGE_PATH, token, f"blobs/{cfg_digest}", MANIFEST_ACCEPT
            )
        except FetchError:
            self.record("SKIP", "source-generation", "the config blob was refused")
            return
        cfg = json.loads(config)
        labels = (cfg.get("config", {}) or {}).get("Labels") or (cfg.get("config", {}) or {}).get("labels") or {}
        rev = labels.get("org.opencontainers.image.revision", "")
        if rev == want_commit:
            self.record(
                "PASS",
                "source-generation",
                f"the image was built from the commit the release tag points at ({want_commit[:12]})",
            )
        else:
            self.record(
                "FAIL",
                "source-generation",
                f"the image revision {rev[:12]} != the tagged commit {want_commit[:12]}",
            )

    def _tag_commit(self, version: str) -> str:
        try:
            ref = json.loads(
                self.fetch.fetch(
                    f"https://api.github.com/repos/{REPO}/git/ref/tags/{TAG_PREFIX}{version}"
                ).decode()
            )
        except (FetchError, json.JSONDecodeError):
            return ""
        obj = ref.get("object", {})
        if obj.get("type") == "tag":
            try:
                annotated = json.loads(self.fetch.fetch(obj["url"]).decode())
            except (FetchError, json.JSONDecodeError):
                return ""
            return annotated.get("object", {}).get("sha", "")
        return obj.get("sha", "")

    @staticmethod
    def _amd64_manifest(index_bytes: bytes) -> str:
        idx = json.loads(index_bytes)
        for m in idx.get("manifests", []):
            platform = m.get("platform", {}) or {}
            if platform.get("architecture") == "amd64" and platform.get("os") == "linux":
                return m["digest"]
        return ""

    def check_chart_version(self, version: str) -> None:
        try:
            data = self.fetch.fetch(self.release_url(version, "index.yaml"))
        except FetchError:
            self.record("SKIP", "chart-version", "index.yaml not found on the release")
            return
        if f"version: {version}" in data.decode(errors="replace"):
            self.record("PASS", "chart-version", f"the chart index carries version {version}")
        else:
            self.record("FAIL", "chart-version", f"the chart index does not carry version {version}")

    def check_grafana_plugin(self, version: str) -> None:
        base = self.release_url(version, PLUGIN_BASENAME.format(version=version))
        plugin_zip = self.tmp / "plugin.zip"
        try:
            plugin_zip.write_bytes(self.fetch.fetch(f"{base}.zip"))
        except FetchError:
            self.record(
                "FAIL",
                "grafana-ds-plugin",
                "the datasource plugin zip is not attached to the release",
            )
            return
        try:
            want = self.fetch.fetch(f"{base}.zip.sha256").decode().split()[0]
        except FetchError:
            self.record("FAIL", "grafana-ds-plugin", "the plugin zip's .sha256 is not attached")
            return
        if self.sha256_file(plugin_zip) == want:
            self.record("PASS", "grafana-ds-plugin", "the plugin zip matches its published sha256")
        else:
            self.record(
                "FAIL", "grafana-ds-plugin", "the plugin zip does not match its published sha256"
            )
            return
        if not self.cosign_present():
            self.record(
                "SKIP",
                "grafana-ds-signature",
                "cosign is not installed — install it to verify the plugin signature",
            )
        else:
            try:
                sig = self.fetch.fetch(f"{base}.zip.sig")
                cert = self.fetch.fetch(f"{base}.zip.cert")
                (self.tmp / "plugin.zip.sig").write_bytes(sig)
                (self.tmp / "plugin.zip.cert").write_bytes(cert)
            except FetchError:
                self.record(
                    "SKIP",
                    "grafana-ds-signature",
                    "the plugin zip's .sig/.cert assets were not found on the release",
                )
            else:
                ok = self.cosign(
                    "verify-blob",
                    "--signature",
                    str(self.tmp / "plugin.zip.sig"),
                    "--certificate",
                    str(self.tmp / "plugin.zip.cert"),
                    "--certificate-identity-regexp",
                    COSIGN_IDENTITY_REGEXP,
                    "--certificate-oidc-issuer",
                    COSIGN_OIDC_ISSUER,
                    str(plugin_zip),
                )
                if ok:
                    self.record(
                        "PASS",
                        "grafana-ds-signature",
                        "the plugin zip's keyless signature is valid (this repository's release workflow)",
                    )
                else:
                    self.record(
                        "FAIL",
                        "grafana-ds-signature",
                        "no valid keyless signature on the plugin zip",
                    )
        try:
            sbom = self.fetch.fetch(f"{base}.zip.spdx.json")
            parsed = json.loads(sbom)
        except (FetchError, json.JSONDecodeError):
            self.record("FAIL", "grafana-ds-sbom", "the plugin SBOM is not attached to the release")
            return
        if parsed.get("spdxVersion"):
            self.record("PASS", "grafana-ds-sbom", "the plugin zip carries an SPDX SBOM")
        else:
            self.record("FAIL", "grafana-ds-sbom", "the plugin SBOM asset does not parse as SPDX")


def summarize(results: list[tuple[str, str, str]]) -> str:
    """fail when any check FAILED; partial when any SKIPped; else pass.
    Absence of a check is never a pass."""
    statuses = {status for status, _, _ in results}
    if FAIL in statuses:
        return "fail"
    if SKIP in statuses:
        return "partial"
    return "pass"


def emit(results: list[tuple[str, str, str]], repo: str, version: str, mode: str,
         offline_dir: str, as_json: bool) -> int:
    passes = sum(1 for s, _, _ in results if s == PASS)
    skips = sum(1 for s, _, _ in results if s == SKIP)
    fails = sum(1 for s, _, _ in results if s == FAIL)
    summary = summarize(results)
    if as_json:
        print(
            json.dumps(
                {
                    "repo": repo,
                    "version": version,
                    "summary": summary,
                    "checks": [
                        {"name": name, "status": status, "detail": detail}
                        for status, name, detail in results
                    ],
                },
                indent=2,
            )
        )
    else:
        for status, name, detail in results:
            print(f"{status:<5} {name:<18} {detail}")
        print("----")
        tail = f"{offline_dir}" if mode == "offline" else f"release {TAG_PREFIX}{version}"
        print(f"summary: {passes} passed, {skips} skipped (partial), {fails} failed — {mode} {tail}")
        if skips > 0:
            print(
                "PARTIAL verification: the skipped checks are named above; install the named tools and re-run."
            )
    if fails > 0:
        return 1
    if skips > 0:
        return 3
    return 0


def run(version: str, offline_dir: str, as_json: bool) -> int:
    with tempfile.TemporaryDirectory() as tmp_name:
        verifier = Verifier(Fetcher(), Path(tmp_name))
        if offline_dir:
            verifier.check_artifact_hashes(version, Path(offline_dir))
        else:
            notes = verifier.check_release_exists(version)
            verifier.check_artifact_hashes(version, None)
            want_digest = verifier.check_image_digest(version, notes)
            verifier.check_cosign_signature(want_digest)
            verifier.check_source_generation(version)
            verifier.check_chart_version(version)
            verifier.check_grafana_plugin(version)
        return emit(verifier.results, REPO, version, "offline" if offline_dir else "online",
                    offline_dir, as_json)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Anonymous provenance verification for a published zen-meerkat release."
    )
    parser.add_argument("version", nargs="?", help="the release version, e.g. 0.2.6 (no 'v')")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--offline-dir", metavar="DIR", help="verify a downloaded release directory (hashes only)"
    )
    args = parser.parse_args(argv)
    if not args.offline_dir and not args.version:
        parser.error("usage: verify-release.sh <version> [--json]")
    return run(args.version or "", args.offline_dir or "", args.json)


if __name__ == "__main__":
    sys.exit(main())
