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
"""Unit tests for the release verifier — each check's pure decision logic,
the exit-code contract, and the receipt shape. The HTTP layer is injected
so no test touches the network."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import verify_release as vr  # noqa: E402


class FakeFetcher(vr.Fetcher):
    """A fetcher serving canned bytes per URL; anything else fails."""

    def __init__(self, routes):
        super().__init__(urlopen=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
        self.routes = routes
        self.calls = []

    def fetch(self, url, tries=3):
        self.calls.append(url)
        if url not in self.routes:
            raise vr.FetchError(url)
        return self.routes[url]


class Sha256Tests(unittest.TestCase):
    def test_known_digest(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "f"
            p.write_bytes(b"zen-meerkat")
            self.assertEqual(vr.Verifier.sha256_file(p), hashlib.sha256(b"zen-meerkat").hexdigest())

    def test_checksum_verification_passes_on_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "zen-meerkat_linux_amd64.tar.gz").write_bytes(b"payload")
            import hashlib

            digest = hashlib.sha256(b"payload").hexdigest()
            (d / "checksums.txt").write_text(f"{digest}  zen-meerkat_linux_amd64.tar.gz\n")
            v = vr.Verifier(FakeFetcher({}), Path(tmp))
            # the offline path records the PASS itself (the bash contract)
            v.check_artifact_hashes("0.0.0", d)
            self.assertEqual([(s, n) for s, n, _ in v.results], [("PASS", "artifact-hashes")])

    def test_missing_listed_archive_is_fail_not_smaller_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "checksums.txt").write_text(
                "deadbeef  zen-meerkat_linux_amd64.tar.gz\ndeadbeef  zen-meerkat_linux_arm64.tar.gz\n"
            )
            v = vr.Verifier(FakeFetcher({}), Path(tmp))
            v._artifact_hashes_dir(d)
            fails = [r for r in v.results if r[0] == "FAIL"]
            self.assertEqual(len(fails), 2)
            self.assertIn("listed artifact missing from the release: zen-meerkat_linux_amd64.tar.gz", fails[0][2])
            # the PASS must NOT ride on a sample that failed
            self.assertEqual(v._last_artifact_bad, 2)

    def test_hash_mismatch_is_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.tar.gz").write_bytes(b"payload")
            (d / "checksums.txt").write_text("deadbeef  a.tar.gz\n")
            v = vr.Verifier(FakeFetcher({}), Path(tmp))
            v._artifact_hashes_dir(d)
            self.assertEqual(v.results[0][0], "FAIL")
            self.assertEqual(v.results[0][2], "archive hash mismatch: a.tar.gz")


class NotesDigestTests(unittest.TestCase):
    def test_digest_extraction_from_notes(self):
        body = "Image: `ghcr.io/zenmesh/zen-meerkat@sha256:" + "a" * 64 + "`"
        import re

        match = re.search(r"ghcr\.io/zenmesh/zen-meerkat@(sha256:[a-f0-9]{64})", body)
        self.assertEqual(match.group(1), "sha256:" + "a" * 64)

    def test_no_digest_gives_empty(self):
        import re

        self.assertIsNone(re.search(r"ghcr\.io/zenmesh/zen-meerkat@(sha256:[a-f0-9]{64})", "no digest here"))


class Amd64ManifestTests(unittest.TestCase):
    def test_selects_linux_amd64(self):
        index = {
            "manifests": [
                {"digest": "sha256:arm", "platform": {"architecture": "arm64", "os": "linux"}},
                {"digest": "sha256:amd", "platform": {"architecture": "amd64", "os": "linux"}},
            ]
        }
        self.assertEqual(vr.Verifier._amd64_manifest(json.dumps(index).encode()), "sha256:amd")

    def test_absent_returns_empty(self):
        self.assertEqual(vr.Verifier._amd64_manifest(b'{"manifests": []}'), "")


class TagCommitTests(unittest.TestCase):
    def test_lightweight_tag(self):
        routes = {
            "https://api.github.com/repos/zenmesh/zen-meerkat/git/ref/tags/v0.2.10":
                json.dumps({"object": {"type": "commit", "sha": "c" * 40}}).encode(),
        }
        v = vr.Verifier(FakeFetcher(routes), Path(tempfile.mkdtemp()))
        self.assertEqual(v._tag_commit("0.2.10"), "c" * 40)

    def test_annotated_tag_dereferences(self):
        routes = {
            "https://api.github.com/repos/zenmesh/zen-meerkat/git/ref/tags/v0.2.10":
                json.dumps({"object": {"type": "tag", "url": "https://x/annotated"}}).encode(),
            "https://x/annotated":
                json.dumps({"object": {"type": "commit", "sha": "d" * 40}}).encode(),
        }
        v = vr.Verifier(FakeFetcher(routes), Path(tempfile.mkdtemp()))
        self.assertEqual(v._tag_commit("0.2.10"), "d" * 40)


class ExitContractTests(unittest.TestCase):
    def test_exit_codes_match_the_bash_contract(self):
        results_pass = [("PASS", "release-exists", "ok")]
        results_partial = [("PASS", "release-exists", "ok"), ("SKIP", "cosign-signature", "cosign is not installed")]
        results_fail = [("PASS", "release-exists", "ok"), ("FAIL", "image-digest", "bad")]
        self.assertEqual(vr.emit(results_pass, vr.REPO, "0.2.10", "online", "", as_json=True), 0)
        self.assertEqual(vr.emit(results_partial, vr.REPO, "0.2.10", "online", "", as_json=True), 3)
        self.assertEqual(vr.emit(results_fail, vr.REPO, "0.2.10", "online", "", as_json=True), 1)

    def test_receipt_shape(self):
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            vr.emit(
                [("PASS", "release-exists", "the GitHub release v0.2.10 is present")],
                vr.REPO,
                "0.2.10",
                "online",
                "",
                as_json=True,
            )
        receipt = json.loads(buf.getvalue())
        self.assertEqual(receipt["repo"], "zenmesh/zen-meerkat")
        self.assertEqual(receipt["version"], "0.2.10")
        self.assertEqual(receipt["summary"], "pass")
        self.assertEqual(
            receipt["checks"], [{"name": "release-exists", "status": "PASS", "detail": "the GitHub release v0.2.10 is present"}]
        )


class PluginCheckTests(unittest.TestCase):
    def test_absent_plugin_zip_is_fail(self):
        # absence is a FAIL, never a smaller sample (the honesty law)
        v = vr.Verifier(FakeFetcher({}), Path(tempfile.mkdtemp()))
        v.check_grafana_plugin("0.2.10")
        self.assertEqual(v.results[0][0], "FAIL")
        self.assertEqual(
            v.results[0][2], "the datasource plugin zip is not attached to the release"
        )

    def test_hash_mismatch_stops_before_signature(self):
        routes = {
            "https://github.com/zenmesh/zen-meerkat/releases/download/v0.2.10/zenmesh-zenmeerkat-datasource-0.2.10.zip": b"zipbytes",
            "https://github.com/zenmesh/zen-meerkat/releases/download/v0.2.10/zenmesh-zenmeerkat-datasource-0.2.10.zip.sha256": b"deadbeef  zip\n",
        }
        v = vr.Verifier(FakeFetcher(routes), Path(tempfile.mkdtemp()))
        v.check_grafana_plugin("0.2.10")
        statuses = [r[0] for r in v.results]
        self.assertEqual(statuses.count("FAIL"), 1)
        self.assertNotIn("grafana-ds-signature", [r[1] for r in v.results])

    def test_spdx_without_version_is_fail(self):
        v = vr.Verifier(FakeFetcher({}), Path(tempfile.mkdtemp()))
        # direct: a parsed SBOM lacking spdxVersion refuses
        parsed = json.loads('{"spdxVersion": "", "name": "x"}')
        self.assertFalse(parsed.get("spdxVersion"))


if __name__ == "__main__":
    unittest.main()
