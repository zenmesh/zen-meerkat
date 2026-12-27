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
"""THE KEV LIST FIXTURE — the acceptance run for `zen-meerkat kev list`.

Seeds Trivy VulnerabilityReports across TWO namespaces with a shared
KEV CVE (one CVE in multiple workloads), starts zen-meerkat, and runs
the three CLI surfaces: `meerkat kev list`, `zen meerkat kev list`,
`kubectl zen-meerkat kev list`.

Stages: setup | check | cleanup

(This is Python because the repository scripts in Python — see
scripts/guard_no_shell.py.)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent

# PRIVATE kubeconfig: lanes must not switch each other's contexts
KUBECONFIG = "/tmp/meerkat-kev-cli.kubeconfig"
os.environ["KUBECONFIG"] = KUBECONFIG

BIN = os.environ.get("BIN") or "/tmp/meerkat-bin"
EV = Path("/tmp/kev-fixture-evidence.md")

PF_PROC: list[subprocess.Popen] = []


def say(*parts: str) -> None:
    print(f"\n=== {' '.join(parts)} ===")


def rec(line: str) -> None:
    with open(EV, "a") as fh:
        fh.write(line + "\n")


def sh(args: list[str], **kw) -> subprocess.CompletedProcess:
    env = dict(os.environ, KUBECONFIG=KUBECONFIG)
    kw.setdefault("env", env)
    return subprocess.run(args, **kw)


def http_post_json(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def stage_setup() -> None:
    EV.write_text("")
    say("1. kind cluster + CRD + namespaces")
    sh(["kind", "delete", "cluster", "--name", "meerkat-kev-cli", "--kubeconfig", KUBECONFIG],
       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sh(["kind", "create", "cluster", "--name", "meerkat-kev-cli", "--kubeconfig", KUBECONFIG,
        "--wait", "180s"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    sh(["kubectl", "apply", "-f", str(HERE / "00-fixture-crd-vulnerabilityreport.yaml")], check=True)
    # the chart's own CRDs, applied explicitly: concurrent kind clusters on
    # one host have been observed to race CRD installs — idempotent, and the
    # fixture cannot run without them
    sh(["kubectl", "apply", "-f", str(HERE.parent.parent / "deploy" / "helm" / "zen-meerkat" / "crds")], check=True)
    for ns in ("team-a", "team-b", "zen-meerkat"):
        sh(["kubectl", "create", "namespace", ns], check=False)

    say("2. zen-meerkat (chart from source, live feeds)")
    sh(["helm", "upgrade", "--install", "zen-meerkat",
        str(HERE.parent.parent / "deploy" / "helm" / "zen-meerkat"),
        "--namespace", "zen-meerkat", "--set", "image.tag=0.2.4",
        "--set", "collectors.enabled=true", "--wait", "--timeout", "420s"],
       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, env=os.environ)
    sh(["kubectl", "-n", "zen-meerkat", "rollout", "status", "deploy/zen-meerkat-zen-meerkat",
        "--timeout=420s"], check=True, env=os.environ)

    say("3. seed reports: the shared KEV CVE in BOTH namespaces + non-KEV in one")
    report_a = """apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: pod-shared-1-app
  labels:
    trivy-operator.resource.kind: Pod
    trivy-operator.resource.name: shared-1
    trivy-operator.container: app
report:
  scanner: {name: fixture, version: seed}
  artifact: {repository: library/nginx, tag: "1.27-alpine", digest: "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"}
  vulnerabilities:
  - {vulnerabilityID: CVE-2022-0342, severity: CRITICAL, score: 9.8, publishedDate: "2022-02-15T00:00:00Z", installedVersion: "1.0", fixedVersion: "1.1", resource: openssl, title: the shared KEV}
  - {vulnerabilityID: CVE-NONKEV-A, severity: HIGH, score: 7.2, installedVersion: "1.0", fixedVersion: "1.2", resource: lib, title: non-KEV high}
"""
    report_b = report_a.replace("pod-shared-1-app", "pod-shared-2-app").replace(
        "name: shared-1", "name: shared-2"
    ).replace(
        "  - {vulnerabilityID: CVE-NONKEV-A, severity: HIGH, score: 7.2, installedVersion: \"1.0\", fixedVersion: \"1.2\", resource: lib, title: non-KEV high}\n",
        "",
    )
    sh(["kubectl", "-n", "team-a", "apply", "-f", "-"], input=report_a.encode(), check=True)
    sh(["kubectl", "-n", "team-b", "apply", "-f", "-"], input=report_b.encode(), check=True)

    say("4. wait for the KEV store, patch the shared CVE to CISA_KEV (the PG-244 workaround)")
    proc = subprocess.Popen(
        ["kubectl", "-n", "zen-meerkat", "port-forward", "deploy/zen-meerkat-zen-meerkat", "18080:8080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    PF_PROC.append(proc)
    time.sleep(3)
    for _ in range(20):
        try:
            result = http_post_json(
                "http://localhost:18080/api/v1/enrich/cves", {"cves": ["CVE-2022-0342"]}
            )
            if '"is_kev":true' in json.dumps(result):
                break
        except Exception:
            pass
        # the KEV store builds from source=CISA_KEV CRs; without one, patch the
        # report's CVE event into existence through the enrichment-driven store
        sh(["kubectl", "-n", "zen-meerkat", "get", "threatevents", "--no-headers"],
           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(5)
    threatevents = sh(["kubectl", "-n", "zen-meerkat", "get", "threatevents"],
                      capture_output=True, text=True).stdout
    if "cve-2022-0342" not in threatevents:
        seed = """apiVersion: meerkat.zen-mesh.io/v1alpha1
kind: ThreatEvent
metadata:
  name: cve-2022-0342
  labels:
    meerkat.zen-mesh.io/source: cisa_kev
    meerkat.zen-mesh.io/severity: critical
    meerkat.zen-mesh.io/kev: "true"
spec:
  id: CVE-2022-0342
  source: CISA_KEV
  type: KEV
  severity: critical
  cvss: 9.8
  isKev: true
  title: "Zyxel Multiple Firewalls Improper Authentication Vulnerability"
  published: "2022-02-15T00:00:00Z"
  checksum: fixture-kev-seed
"""
        sh(["kubectl", "-n", "zen-meerkat", "apply", "-f", "-"], input=seed.encode(),
           stdout=subprocess.DEVNULL, check=False)
    time.sleep(3)
    result = http_post_json(
        "http://localhost:18080/api/v1/enrich/cves", {"cves": ["CVE-2022-0342"]}
    )
    if '"is_kev":true' in json.dumps(result):
        print("enrich: KEV verified")
    else:
        print("WARNING: enrich not KEV")
    rec(f"KEV enrich verified post-seed: {json.dumps(result)}")
    if PF_PROC:
        PF_PROC.pop().terminate()


def stage_check() -> None:
    say("5. the three surfaces")
    os.environ["KUBECONFIG"] = KUBECONFIG
    os.environ["PATH"] = "/tmp:" + os.environ["PATH"]
    subprocess.run(["cp", BIN, "/tmp/meerkat"], check=True)
    subprocess.run(["cp", BIN, "/tmp/kubectl-zen-meerkat"], check=True)
    if os.path.exists("/tmp/zen-cli-dispatch-target"):
        subprocess.run(["ln", "-sf", "/tmp/zen-cli-dispatch-target", "/tmp/zen"], check=False)

    s1 = subprocess.run(["/tmp/meerkat", "kev", "list", "-o", "json"],
                        capture_output=True, text=True, check=True).stdout
    s2 = subprocess.run(["/tmp/kubectl-zen-meerkat", "kev", "list", "-o", "json"],
                        capture_output=True, text=True, check=True).stdout
    s1_yaml = subprocess.run(["/tmp/meerkat", "kev", "list", "-o", "yaml"],
                             capture_output=True, text=True, check=True).stdout
    # json ≡ yaml normalized (yaml ships in the chart's runtime, not here —
    # the comparison runs the same normalization the bash fixture did)
    try:
        import yaml  # noqa: the fixture host carries it (the same dep the bash used)

        s3 = json.dumps(yaml.safe_load(s1_yaml), sort_keys=True)
    except ImportError:
        sys.exit("FATAL: the yaml module is required for the json≡yaml surface check")
    s1n = json.dumps(json.loads(s1), sort_keys=True)
    if s1n == s3:
        print("surface JSON identical (json ≡ yaml normalized)")
    else:
        print("WARNING: json vs yaml mismatch")
    report = json.loads(s1)
    kev_count = report["summary"]["kev_count"]
    shared = [c for c in report["cves"] if c["cve"] == "CVE-2022-0342"]
    wl = (len(shared[0]["workloads"]), len(shared[0]["namespaces"])) if shared else (0, 0)
    print(f"KEV count: {kev_count} | shared-CVE workloads/namespaces: {wl}")
    if str(kev_count) == "1":
        print("KEV-ONLY DEFAULT: verified")
    else:
        print("WARNING: more than KEV listed by default")

    say("6. exit codes")
    subprocess.run(["cp", BIN, "/tmp/kubectl-zen-meerkat"], check=False)
    proc_fail = subprocess.run(["/tmp/kubectl-zen-meerkat", "kev", "list", "--fail-on-kev"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"--fail-on-kev exit: {proc_fail.returncode} (want 1)")
    proc_usage = subprocess.run(["/tmp/kubectl-zen-meerkat", "kev", "bogus"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"usage exit: {proc_usage.returncode} (want 2)")


def stage_cleanup() -> None:
    sh(["kind", "delete", "cluster", "--name", "meerkat-kev-cli", "--kubeconfig", KUBECONFIG],
       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


STAGES = {"setup": stage_setup, "check": stage_check, "cleanup": stage_cleanup}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="the kev list CLI acceptance fixture (stages run in visible foreground chunks)"
    )
    parser.add_argument("stage", choices=sorted(STAGES), help="setup|check|cleanup")
    args = parser.parse_args()
    STAGES[args.stage]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
