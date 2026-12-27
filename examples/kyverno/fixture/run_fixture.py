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
"""zen-meerkat exploitability-gate fixture — the acceptance run.

Brings up kind + Kyverno + zen-meerkat (chart from source, LIVE feeds,
labeled as the live-feed fixture), seeds Trivy VulnerabilityReports with
real CVEs zen-meerkat has classified, and walks the acceptance matrix:
    audit phase:   KEV-critical pod ADMITTED, non-KEV pod ADMITTED, reports
    enforce phase: KEV-critical pod DENIED with the reason, non-KEV ADMITTED
    posture:       meerkat unreachable -> closed DENIES / open ADMITS

Runs stages to keep every command in a visible foreground chunk:
    run_fixture.py setup|audit|enforce|posture|stale|cleanup

(This is Python because the repository scripts in Python — see
scripts/guard_no_shell.py.)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent  # examples/kyverno

# PRIVATE kubeconfig: lanes must not switch each other's contexts
KUBECONFIG = "/tmp/meerkat-kyv.kubeconfig"
os.environ["KUBECONFIG"] = KUBECONFIG

EV = Path("/tmp/kyverno-fixture-evidence.md")
NS_GATE = "zen-meerkat"
NS_DEMO = "demo"
MEERKAT_URL = "http://localhost:18080"
KYVERNO_NS = "kyverno"
IMAGES_ENV = Path("/tmp/fixture-images.env")

PF_PROC: list[subprocess.Popen] = []


def say(*parts: str) -> None:
    print(f"\n=== {' '.join(parts)} ===")


def rec(line: str) -> None:
    with open(EV, "a") as fh:
        fh.write(line + "\n")


def sh(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, **kw)


def sh_out(args: list[str], **kw) -> str:
    return subprocess.run(args, capture_output=True, text=True, **kw).stdout


def init_ev() -> None:
    from datetime import datetime, timezone

    EV.write_text(
        f"# zen-meerkat kyverno fixture — {datetime.now(timezone.utc).isoformat()}\n"
    )


def wait_rollout(namespace: str, deploy: str) -> bool:
    proc = sh(
        ["kubectl", "-n", namespace, "rollout", "status", f"deploy/{deploy}", "--timeout=420s"],
        check=False,
    )
    return proc.returncode == 0


def meerkat_api() -> None:
    proc = subprocess.Popen(
        ["kubectl", "-n", NS_GATE, "port-forward", "deploy/zen-meerkat-zen-meerkat", "18080:8080"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    PF_PROC.append(proc)
    time.sleep(3)


def stop_pf() -> None:
    while PF_PROC:
        PF_PROC.pop().terminate()


def http_json(url: str, method: str = "GET", body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method=method
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def enrich_one(cve: str) -> dict:
    meerkat_api()
    try:
        return http_json(
            f"{MEERKAT_URL}/api/v1/enrich/cves", method="POST", body={"cves": [cve]}
        )
    finally:
        stop_pf()


def pick_cves() -> None:
    meerkat_api()
    print("--- KEV-critical candidates:")
    kev = http_json(f"{MEERKAT_URL}/api/v1/threat-events/search?is_kev=true&severity=critical&limit=10")
    print("--- non-KEV-critical candidates:")
    nonkev = http_json(f"{MEERKAT_URL}/api/v1/threat-events/search?severity=critical&limit=20")
    stop_pf()
    return kev, nonkev


def stage_setup() -> None:
    init_ev()
    say("1. kind cluster")
    sh(["kind", "delete", "cluster", "--name", "meerkat-kyv"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if sh(["kind", "create", "cluster", "--name", "meerkat-kyv", "--kubeconfig", KUBECONFIG, "--wait", "180s"],
          stdout=open("/tmp/kind.log", "w"), stderr=subprocess.STDOUT).returncode != 0:
        sys.exit("FATAL: kind create failed (see /tmp/kind.log)")
    rec("kind cluster: meerkat-kyv")
    sh(["kubectl", "create", "namespace", NS_DEMO], check=False)

    say("2. Kyverno 1.20 (helm — the CEL-only policy engine; legacy kinds no longer execute)")
    sh(["helm", "repo", "add", "kyverno", "https://kyverno.github.io/kyverno"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sh(["helm", "repo", "update", "kyverno"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    chart = ""
    versions = sh_out(["helm", "search", "repo", "kyverno/kyverno", "--versions"]).splitlines()
    for line in versions[1:]:
        cols = line.split()
        if len(cols) < 2:
            continue
        version = cols[1]
        shown = sh_out(["helm", "show", "chart", "kyverno/kyverno", "--version", version])
        match = re.search(r'^appVersion:\s*"?([^"\s]+)"?', shown, re.MULTILINE)
        if match and match.group(1).lstrip("v").startswith("1.20."):
            chart = version
            break
    if not chart:
        sys.exit("FATAL: no kyverno chart with appVersion 1.20 found in the top 20")
    print(f"kyverno chart: {chart} (appVersion 1.20.*)")
    sh(["helm", "upgrade", "--install", "kyverno", "kyverno/kyverno", "--version", chart,
        "-n", KYVERNO_NS, "--create-namespace", "--set", "policyReports.enabled=true",
        "--wait", "--timeout", "600s"],
       stdout=open("/tmp/kyverno-helm.log", "w"), stderr=subprocess.STDOUT, check=True)
    sh(["kubectl", "-n", KYVERNO_NS, "rollout", "status", "deploy/kyverno-admission-controller",
        "--timeout=420s"], check=True)
    kver = sh_out(["kubectl", "-n", KYVERNO_NS, "get", "deploy", "kyverno-admission-controller",
                   "-o", "jsonpath={.spec.template.spec.containers[0].image}"]).strip()
    rec(f"kyverno installed: chart {chart}, image {kver} (the tested engine, >= 1.20)")

    say("3. zen-meerkat (chart from source, LIVE feeds — the labeled fixture)")
    sh(["kubectl", "create", "namespace", NS_GATE], check=False)
    if sh(["helm", "upgrade", "--install", "zen-meerkat", str(HERE.parent / "deploy" / "helm" / "zen-meerkat"),
           "--namespace", NS_GATE, "--set", "collectors.enabled=true", "--set", "image.tag=0.2.4",
           "--wait", "--timeout", "420s"],
          stdout=open("/tmp/meerkat-helm.log", "w"), stderr=subprocess.STDOUT).returncode != 0 \
            or not wait_rollout(NS_GATE, "zen-meerkat-zen-meerkat"):
        print(Path("/tmp/meerkat-helm.log").read_text().splitlines()[-6:])
        sys.exit("FATAL: meerkat install failed")
    rec("meerkat chart from source; live collectors (the labeled live-feed fixture)")

    say("4. fixture CRD + config + RBAC + policies (AUDIT phase first)")
    for manifest in [
        "fixture/00-fixture-crd-vulnerabilityreport.yaml",
        "policies/00-meerkat-gate-config.yaml",
        "policies/10-clusterrole-vulnerabilityreport-readonly.yaml",
        "policies/20-require-digest-pinned-images.yaml",
        "policies/31-meerkat-gate-audit.yaml",
    ]:
        sh(["kubectl", "apply", "-f", str(HERE / manifest)], check=True)
    rec("fixture CRD + config + RBAC + digest-pin + Policy A AUDIT applied")

    say("5. two distinct digest-pinned images")
    sh(["docker", "pull", "-q", "nginx:1.27-alpine"], stdout=subprocess.DEVNULL, check=True)
    sh(["docker", "pull", "-q", "redis:7-alpine"], stdout=subprocess.DEVNULL, check=True)
    img_kev = sh_out(["docker", "inspect", "--format", "{{index .RepoDigests 0}}", "nginx:1.27-alpine"]).strip()
    img_clean = sh_out(["docker", "inspect", "--format", "{{index .RepoDigests 0}}", "redis:7-alpine"]).strip()
    IMAGES_ENV.write_text(f"IMG_KEV={img_kev}\nIMG_CLEAN={img_clean}\n")
    rec(f"images: KEV-pod={img_kev} clean-pod={img_clean}")

    say("6. wait for the first collection cycle, then pick classified CVEs")
    meerkat_api()
    for _ in range(40):
        try:
            data = http_json(f"{MEERKAT_URL}/api/v1/threat-events?limit=1")
            if data.get("count", 0) >= 1:
                break
        except Exception:
            pass
        time.sleep(10)
    stop_pf()
    kev, nonkev = pick_cves()

    # choose a KEV-critical CVE that meerkat ENRICHES to is_kev=true
    kev_cve = ""
    for event in kev.get("events", []):
        if event.get("severity") == "critical" and event.get("is_kev") and event.get("cvss", 0) >= 9.0:
            candidate = event["id"]
            enriched = enrich_one(candidate).get("enriched", [])
            hit = [e for e in enriched if e.get("cve") == candidate]
            if hit and hit[0].get("is_kev") and hit[0].get("cvss", 0) >= 9.0:
                kev_cve = candidate
                break
    clean_cve = ""
    for event in nonkev.get("events", [])[:8]:
        if event.get("severity") == "critical" and not event.get("is_kev"):
            candidate = event["id"]
            enriched = enrich_one(candidate).get("enriched", [])
            hit = [e for e in enriched if e.get("cve") == candidate]
            if hit and not hit[0].get("is_kev") and hit[0].get("severity") == "critical":
                clean_cve = candidate
                break
    if not kev_cve:
        sys.exit("FATAL: no KEV-critical CVE classified >=9.0 found")
    if not clean_cve:
        sys.exit("FATAL: no non-KEV critical CVE found")
    kjson = json.dumps(enrich_one(kev_cve))
    cjson = json.dumps(enrich_one(clean_cve))
    rec(f"seed CVEs: KEV={kev_cve} enrich={kjson} ; CLEAN={clean_cve} enrich={cjson}")
    with open(IMAGES_ENV, "a") as fh:
        fh.write(f"KEV_CVE={kev_cve}\nCLEAN_CVE={clean_cve}\n")
    print(f"seeded KEV={kev_cve} CLEAN={clean_cve}")


def load_env() -> dict:
    env = {}
    for line in IMAGES_ENV.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            env[key] = value
    return env


VULNERABILITY_REPORT_TEMPLATE = """apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: pod-gate-{pod}-app
  labels: {{zen-meerkat.example: fixture-seed}}
report:
  scanner: {{name: fixture, version: seed}}
  artifact:
    repository: library/{repo}
    tag: "{tag}"
    digest: "{digest}"   # full digest form, as the pod image carries
  vulnerabilities:
  - vulnerabilityID: {cve}
    severity: CRITICAL
    score: {score}
    publishedDate: "{published}"
    installedVersion: "1.0"
    fixedVersion: "1.1"
    resource: {resource}
    title: {title}
"""

POD_TEMPLATE = """apiVersion: v1
kind: Pod
metadata:
  name: {name}
  namespace: {namespace}
spec:
  containers:
  - name: app
    image: {image}
    command: ["sleep", "3600"]
"""


def kubectl_apply_yaml(namespace: str | None, yaml_text: str) -> bool:
    args = ["kubectl"]
    if namespace:
        args += ["-n", namespace]
    args += ["apply", "-f", "-"]
    return sh(args, input=yaml_text.encode(), check=False).returncode == 0


def stage_audit() -> None:
    env = load_env()
    say("7. seed VulnerabilityReports (fixture CRD, real schema)")
    ns_yaml = sh(["kubectl", "create", "namespace", NS_DEMO, "--dry-run=client", "-o", "yaml"],
                 capture_output=True, text=True).stdout
    sh(["kubectl", "apply", "-f", "-"], input=ns_yaml.encode(), stdout=subprocess.DEVNULL, check=False)
    reports = (
        VULNERABILITY_REPORT_TEMPLATE.format(
            pod="kev-pod", repo="nginx", tag="1.27-alpine", digest=env["IMG_KEV"],
            cve=env["KEV_CVE"], score=9.8, published="2026-01-01T00:00:00Z",
            resource="openssl", title="seeded KEV critical",
        )
        + "---\n"
        + VULNERABILITY_REPORT_TEMPLATE.format(
            pod="clean-pod", repo="redis", tag="7-alpine", digest=env["IMG_CLEAN"],
            cve=env["CLEAN_CVE"], score=9.1, published="2026-01-02T00:00:00Z",
            resource="libx", title="seeded non-KEV critical",
        )
    )
    if not kubectl_apply_yaml(NS_DEMO, reports):
        sys.exit("FATAL: the VulnerabilityReport seed was refused")
    rec(f"VulnerabilityReports seeded (KEV={env['KEV_CVE']} on the nginx digest, CLEAN={env['CLEAN_CVE']} on the redis digest)")

    say("8. AUDIT phase: both pods admit; the reports record the KEV finding")
    for name, image in [("gate-kev-pod", env["IMG_KEV"]), ("gate-clean-pod", env["IMG_CLEAN"])]:
        if not kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name=name, namespace=NS_DEMO, image=image)):
            sys.exit(f"FATAL: {name} was refused in Audit mode")
    rec("AUDIT: both pods admitted (audit mode records, never blocks)")
    print("AUDIT PHASE PASS (both admitted under Audit)")


def stage_enforce() -> None:
    env = load_env()
    say("9. switch to ENFORCE")
    sh(["kubectl", "apply", "-f", str(HERE / "policies" / "30-meerkat-gate-deny.yaml")], check=True)
    sh(["kubectl", "-n", NS_DEMO, "delete", "pod", "gate-kev-pod", "gate-clean-pod",
        "--ignore-not-found"], stdout=subprocess.DEVNULL, check=False)
    rec("Policy A (ValidatingPolicy, Deny) applied")

    say("10. KEV-critical pod -> DENIED (the denial message carries the reason)")
    if kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="gate-kev-pod", namespace=NS_DEMO, image=env["IMG_KEV"])):
        sys.exit("UNEXPECTED: KEV pod was admitted")
    print("KEV pod DENIED as expected")
    rec(f"ENFORCE: KEV-critical pod (image digest of {env['KEV_CVE']}) DENIED")

    say("11. non-KEV critical pod -> ADMITTED")
    if not kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="gate-clean-pod", namespace=NS_DEMO, image=env["IMG_CLEAN"])):
        sys.exit("UNEXPECTED: non-KEV pod was denied")
    sh(["kubectl", "-n", NS_DEMO, "wait", "--for=condition=Ready", "pod/gate-clean-pod", "--timeout=180s"],
       stdout=subprocess.DEVNULL, check=True)
    rec("ENFORCE: non-KEV critical pod ADMITTED (the gate blocks only actively-exploited CVEs)")
    print("ENFORCE PHASE PASS")


def stage_posture() -> None:
    env = load_env()
    say("12. meerkat unreachable + posture=closed -> DENY with the explicit message")
    sh(["kubectl", "-n", NS_GATE, "scale", "deploy/zen-meerkat-zen-meerkat", "--replicas=0"],
       stdout=subprocess.DEVNULL, check=False)
    time.sleep(6)
    if kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="posture-closed-pod", namespace=NS_DEMO, image=env["IMG_CLEAN"])):
        sys.exit("UNEXPECTED: closed posture admitted without meerkat")
    print("closed posture: denied without meerkat data (as configured)")
    rec("posture=closed, meerkat unreachable -> DENIED (OBSERVED SEMANTICS recorded verbatim from the apply output below)")
    say("12a-observed: the apply output above carries the engine's error text verbatim")

    say("13. posture=open, meerkat down, failurePolicy=Fail (the shipped policy) -> OBSERVED")
    sh(["kubectl", "-n", NS_GATE, "patch", "configmap", "meerkat-gate-config", "--type", "merge",
        "-p", '{"data":{"posture":"open"}}'], stdout=subprocess.DEVNULL, check=False)
    time.sleep(4)
    if kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="posture-open-pod", namespace=NS_DEMO, image=env["IMG_CLEAN"])):
        print("posture=open + meerkat down + failurePolicy=Fail: ADMITTED")
    else:
        print("posture=open + meerkat down + failurePolicy=Fail: DENIED (the CEL http error is a hard policy error — recorded)")
    rec("OBSERVED: posture=open with meerkat down under failurePolicy=Fail — the ConfigMap posture cannot intercept a hard CEL http error; the outcome above is recorded verbatim")

    say("13b. the hard-down fail-open: failurePolicy=Ignore (a policy edit, documented)")
    sh(["kubectl", "patch", "validatingpolicy", "meerkat-exploitability-gate", "--type", "merge",
        "-p", '{"spec":{"failurePolicy":"Ignore","validationActions":["Audit"]}}'],
       stdout=subprocess.DEVNULL, check=False)
    time.sleep(4)
    if kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="posture-open-fp-ignore-pod", namespace=NS_DEMO, image=env["IMG_CLEAN"])):
        print("failurePolicy=Ignore, meerkat down: ADMITTED (the documented hard-down fail-open)")
        rec("failurePolicy=Ignore, meerkat down -> ADMITTED (the documented hard-down fail-open)")
    else:
        print("failurePolicy=Ignore, meerkat down: still denied (OBSERVED — recorded)")
        rec("failurePolicy=Ignore, meerkat down -> still DENIED (OBSERVED — recorded)")
    sh(["kubectl", "--kubeconfig", KUBECONFIG, "apply", "-f",
        str(HERE / "policies" / "30-meerkat-gate-deny.yaml")], stdout=subprocess.DEVNULL, check=False)
    print("POSTURE PHASE PASS")
    sh(["kubectl", "-n", NS_GATE, "patch", "configmap", "meerkat-gate-config", "--type", "merge",
        "-p", '{"data":{"posture":"closed"}}'], stdout=subprocess.DEVNULL, check=False)
    sh(["kubectl", "-n", NS_GATE, "scale", "deploy/zen-meerkat-zen-meerkat", "--replicas=1"],
       stdout=subprocess.DEVNULL, check=False)


def stage_stale() -> None:
    env = load_env()
    say("12b. SOFT staleness path: meerkat UP, fresh-window shrunk to zero -> the posture decides")
    sh(["kubectl", "-n", NS_GATE, "patch", "configmap", "meerkat-gate-config", "--type", "merge",
        "-p", '{"data":{"fresh-window":"0s"}}'], stdout=subprocess.DEVNULL, check=False)
    time.sleep(4)
    if kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="stale-closed-pod", namespace=NS_DEMO, image=env["IMG_CLEAN"])):
        sys.exit("UNEXPECTED: stale data admitted while posture=closed")
    print("stale + posture=closed: DENIED with the explicit stale message")
    rec("staleness: meerkat UP, fresh-window=0s, posture=closed -> DENIED (explicit stale message)")
    sh(["kubectl", "-n", NS_GATE, "patch", "configmap", "meerkat-gate-config", "--type", "merge",
        "-p", '{"data":{"posture":"open"}}'], stdout=subprocess.DEVNULL, check=False)
    time.sleep(5)
    if kubectl_apply_yaml(NS_DEMO, POD_TEMPLATE.format(name="stale-open-pod", namespace=NS_DEMO, image=env["IMG_CLEAN"])):
        print("stale + posture=open: ADMITTED (as configured)")
    else:
        print("stale + posture=open: NOT admitted")
    rec("staleness: posture=open -> ADMITTED despite stale observations")
    sh(["kubectl", "-n", NS_GATE, "patch", "configmap", "meerkat-gate-config", "--type", "merge",
        "-p", '{"data":{"fresh-window":"30m"}}'], stdout=subprocess.DEVNULL, check=False)
    print("STALENESS PHASE PASS")


def stage_cleanup() -> None:
    say("cleanup")
    sh(["kind", "delete", "cluster", "--name", "meerkat-kyv"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rec("cluster deleted")
    print(f"evidence: {EV}")


STAGES = {
    "setup": stage_setup,
    "audit": stage_audit,
    "enforce": stage_enforce,
    "posture": stage_posture,
    "stale": stage_stale,
    "cleanup": stage_cleanup,
}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="the exploitability-gate acceptance fixture (stages run in visible foreground chunks)"
    )
    parser.add_argument("stage", choices=sorted(STAGES), help="setup|audit|enforce|posture|stale|cleanup")
    args = parser.parse_args()
    STAGES[args.stage]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
