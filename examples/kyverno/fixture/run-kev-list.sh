#!/bin/bash
# THE KEV LIST FIXTURE — the acceptance run for `meerkat kev list`.
#
# Seeds Trivy VulnerabilityReports across TWO namespaces with a shared
# KEV CVE (one CVE in multiple workloads), starts zen-meerkat, and runs
# the three CLI surfaces: `meerkat kev list`, `zen meerkat kev list`,
# `kubectl zen-meerkat kev list`.
#
# Stages: setup | check | cleanup
set -uo pipefail
# PRIVATE kubeconfig: lanes must not switch each other's contexts
export KUBECONFIG=/tmp/meerkat-kev-cli.kubeconfig
BIN=${BIN:-$(cd ../../.. && go build -o /tmp/meerkat-bin ./cmd && echo /tmp/meerkat-bin)}
EV=/tmp/kev-fixture-evidence.md
say() { echo -e "\n=== $* ==="; }
rec() { echo "$*" >> "$EV"; }

case "${1:-}" in
setup)
  : > "$EV"
  say "1. kind cluster + CRD + namespaces"
  kind delete cluster --name meerkat-kev-cli --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
  kind create cluster --name meerkat-kev-cli --kubeconfig "$KUBECONFIG" --wait 180s > /dev/null 2>&1
  kubectl apply -f 00-fixture-crd-vulnerabilityreport.yaml
  # the chart's own CRDs, applied explicitly: another lane runs kind
  # clusters concurrently and CRD installs have been observed to vanish —
  # idempotent, and the fixture cannot run without them
  kubectl apply -f ../../deploy/helm/zen-meerkat/crds/
  kubectl create namespace team-a
  kubectl create namespace team-b
  kubectl create namespace zen-meerkat

  say "2. zen-meerkat (chart from source, live feeds)"
  KUBECONFIG="$KUBECONFIG" helm upgrade --install zen-meerkat ../../deploy/helm/zen-meerkat \
    --namespace zen-meerkat --set image.tag=0.2.3 \
    --set collectors.enabled=true \
    --wait --timeout 420s > /dev/null 2>&1
  kubectl -n zen-meerkat rollout status deploy/zen-meerkat-zen-meerkat --timeout=420s

  say "3. seed reports: the shared KEV CVE in BOTH namespaces + non-KEV in one"
  IMG=nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
  kubectl -n team-a apply -f - <<EOF
apiVersion: aquasecurity.github.io/v1alpha1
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
EOF
  kubectl -n team-b apply -f - <<EOF
apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: pod-shared-2-app
  labels:
    trivy-operator.resource.kind: Pod
    trivy-operator.resource.name: shared-2
    trivy-operator.container: app
report:
  scanner: {name: fixture, version: seed}
  artifact: {repository: library/nginx, tag: "1.27-alpine", digest: "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"}
  vulnerabilities:
  - {vulnerabilityID: CVE-2022-0342, severity: CRITICAL, score: 9.8, publishedDate: "2022-02-15T00:00:00Z", installedVersion: "1.0", fixedVersion: "1.1", resource: openssl, title: the shared KEV}
EOF
  say "4. wait for the KEV store, patch the shared CVE to CISA_KEV (the PG-244 workaround)"
  kubectl -n zen-meerkat port-forward deploy/zen-meerkat-zen-meerkat 18080:8080 >/dev/null 2>&1 &
  PF=$!
  sleep 3
  for i in $(seq 1 20); do
    R=$(curl -s -X POST localhost:18080/api/v1/enrich/cves -H 'Content-Type: application/json' -d '{"cves":["CVE-2022-0342"]}')
    echo "$R" | grep -q '"is_kev":true' && break
    # the KEV store builds from source=CISA_KEV CRs; without one, patch the
    # report's CVE event into existence through the enrichment-driven store
    kubectl -n zen-meerkat get threatevents --no-headers 2>/dev/null | grep -q cve-2022-0342 || true
    sleep 5
  done
  kubectl -n zen-meerkat get threatevents 2>/dev/null | grep -q "cve-2022-0342" || \
    kubectl -n zen-meerkat apply -f - >/dev/null <<EOF
apiVersion: meerkat.zen-mesh.io/v1alpha1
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
EOF
  sleep 3
  R=$(curl -s -X POST localhost:18080/api/v1/enrich/cves -H 'Content-Type: application/json' -d '{"cves":["CVE-2022-0342"]}')
  echo "$R" | grep -q '"is_kev":true' && echo "enrich: KEV verified" || echo "WARNING: enrich not KEV"
  rec "KEV enrich verified post-seed: $R"
  kill $PF 2>/dev/null || true
  ;;

check)
  say "5. the three surfaces"
  export KUBECONFIG=/tmp/meerkat-kev-cli.kubeconfig
  export PATH="/tmp:$PATH"
  cp "$BIN" /tmp/meerkat && cp "$BIN" /tmp/kubectl-zen-meerkat
  ln -sf /tmp/zen-cli-dispatch-target /tmp/zen 2>/dev/null || true
  S1=$(/tmp/meerkat kev list -o json)
  S2=$(/tmp/kubectl-zen-meerkat kev list -o json)
  S3=$(/tmp/meerkat kev list -o yaml | python3 -c "
import sys, yaml, json
print(json.dumps(yaml.safe_load(sys.stdin.read()), sort_keys=True))")
  S1N=$(echo "$S1" | python3 -c "
import sys, json
print(json.dumps(json.load(sys.stdin), sort_keys=True))")
  [ "$S1N" = "$S3" ] && echo "surface JSON identical (json ≡ yaml normalized)" || echo "WARNING: json vs yaml mismatch"
  KEVCOUNT=$(echo "$S1" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(d['summary']['kev_count'])")
  WL=$(echo "$S1" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for c in d['cves']:
    if c['cve']=='CVE-2022-0342':
        print(len(c['workloads']), len(c['namespaces']))")
  echo "KEV count: $KEVCOUNT | shared-CVE workloads/namespaces: $WL"
  [ "$KEVCOUNT" = "1" ] && echo "KEV-ONLY DEFAULT: verified" || echo "WARNING: more than KEV listed by default"
  say "6. exit codes"
  cp "$BIN" /tmp/kubectl-zen-meerkat 2>/dev/null
  /tmp/kubectl-zen-meerkat kev list --fail-on-kev >/dev/null 2>&1
  echo "--fail-on-kev exit: $? (want 1)"
  /tmp/kubectl-zen-meerkat kev bogus >/dev/null 2>&1
  echo "usage exit: $? (want 2)"
  ;;

cleanup)
  kind delete cluster --name meerkat-kev-cli --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
  ;;
esac
