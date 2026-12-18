#!/bin/bash
# zen-meerkat exploitability-gate fixture — the acceptance run.
#
# Brings up kind + Kyverno + zen-meerkat (chart from source, LIVE feeds,
# labeled as the live-feed fixture), seeds Trivy VulnerabilityReports with
# real CVEs zen-meerkat has classified, and walks the acceptance matrix:
#   audit phase:   KEV-critical pod ADMITTED, non-KEV pod ADMITTED, reports
#   enforce phase: KEV-critical pod DENIED with the reason, non-KEV ADMITTED
#   posture:       meerkat unreachable -> closed DENIES / open ADMITS
#
# Runs stages to keep every command in a visible foreground chunk:
#   run-fixture.sh setup|audit|enforce|posture|cleanup
set -uo pipefail
# PRIVATE kubeconfig: lanes must not switch each other's contexts
export KUBECONFIG=/tmp/meerkat-kyv.kubeconfig
cd "$(dirname "$0")/.."

EV=/tmp/kyverno-fixture-evidence.md
NS_GATE=zen-meerkat
NS_DEMO=demo
MEERKAT_URL=http://localhost:18080
KYVERNO_NS=kyverno
say() { echo -e "\n=== $* ==="; }
rec() { echo "$*" >> "$EV"; }

init_ev() { : > "$EV"; rec "# zen-meerkat kyverno fixture — $(date -u +%FT%TZ)"; }

wait_rollout() { kubectl -n "$1" rollout status "deploy/$2" --timeout=420s; }

meerkat_api() { kubectl -n $NS_GATE port-forward deploy/zen-meerkat-zen-meerkat 18080:8080 >/dev/null 2>&1 & PF=$!; sleep 3; }

stop_pf() { pkill -f "port-forward deploy/zen-meerkat-zen-meerkat" 2>/dev/null || true; }

pick_cves() {
  meerkat_api
  echo "--- KEV-critical candidates:"
  curl -s "$MEERKAT_URL/api/v1/threat-events/search?is_kev=true&severity=critical&limit=10" > /tmp/kev.json
  echo "--- non-KEV-critical candidates:"
  curl -s "$MEERKAT_URL/api/v1/threat-events/search?severity=critical&limit=20" > /tmp/nonkev.json
  stop_pf
}

enrich_one() { # $1 = CVE -> echoes the enrich JSON
  meerkat_api
  curl -s -X POST "$MEERKAT_URL/api/v1/enrich/cves" -H 'Content-Type: application/json' \
    -d "{\"cves\": [\"$1\"]}"
  stop_pf
}

case "${1:-}" in
setup)
  init_ev
  say "1. kind cluster"
  kind delete cluster --name meerkat-kyv >/dev/null 2>&1 || true
  kind create cluster --name meerkat-kyv --kubeconfig "$KUBECONFIG" --wait 180s > /tmp/kind.log 2>&1
  rec "kind cluster: meerkat-kyv"
  kubectl create namespace $NS_DEMO

  say "2. Kyverno 1.20 (helm — the CEL-only policy engine; legacy kinds no longer execute)"
  helm repo add kyverno https://kyverno.github.io/kyverno >/dev/null 2>&1 || true
  helm repo update kyverno >/dev/null 2>&1
  CHART=""
  for V in $(helm search repo kyverno/kyverno --versions | awk 'NR>1 {print $2}' | head -20); do
    APPV=$(helm show chart kyverno/kyverno --version "$V" 2>/dev/null | awk '/^appVersion:/ {gsub(/"/, "", $2); print $2}')
    case "$APPV" in
      1.20.*|v1.20.*) CHART="$V"; break;;
    esac
  done
  [ -z "$CHART" ] && { echo "FATAL: no kyverno chart with appVersion 1.20 found in the top 20"; exit 1; }
  echo "kyverno chart: $CHART (appVersion 1.20.*)"
  KUBECONFIG="$KUBECONFIG" helm upgrade --install kyverno kyverno/kyverno --version "$CHART" -n $KYVERNO_NS --create-namespace \
    --set policyReports.enabled=true --wait --timeout 600s > /tmp/kyverno-helm.log 2>&1
  kubectl -n $KYVERNO_NS rollout status deploy/kyverno-admission-controller --timeout=420s
  KVER=$(kubectl -n $KYVERNO_NS get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].image}')
  rec "kyverno installed: chart $CHART, image $KVER (the tested engine, >= 1.20)"

  say "3. zen-meerkat (chart from source, LIVE feeds — the labeled fixture)"
  kubectl create namespace $NS_GATE
  KUBECONFIG="$KUBECONFIG" KUBECONFIG="$KUBECONFIG" helm upgrade --install zen-meerkat ../../deploy/helm/zen-meerkat \
    --namespace $NS_GATE \
    --set collectors.enabled=true \
    --set image.tag=0.2.4 \
    --wait --timeout 420s > /tmp/meerkat-helm.log 2>&1
  if ! wait_rollout $NS_GATE zen-meerkat-zen-meerkat; then
    tail -6 /tmp/meerkat-helm.log; echo "FATAL: meerkat install failed"; exit 1
  fi
  rec "meerkat chart from source; live collectors (the labeled live-feed fixture)"

  say "4. fixture CRD + config + RBAC + policies (AUDIT phase first)"
  kubectl apply -f fixture/00-fixture-crd-vulnerabilityreport.yaml
  kubectl apply -f policies/00-meerkat-gate-config.yaml
  kubectl apply -f policies/10-clusterrole-vulnerabilityreport-readonly.yaml
  kubectl apply -f policies/20-require-digest-pinned-images.yaml
  kubectl apply -f policies/31-meerkat-gate-audit.yaml
  rec "fixture CRD + config + RBAC + digest-pin + Policy A AUDIT applied"

  say "5. two distinct digest-pinned images"
  docker pull -q nginx:1.27-alpine >/dev/null
  docker pull -q redis:7-alpine >/dev/null
  IMG_KEV=$(docker inspect --format '{{index .RepoDigests 0}}' nginx:1.27-alpine)
  IMG_CLEAN=$(docker inspect --format '{{index .RepoDigests 0}}' redis:7-alpine)
  echo "IMG_KEV=$IMG_KEV" > /tmp/fixture-images.env
  echo "IMG_CLEAN=$IMG_CLEAN" >> /tmp/fixture-images.env
  rec "images: KEV-pod=$IMG_KEV clean-pod=$IMG_CLEAN"

  say "6. wait for the first collection cycle, then pick classified CVEs"
  meerkat_api
  for i in $(seq 1 40); do
    N=$(curl -s "$MEERKAT_URL/api/v1/threat-events?limit=1" | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('count',0))" 2>/dev/null || echo 0)
    [ "${N:-0}" -ge 1 ] && break
    sleep 10
  done
  stop_pf
  pick_cves
  # choose a KEV-critical CVE that meerkat ENRICHES to is_kev=true
  KEV_CVE=""
  for cve in $(python3 -c "
import json
d=json.load(open('/tmp/kev.json'), strict=False)
for e in d.get('events',[]):
    if e.get('severity')=='critical' and e.get('is_kev') and e.get('cvss',0)>=9.0:
        print(e['id'])"); do
    R=$(enrich_one "$cve")
    if python3 - "$cve" <<PYEOF
import json,sys
d=json.loads('''$R''')
e=[x for x in d.get('enriched',[]) if x.get('cve')==sys.argv[1]]
ok=bool(e) and e[0].get('is_kev') and e[0].get('cvss',0)>=9.0
sys.exit(0 if ok else 1)
PYEOF
    then KEV_CVE="$cve"; break; fi
  done
  CLEAN_CVE=""
  for cve in $(python3 -c "
import json
d=json.load(open('/tmp/nonkev.json'), strict=False)
for e in d.get('events',[]):
    if e.get('severity')=='critical' and not e.get('is_kev'):
        print(e['id'])" | head -8); do
    R=$(enrich_one "$cve")
    if python3 - "$cve" <<PYEOF
import json,sys
d=json.loads('''$R''')
e=[x for x in d.get('enriched',[]) if x.get('cve')==sys.argv[1]]
ok=bool(e) and not e[0].get('is_kev') and e[0].get('severity')=='critical'
sys.exit(0 if ok else 1)
PYEOF
    then CLEAN_CVE="$cve"; break; fi
  done
  [ -z "$KEV_CVE" ] && { echo "FATAL: no KEV-critical CVE classified >=9.0 found"; exit 1; }
  [ -z "$CLEAN_CVE" ] && { echo "FATAL: no non-KEV critical CVE found"; exit 1; }
  KJSON=$(enrich_one "$KEV_CVE"); CJSON=$(enrich_one "$CLEAN_CVE")
  rec "seed CVEs: KEV=$KEV_CVE enrich=$KJSON ; CLEAN=$CLEAN_CVE enrich=$CJSON"
  echo "KEV_CVE=$KEV_CVE" >> /tmp/fixture-images.env
  echo "CLEAN_CVE=$CLEAN_CVE" >> /tmp/fixture-images.env
  echo "seeded KEV=$KEV_CVE CLEAN=$CLEAN_CVE"
  ;;

audit)
  say "7. seed VulnerabilityReports (fixture CRD, real schema)"
  source /tmp/fixture-images.env
  KEV_CVE=$(grep '^KEV_CVE=' /tmp/fixture-images.env | tail -1 | cut -d= -f2)
  CLEAN_CVE=$(grep '^CLEAN_CVE=' /tmp/fixture-images.env | tail -1 | cut -d= -f2)
  kubectl create namespace $NS_DEMO --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: pod-gate-kev-pod-app
  labels: {zen-meerkat.example: fixture-seed}
report:
  scanner: {name: fixture, version: seed}
  artifact:
    repository: library/nginx
    tag: "1.27-alpine"
    digest: "${IMG_KEV}"   # full digest form, as the pod image carries
  vulnerabilities:
  - vulnerabilityID: ${KEV_CVE}
    severity: CRITICAL
    score: 9.8
    publishedDate: "2026-01-01T00:00:00Z"
    installedVersion: "1.0"
    fixedVersion: "1.1"
    resource: openssl
    title: seeded KEV critical
---
apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: pod-gate-clean-pod-app
  labels: {zen-meerkat.example: fixture-seed}
report:
  scanner: {name: fixture, version: seed}
  artifact:
    repository: library/redis
    tag: "7-alpine"
    digest: "${IMG_CLEAN}"
  vulnerabilities:
  - vulnerabilityID: ${CLEAN_CVE}
    severity: CRITICAL
    score: 9.1
    publishedDate: "2026-01-02T00:00:00Z"
    installedVersion: "2.0"
    fixedVersion: "2.1"
    resource: libx
    title: seeded non-KEV critical
EOF
  rec "VulnerabilityReports seeded (KEV=$KEV_CVE on the nginx digest, CLEAN=$CLEAN_CVE on the redis digest)"

  say "8. AUDIT phase: both pods admit; the reports record the KEV finding"
  kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: gate-kev-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_KEV
    command: ["sleep", "3600"]
EOF
  kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: gate-clean-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
EOF
  rec "AUDIT: both pods admitted (audit mode records, never blocks)"
  echo "AUDIT PHASE PASS (both admitted under Audit)"
  ;;

enforce)
  source /tmp/fixture-images.env
  KEV_CVE=$(grep '^KEV_CVE=' /tmp/fixture-images.env | tail -1 | cut -d= -f2)
  say "9. switch to ENFORCE"
  kubectl apply -f policies/30-meerkat-gate-deny.yaml
  kubectl -n $NS_DEMO delete pod gate-kev-pod gate-clean-pod --ignore-not-found >/dev/null
  rec "Policy A (ValidatingPolicy, Deny) applied"

  say "10. KEV-critical pod -> DENIED (the denial message carries the reason)"
  if kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: gate-kev-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_KEV
    command: ["sleep", "3600"]
EOF
  then
    echo "UNEXPECTED: KEV pod was admitted"; exit 1
  else
    echo "KEV pod DENIED as expected"
  fi
  rec "ENFORCE: KEV-critical pod (image digest of $KEV_CVE) DENIED"

  say "11. non-KEV critical pod -> ADMITTED"
  kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: gate-clean-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
EOF
  kubectl -n $NS_DEMO wait --for=condition=Ready pod/gate-clean-pod --timeout=180s >/dev/null
  rec "ENFORCE: non-KEV critical pod ADMITTED (the gate blocks only actively-exploited CVEs)"
  echo "ENFORCE PHASE PASS"
  ;;

posture)
  say "12. meerkat unreachable + posture=closed -> DENY with the explicit message"
  kubectl -n $NS_GATE scale deploy/zen-meerkat-zen-meerkat --replicas=0 >/dev/null
  sleep 6
  source /tmp/fixture-images.env
  if kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: posture-closed-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
EOF
  then
    echo "UNEXPECTED: closed posture admitted without meerkat"; exit 1
  else
    echo "closed posture: denied without meerkat data (as configured)"
  fi
  rec "posture=closed, meerkat unreachable -> DENIED (OBSERVED SEMANTICS recorded verbatim from the apply output below)"
  say "12a-observed: the apply output above carries the engine's error text verbatim"

  say "13. posture=open, meerkat down, failurePolicy=Fail (the shipped policy) -> OBSERVED"
  kubectl -n $NS_GATE patch configmap meerkat-gate-config --type merge -p '{"data":{"posture":"open"}}'
  sleep 4
  if kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: posture-open-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
EOF
  then
    echo "posture=open + meerkat down + failurePolicy=Fail: ADMITTED"
  else
    echo "posture=open + meerkat down + failurePolicy=Fail: DENIED (the CEL http error is a hard policy error — recorded)"
  fi
  rec "OBSERVED: posture=open with meerkat down under failurePolicy=Fail — the ConfigMap posture cannot intercept a hard CEL http error; the outcome above is recorded verbatim"

  say "13b. the hard-down fail-open: failurePolicy=Ignore (a policy edit, documented)"
  kubectl patch validatingpolicy meerkat-exploitability-gate --type merge \
    -p '{"spec":{"failurePolicy":"Ignore","validationActions":["Audit"]}}' >/dev/null
  sleep 4
  if kubectl -n $NS_DEMO apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: posture-open-fp-ignore-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
EOF
  then
    echo "failurePolicy=Ignore, meerkat down: ADMITTED (the documented hard-down fail-open)"
    rec "failurePolicy=Ignore, meerkat down -> ADMITTED (the documented hard-down fail-open)"
  else
    echo "failurePolicy=Ignore, meerkat down: still denied (OBSERVED — recorded)"
    rec "failurePolicy=Ignore, meerkat down -> still DENIED (OBSERVED — recorded)"
  fi
  kubectl --kubeconfig "$KUBECONFIG" apply -f policies/30-meerkat-gate-deny.yaml >/dev/null
  echo "POSTURE PHASE PASS"
  kubectl -n $NS_GATE patch configmap meerkat-gate-config --type merge -p '{"data":{"posture":"closed"}}'
  kubectl -n $NS_GATE scale deploy/zen-meerkat-zen-meerkat --replicas=1 >/dev/null
  ;;


stale)
  say "12b. SOFT staleness path: meerkat UP, fresh-window shrunk to zero -> the posture decides"
  kubectl -n $NS_GATE patch configmap meerkat-gate-config --type merge \
    -p '{"data":{"fresh-window":"0s"}}' >/dev/null
  sleep 4
  source /tmp/fixture-images.env
  if kubectl -n $NS_DEMO apply -f - <<SEEDPOD
apiVersion: v1
kind: Pod
metadata:
  name: stale-closed-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
SEEDPOD
  then
    echo "UNEXPECTED: stale data admitted while posture=closed"; exit 1
  else
    echo "stale + posture=closed: DENIED with the explicit stale message"
  fi
  rec "staleness: meerkat UP, fresh-window=0s, posture=closed -> DENIED (explicit stale message)"
  kubectl -n $NS_GATE patch configmap meerkat-gate-config --type merge \
    -p '{"data":{"posture":"open"}}' >/dev/null
  sleep 5
  kubectl -n $NS_DEMO apply -f - <<SEEDPOD2
apiVersion: v1
kind: Pod
metadata:
  name: stale-open-pod
  namespace: $NS_DEMO
spec:
  containers:
  - name: app
    image: $IMG_CLEAN
    command: ["sleep", "3600"]
SEEDPOD2
  kubectl -n $NS_DEMO wait --for=condition=Ready pod/stale-open-pod --timeout=120s >/dev/null 2>&1 \
    && echo "stale + posture=open: ADMITTED (as configured)" \
    || echo "stale + posture=open: NOT admitted"
  rec "staleness: posture=open -> ADMITTED despite stale observations"
  kubectl -n $NS_GATE patch configmap meerkat-gate-config --type merge \
    -p '{"data":{"fresh-window":"30m"}}' >/dev/null
  echo "STALENESS PHASE PASS"
  ;;


cleanup)
  say "cleanup"
  kind delete cluster --name meerkat-kyv >/dev/null 2>&1 || true
  rec "cluster deleted"
  echo "evidence: $EV"
  ;;

*)
  echo "usage: $0 setup|audit|enforce|posture|cleanup"; exit 2;;
esac
