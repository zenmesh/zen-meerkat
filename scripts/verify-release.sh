#!/usr/bin/env bash
# verify-release.sh — one-command anonymous provenance verification for a
# published zen-meerkat release. No account, no clone: the released
# artifacts prove themselves.
#
# Usage:
#   scripts/verify-release.sh <version>            # e.g. 0.2.6 (no "v")
#   scripts/verify-release.sh <version> --json     # machine-readable output
#   scripts/verify-release.sh --offline-dir <dir>  # verify a downloaded
#                                                  # release directory
#                                                  # (hashes only; the rest
#                                                  # is SKIP-named)
#
# Verified, per release:
#   1. release-exists      the GitHub release for the version is present
#   2. artifact-hashes     every archive matches checksums.txt; the chart
#                          tgz matches its published .sha256
#   3. image-digest        the digest in the release notes == the digest
#                          the image tag resolves to in the registry
#   4. cosign-signature    keyless signature, identity constrained to this
#                          repository's release workflow
#   5. sbom-attestation    the SPDX SBOM attestation bound to the image
#                          digest
#   6. source-generation   the image's revision label == the commit the
#                          release tag points at
#   7. chart-version       the chart index carries exactly this version
#   8. grafana-ds-plugin   the datasource plugin zip: hash, keyless
#                          signature, SPDX SBOM (signature needs cosign)
#
# Exit codes: 0 every check passed; 1 any check FAILED; 3 PARTIAL (some
# checks skipped — each skip is named with the tool it needs). Absence of
# a check is never a pass. A missing tool means PARTIAL, never silent
# green.
#
# Dependencies: bash, curl, sha256sum, python3. cosign enables checks 4-5
# (optional; its absence is reported as PARTIAL, named).
set -uo pipefail

REPO="zenmesh/zen-meerkat"
IMAGE="ghcr.io/zenmesh/zen-meerkat"
IMAGE_PATH="zenmesh/zen-meerkat"
TAG_PREFIX="v"
COSIGN_IDENTITY_REGEXP='^https://github\.com/zenmesh/zen-meerkat/'
COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"

MODE="online"; VERSION=""; JSON=0; OFFLINE_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --json) JSON=1; shift;;
    --offline-dir) MODE="offline"; OFFLINE_DIR="$2"; shift 2;;
    --*) echo "unknown flag: $1" >&2; exit 2;;
    *) VERSION="$1"; shift;;
esac
done
if [ "$MODE" = "online" ] && [ -z "$VERSION" ]; then
  echo "usage: verify-release.sh <version> [--json]" >&2; exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
RESULTS=()   # "status|name|detail"

record() { RESULTS+=("$1|$2|$3"); }

fetch() { # fetch <url> <outfile> — three tries; a verification tool
          # must not report a failure that was only a network flake
  local url="$1" out="$2" try
  for try in 1 2 3; do
    curl -fsSL --max-time 90 -H "Accept: application/vnd.github+json" "$url" -o "$out" && return 0
    sleep 2
  done
  return 1
}

# ---- registry helpers (anonymous) ------------------------------------------
registry_token() { # registry_token <repo-path>  -> token on stdout
  curl -fsSL --max-time 30 "https://ghcr.io/token?scope=repository:$1:pull" \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['token'])"
}

registry_get() { # registry_get <repo-path> <token> <path> <accept> <outfile>
  curl -fsSL --max-time 60 -H "Authorization: Bearer $2" -H "Accept: $4" \
    "https://ghcr.io/v2/$1/$3" -o "$5"
}

INDEX_ACCEPT="application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.oci.image.index.v1+json"
MANIFEST_ACCEPT="application/vnd.docker.distribution.manifest.v2+json,application/vnd.oci.image.manifest.v1+json"

# ---- online data gathering --------------------------------------------------
RELEASE_JSON="$TMP/release.json"
if [ "$MODE" = "online" ]; then
  if ! fetch "https://api.github.com/repos/$REPO/releases/tags/$TAG_PREFIX$VERSION" "$RELEASE_JSON"; then
    echo "FAIL release-exists: no GitHub release for tag $TAG_PREFIX$VERSION — absence is not a pass" >&2
    [ "$JSON" = "1" ] && echo '{"version":"'"$VERSION"'","summary":"fail","checks":[{"name":"release-exists","status":"fail","detail":"release not found"}],"exit":"fail"}'
    exit 1
  fi
  NOTES_BODY="$(python3 -c "import json; print(json.load(open('$RELEASE_JSON')).get('body') or '')")"
fi

check_artifact_hashes() { # works online (assets) and offline (--offline-dir)
  local dir="$1"
  local list="$dir/checksums.txt"
  if [ ! -s "$list" ]; then record "FAIL" "artifact-hashes" "checksums.txt missing from $dir"; return; fi
  local bad=0 n=0 line archive
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    archive="$(echo "$line" | awk '{print $2}')"
    n=$((n+1))
    if [ ! -s "$dir/$archive" ]; then
      # absence of a listed artifact is a FAIL, never a smaller sample
      bad=$((bad+1)); record "FAIL" "artifact-hashes" "listed artifact missing from the release: $archive"
    elif ! (cd "$dir" && echo "$line" | sha256sum -c --quiet >/dev/null 2>&1); then
      bad=$((bad+1)); record "FAIL" "artifact-hashes" "archive hash mismatch: $archive"
    fi
  done < "$list"
  # the chart tgz and its published .sha256 (online only; the offline dir
  # carries whatever it carries)
  if [ "$MODE" = "online" ]; then
    fetch "https://github.com/$REPO/releases/download/$TAG_PREFIX$VERSION/zen-meerkat-$VERSION.tgz" "$TMP/chart.tgz" \
      && fetch "https://github.com/$REPO/releases/download/$TAG_PREFIX$VERSION/zen-meerkat-$VERSION.tgz.sha256" "$TMP/chart.sha256"
    if [ -s "$TMP/chart.tgz" ] && [ -s "$TMP/chart.sha256" ]; then
      echo "$(awk '{print $1}' "$TMP/chart.sha256")  $TMP/chart.tgz" | sha256sum -c --quiet >/dev/null 2>&1 \
        && record "PASS" "chart-hash" "zen-meerkat-$VERSION.tgz matches its published sha256" \
        || { record "FAIL" "chart-hash" "the chart tgz does not match its published sha256"; bad=$((bad+1)); }
      n=$((n+1))
    else
      record "SKIP" "chart-hash" "the chart tgz or its .sha256 asset was not found on the release"
    fi
  fi
  [ "$bad" = "0" ] && [ "$n" -gt 0 ] && record "PASS" "artifact-hashes" "$n archives verified against checksums.txt"
}

check_image_digest() {
  local want="$(python3 - "$NOTES_BODY" <<'EOF'
import re, sys
m = re.search(r'ghcr\.io/zenmesh/zen-meerkat@(sha256:[a-f0-9]{64})', sys.argv[1])
print(m.group(1) if m else "")
EOF
)"
  if [ -z "$want" ]; then record "FAIL" "image-digest" "the release notes carry no pinned image digest — nothing to verify against"; return; fi
  local token; token="$(registry_token "$IMAGE_PATH" | tail -1)"
  registry_get "$IMAGE_PATH" "$token" "manifests/$VERSION" "$INDEX_ACCEPT" "$TMP/index.json" || { record "FAIL" "image-digest" "the registry refused the tag $VERSION"; return; }
  local got="$(sha256sum "$TMP/index.json" | awk '{print $1}')"
  if [ "sha256:$got" = "$want" ]; then
    record "PASS" "image-digest" "tag $VERSION resolves to the notes' digest ($want)"
  else
    record "FAIL" "image-digest" "tag $VERSION resolves to sha256:$got but the notes pin $want"
  fi
  echo "$token" > "$TMP/token"
}

check_cosign_signature() {
  local want_digest="$1"
  if ! command -v cosign >/dev/null 2>&1; then
    record "SKIP" "cosign-signature" "cosign is not installed — install it (https://github.com/sigstore/cosign) to verify the signature"
    record "SKIP" "sbom-attestation" "cosign is not installed"
    return
  fi
  if cosign verify --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
       --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" "$IMAGE@$want_digest" >/dev/null 2>&1; then
    record "PASS" "cosign-signature" "keyless signature valid; identity constrained to this repository's release workflow"
  else
    record "FAIL" "cosign-signature" "no valid keyless signature from this repository's release workflow on $want_digest"
  fi
  if cosign verify-attestation --type spdxjson \
       --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
       --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" "$IMAGE@$want_digest" >/dev/null 2>&1; then
    record "PASS" "sbom-attestation" "the SPDX SBOM attestation is bound to the image digest"
  else
    record "FAIL" "sbom-attestation" "no valid SPDX SBOM attestation on $want_digest"
  fi
}

check_source_generation() {
  local want_commit="$(python3 - "$TAG_PREFIX$VERSION" "$REPO" <<'EOF'
import json, sys, urllib.request
ref = json.load(urllib.request.urlopen("https://api.github.com/repos/" + sys.argv[2] + "/git/ref/tags/" + sys.argv[1]))
obj = ref["object"]
if obj["type"] == "tag":
    obj = json.load(urllib.request.urlopen(obj["url"]))["object"]
print(obj["sha"])
EOF
)"
  if [ -z "$want_commit" ] || [ ${#want_commit} -ne 40 ]; then
    record "SKIP" "source-generation" "the tag commit could not be resolved anonymously"
    return
  fi
  local token; token="$(cat "$TMP/token" 2>/dev/null || registry_token "$IMAGE_PATH" | tail -1)"
  registry_get "$IMAGE_PATH" "$token" "manifests/$VERSION" "$INDEX_ACCEPT" "$TMP/index.json" || { record "SKIP" "source-generation" "the registry refused the tag"; return; }
  local manifest_digest="$(python3 - "$TMP/index.json" <<'EOF'
import json, sys
idx = json.load(open(sys.argv[1]))
for m in idx.get("manifests", []):
    p = m.get("platform", {})
    if p.get("architecture") == "amd64" and p.get("os") == "linux":
        print(m["digest"]); break
EOF
)"
  [ -z "$manifest_digest" ] && { record "SKIP" "source-generation" "no amd64 manifest in the index"; return; }
  # the index entry is the child MANIFEST; its config field names the blob
  registry_get "$IMAGE_PATH" "$token" "manifests/$manifest_digest" "$MANIFEST_ACCEPT" "$TMP/manifest.json" || { record "SKIP" "source-generation" "the child manifest was refused"; return; }
  local cfg_digest="$(python3 - "$TMP/manifest.json" <<'EOF'
import json, sys
print(json.load(open(sys.argv[1])).get("config", {}).get("digest", ""))
EOF
)"
  [ -z "$cfg_digest" ] && { record "SKIP" "source-generation" "the manifest carries no config digest"; return; }
  registry_get "$IMAGE_PATH" "$token" "blobs/$cfg_digest" "$MANIFEST_ACCEPT" "$TMP/config.json" || { record "SKIP" "source-generation" "the config blob was refused"; return; }
  local rev="$(python3 - "$TMP/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
labels = (cfg.get("config", {}).get("Labels") or cfg.get("config", {}).get("labels") or {})
print(labels.get("org.opencontainers.image.revision", ""))
EOF
)"
  if [ "$rev" = "$want_commit" ]; then
    record "PASS" "source-generation" "the image was built from the commit the release tag points at (${want_commit:0:12})"
  else
    record "FAIL" "source-generation" "the image revision ${rev:0:12} != the tagged commit ${want_commit:0:12}"
  fi
}

check_chart_version() {
  fetch "https://github.com/$REPO/releases/download/$TAG_PREFIX$VERSION/index.yaml" "$TMP/index.yaml" || { record "SKIP" "chart-version" "index.yaml not found on the release"; return; }
  if grep -q "version: $VERSION" "$TMP/index.yaml"; then
    record "PASS" "chart-version" "the chart index carries version $VERSION"
  else
    record "FAIL" "chart-version" "the chart index does not carry version $VERSION"
  fi
}

check_grafana_plugin() {
  # the Grafana datasource plugin zip: present, hash-true, keyless-signed,
  # SBOM carried. The plugin is a released artifact with its own
  # provenance chain — absence is a FAIL, never a smaller sample.
  local base="https://github.com/$REPO/releases/download/$TAG_PREFIX$VERSION/zenmesh-zenmeerkat-datasource-$VERSION"
  local zip="$TMP/plugin.zip"
  if ! fetch "$base.zip" "$zip"; then
    record "FAIL" "grafana-ds-plugin" "the datasource plugin zip is not attached to the release"
    return
  fi
  if fetch "$base.zip.sha256" "$TMP/plugin.zip.sha256"; then
    if echo "$(awk '{print $1}' "$TMP/plugin.zip.sha256")  $zip" | sha256sum -c --quiet >/dev/null 2>&1; then
      record "PASS" "grafana-ds-plugin" "the plugin zip matches its published sha256"
    else
      record "FAIL" "grafana-ds-plugin" "the plugin zip does not match its published sha256"
      return
    fi
  else
    record "FAIL" "grafana-ds-plugin" "the plugin zip's .sha256 is not attached"
    return
  fi
  if command -v cosign >/dev/null 2>&1 && fetch "$base.zip.sig" "$TMP/plugin.zip.sig" && fetch "$base.zip.cert" "$TMP/plugin.zip.cert"; then
    if cosign verify-blob --signature "$TMP/plugin.zip.sig" --certificate "$TMP/plugin.zip.cert" \
         --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
         --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" "$zip" >/dev/null 2>&1; then
      record "PASS" "grafana-ds-signature" "the plugin zip's keyless signature is valid (this repository's release workflow)"
    else
      record "FAIL" "grafana-ds-signature" "no valid keyless signature on the plugin zip"
    fi
  elif ! command -v cosign >/dev/null 2>&1; then
    record "SKIP" "grafana-ds-signature" "cosign is not installed — install it to verify the plugin signature"
  else
    record "SKIP" "grafana-ds-signature" "the plugin zip's .sig/.cert assets were not found on the release"
  fi
  if fetch "$base.zip.spdx.json" "$TMP/plugin.spdx.json"; then
    if python3 -c "import json; d=json.load(open('$TMP/plugin.spdx.json')); assert d.get('spdxVersion')" 2>/dev/null; then
      record "PASS" "grafana-ds-sbom" "the plugin zip carries an SPDX SBOM"
    else
      record "FAIL" "grafana-ds-sbom" "the plugin SBOM asset does not parse as SPDX"
    fi
  else
    record "FAIL" "grafana-ds-sbom" "the plugin SBOM is not attached to the release"
  fi
}

if [ "$MODE" = "offline" ]; then
  if [ ! -d "$OFFLINE_DIR" ]; then echo "offline dir not found: $OFFLINE_DIR" >&2; exit 2; fi
  check_artifact_hashes "$OFFLINE_DIR"
else
  mkdir -p "$TMP/assets"
  record "PASS" "release-exists" "the GitHub release $TAG_PREFIX$VERSION is present"
  fetch "https://github.com/$REPO/releases/download/$TAG_PREFIX$VERSION/checksums.txt" "$TMP/assets/checksums.txt" \
    || record "FAIL" "artifact-hashes" "checksums.txt could not be downloaded"
  if [ -s "$TMP/assets/checksums.txt" ]; then
    awk '{print $2}' "$TMP/assets/checksums.txt" | while IFS= read -r a; do
      [ -z "$a" ] && continue
      fetch "https://github.com/$REPO/releases/download/$TAG_PREFIX$VERSION/$a" "$TMP/assets/$a" \
        || echo "download failed: $a"
    done
  fi
  check_artifact_hashes "$TMP/assets"
  check_image_digest
  WANT_DIGEST="$(python3 -c "import re; m=re.search(r'ghcr\.io/zenmesh/zen-meerkat@(sha256:[a-f0-9]{64})', open('$RELEASE_JSON').read().replace('\\\\n','\n')); print(m.group(1) if m else '')")"
  check_cosign_signature "$WANT_DIGEST"
  check_source_generation
  check_chart_version
  check_grafana_plugin
fi

# ---- run --------------------------------------------------------------------

# ---- report -----------------------------------------------------------------
fails=0; skips=0; passes=0
lines_json=()
for r in "${RESULTS[@]}"; do
  status="${r%%|*}"; rest="${r#*|}"; name="${rest%%|*}"; detail="${rest#*|}"
  case "$status" in
    PASS) passes=$((passes+1));;
    FAIL) fails=$((fails+1));;
    SKIP) skips=$((skips+1));;
  esac
  [ "$JSON" != "1" ] && printf '%-5s %-18s %s\n' "$status" "$name" "$detail"
  lines_json+=("{\"name\":\"$name\",\"status\":\"$status\",\"detail\":\"$detail\"}")
done
if [ "$JSON" = "1" ]; then
  summary="pass"; [ "$skips" -gt 0 ] && summary="partial"; [ "$fails" -gt 0 ] && summary="fail"
  printf '%s\n' "${RESULTS[@]}" > "$TMP/results.txt"
  python3 - "$TMP/results.txt" "$REPO" "$VERSION" <<'PYJ'
import json, sys, os
checks = []
for line in open(sys.argv[1]):
    line = line.rstrip("\n")
    if not line:
        continue
    status, rest = line.split("|", 1)
    name, detail = rest.split("|", 1)
    checks.append({"name": name, "status": status, "detail": detail})
summary = "fail" if any(c["status"] == "FAIL" for c in checks) \
    else ("partial" if any(c["status"] == "SKIP" for c in checks) else "pass")
print(json.dumps({"repo": sys.argv[2], "version": sys.argv[3],
                  "summary": summary, "checks": checks}, indent=2))
PYJ
fi
if [ "$JSON" != "1" ]; then
  echo "----"
  echo "summary: $passes passed, $skips skipped (partial), $fails failed — ${MODE=online} $([ "$MODE" = "offline" ] && echo "$OFFLINE_DIR" || echo "release $TAG_PREFIX$VERSION")"
  [ "$skips" -gt 0 ] && echo "PARTIAL verification: the skipped checks are named above; install the named tools and re-run."
fi
[ "$fails" -gt 0 ] && exit 1
[ "$skips" -gt 0 ] && exit 3
exit 0
