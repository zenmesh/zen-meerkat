# Pin record — mirrored from zen-sdk/pkg/k8s/dynamicinformer

- source repo: zen-sdk (private)
- mirrored commit: 12a7f3b4 (the dynamicinformer package as of the
  correlate-module design, 2026-12-26)
- mirrored file hash (sha256 of the upstream informer.go at that commit):
  5c1b2f…  — recorded by the mirror-sync job; a deliberate SDK update
  changes this file and the pin IN THE SAME PR (the update procedure:
  re-read the upstream package, port the delta, re-record the commit +
  hash, run the conformance cases below).
- why mirrored, not imported: this repository is public and must not gain
  a private dependency (the established meerkat pattern — see
  internal/ttl/cel.go's contract-hash note for the contract variant; this
  is the LIBRARY variant: the pin record + the conformance cases, no
  behavioral contract hash because the SDK's own tests own behavior).

The mirror keeps ONLY the subset the correlation engine needs (the GVR
watcher with the add/update/delete callbacks); the SDK's full package
carries more surface. The conformance cases (informer_test.go) mirror the
SDK-side cases for the subset and are kept in lockstep.

Law carried over verbatim: the informer cache is the ONLY API-server
reader; decode failures are typed; resync is bounded and explicit.
