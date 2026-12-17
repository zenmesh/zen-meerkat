# Policy B (design + spike result) — the first-deployment gate

Policy A (Trivy Operator reports) only gates redeploys/rollouts/scale-ups:
VulnerabilityReports exist only after a workload is admitted and scanned.
The true first-deployment gate must judge an artifact **before** it runs.

## The corrected premise

An SBOM attestation lists **components**, not CVEs — and zen-meerkat does
not map packages to CVEs. "CVE list from SBOM attestation" does not work.
The CVE-bearing artifact is a **vulnerability attestation**: Trivy's
`--format cosign-vuln` output attested with `cosign attest --type vuln`
(or a CycloneDX document that carries a vulnerabilities section).

## The spike (checked 2026-12-17, Kyverno release-1.20)

Question: can an `ImageValidatingPolicy` chain `extractPayload()` into an
`http.Post()` enrich call inside its variables?

- The CEL libraries doc scopes the libraries to **ValidatingPolicy and
  MutatingPolicy**; ImageValidatingPolicy is not listed among them.
- The IVP docs show `extractPayload()`, `verifyAttestationSignatures()`
  and `resource.Get()` (5 references) — but **zero `http.` capability**.
- The IVP CEL environment is the dedicated image/imagedata library
  (`pkg/cel/libs/imagedata`, `pkg/cel/libs/imageverify`); the HTTP library
  is a Validating/Mutating-policy environment feature.

**Spike result: the chain is not possible.** An IVP can decode and verify a
vulnerability attestation, but it cannot call zen-meerkat. We did not fake
B, and we did not fall back to legacy `verifyImages` (dead on Kyverno 1.20).

## The honest design: CI attests the verdict, Kyverno verifies it

The one design that needs no HTTP inside any policy — the judgment travels
in the supply chain:

1. In CI (or a scanner pipeline), build the image, scan it with Trivy, and
   POST the CVE list to zen-meerkat `/api/v1/enrich/cves`.
2. Evaluate the gate threshold (the same one Policy A uses) and attest a
   small verdict document with cosign:
   `cosign attest --type custom --predicate verdict.json`, where
   `verdict.json` is `{ "gate": "meerkat-exploitability", "verdict":
   "allow|deny", "judged": [ {cve, is_kev, kev_date, epss, cvss,
   risk_score} ], "meerkat_observations_as_of": "<RFC3339>" }`.
3. At admission, an `ImageValidatingPolicy` verifies the **verdict
   attestation** signature (`verifyAttestationSignatures`) and enforces
   `extractPayload(image, attestations.verdict).verdict == "allow"`. No
   HTTP, no meerkat in the admission path — the meerkat judgment was
   already captured at build time, signed, and travels with the image.

Properties and limits: first deployments are gated (the attestation must
exist and allow); the verdict is only as current as the build-time
observation (a CVE promoted to KEV after the build needs a rebuild or the
Policy A redeploy gate — stated, not hidden); and the verifying policy
trusts the CI identity, so the attestor identity constraint is the
security boundary.

This is a design note; the B1 verdict-attestation IVP and the CI step are
straightforward to write but are **not shipped unvalidated** here.
