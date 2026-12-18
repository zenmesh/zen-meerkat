# The acceptance fixture

`run-fixture.sh` walks the whole acceptance matrix on a disposable kind
cluster running **Kyverno 1.20** (the script pins the chart whose
appVersion is 1.20.*). zen-meerkat runs with **live collectors** — this
fixture makes real outbound feed calls (NVD, CISA KEV, GitHub) and is
labeled as the live-feed fixture. Everything else is disposable.

Stages (each a separate visible run):

```bash
fixture/run-fixture.sh setup     # kind + Kyverno 1.20 + zen-meerkat + policies(audit) + pick & verify seed CVEs
fixture/run-fixture.sh audit     # seed VulnerabilityReports; both pods admit in Audit mode
fixture/run-fixture.sh enforce   # Enforce: KEV-critical pod DENIED (the reason in the message), non-KEV ADMITTED
fixture/run-fixture.sh stale     # SOFT path: fresh-window=0s, meerkat UP -> closed DENIES / open ADMITS
fixture/run-fixture.sh posture   # HARD path: meerkat down -> observed CEL error semantics, both postures + failurePolicy
fixture/run-fixture.sh cleanup   # delete the cluster
```

Evidence lands in `/tmp/kyverno-fixture-evidence.md`.

What "seeded" means here: Trivy Operator itself is not installed — the
VulnerabilityReports are created by hand against the fixture CRD (whose
schema mirrors the real operator CRD). The seeded CVEs are **real CVEs
zen-meerkat has classified**, selected through meerkat's own enrich API at
fixture time: one KEV-critical (is_kev, CVSS ≥ 9) and one non-KEV critical.
Two distinct image digests keep the digest-matched reports from
cross-contaminating the pods.

The `posture` stage RECORDS the observed CEL error semantics (the
fixture's own rule: capture what actually happens, never what is
assumed): with meerkat down, `http.Get`/`http.Post` raise hard errors —
the fixture captures what actually happens under the shipped
`failurePolicy: Fail` and under the documented `Ignore` variant.
