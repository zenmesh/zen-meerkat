# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Pre-release engineering through the OSS-readiness program. No version has
been published yet; the sections below summarize the state the first
release will carry.

### Added
- Threat-intelligence collection: NVD 2.0, CISA KEV, GitHub Security
  Advisories; EPSS enrichment (official bulk dataset first, paginated API
  fallback with partial-coverage labeling).
- Read-only HTTP API + bounded MCP surface (JSON-RPC 2.0) + CLI
  (`serve`, `qualify`, `events`, `event`, `version`).
- Deterministic qualifier: 30-check battery (API battery + 27-probe
  injection battery) against the real handlers, generation-bound
  `qualreceipt/v1` receipts with a canonical digest bound to the
  operation-registry surface.
- CockroachDB/PostgreSQL store with embedded idempotent migrations;
  SQL-side search filtering with real pagination and honest global counts.
- Opt-in least-privilege cache invalidation (disabled by default;
  explicit pattern allowlist; bounded effects; atomic rate-limit
  acquisition).
- CI: build/vet/gofmt/race tests, qualifier-receipt gate, govulncheck,
  image build + in-container battery, SPDX SBOM.
- Gated release automation (tag-triggered; candidate-bound receipts;
  GHCR provenance + SBOM; anonymous verification steps).

### Security
- Standalone-safe defaults: cache invalidation disabled (zero deletes on
  the configured Redis), demo ports loopback-bound, request/response
  bounds everywhere, parameterized SQL with escaped terms.
- Contract compatibility of the qualification receipt proven by an
  offline differential harness against the Zen Mesh shared envelope
  (refusal parity, canonical digest/bytes equality, migration parity).
