# Release Process

This document describes the release process for zen-meerkat.

## Release Types

**A `0.x` version is an EARLY-DEVELOPMENT version, not automatically a
prerelease.** Per SemVer 2.0 §4, anything before `1.0.0` signals that the
API may still change; whether an individual `0.x` release is *published*
as a prerelease is a separate, deliberate choice made at release time.

## How a release happens

Releases are fully automated and gated — there is no manual publish path:

1. Push a version tag (`0.1.0` or `v0.1.0`) to `master`.
2. The `Release` workflow runs the gate job at the tagged commit:
   build, vet, race tests, and the deterministic qualifier battery
   (`qualify --in-process`) must pass.
3. The gate additionally verifies the receipt's `generation` equals the
   tagged commit — a receipt that is not candidate-bound cannot publish.
4. On pass, the publish job pushes the image to GHCR with provenance and
   SBOM attestations (image tags: the version + the commit SHA) and
   creates the GitHub Release with anonymous verification steps.

## Versioning

- SemVer 2.0. The API surface is the HTTP/MCP route table (pinned by the
  operation-registry digest in every qualification receipt) plus the
  configuration variables documented in the README.
- Breaking changes bump the minor version while `0.x`; the operation
  registry digest change in a receipt is itself the surface-change signal.

## Rollback

Images are immutable and digest-addressable: redeploy the previous
version tag or digest. Database migrations are idempotent and
forward-only; rolling back the binary does not require rolling back the
schema (migrations only add tables/indexes).

## Nothing publishes before its gate

A failed gate leaves no image, no release, no tag mutation. The tag
itself stays; fix forward and push the tag's commit again (delete and
re-push a tag is discouraged — re-tagging rewrites release provenance).
