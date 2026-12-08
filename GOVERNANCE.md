# Governance

This document describes the governance model for the zen-meerkat project.

## Project Status

zen-meerkat is maintained by the Zen Mesh community as an independent
open-source threat-intelligence service. It is developed as part of the
Zen Mesh product family but carries no runtime dependency on any other
Zen component.

## Maintainers

Maintainers are responsible for:
- Reviewing and merging pull requests
- Triaging issues
- Maintaining code quality and project standards
- Making release decisions
- Representing the project in the community

### Current Maintainers

- Zen Mesh community

## Decision Making

### Consensus-Based Decisions

Day-to-day decisions (bug fixes, small features, documentation) are made
by consensus between maintainers. Silence for five business days is
treated as consent for non-controversial changes.

### Substantive Changes

Changes to the qualification law (the deterministic qualifier and its
receipt envelope), the cache-invalidation grant model, the SQL store
contract, or the default security posture require an issue documenting
the change, the alternatives considered, and the security reasoning
before implementation.

### Security Decisions

Security reports follow [SECURITY.md](SECURITY.md) and are handled
privately. Disclosure of a fix happens only after a released patched
version exists.

## Laziness, Impatience, Hubris

Quality bars are enforced by the deterministic qualifier
(`go run ./cmd qualify --in-process`) and CI — not by reviewer vigilance.
A change that lowers the honesty of a failure class (a fake success, a
silently dropped filter, an unbounded effect) is refused on principle,
not on judgment.
