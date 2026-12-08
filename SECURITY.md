# Security Policy

## Reporting a vulnerability

Do **not** open a public issue for security reports.

Report privately via GitHub's *private vulnerability reporting* on this
repository (Security tab → Report a vulnerability). Until the repository is
public, contact the maintainers through the Zen Mesh project's private
channels.

Include: affected version/commit, environment, reproduction steps or PoC,
and your assessment of impact. You will get an acknowledgement within 5
business days and a coordinated fix timeline before any public disclosure.

## Known security posture (read before deploying)

- **No built-in authentication or TLS.** The API, MCP and metrics surfaces
  are designed for loopback / cluster-internal exposure behind an
  authenticating proxy. Binding beyond that is a deployment decision — make
  it consciously (`LISTEN_ADDR=127.0.0.1:8080` locally).
- **Outbound-only service.** It contacts NVD / CISA / GitHub / FIRST with
  bounded timeouts, a TLS 1.2 floor and byte-bounded response decodes. It
  performs no generic fetch/exec surface (the MCP toolset is read-only).
- **No secrets at rest.** Feed credentials arrive via environment variables
  in this standalone profile and are never logged. Zen-managed profiles use
  governed secrets custody instead of raw env vars.
- **Request bounds**: enrich ≤ 1000 CVEs and a 1 MiB body; MCP bodies ≤ 1 MiB;
  feed responses ≤ 64 MiB; event ids pass an argument grammar that refuses
  shell/URL/SQL shapes.
- **SQL access is fully parameterized** ($n placeholders only; LIKE
  wildcards in search terms are escaped — a term is DATA, not syntax).
- **Redis is read/write-scoped**: cache invalidation is disabled by
  default and, when enabled, deletes only keys under an explicitly
  configured pattern allowlist (bounded per cycle, rate-limited per
  pattern). Enabling a grant against a Redis shared with other
  applications is an operator decision — the allowlist must name
  namespaces you own.
- **The compose demo binds published ports to 127.0.0.1 only**; the
  Kubernetes reference keeps the Service ClusterIP-internal.

## Scope notes

zen-meerkat reports threat-intelligence facts. It does not own vulnerability
policy, does not execute remediation, and holds no secret custody (see
[AUTHORITY.md](AUTHORITY.md)). A wrong EPSS score or a missed feed item is a
correctness bug, not a security vulnerability of this service — correctness
reports can be regular issues.
