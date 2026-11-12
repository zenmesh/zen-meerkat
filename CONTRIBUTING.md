# Contributing to zen-meerkat

Thanks for your interest. The repository is in **pre-release OSS readiness**:
a license decision is still pending, so **the project cannot accept
code contributions yet**. Once the license lands, this file becomes the
normal contribution guide.

Until then you are welcome to:

- open issues for bugs you hit running the quickstart or demo;
- discuss the architecture (the deterministic qualifier, the currentness
  law, the bounded outbound posture) in issues;
- run the local qualification (`go run ./cmd qualify --in-process`) and
  report any check that does not pass on your platform.

## Development (local law)

- Go 1.27. Build: `go build ./...` · Vet: `go vet ./...` · Tests:
  `go test -race ./...` · Format: `gofmt -l .` must be empty.
- The in-process qualifier must pass at your commit:
  `go run ./cmd qualify --in-process` (exit 0).
- The API route table lives in ONE place (`apiMux` in `cmd/main.go`) shared
  by `serve`, MCP and the qualifier — do not fork the surfaces; add the
  operation to the registry in `internal/qualify` so the semantic digest
  moves with the change.
- Receipts are `qualreceipt/v1`: same wire version, JSON field set, bounds
  law and canonical-digest domain as the shared Zen Mesh envelope. Do not
  alter the envelope law casually — it is contract-compatible with other
  Zen Mesh products and proven by an offline contract-differential harness.
- Honest failure classes only: a broken dependency answers with its honest
  error class; nothing may fake a success (the deterministic qualifier and
  the tests enforce this).
- No secrets in code, logs, tests or fixtures.

## Pull requests (after license landing)

1. Fork + branch from `master`.
2. Keep commits signed and messages descriptive.
3. CI must be green (build, vet, race tests, govulncheck, gofmt).
4. Behavior changes need a qualifier-battery or unit-test companion.
