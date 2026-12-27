#!/usr/bin/env bash
# verify-release.sh — the thin entry point for scripts/verify_release.py.
#
# The implementation is Python (fail-closed by construction: exceptions
# propagate, no unquoted-variable surprises, no pipeline exit-code
# masking — a release verifier must never certify what it did not
# check). This wrapper keeps the documented one-command surface
# (`scripts/verify-release.sh <version>`) stable for every caller.
#
# Exit codes: 0 every check passed; 1 any check FAILED; 3 PARTIAL (some
# checks skipped — each skip is named with the tool it needs).
set -euo pipefail
exec python3 "$(cd "$(dirname "$0")" && pwd)/verify_release.py" "$@"
