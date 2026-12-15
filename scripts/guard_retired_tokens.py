#!/usr/bin/env python3
# Copyright 2026 Zen Mesh. Apache-2.0.
"""guard_retired_tokens.py — the docs drift gate.

Fail-closed scanner for RETIRED tokens (scripts/retired-tokens.txt) across
every tracked doc surface. When a design is retired (the SQL store, the
legacy env names), copies of its vocabulary tend to survive in the long
tail of documentation — README, chart README (which ships to Artifact
Hub), runbooks, examples, pages. This guard makes that divergence
impossible rather than reviewed-for: any hit refuses; a line that
intentionally NAMES a retired token (a retirement note, the law stating
what not to do) carries `retired-token-exempt` on the same line and is
reported as CHECKED, never silent.

Usage: guard_retired_tokens.py [paths...]   (default: all tracked *.md + *.yaml + *.yml)
Exit 0 = clean, 1 = violations, 2 = setup error.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

TOKENS_FILE = Path(__file__).resolve().parent / "retired-tokens.txt"
EXEMPT_MARKER = "retired-token-exempt"

# Records of history, not instructions: the changelog narrates what past
# releases did (including designs later retired). Scanning it would flag
# every honest entry — same exclusion principle as evidence ledgers in
# the workspace guards.
RECORD_FILES = {"CHANGELOG.md"}
DOC_SUFFIXES = ("*.md", "*.yaml", "*.yml")  # manifests are published surfaces too


def load_tokens() -> list[str]:
    tokens: list[str] = []
    for raw in TOKENS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens.append(line)
    if not tokens:
        raise SystemExit(f"{TOKENS_FILE}: no tokens defined (setup error)")
    return tokens


def tracked_docs(extra: list[str]) -> list[Path]:
    if extra:
        return [Path(p) for p in extra]
    files: list[str] = []
    for suffix in DOC_SUFFIXES:
        files += subprocess.run(
            ["git", "ls-files", suffix],
            capture_output=True, text=True, check=True,
        ).stdout.splitlines()
    return [Path(p) for p in files if Path(p).name not in RECORD_FILES]


def main(argv: list[str]) -> int:
    tokens = load_tokens()
    files = tracked_docs(argv)
    violations: list[tuple[Path, int, str, str]] = []
    checked_exempt: list[tuple[Path, int, str]] = []

    for path in files:
        if not path.is_file():
            continue
        for lineno, line in enumerate(path.read_text(
                encoding="utf-8", errors="replace").splitlines(), start=1):
            hits = [t for t in tokens if t in line]
            if not hits:
                continue
            if EXEMPT_MARKER in line:
                checked_exempt.append((path, lineno, ", ".join(hits)))
            else:
                violations.append((path, lineno, ", ".join(hits), line.strip()[:100]))

    for path, lineno, hits in checked_exempt:
        print(f"CHECKED (exempt): {path}:{lineno}: intentionally names {hits}")
    for path, lineno, hits, text in violations:
        print(f"VIOLATION: {path}:{lineno}: retired token(s) [{hits}]\n    {text}")

    if violations:
        print(
            f"\nGUARD REFUSED: {len(violations)} retired-token violation(s) "
            f"in published surfaces ({len(checked_exempt)} exempted lines checked). "
            f"Fix the copy, or add `retired-token-exempt` if the line names the "
            f"retirement itself."
        )
        return 1
    print(
        f"GUARD PASS: no retired tokens in {len(files)} doc surface(s) "
        f"({len(checked_exempt)} exempted lines checked)."
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except SystemExit:
        raise
    except Exception as err:  # noqa: BLE001 — a broken gate fails closed
        print(f"GUARD ERROR (fail closed): {err}")
        sys.exit(2)
