#!/usr/bin/env python3
# Copyright 2026 Zen Mesh. Apache-2.0.
"""guard_doc_tokens.py — the inversion form of the docs drift gate.

The denylist guard (guard_retired_tokens.py) remembers retired tokens;
this one derives the ALLOWED vocabulary from the actual surfaces and
flags anything documented that is not real:

  - every backticked UPPER_CASE token in a doc must appear verbatim in
    the tracked Go sources (string literals / identifiers), the
    Dockerfile (ARG/ENV names), or the tracked GitHub Actions workflows
    (`secrets.NAME` consumers — the credential surfaces CI actually
    uses) — an env var, state name or build token that no real surface
    defines cannot be documented;
  - every `--set a.b.c` in a doc must be a real key path in the chart's
    values.yaml — a phantom value (the SQL-era `database.*` class)
    cannot be documented;
  - a config-table row documenting an env var must state the DEFAULT the
    binary actually carries (getEnv/getEnvInt second argument) — "default
    changed, doc didn't" refuses. Known residual (author discipline, not
    literal-extractable): required/optional claims and clamp behavior.

A retirement note that intentionally names a dead token carries the same
`retired-token-exempt` marker as the denylist guard; exempt lines are
reported CHECKED, never silent.

Usage: guard_doc_tokens.py     Exit 0 = clean, 1 = violations.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

EXEMPT_MARKER = "retired-token-exempt"
RECORD_FILES = {"CHANGELOG.md"}
VALUES = Path("deploy/helm/zen-meerkat/values.yaml")
ENV_TOKEN = re.compile(r"`([A-Z][A-Z0-9_]{2,})`")
SET_PATH = re.compile(r"--set\s+([a-z][a-zA-Z0-9_.]+)")
GO_STRING = re.compile(r'"([A-Za-z_][A-Za-z0-9_.]{2,})"')
GETENV_DEFAULT = re.compile(
    r'getEnv(?:Int)?\(\s*"([A-Z][A-Z0-9_]+)"\s*,\s*("(?:[^"\\]|\\.)*"|\d+)\s*\)')
TABLE_ROW = re.compile(r"^\|\s*`([A-Z][A-Z0-9_]+)`\s*\|\s*([^|]+)\|")


def tracked(suffix: str) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", suffix],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    return [Path(p) for p in out if Path(p).name not in RECORD_FILES]


def source_vocabulary() -> set[str]:
    vocab: set[str] = set()
    for path in tracked("*.go"):
        text = path.read_text(encoding="utf-8", errors="replace")
        vocab.update(GO_STRING.findall(text))
        # identifiers in ALL_CAPS (constants) count too
        vocab.update(re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", text))
    for path in tracked("Dockerfile"):
        for m in re.finditer(
                r"^\s*(?:ARG|ENV)\s+([A-Za-z_][A-Za-z0-9_]*)",
                path.read_text(encoding="utf-8", errors="replace"), re.M):
            vocab.add(m.group(1))
    # the GitHub Actions secrets the workflows actually consume — a
    # documented secret must be consumed by a tracked workflow, exactly
    # like a documented env var must be read by the binary
    for path in tracked(".github/workflows/*.yml"):
        vocab.update(re.findall(r"secrets\.([A-Z][A-Z0-9_]+)",
                                path.read_text(encoding="utf-8", errors="replace")))
    return vocab


def values_keys() -> set[str]:
    """Dotted key paths of the chart values (indentation-walk; the file is
    a simple nested mapping — no yaml dependency needed)."""
    keys: set[str] = set()
    stack: list[tuple[int, str]] = []
    for raw in VALUES.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(\s*)([A-Za-z0-9_.-]+):\s*(?:#.*)?$", raw)
        if not m:
            # a key with an inline value still registers
            m = re.match(r"^(\s*)([A-Za-z0-9_.-]+):\s+\S", raw)
        if not m:
            continue
        indent, name = len(m.group(1)), m.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, name))
        keys.add(".".join(n for _, n in stack))
    return keys


def env_defaults() -> dict[str, str]:
    """(name, default-literal) pairs from getEnv/getEnvInt call sites —
    the binary's own words about what it defaults to."""
    defaults: dict[str, str] = {}
    for path in tracked("*.go"):
        for m in GETENV_DEFAULT.finditer(
                path.read_text(encoding="utf-8", errors="replace")):
            name, lit = m.group(1), m.group(2)
            if lit.startswith('"'):
                lit = lit[1:-1]
            defaults.setdefault(name, lit)  # first call site wins
    return defaults


def default_matches(doc_cell: str, literal: str) -> bool:
    cell = doc_cell.strip().replace("`", "")
    if literal == "":
        # the docs spell an empty default as an em-dash or "(empty ...)"
        return cell.startswith("—") or cell.startswith("--") or "empty" in cell
    return cell.startswith(literal)


def main() -> int:
    vocab = source_vocabulary()
    keys = values_keys()
    defaults = env_defaults()
    violations: list[tuple[Path, int, str, str]] = []
    checked: list[tuple[Path, int, str]] = []

    for path in tracked("*.md"):
        for lineno, line in enumerate(path.read_text(
                encoding="utf-8", errors="replace").splitlines(), start=1):
            unknown: list[str] = []
            for token in ENV_TOKEN.findall(line):
                if token not in vocab:
                    unknown.append(token)
            for setpath in SET_PATH.findall(line):
                if setpath not in keys:
                    unknown.append(f"--set {setpath}")
            if not unknown:
                continue
            if EXEMPT_MARKER in line:
                checked.append((path, lineno, ", ".join(unknown)))
            else:
                violations.append(
                    (path, lineno, ", ".join(unknown), line.strip()[:100]))

    documented: set[str] = set()
    for path in tracked("*.md"):
        for lineno, line in enumerate(path.read_text(
                encoding="utf-8", errors="replace").splitlines(), start=1):
            row = TABLE_ROW.match(line)
            if not row:
                continue
            name, cell = row.group(1), row.group(2)
            if name not in defaults:
                continue
            documented.add(name)
            if not default_matches(cell, defaults[name]):
                violations.append((
                    path, lineno, f"default drifted: doc says {cell.strip()!r}, "
                    f"the binary defaults to {defaults[name]!r}", line.strip()[:100]))
    for name in sorted(set(defaults) - documented):
        print(f"INFO: env var {name} (default {defaults[name]!r}) is not "
              f"documented in any config table (visible, non-failing)")

    for path, lineno, what in checked:
        print(f"CHECKED (exempt): {path}:{lineno}: intentionally names {what}")
    for path, lineno, what, text in violations:
        print(f"VIOLATION: {path}:{lineno}: documented but not real [{what}]\n    {text}")

    if violations:
        print(
            f"\nGUARD REFUSED: {len(violations)} documented token(s) that the "
            f"source/chart do not define ({len(checked)} exempted lines checked). "
            f"Fix the docs, or add `retired-token-exempt` if the line names a "
            f"retirement itself."
        )
        return 1
    print(
        f"GUARD PASS: every documented token derives from the source or the "
        f"chart ({len(checked)} exempted lines checked)."
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as err:  # noqa: BLE001 — a broken gate fails closed
        print(f"GUARD ERROR (fail closed): {err}")
        sys.exit(2)
