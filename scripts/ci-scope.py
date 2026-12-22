#!/usr/bin/env python3
"""Классифицирует изменённые пути PR для path-aware CI (fail-closed).

Использование: scripts/ci-scope.py [BASE [HEAD]]
Печатает rust/frontend/packaging/full=true|false и пишет их в $GITHUB_OUTPUT.
Ошибка git, пустой/нулевой BASE, workflow или неизвестный путь — full (все true).
"""
from __future__ import annotations

import os
import subprocess
import sys

HEAVY = ("rust", "frontend", "packaging")
ZERO_SHA = "0" * 40
DOC_FILES = ("CHANGELOG.md", "README.md", "AGENTS.md", "CLAUDE.md")


def classify(paths: list[str]) -> dict[str, bool]:
    areas = {k: False for k in HEAVY}
    full = False
    for p in paths:
        if p.startswith(".github/workflows/") or p == "scripts/ci-scope.py":
            full = True
        elif p.startswith("rust/") or p in ("Cargo.toml", "Cargo.lock"):
            areas["rust"] = True
        elif p.startswith("frontend/"):
            areas["frontend"] = True
        elif p.startswith("packaging/") or (
            p.startswith("scripts/") and not p.startswith("scripts/agent/")
        ):
            areas["packaging"] = True
        elif p.startswith(("docs/", "agents/", "openspec/", "scripts/agent/")) or p.rsplit("/", 1)[-1] in DOC_FILES:
            pass
        else:
            full = True
    if full:
        areas = {k: True for k in HEAVY}
    areas["full"] = full
    return areas


def changed(base: str, head: str) -> list[str] | None:
    if not base or base == ZERO_SHA or set(base) == {"0"}:
        return None
    r = subprocess.run(
        ["git", "diff", "--name-only", base, head], capture_output=True, text=True
    )
    if r.returncode != 0:
        return None
    return [line for line in r.stdout.splitlines() if line.strip()]


def main() -> int:
    base = sys.argv[1] if len(sys.argv) > 1 else ""
    head = sys.argv[2] if len(sys.argv) > 2 else "HEAD"
    paths = changed(base, head)
    result = classify(paths) if paths is not None else {**{k: True for k in HEAVY}, "full": True}
    out = "\n".join(f"{k}={'true' if v else 'false'}" for k, v in result.items())
    print(out)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(out + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
