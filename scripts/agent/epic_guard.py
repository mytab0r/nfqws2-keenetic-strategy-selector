#!/usr/bin/env python3
"""P0/P1 `type:bug` без epic → метка `needs:epic` и не в `agent:queue`.

  python3 scripts/agent/epic_guard.py [--apply] [--repo OWNER/REPO] [--issue N]

Вызывается из `.github/workflows/issue-triage.yml` (REPO/ISSUE из env) и
`queue_issue.py` (через `needs_epic()`). Без `--apply` — dry-run.
Привязка к epic/change — строка `epic:` в теле (`epic: #12`, `epic: <slug>`)
или маркер `<!-- n2s:entity kind=epic ... -->`. Fail-closed: не прочитал
issue — не правит и падает.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

NEEDS_EPIC = "needs:epic"
HIGH_PRIORITIES = {"priority:P0", "priority:P1"}
EPIC_RE = re.compile(
    r"(?im)^\s*epic\s*:\s*(#\d+|\S[^\n]*)$|<!--\s*n2s:entity\s+kind=epic\b")

def has_epic(text: str) -> bool:
    return bool(EPIC_RE.search(text or ""))

def needs_epic(labels, text: str) -> bool:
    names = set(labels)
    return ("type:bug" in names and bool(names & HIGH_PRIORITIES)
            and not has_epic(text))

def gh(*a: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["gh", *a], capture_output=True, text=True, timeout=timeout)

def issue_view(repo: str, number: str, gh_runner=None) -> tuple[str, set[str], str]:
    gh_runner = gh_runner or gh
    r = gh_runner("issue", "view", str(number), "--repo", repo,
                  "--json", "body,labels,state")
    if r.returncode != 0:
        print(f"epic_guard: не удалось прочитать issue #{number}: "
              f"{r.stderr.strip()[:200]}", file=sys.stderr)
        raise SystemExit(1)
    data = json.loads(r.stdout or "{}")
    raw = data.get("labels") or []
    labels = {l["name"] if isinstance(l, dict) else l for l in raw}
    return data.get("body") or "", labels, str(data.get("state") or "").upper()

def plan(labels: set[str], body: str) -> list[str]:
    """Аргументы `gh issue edit`; [] — менять нечего."""
    if not needs_epic(labels, body):
        return []
    args = ["--add-label", NEEDS_EPIC]
    if "agent:queue" in labels:
        args += ["--remove-label", "agent:queue"]
    return args

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--repo", default=os.environ.get("REPO", ""))
    ap.add_argument("--issue", default=os.environ.get("ISSUE", ""))
    args = ap.parse_args(argv)
    if not args.repo or not args.issue:
        print("epic_guard: нужны REPO и ISSUE", file=sys.stderr)
        return 2

    body, labels, state = issue_view(args.repo, args.issue)
    extra = plan(labels, body)
    if state == "CLOSED" or not extra:
        print(f"issue #{args.issue}: needs:epic не требуется")
        return 0
    mode = "" if args.apply else "[dry-run] "
    print(f"{mode}issue #{args.issue}: needs:epic ({' '.join(extra)})")
    if not args.apply:
        return 0
    r = gh("label", "create", NEEDS_EPIC, "--color", "fbca04", "--force")
    if r.returncode != 0:
        print(f"epic_guard: не создана метка {NEEDS_EPIC}: "
              f"{r.stderr.strip()[:200]}", file=sys.stderr)
        return 1
    r = gh("issue", "edit", str(args.issue), "--repo", args.repo, *extra)
    if r.returncode != 0:
        print(f"epic_guard: не обновлена issue #{args.issue}: "
              f"{r.stderr.strip()[:200]}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
