#!/usr/bin/env python3
"""Постановка находок аудита в очередь GitHub Issues.

blocker с owner из конвейера (planner/implementer/verifier/integrator) →
issue с меткой `agent:queue` (её забирает scripts/agent/runner.py).
blocker с owner=human → issue с меткой `needs-owner` (агент не трогает).

  python3 scripts/agent/queue_issue.py [--dry-run] [--include-warn] [--report ...]

--include-warn добавляет в очередь и warn-находки для агентских владельцев:
иначе они копятся в отчёте и не квитируются (очередь пуста, агенты простаивают).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT_OWNERS = {"planner", "implementer", "verifier", "integrator"}
LABELS = {"agent:queue": "0e8a16", "needs-owner": "d93f0b", "escalation": "b60205"}


def gh(*a: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["gh", *a], cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def ensure_label(name: str, color: str, dry: bool) -> None:
    if dry:
        return
    gh("label", "create", name, "--color", color, "--force")


def existing(label: str) -> dict[str, int]:
    r = gh("issue", "list", "--state", "open", "--label", label, "--json", "number,body", "--limit", "50")
    if r.returncode != 0:
        return {}
    out = {}
    for i in json.loads(r.stdout or "[]"):
        for line in (i.get("body") or "").splitlines():
            if line.startswith("finding: "):
                out[line.split(":", 1)[1].strip()] = i["number"]
    return out


def body_for(f: dict, report: dict) -> str:
    return "\n".join([
        f"finding: {f['id']}",
        f"severity: {f['severity']}",
        f"kind: {f['kind']}",
        f"owner: {f['owner']}",
        f"where: {f['where']}",
        "",
        f"**Что не так:** {f['hint']}",
        "",
        f"Аудит: `{report['head']}` ({report['generated_at']}).",
        "",
        "Как брать в работу:",
        "```sh",
        "python3 scripts/agent/runner.py packet --issue <N>    # пакет задачи с предзаполненным контекстом",
        "python3 scripts/agent/runner.py run --issue <N> --apply",
        "```",
        "Правила — `AGENTS.md`, конвейер — `agents/pipeline.yml`, эскалация — `agents/escalations/TEMPLATE.md`.",
        "",
    ])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default=str(ROOT / "agents" / "audit-report.json"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--include-warn", action="store_true",
                    help="ставить в очередь и warn-находки агентских владельцев")
    args = ap.parse_args()

    report = json.loads(Path(args.report).read_text())
    wanted = {"blocker"} | ({"warn"} if args.include_warn else set())
    blockers = [f for f in report["findings"] if f["severity"] in wanted]
    if not blockers:
        print(f"находок уровня {sorted(wanted)} нет — очередь не пополняется")
        return 0

    for name, color in LABELS.items():
        ensure_label(name, color, args.dry_run)

    known_agent = existing("agent:queue")
    known_human = existing("needs-owner")
    # finding ищем среди всех открытых issue, независимо от метки: иначе смена
    # владельца (needs-owner → agent:queue) плодила дубли одной находки.
    known = {**known_human, **known_agent}
    created = commented = 0

    for f in blockers:
        label = "agent:queue" if f["owner"] in AGENT_OWNERS else "needs-owner"
        title = f"Аудит: {f['id']}"[:90]
        body = body_for(f, report)
        if f["id"] in known:
            n = known[f["id"]]
            cur = "agent:queue" if f["id"] in known_agent else "needs-owner"
            move = cur != label
            if args.dry_run:
                print(f"[dry-run] comment #{n} {f['id']}" + (f" (+метка {label})" if move else ""))
            else:
                gh("issue", "comment", str(n), "--body", f"Повторно в аудите {report['generated_at']}: {f['hint']}")
                if move:
                    gh("issue", "edit", str(n), "--add-label", label, "--remove-label", cur)
            commented += 1
            continue
        if args.dry_run:
            print(f"[dry-run] create [{label}] {title}")
        else:
            r = gh("issue", "create", "--title", title, "--body", body, "--label", label)
            print(r.stdout.strip() or r.stderr.strip())
        created += 1

    print(f"итог: создано {created}, обновлено {commented} (блокеров {len(blockers)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
