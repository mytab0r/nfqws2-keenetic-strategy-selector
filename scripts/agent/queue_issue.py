#!/usr/bin/env python3
"""Постановка находок аудита в GitHub Issues.

Маршрутизация по владельцу (least surprise):
  implementer/verifier/integrator -> метка `agent:queue` (забирает раннер);
  planner/human                  -> метка `escalation` (решение или ручная работа).

  python3 scripts/agent/queue_issue.py [--dry-run] [--include-warn] [--report ...]

Дедупликация exactly-once по `finding: <id>` и fingerprint-маркеру во ВСЕХ
состояниях issue (open/closed), а не только в открытых agent:queue: иначе
закрытая или перемаркированная находка воскресает новым дублем (issue #18).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from epic_guard import NEEDS_EPIC, needs_epic  # noqa: E402

AGENT_OWNERS = {"implementer", "verifier", "integrator"}
LABELS = {
    "agent:queue": "0e8a16",
    "escalation": "b60205",
    "type:bug": "d73a4a",
    "type:chore": "cfd3d7",
    "priority:P0": "b60205",
    "priority:P1": "d93f0b",
    "priority:P2": "fbca04",
    "priority:P3": "ededed",
    "severity:blocker": "b60205",
    "severity:major": "d93f0b",
    "severity:minor": "fbca04",
    NEEDS_EPIC: "fbca04",
}


def taxonomy_labels(f: dict) -> list[str]:
    """Таксономия из docs/process-model.md: находка аудита — bug/chore + priority/severity."""
    sev = f.get("severity", "warn")
    severity = {"blocker": "blocker", "warn": "major", "info": "minor"}.get(sev, "minor")
    priority = {"blocker": "P1", "warn": "P2", "info": "P3"}.get(sev, "P2")
    kind = "type:chore" if f.get("kind") == "openspec" or sev == "info" else "type:bug"
    return [kind, f"priority:{priority}", f"severity:{severity}"]
FINGERPRINT_RE = re.compile(r"<!--\s*n2s-fingerprint:\s*([0-9a-f]{64})\s*-->")
GH_RETRIES = int(os.environ.get("N2S_GH_RETRIES", "4"))
GH_BACKOFF = float(os.environ.get("N2S_GH_BACKOFF", "2"))


def gh(*a: str, timeout: int = 60) -> subprocess.CompletedProcess:
    """gh с повтором на rate-limit/5xx (экспоненциальная задержка, cap 3 попытки)."""
    last = None
    for attempt in range(GH_RETRIES):
        try:
            r = subprocess.run(["gh", *a], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            last = subprocess.CompletedProcess(["gh", *a], 1, "", str(e))
        else:
            last = r
            if r.returncode == 0:
                return r
            err = (r.stderr or r.stdout or "").lower()
            if not any(s in err for s in ("rate limit", "secondary rate", "http 429", "http 403", "http 5")):
                return r
        if attempt + 1 < GH_RETRIES:
            time.sleep(GH_BACKOFF * (2 ** attempt))
    return last or subprocess.CompletedProcess(["gh", *a], 1, "", "gh failed")


def ensure_label(name: str, color: str, dry: bool) -> None:
    if dry:
        return
    gh("label", "create", name, "--color", color, "--force")


def fingerprint_of(fid: str) -> str:
    return hashlib.sha256(f"finding\n{fid}".encode()).hexdigest()


def existing() -> dict[str, tuple[int, str, set[str]]]:
    """Все issue с `finding:`/fingerprint во всех состояниях (open + closed).

    Возвращает ключ (id находки ИЛИ fingerprint) -> (номер, состояние, метки).
    """
    r = gh("issue", "list", "--state", "all", "--limit", "200", "--json",
           "number,body,state,labels")
    if r.returncode != 0:
        print(f"queue_issue: не удалось прочитать issue: {r.stderr.strip()[:200]}", file=sys.stderr)
        raise SystemExit(1)  # fail-closed: без списка существующих дубли недопустимы
    out: dict[str, tuple[int, str, set[str]]] = {}
    for i in json.loads(r.stdout or "[]"):
        state = str(i.get("state") or "").upper()
        labels = {l["name"] for l in i.get("labels", []) if isinstance(l, dict)}
        num = i["number"]
        body = i.get("body") or ""
        keys = []
        for line in body.splitlines():
            if line.startswith("finding: "):
                keys.append(line.split(":", 1)[1].strip())
        m = FINGERPRINT_RE.search(body)
        if m:
            keys.append(m.group(1))
        for k in keys:
            if k:
                out[k] = (num, state, labels)
    return out


def body_for(f: dict, report: dict) -> str:
    fp = fingerprint_of(f["id"])
    lines = [
        f"finding: {f['id']}",
        f"severity: {f['severity']}",
        f"kind: {f['kind']}",
        f"owner: {f['owner']}",
        f"where: {f['where']}",
    ]
    if f.get("epic"):
        lines.append(f"epic: {f['epic']}")
    return "\n".join(lines + [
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
        f"<!-- n2s-fingerprint: {fp} -->",
        "",
    ])


def target_label(owner: str) -> str:
    return "agent:queue" if owner in AGENT_OWNERS else "escalation"

def route(f: dict) -> tuple[str, list[str]]:
    """Метка-состояние и таксономия: P0/P1 баг без epic — не в agent:queue."""
    label = target_label(f.get("owner", ""))
    if label != "agent:queue":
        return label, []
    extra = taxonomy_labels(f)
    epic = f"epic: {f['epic']}" if f.get("epic") else ""
    if needs_epic(extra, epic):
        return "escalation", extra + [NEEDS_EPIC]
    return label, extra


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default=str(ROOT / "agents" / "audit-report.json"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--include-warn", action="store_true",
                    help="ставить в очередь и warn-находки агентских владельцев")
    args = ap.parse_args()

    report = json.loads(Path(args.report).read_text())
    wanted = {"blocker"} | ({"warn"} if args.include_warn else set())
    findings = [f for f in report["findings"] if f["severity"] in wanted]
    if not findings:
        print(f"находок уровня {sorted(wanted)} нет — очередь не пополняется")
        return 0

    for name, color in LABELS.items():
        ensure_label(name, color, args.dry_run)

    known = existing()
    created = commented = skipped = 0

    for f in findings:
        label, extra = route(f)
        fp = fingerprint_of(f["id"])
        found = known.get(f["id"]) or known.get(fp)
        if found:
            n, state, labels = found
            if state == "OPEN" and label in labels:
                if args.dry_run:
                    print(f"[dry-run] comment #{n} {f['id']}")
                else:
                    gh("issue", "comment", str(n), "--body",
                       f"Повторно в аудите {report['generated_at']}: {f['hint']}")
                commented += 1
            else:
                print(f"skip #{n} {f['id']} ({state}, метки {sorted(labels)}) — не воскрешаем")
                skipped += 1
            continue
        title = f"Аудит: {f['id']}"[:90]
        if args.dry_run:
            print(f"[dry-run] create [{label}] {title}")
        else:
            for name in extra:
                ensure_label(name, LABELS.get(name, "ededed"), args.dry_run)
            cmd = ["issue", "create", "--title", title, "--body", body_for(f, report), "--label", label]
            for name in extra:
                cmd += ["--label", name]
            r = gh(*cmd)
            if r.returncode != 0:
                print(f"queue_issue: не создан {f['id']}: {r.stderr.strip()[:200]}", file=sys.stderr)
                raise SystemExit(1)
            print(r.stdout.strip() or r.stderr.strip())
        created += 1

    print(f"итог: создано {created}, обновлено {commented}, пропущено {skipped} (находок {len(findings)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
