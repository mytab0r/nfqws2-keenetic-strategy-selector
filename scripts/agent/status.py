#!/usr/bin/env python3
"""Панель прогресса: собирает STATUS.md из фактов репозитория и GitHub.

  python3 scripts/agent/status.py             # переписать STATUS.md и напечатать
  python3 scripts/agent/status.py --stdout    # только напечатать
  python3 scripts/agent/status.py --publish   # + обновить GitHub Issue с меткой `status`

GitHub-issue — публичная панель: одна issue, тело перезаписывается каждой
генерацией. Так прогресс виден с телефона без доступа к proxmox.

Источники: agents/audit-report.json, git, openspec/changes/*/tasks.md,
agents/memory/lessons.md, agents/escalations/*.md, GitHub Issues/PR/Releases.
Работает без сети (GitHub-часть деградирует до «н/д»).
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_STATUS_DECL_RE = re.compile(r"(?:STATUS|Статус):\**\s*(OPEN|RESOLVED|REJECTED)\b", re.I)

def has_open_status(text: str) -> bool:
    """Первое объявление статуса в документе решает; упоминания в теле не считаются."""
    m = _STATUS_DECL_RE.search(text)
    return bool(m and m.group(1).upper() == "OPEN")
OUT = ROOT / "STATUS.md"


def sh(cmd: list[str], timeout: int = 40) -> str:
    try:
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def read_json(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def git_state() -> dict:
    head = sh(["git", "rev-parse", "--short", "HEAD"])
    subject = sh(["git", "log", "-1", "--format=%s"])
    dirty = bool(sh(["git", "status", "--porcelain"]))
    behind = sh(["git", "rev-list", "--count", "HEAD..origin/n2s"])
    today = sh(["git", "log", "--since=24 hours ago", "--oneline"]).splitlines()
    return {"head": head, "subject": subject, "dirty": dirty,
            "behind": int(behind) if behind.isdigit() else 0, "commits_24h": len(today)}


def audit_section() -> list[str]:
    rep = read_json(ROOT / "agents" / "audit-report.json")
    if not rep:
        return ["## Аудит", "", "_нет `agents/audit-report.json` — запустить `python3 scripts/agent/audit.py`_", ""]
    c = rep.get("counts", {})
    lines = ["## Аудит (детерминированный)", "",
             f"Сформирован: `{rep.get('generated_at', '?')}`, голова `{rep.get('head', '?')}` — "
             f"**blocker {c.get('blocker', 0)}**, warn {c.get('warn', 0)}, info {c.get('info', 0)}", ""]
    warns = [f for f in rep.get("findings", []) if f.get("severity") in ("blocker", "warn")]
    if warns:
        lines += ["| Важность | Находка | Где | Владелец |", "|---|---|---|---|"]
        for f in warns:
            lines.append(f"| {f['severity']} | `{f['id']}` — {f['hint'][:90]} | `{f['where'][:60]}` | {f['owner']} |")
        lines.append("")
    return lines


def gh_json(args: list[str]) -> list:
    out = sh(["gh", *args])
    try:
        data = json.loads(out or "[]")
        return data if isinstance(data, list) else []
    except ValueError:
        return []


def label_names(i: dict) -> set[str]:
    return {l["name"] for l in i.get("labels", []) if isinstance(l, dict)}


def queue_items() -> tuple[list[str], list[str], list[str]]:
    """(в очереди, wip, waiting-review) — только открытые задачи, без сделанных."""
    items = gh_json(["issue", "list", "--state", "open", "--label", "agent:queue",
                     "--json", "number,title,labels", "--limit", "100"])
    waiting = gh_json(["issue", "list", "--state", "open", "--label", "agent:waiting-review",
                       "--json", "number,title,labels", "--limit", "100"])
    queued, wip, review = [], [], []
    seen_wait = set()
    for i in items:
        names, line = label_names(i), f"#{i['number']} {i['title']}"
        if names & {"agent:waiting-review", "escalation"}:
            if "agent:waiting-review" in names and i["number"] not in seen_wait:
                seen_wait.add(i["number"]); review.append(line)
        elif "agent:wip" in names:
            wip.append(line)
        else:
            queued.append(line)
    for i in waiting:
        if i["number"] not in seen_wait:
            seen_wait.add(i["number"]); review.append(f"#{i['number']} {i['title']}")
    return queued, wip, review


def queue_section() -> list[str]:
    queued, wip, review = queue_items()
    prs = sh(["gh", "pr", "list", "--state", "open", "--json", "number,title",
              "--jq", ".[] | \"#\\(.number) \\(.title)\""])
    lines = ["## Очередь задач", ""]
    for title, items in (("в очереди (`agent:queue`)", queued),
                         ("в работе (`agent:wip`)", wip),
                         ("ждут ревью/мержа (`agent:waiting-review`)", review),
                         ("открытые PR", [l for l in prs.splitlines() if l.strip()])):
        lines.append(f"**{title}:** {len(items)}")
        lines += [f"- {i}" for i in items[:10]] or ["- —"]
        lines.append("")
    return lines


def escalations_section() -> list[str]:
    d = ROOT / "agents" / "escalations"
    open_esc = []
    if d.is_dir():
        for f in sorted(d.glob("E-*.md")):
            txt = f.read_text(errors="ignore")
            if has_open_status(txt):
                first = next((l for l in txt.splitlines() if l.startswith("#")), f.name)
                open_esc.append(f"{f.name}: {first.lstrip('# ').strip()}")
    issues = gh_json(["issue", "list", "--state", "open", "--label", "escalation",
                      "--json", "number,title", "--limit", "100"])
    lines = ["## Эскалации (для владельца; конвейер не блокируют)", ""]
    if open_esc or issues:
        lines += [f"- `{e}`" for e in open_esc]
        lines += [f"- issue #{i['number']}: {i['title']}" for i in issues]
    else:
        lines.append("Открытых нет.")
    lines.append("")
    return lines


def openspec_section() -> list[str]:
    base = ROOT / "openspec" / "changes"
    lines = ["## Изменения (openspec)", "", "| Change | Задач | Закрыто | Прогресс |", "|---|---|---|---|"]
    if base.is_dir():
        for d in sorted(p for p in base.iterdir() if p.is_dir()):
            t = d / "tasks.md"
            if not t.is_file():
                continue
            txt = t.read_text(errors="ignore")
            done = len(re.findall(r"^\s*- \[x\]", txt, re.M))
            total = done + len(re.findall(r"^\s*- \[ \]", txt, re.M))
            pct = int(100 * done / total) if total else 0
            bar = "█" * (pct // 10) + "░" * (10 - pct // 10)
            lines.append(f"| `{d.name}` | {total} | {done} | `{bar}` {pct}% |")
    lines.append("")
    return lines


def pool_section() -> list[str]:
    """Состояние пула агентов: слоты, расход, последние исходы, salvage."""
    state = Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))
    slots = int(os.environ.get("N2S_SLOTS", "2"))
    busy, free = [], []
    for n in range(1, slots + 1):
        try:
            with (state / "locks" / f"slot-{n}.lock").open("a") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fh, fcntl.LOCK_UN)
                free.append(n)
        except OSError:
            try:
                st = json.loads((state / "slots" / f"slot-{n}.json").read_text())
                busy.append(f"слот {n} → #{st.get('issue', '?')}")
            except (OSError, ValueError):
                busy.append(f"слот {n} → занят")
    spend, today = 0.0, datetime.now(timezone.utc).strftime("%Y-%m-%d")
    costs = state / "costs.jsonl"
    if costs.is_file():
        for line in costs.read_text(errors="ignore").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if str(row.get("at", "")).startswith(today):
                spend += float(row.get("cost_usd") or 0)
    outcomes = []
    oc = state / "outcomes.jsonl"
    if oc.is_file():
        for line in oc.read_text(errors="ignore").splitlines()[-5:]:
            try:
                outcomes.append(json.loads(line))
            except ValueError:
                pass
    salv = []
    sf = state / "salvage.jsonl"
    if sf.is_file():
        for line in sf.read_text(errors="ignore").splitlines()[-3:]:
            try:
                salv.append(json.loads(line))
            except ValueError:
                pass
    lines = ["## Пул агентов", "",
             f"- слоты: занято {len(busy)}, свободно {len(free)} из {slots}"
             + (f" ({'; '.join(busy)})" if busy else ""),
             (f"- расход LLM за сутки: **${spend:.2f}** (локальный потолок выключен; лимиты — 9router)"
              if os.environ.get('N2S_DAILY_BUDGET', 'inf') in ('', 'inf', '0')
              else f"- расход LLM за сутки: **${spend:.2f}** из ${os.environ.get('N2S_DAILY_BUDGET')}"),
             f"- задач в очереди (agent:queue): {len(queue_items()[0])}",
             ""]
    g1 = state / "g1zm0-queue.jsonl"
    if g1.is_file():
        rows = []
        for line in g1.read_text(errors="ignore").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("status") == "queued":
                rows.append(row)
        if rows:
            nums = ", ".join(f"#{r.get('number', '?')}" for r in rows[:10])
            lines.insert(-1, f"- очередь на G1zm0 (G1zm0): {len(rows)} ({nums})")
    if outcomes:
        lines.append("Последние исходы задач:")
        for o in outcomes:
            mark = "ok" if o.get("ok") else "fail"
            lines.append(f"- `#{o.get('issue', '?')}` {mark}: {o.get('reason', '—')}"
                         + (f", ${float(o['cost']):.3f}" if o.get("cost") else ""))
        lines.append("")
    if salv:
        lines.append("Salvage (спасённые висяки):")
        for r in salv:
            lines.append(f"- `{r.get('branch')}` — {len(r.get('paths', []))} файл(ов), {r.get('at', '')[:16]}")
        lines.append("")
    return lines


def lessons_section() -> list[str]:
    p = ROOT / "agents" / "memory" / "lessons.md"
    txt = p.read_text(errors="ignore") if p.is_file() else ""
    ids = re.findall(r"^## (L-\d+)\s*(.*)$", txt, re.M)
    lines = ["## Память (уроки)", "", f"Всего уроков: **{len(ids)}**", ""]
    for lid, title in ids[-3:]:
        lines.append(f"- `{lid}` {title.strip()}")
    lines.append("")
    return lines


def release_section() -> list[str]:
    tag = sh(["git", "describe", "--tags", "--abbrev=0"])
    rel = sh(["gh", "release", "list", "--limit", "1", "--json", "tagName,publishedAt,isDraft",
              "--jq", '.[0] | "\\(.tagName) (draft=\\(.isDraft), \\(.publishedAt))"'])
    lines = ["## Релиз", "", f"- последний тег в репозитории: `{tag or '—'}`",
             f"- последний релиз GitHub: {rel or 'н/д'} (нужен токен/сеть)", ""]
    return lines


def publish(text: str) -> None:
    """Обновляет единственную issue с меткой `status` (создаёт при отсутствии).

    Если открытых issue с меткой `status` несколько — первую оставляет как
    актуальную панель, остальные закрывает комментарием со ссылкой на неё и
    снимает с закрытых метки `status`/`agent:queue`.
    """
    sh(["gh", "label", "create", "status", "--color", "1d76db",
        "--description", "Панель прогресса (генерируется status.py)"])
    items = gh_json(["issue", "list", "--state", "open", "--label", "status",
                     "--json", "number"])
    body_file = ROOT / ".status-issue.md"
    body_file.write_text(text)
    nums = [str(i["number"]) for i in items]
    if nums:
        primary = nums[0]
        for dup in nums[1:]:
            sh(["gh", "issue", "comment", dup, "--body",
                f"Дубликат STATUS, актуальная панель — #{primary}"])
            sh(["gh", "issue", "edit", dup, "--remove-label", "status",
                "--remove-label", "agent:queue"])
            sh(["gh", "issue", "close", dup, "--reason", "completed"])
        sh(["gh", "issue", "edit", primary, "--body-file", str(body_file)])
        print(f"issue #{primary} обновлена (дублей закрыто: {len(nums) - 1})")
    else:
        r = sh(["gh", "issue", "create", "--title", "STATUS — панель прогресса",
                "--body-file", str(body_file), "--label", "status"])
        print(f"issue создана: {r}")
    body_file.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stdout", action="store_true")
    ap.add_argument("--publish", action="store_true", help="обновить GitHub Issue с меткой status")
    args = ap.parse_args()

    g = git_state()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    head_url = "https://github.com/mytab0r/nfqws2-keenetic-strategy-selector/commit/" + g["head"]

    lines = [
        "# STATUS — панель прогресса",
        "",
        f"> Генерируется `scripts/agent/status.py` в {now}. Руками не править.",
        f"> Цель проекта и критерии готовности — `docs/goal.md`.",
        "",
        "## Гейт и репозиторий",
        "",
        f"- коммит: [`{g['head']}`]({head_url}) — {g['subject']}",
        f"- рабочее дерево: {'ГРЯЗНОЕ (чужие правки)' if g['dirty'] else 'чистое'}",
        f"- отставание от `origin/n2s`: {g['behind']} коммитов",
        f"- коммитов за 24 часа: {g['commits_24h']}",
        "- полный гейт: `scripts/agent/check.sh` (локально) / `ci.yml` (PR)",
        "",
    ]
    lines += audit_section()
    lines += queue_section()
    lines += escalations_section()
    lines += openspec_section()
    lines += pool_section()
    lines += lessons_section()
    lines += release_section()

    text = "\n".join(lines).rstrip() + "\n"
    if not args.stdout:
        OUT.write_text(text)
        print(f"записано: {OUT} ({len(text)} байт)")
    else:
        print(text)
    if args.publish:
        publish(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
