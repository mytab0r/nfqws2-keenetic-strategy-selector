#!/usr/bin/env python3
"""Детерминированный аудит репозитория. Без LLM — только факты.

Запускается по расписанию (workflow agent-audit.yml), из гейта и локально.
Результат: agents/audit-report.json и человекочитаемая сводка.

Находка (finding) = {id, kind, severity, where, hint, owner, auto_fix}.
  owner: planner | implementer | verifier | integrator (human → тоже в agent:queue)
  severity: blocker | warn | info

Аудит отвечает на вопрос «где агенты могут ошибиться», а не «что нам сделать».
Задачи ставит planner; аудит лишь даёт факты и метки.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hygiene import has_research_section  # noqa: E402

_STATUS_DECL_RE = re.compile(r"(?:STATUS|Статус):\**\s*(OPEN|RESOLVED|REJECTED)\b", re.I)

def has_open_status(text: str) -> bool:
    """Первое объявление статуса в документе решает; упоминания в теле не считаются."""
    m = _STATUS_DECL_RE.search(text)
    return bool(m and m.group(1).upper() == "OPEN")
BASELINE = ROOT / "agents" / "baseline.json"
REPORT = ROOT / "agents" / "audit-report.json"
OWNER_ONLY_RE = re.compile(
    r"вручную|owner[- ]only|команде\s+владельц[ау]|владельца\s*\)", re.I)

findings: list[dict] = []


def add(fid: str, kind: str, severity: str, where: str, hint: str, owner: str, auto_fix: str = "") -> None:
    findings.append(dict(id=fid, kind=kind, severity=severity, where=where, hint=hint, owner=owner, auto_fix=auto_fix))


def git(*a: str) -> str:
    r = subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True)
    return r.stdout


def load_baseline() -> dict:
    if BASELINE.is_file():
        return json.loads(BASELINE.read_text())
    return {}


# ---------------------------------------------------------------- метрики

def count_pattern(glob: str, pattern: str) -> tuple[int, list[str]]:
    rx = re.compile(pattern)
    total, files = 0, []
    for p in sorted(ROOT.glob(glob)):
        try:
            n = sum(1 for l in p.read_text(errors="ignore").splitlines() if rx.search(l))
        except OSError:
            continue
        if n:
            total += n
            files.append(f"{p.relative_to(ROOT)}:{n}")
    return total, files


def audit_metrics(base: dict) -> None:
    ignored, ifiles = count_pattern("rust/**/*.rs", r"#\[ignore")
    cur = base.get("ignored_tests", ignored)
    if ignored > cur:
        add("tests.ignored.growth", "regression", "blocker", ", ".join(ifiles[:4]),
            f"#[ignore] стало {ignored} (было {cur}). Запрещено по AGENTS.md §5: тест не отключаем, а чиним.",
            "implementer")
    else:
        add("tests.ignored.ok", "metric", "info", f"{ignored} шт.", "число #[ignore] не выросло", "verifier")

    todo, tfiles = count_pattern("rust/**/*.rs", r"\b(TODO|FIXME|XXX|HACK)\b")
    cur = base.get("todo_markers", todo)
    if todo > cur:
        add("todo.growth", "regression", "warn", ", ".join(tfiles[:4]),
            f"TODO/FIXME стало {todo} (было {cur}). Новые метки — это отложенные решения; оформляй задачей в agents/tasks.",
            "implementer")

    tracked = git("ls-files").splitlines()
    legacy_touched = [f for f in tracked if f.endswith(".go")]
    if legacy_touched:
        add("legacy.present", "debt", "info", f"{len(legacy_touched)} .go файлов",
            "Legacy Go не в продукте; правки запрещены (C2). Удаление — отдельный change.", "human")

    router_data = [f for f in tracked if re.search(r"^(awg\d*\.json|store\d.*\.json|bad_rules\.json|restore_rules\.json)$", f)]
    if router_data:
        add("secrets.router_data", "security", "blocker", ", ".join(router_data[:6]),
            "Данные с роутера в git — см. docs/runbook-secrets.md", "human", "docs/runbook-secrets.md")


def gitignored(rels: list[str]) -> set[str]:
    """Пути, игнорируемые git (в т.ч. отсутствующие на диске — генерируемые артефакты)."""
    if not rels:
        return set()
    r = subprocess.run(["git", "check-ignore", "--stdin"], cwd=ROOT,
                       input="\n".join(rels) + "\n", capture_output=True, text=True)
    return {l.strip() for l in r.stdout.splitlines() if l.strip()}

def audit_docs() -> None:
    """Ссылки на несуществующие пути и команды в контрактных документах."""
    check_files = ["AGENTS.md", "docs/contracts.md", "docs/agents-pr-policy.md", "agents/README.md"]
    path_rx = re.compile(r"`((?:scripts|docs|rust|frontend|packaging|agents|openspec|\.github)/[A-Za-z0-9_./*-]+)`")
    missing: list[tuple[str, str]] = []
    for name in check_files:
        p = ROOT / name
        if not p.is_file():
            continue
        for line in p.read_text(errors="ignore").splitlines():
            for m in path_rx.finditer(line):
                rel = m.group(1).rstrip("/")
                if "*" in rel or "…" in rel:
                    continue
                if not (ROOT / rel).exists():
                    missing.append((name, rel))
    ignored = gitignored([rel for _, rel in missing])
    for name, rel in missing:
        if rel in ignored:
            continue
        add(f"docs.dead_path.{name}", "drift", "warn", f"{name}: {rel}",
            "Документ ссылается на несуществующий путь — контракт врёт, агент пойдёт по ложному следу.",
            "planner")


def audit_workflows() -> None:
    wf = ROOT / ".github" / "workflows"
    if not wf.is_dir():
        return
    rx = re.compile(r"(?:scripts|packaging)/[A-Za-z0-9_.-]+\.(?:sh|py|rs)")
    for f in sorted(wf.glob("*.yml")):
        for m in rx.finditer(f.read_text(errors="ignore")):
            if not (ROOT / m.group(0)).exists():
                add(f"workflow.dead_script.{f.name}", "drift", "blocker", f"{f.name}: {m.group(0)}",
                    "Workflow вызывает несуществующий скрипт — job упадёт после мержа.", "integrator", "scripts/agent/check.sh --fast")


def audit_openspec() -> None:
    base = ROOT / "openspec" / "changes"
    if not base.is_dir():
        return
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        plans = [d / n for n in ("proposal.md", "design.md") if (d / n).is_file()]
        if plans and not any(has_research_section(p.read_text(errors="ignore")) for p in plans):
            add(f"openspec.no_research.{d.name}", "process", "warn", f"openspec/changes/{d.name}",
                "В change-плане нет раздела «Рассмотренные варианты» (docs/research-policy.md): "
                "не видно, проверялись ли готовые решения.", "planner")
        t = d / "tasks.md"
        if not t.is_file():
            continue
        text = t.read_text(errors="ignore")
        open_n = len(re.findall(r"^- \[ \]", text, re.M))
        done_n = len(re.findall(r"^- \[x\]", text, re.M))
        if open_n and not (d / "design.md").is_file():
            add(f"openspec.nodesign.{d.name}", "contract", "warn", f"openspec/changes/{d.name}",
                "Есть tasks.md без design.md — контекст не зафиксирован, агент начнёт ресёрчить.", "planner")
        # Планировщика-LLM в коде нет: единственный источник движения вперёд —
        # следующая невыполненная задача openspec. Берём ровно одну на change,
        # иначе очередь забивается планом целиком (issue заводится на каждую).
        lines = text.splitlines()
        actionable_open = 0
        for idx, line in enumerate(lines, 1):
            if not line.startswith("- [ ]"):
                continue
            # Берём только НЕПРЕРЫВНЫЙ блок 6-пробеловых continuations сразу после
            # заголовка задачи, стоп на первой же строке без 6 пробелов — иначе
            # в hint задачи просачивается текст следующей задачи (её продолжения
            # тоже начинаются с 6 пробелов и попадают в окно idx:idx+6).
            cont = []
            for l in lines[idx:]:
                if l.startswith("      "):
                    cont.append(l.strip())
                else:
                    break
            body = " ".join([line[5:].strip()] + cont)[:600]
            # Задачи «только по команде владельца» (живой роутер) в автономную
            # очередь не идут: агент не имеет права их выполнять. Блокируем
            # только формулировки «по команде владельца/владельцу», «(владельца)»
            # в начале пункта, «вручную», «owner-only». Технические термины
            # «маркер/owner-маркера/-рам владельца», поле foreign_owner и
            # «решение за владельцем» — НЕ блокируют задачу.
            if OWNER_ONLY_RE.search(body):
                continue
            actionable_open += 1
            # id включает номер задачи: иначе следующая задача change дедуплицируется
            # в тот же issue (queue_issue.py дедуп по finding) и не берётся в работу.
            num = re.match(r"- \[ \]\s*([\w.]+)", line)
            tail = (num.group(1).replace(".", "-") if num else str(idx))
            # Эскалированная задача не блокирует следующую задачу change
            # (AGENTS.md §3.2: «эскалация конвейер не блокирует»).
            esc = ROOT / "agents" / "escalations" / f"E-openspec-next-{d.name}-{tail}.md"
            if esc.is_file() and has_open_status(esc.read_text(errors="ignore")):
                continue
            add(f"openspec.next.{d.name}.{tail}", "plan", "warn",
                f"openspec/changes/{d.name}/tasks.md:{idx}",
                "Следующая задача change «" + d.name + "»: " + re.sub(r"\s+", " ", body)[:600],
                "implementer")
            break
        if actionable_open and done_n >= 10:
            add(f"openspec.stale.{d.name}", "drift", "warn", f"openspec/changes/{d.name}/tasks.md",
                f"Открыто {actionable_open}, закрыто {done_n} "
                "(задачи только по команде владельца не считаются). Change «завис»: "
                "либо задачи закрыты, либо план устарел.",
                "planner")


def audit_lessons() -> None:
    p = ROOT / "agents" / "memory" / "lessons.md"
    if not p.is_file():
        return
    text = p.read_text(errors="ignore")
    entries = re.findall(r"^## (L-\d+)", text, re.M)
    if not entries:
        add("lessons.empty", "process", "warn", "agents/memory/lessons.md", "Журнал уроков пуст — опыт агентов не накапливается", "planner")
    for block in text.split("\n## ")[1:]:
        lid = block.split()[0]
        if "**Проверка:**" not in block or "**Правило:**" not in block:
            add(f"lessons.incomplete.{lid}", "process", "warn", f"agents/memory/lessons.md#{lid}",
                "Урок без «Правила» или «Проверки» — это воспоминание, а не контракт.", "planner")


def audit_escalations() -> None:
    d = ROOT / "agents" / "escalations"
    if not d.is_dir():
        return
    for f in sorted(d.glob("E-*.md")):
        text = f.read_text(errors="ignore")
        if has_open_status(text):
            add(f"escalation.open.{f.stem}", "conflict", "warn", f"agents/escalations/{f.name}",
                "Открытая эскалация ждёт владельца/planner; конвейер её не блокирует и едет дальше.", "planner")


def audit_evidence() -> None:
    """Задачи, где тест не доказан «сначала красным». """
    d = ROOT / "agents" / "evidence"
    if not d.is_dir():
        return
    for f in sorted(d.glob("*.json")):
        if f.name.endswith(".agent-log.json"):
            continue
        try:
            e = json.loads(f.read_text())
        except Exception:
            add(f"evidence.broken.{f.stem}", "process", "warn", f"agents/evidence/{f.name}", "Битый JSON доказательства", "verifier")
            continue
        if not e.get("red_failed") or not e.get("green_passed"):
            add(f"evidence.incomplete.{f.stem}", "process", "blocker", f"agents/evidence/{f.name}",
                "Нет доказательства red→green; тест не проверен на отсутствии фикса.", "verifier")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-baseline", action="store_true", help="зафиксировать текущие метрики как базу")
    ap.add_argument("--json", action="store_true", help="только JSON в stdout")
    args = ap.parse_args()

    base = load_baseline()
    if args.write_baseline:
        ignored, _ = count_pattern("rust/**/*.rs", r"#\[ignore")
        todo, _ = count_pattern("rust/**/*.rs", r"\b(TODO|FIXME|XXX|HACK)\b")
        base = {"ignored_tests": ignored, "todo_markers": todo,
                "fixed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        BASELINE.write_text(json.dumps(base, ensure_ascii=False, indent=2) + "\n")
        print(f"baseline: ignored={ignored} todo={todo}")
        return 0

    audit_metrics(base)
    audit_docs()
    audit_workflows()
    audit_openspec()
    audit_lessons()
    audit_escalations()
    audit_evidence()

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "head": git("rev-parse", "--short", "HEAD").strip(),
        "branch": git("rev-parse", "--abbrev-ref", "HEAD").strip(),
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in ("blocker", "warn", "info")},
        "findings": findings,
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"АУДИТ {report['head']} ({report['branch']}): blocker={report['counts']['blocker']} "
              f"warn={report['counts']['warn']} info={report['counts']['info']}")
        for f in findings:
            if f["severity"] == "info":
                continue
            mark = "✗" if f["severity"] == "blocker" else "!"
            print(f"  {mark} [{f['owner']}] {f['id']}: {f['where']} — {f['hint']}")
        info = [f for f in findings if f["severity"] == "info"]
        for f in info:
            print(f"  · {f['id']}: {f['where']} — {f['hint']}")
    return 1 if report["counts"]["blocker"] else 0


if __name__ == "__main__":
    sys.exit(main())
