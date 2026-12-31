#!/usr/bin/env python3
"""Пакет задачи из находки аудита. Контекст предзаполняется здесь.

Планировщик (LLM) получает уже готовый контекст: файлы, строки, существующие
тесты рядом, команды гейта, релевантные уроки. Исполнитель ничего не ищет.

  python3 scripts/agent/task_packet.py --list
  python3 scripts/agent/task_packet.py --finding <id> [--write]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "agents" / "audit-report.json"
TASKS = ROOT / "agents" / "tasks"
LESSONS = ROOT / "agents" / "memory" / "lessons.md"

SEV_ORDER = {"blocker": 0, "warn": 1, "info": 2}
KIND_KEYWORDS = {
    "security": ("security", "git"),
    "regression": ("rust", "ci", "gate"),
    "drift": ("agents", "pipeline", "docs"),
    "contract": ("agents", "pipeline"),
    "conflict": ("agents", "pipeline"),
    "process": ("agents", "pipeline"),
    "debt": ("rust", "legacy"),
}


def load_report() -> dict:
    if not REPORT.is_file():
        print("нет agents/audit-report.json — сначала python3 scripts/agent/audit.py", file=sys.stderr)
        sys.exit(2)
    return json.loads(REPORT.read_text())


def lessons_for(finding: dict) -> list[str]:
    if not LESSONS.is_file():
        return []
    blocks = ["## " + b for b in LESSONS.read_text().split("\n## ")[1:]]
    hay = " ".join([finding.get("id", ""), finding.get("where", ""), finding.get("hint", "")]).lower()
    kws = KIND_KEYWORDS.get(finding.get("kind", ""), ()) + tuple(k for k in ("rust", "awg", "git", "agents") if k in hay)
    picked = []
    for b in blocks:
        m = re.search(r"\*\*Область:\*\*\s*(.+)", b)
        area = m.group(1).lower() if m else ""
        head = b.splitlines()[0].lstrip("# ").strip()
        if any(k in area for k in kws):
            picked.append(f"- {head} — правило и проверка в `agents/memory/lessons.md`")
    return picked[:5]


def context_rows(finding: dict) -> list[tuple[str, str, str]]:
    """(файл, строки, почему важно) — из where находки."""
    rows: list[tuple[str, str, str]] = []
    for part in [p.strip() for p in finding.get("where", "").split(",") if p.strip()]:
        rel = part.split(":")[0] if re.search(r":\d", part) else part
        p = ROOT / rel
        if p.is_dir():
            files = sorted(f for f in p.rglob("*") if f.is_file())[:12]
            for f in files:
                rows.append((str(f.relative_to(ROOT)), "-", f"входит в {rel}"))
        elif p.is_file():
            lines = p.read_text(errors="ignore").splitlines()
            n = len(lines)
            rows.append((rel, f"1-{n}", finding.get("hint", "")[:120]))
            # существующие тесты рядом
            for cand in sorted(p.parent.glob("*test*.rs"))[:3]:
                tl = cand.read_text(errors="ignore").splitlines()
                rows.append((str(cand.relative_to(ROOT)), f"1-{len(tl)}", "существующие тесты рядом — переиспользовать"))
        else:
            rows.append((rel, "?", "путь из находки не существует — проверить формулировку находки"))
    return rows


SKILL_DIRS = (Path.home() / ".agents" / "skills", Path.home() / ".claude" / "skills")


def installed_skills(finding: dict, limit: int = 8) -> list[str]:
    """Установленные скилы, релевантные находке.

    Скоринг по СЛОВАМ ИЗ ЗАГОЛОВКА скила (name + первая строка description),
    а не по всему тексту: иначе «ok»/«metric» из id находки совпадают со
    случайными словами описания и в пакет попадает мусор (проверено: находка
    tests.ignored.ок подтягивала durable-objects, web-perf).
    """
    src = finding.get("where") or finding.get("id") or ""
    path_words = {w for w in re.split(r"[^a-z0-9]+", src.lower()) if len(w) > 2}
    kind_words = set((finding.get("kind") or "").split())
    words = (path_words | kind_words) - {"src", "rs", "py", "md", "test", "tests"}
    if not words:
        return []
    found: list[tuple[int, str]] = []
    for d in SKILL_DIRS:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*/SKILL.md")):
            try:
                lines = f.read_text(errors="ignore")[:800].splitlines()
            except OSError:
                continue
            name = f.parent.name.lower()
            desc = next((l for l in lines if l.startswith("description:")), "").lower()
            head = name + " " + desc
            hits = sum(1 for w in words if w in head)
            if hits:
                found.append((hits, name))
    found.sort(key=lambda x: (-x[0], x[1]))
    out: list[str] = []
    for _, n in found:
        if n not in out:
            out.append(n)
    return out[:limit]

CHANGE_ALLOWED_PATHS = {
    "bug-reporting": ".github/workflows/, scripts/agent/, openspec/changes/bug-reporting/, CHANGELOG.md",
    "process-entities": "scripts/agent/, .github/workflows/, openspec/changes/process-entities/, CHANGELOG.md",
}

# Задачи change, которые правят не только CI/скрипты, но и код панели.
TASK_EXTRA_PATHS = {
    "openspec.next.bug-reporting.2-3": "rust/, frontend/, ",
    "openspec.next.bug-reporting.2-4": "rust/, frontend/, ",
}

def allowed_paths(finding: dict) -> str:
    """Задача из openspec — это код по плану, а не правка плана.

    Изменения, чьи задачи живут в CI/агентских скриптах, а не в rust/frontend,
    получают собственные границы; иначе агент не может ничего изменить
    (issue #98, #99: no_changes/timeout при пустом allowed_paths).

    По умолчанию openspec.next задачи могут править packing/, скрипты, CI и
    документацию по своему change — запрет на cmd/, internal/, *.go сохраняется
    в check.sh / review.py отдельно.
    """
    w = finding.get("where", "").split(":")[0]
    if finding["id"].startswith("openspec.next."):
        change = Path(w).parent.name
        extra = TASK_EXTRA_PATHS.get(finding["id"], "")
        default = (
            "rust/, frontend/src/, openspec/changes/" + change + "/, openspec/design/, "
            "packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md"
        )
        return extra + CHANGE_ALLOWED_PATHS.get(change, default)
    return w

def slug_of(fid: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", fid.lower()).strip("-")[:48]


def build(finding: dict) -> str:
    fid = finding["id"]
    slug = slug_of(fid)
    rows = context_rows(finding)
    lessons = lessons_for(finding)
    gate_fast = "scripts/agent/check.sh --fast"
    full = "scripts/agent/check.sh"

    out = [f"# Задача {slug}", ""]
    out += ["> Пакет задачи. Контекст предзаполнен заранее и проверяется аудитом.",
            "> Не хватает данных — найди сам (репозиторий, тесты, логи, git), добавь тест и дойди до результата; эскалация `agents/escalations/E-<slug>.md` (`STATUS: OPEN`) — только если решение меняет контракт API/стоимость/доступы, и она не блокирует конвейер.", ""]
    out += [f"- **Находка:** `{fid}` ({finding['kind']}, {finding['severity']})",
            f"- **Роль:** implementer",
            f"- **Ветка:** `task/{slug}` (от `n2s`)",
            f"- **Оценка:** S | M | L (L — planner обязан разбить)", ""]
    out += ["## Контекст (проверено аудитом)", "", "| Файл | Строки | Почему важно |", "|---|---|---|"]
    for f, r, why in rows:
        out.append(f"| `{f}` | {r} | {why} |")
    out += ["", f"**Что именно не так:** {finding['hint']}", ""]
    if lessons:
        out += ["## Релевантные уроки", ""] + lessons + [""]
    sk = installed_skills(finding)
    out += ["## Доступные скилы (загрузить через `Skill` до начала работы)", ""]
    out += ([f"- `{n}`" for n in sk] if sk else
            ["- подходящих нет: если тема незнакома — `Skill find-skills` и `npx skills find \"<тема>\"`"])
    out += [""]
    out += ["## Что сделать (Definition of Done)", "",
            "- [ ] Тест воспроизводит проблему и **падает** на базе (без фикса)",
            "- [ ] Фикс минимальный, одна причина изменения",
            f"- [ ] `{gate_fast}` зелёный",
            f"- [ ] Свой тест падает на базе и проходит с фиксом (red→green запускает раннер: `scripts/agent/red_green.sh --task {slug} --cmd '<тест>'`)",
            "- [ ] Полный гейт запускает раннер после тебя (не дублируй: `" + full + "`)",
            "- [ ] `CHANGELOG.md`, если поведение видно пользователю",
            *([f"- [ ] Отметить `[x]` в `{finding['where'].split(':')[0]}` (иначе та же задача вернётся в очередь)"]
              if fid.startswith("openspec.next.") else []),
            "- [ ] Урок в `agents/memory/lessons.md`, если выяснилось что-то новое", ""]
    out += ["## Границы", "",
            f"- **allowed_paths:** `{allowed_paths(finding)}`",
            "- **запрещено:** `cmd/`, `internal/`, `*.go`, `dist/`, `target/`, `*.ipk`, данные роутера",
            "- **контракты:** `docs/contracts.md` C1, C2, C3, C8, C9, C12, C14", ""]
    out += ["## Эскалация (не блокирует конвейер)", "",
            "Писать `agents/escalations/E-" + slug + ".md` (`STATUS: OPEN`) если:",
            "решение меняет публичный контракт API/формат `awg.json`, стоимость или доступы",
            "и его нельзя вывести из репозитория; требуется решение владельца (живой роутер,",
            "ключи, legacy). Остальное выясняй сам, фиксируй ADR и продолжай работу.", ""]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--finding")
    ap.add_argument("--write", action="store_true", help="записать agents/tasks/<slug>.md")
    args = ap.parse_args()

    report = load_report()
    findings = report["findings"]

    if args.list:
        for f in sorted(findings, key=lambda x: SEV_ORDER.get(x["severity"], 9)):
            if f["severity"] == "info":
                continue
            print(f"{f['severity']:8} {f['owner']:12} {f['id']:40} {f['where']}")
        return 0
    if not args.finding:
        ap.error("нужен --finding <id> или --list")
    match = next((f for f in findings if f["id"] == args.finding), None)
    if not match:
        print(f"находка {args.finding} не найдена в audit-report.json", file=sys.stderr)
        return 2
    text = build(match)
    if args.write:
        TASKS.mkdir(parents=True, exist_ok=True)
        dst = TASKS / f"{slug_of(args.finding)}.md"
        dst.write_text(text)
        print(dst.relative_to(ROOT))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
