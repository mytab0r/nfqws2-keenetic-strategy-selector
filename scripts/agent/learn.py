#!/usr/bin/env python3
"""Этап learn: статистика пула и авто-уроки.

Читает STATE/outcomes.jsonl (пишет runner.py после каждой задачи), считает
статистику и, если один и тот же класс отказа повторился >= THRESHOLD раз,
сам оформляет урок в agents/memory/lessons.md — отдельной веткой `learn/<ts>`
и PR (мержит automerge после зелёного CI, как любая другая правка).

    python3 scripts/agent/learn.py            # только отчёт
    python3 scripts/agent/learn.py --apply    # + PR с новым уроком

Урок не дописывается в рабочее дерево: репозиторий не должен пачкаться,
иначе следующий тик агента пропустится.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))
WORKTREES = Path(os.environ.get("N2S_WORKTREES", "/mnt/data/n2s-lab/worktrees"))
OUTCOMES = STATE / "outcomes.jsonl"
STATS = STATE / "stats.json"
APPLIED = STATE / "lessons-applied.json"
THRESHOLD = int(os.environ.get("N2S_LESSON_THRESHOLD", "3"))
IDENTITY = ["-c", "user.name=mytab0r", "-c", "user.email=mytab0r@users.noreply.github.com"]

PATTERNS: dict[str, dict[str, str]] = {
    "no_test_cmd": {
        "area": "agents,implementer",
        "observation": "Агент {n} раз закончил задачу без строки `TEST_CMD:` — доказательство "
                       "red→green собрать нельзя, PR не открывается, задача уходит в эскалацию.",
        "rule": "Последний блок ответа обязан содержать `TEST_CMD: <одна команда, которая падает "
                "до фикса и проходит после>`. Без неё задача считается недоказанной.",
        "check": "`jq -r 'select(.reason==\"no_test_cmd\")' agents/…/outcomes.jsonl | wc -l` "
                 "и `grep -c TEST_CMD agents/evidence/*.agent-log.json`.",
    },
    "fast_gate_red": {
        "area": "agents,implementer",
        "observation": "Быстрый гейт `check.sh --fast` был красным {n} раз: агент сдал правку, "
                       "не прогнав гигиену/синтаксис/контракты — ветка ушла в эскалацию.",
        "rule": "Перед сдачей задачи гонять `scripts/agent/check.sh --fast` и не отдавать "
                "результат, пока он красный: правка без зелёного гейта не считается сделанной.",
        "check": "`scripts/agent/check.sh --fast` возвращает 0 на HEAD задачи.",
    },
    "no_changes": {
        "area": "agents,implementer,planner",
        "observation": "Агент {n} раз закончил задачу без единой изменённой строки: либо "
                       "требование уже выполнено, либо пакет задачи не говорит, что менять.",
        "rule": "Если изменение не требуется — писать это в ответе и закрывать задачу без PR; "
                "если пакет непонятен — эскалация `E-<slug>.md` с вопросом, а не пустой прогон "
                "за полный бюджет.",
        "check": "`git diff --stat` не пуст ЛИБО в `agents/escalations/E-<slug>.md` есть "
                 "`STATUS: OPEN` с конкретным вопросом.",
    },
    "timeout": {
        "area": "agents,pipeline,capacity",
        "observation": "Агент {n} раз превысил таймаут: полный прогон claude не уложился "
                       "в лимит, стоимость списана, результат потерян.",
        "rule": "Тяжёлую сборку и длинные прогоны (cargo test/clippy, полный гейт) не тащить "
                "в один заход с реализацией: сначала узкий тест, потом полный гейт — и проверять "
                "`scripts/agent/capacity.py` перед тяжёлой работой (L-028).",
        "check": "`agents/evidence/<slug>.agent-log.json` есть и `agents/evidence/<slug>.json` "
                 "с `red_failed=true, green_passed=true`; срок выполнения < таймаута слота.",
    },
    "red_green_failed": {
        "area": "agents,verifier",
        "observation": "`red_green.sh` {n} раз не подтвердил red→green: тест либо проходит без "
                       "фикса (не воспроизводит проблему), либо не проходит с фиксом.",
        "rule": "Сначала воспроизводящий тест, который падает на базе, и только потом фикс. "
                "Если тест зелёный без правки — это не тест на исправление.",
        "check": "`agents/evidence/<slug>.json`: поля `red_failed` и `green_passed` оба `true`.",
    },
    "full_gate_red": {
        "area": "agents,implementer",
        "observation": "Полный гейт был красным {n} раз после того, как быстрый гейт прошёл: "
                       "быстрый гейт не покрывает fmt/clippy/сборку/тесты.",
        "rule": "Перед сдачей задачи запускать полный `scripts/agent/check.sh`, а не только "
                "`--fast`: быстрый гейт — это гигиена, он не компилирует.",
        "check": "`scripts/agent/check.sh` (без `--fast`) возвращает 0.",
    },
    "protected_paths": {
        "area": "agents,contracts",
        "observation": "PR по задаче {n} не смержился автомержем: гейт не зелёный "
                       "(контракт C18 — мерж только при зелёных проверках, ручного мержа нет).",
        "rule": "Доводить проверки до зелёного: на n2s это `rust`, `frontend`, `contracts`, `test`. "
                "Красная проверка = PR висит вечно, человек его не заберёт.",
        "check": "`gh pr checks <N>` — все строки pass.",
    },
    "pr_exists": {
        "area": "agents,pipeline",
        "observation": "Задача {n} раз попадалась с уже открытым PR — значит её не убрали "
                       "из очереди после создания PR и слот тратил попытки впустую.",
        "rule": "После успешного создания PR задача снимается с метки `agent:queue`; "
                "повторно в очередь её ставит только человек.",
        "check": "`gh issue list --label agent:queue` не содержит номеров с открытым PR.",
    },
}


def sh(cmd: list[str], cwd: Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=str(cwd or REPO), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


def load_outcomes() -> list[dict]:
    if not OUTCOMES.is_file():
        return []
    rows = []
    for line in OUTCOMES.read_text(errors="ignore").splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def aggregate(rows: list[dict]) -> dict:
    done = [r for r in rows if r.get("ok")]
    fails = Counter(r.get("reason") for r in rows if not r.get("ok") and r.get("reason"))
    costs = [float(r.get("cost") or 0) for r in rows if r.get("cost")]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tasks_total": len(rows),
        "tasks_done": len(done),
        "success_rate": round(len(done) / len(rows), 3) if rows else 0.0,
        "cost_total_usd": round(sum(costs), 4),
        "cost_avg_usd": round(sum(costs) / len(costs), 4) if costs else 0.0,
        "failures": dict(fails),
        "last": rows[-5:],
    }


def next_lesson_id(text: str) -> int:
    ids = [int(m) for m in re.findall(r"^## L-(\d+)", text, re.M)]
    return (max(ids) + 1) if ids else 1


def applied_map() -> dict:
    try:
        return json.loads(APPLIED.read_text())
    except (OSError, ValueError):
        return {}


def save_applied(m: dict) -> None:
    APPLIED.parent.mkdir(parents=True, exist_ok=True)
    APPLIED.write_text(json.dumps(m, ensure_ascii=False, indent=2))


def lesson_text(lid: int, reason: str, n: int, pat: dict) -> str:
    return (
        f"\n## L-{lid:03d} {pat['rule'].split('.')[0][:70]}\n"
        f"- **Область:** {pat['area']}\n"
        f"- **Наблюдение:** {pat['observation'].format(n=n)} (по `agents/../outcomes.jsonl`, класс `{reason}`)\n"
        f"- **Правило:** {pat['rule']}\n"
        f"- **Проверка:** {pat['check']}\n"
        f"- **Источник:** авто-урок `scripts/agent/learn.py`, порог {THRESHOLD} повторов.\n"
    )


def open_lesson_pr(reason: str, n: int, dry: bool) -> str:
    pat = PATTERNS[reason]
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    branch = f"learn/{ts}-{reason.replace('_', '-')}"
    wt = WORKTREES / f"learn-{ts}"
    print(f"урок по классу {reason} (повторов {n}) → ветка {branch}")
    if dry:
        return ""
    sh(["git", "fetch", "-q", "origin", "n2s"], timeout=240)
    WORKTREES.mkdir(parents=True, exist_ok=True)
    r = sh(["git", "worktree", "add", "--detach", str(wt), "origin/n2s"], timeout=300)
    if r.returncode != 0:
        print(f"learn: не удалось создать worktree: {(r.stderr or '').strip()[:200]}", file=sys.stderr)
        return ""
    try:
        sh(["git", "switch", "-q", "-c", branch], cwd=wt)
        lessons = wt / "agents" / "memory" / "lessons.md"
        text = lessons.read_text(errors="ignore")
        lid = next_lesson_id(text)
        lessons.write_text(text.rstrip() + "\n" + lesson_text(lid, reason, n, pat))
        sh(["git", "add", "--", "agents/memory/lessons.md"], cwd=wt)
        c = sh(["git", *IDENTITY, "commit", "-q", "-m", f"agents: авто-урок L-{lid:03d} ({reason})"], cwd=wt)
        if c.returncode != 0:
            print(f"learn: коммит не создан: {(c.stderr or '').strip()[:200]}", file=sys.stderr)
            return ""
        p = sh(["git", "push", "-q", "-u", "origin", branch], cwd=wt, timeout=240)
        if p.returncode != 0:
            print(f"learn: push не прошёл: {(p.stderr or '').strip()[:200]}", file=sys.stderr)
            return ""
        body = (f"Авто-урок из статистики пула агентов.\n\n"
                f"- класс отказа: `{reason}`\n- повторов: {n} (порог {THRESHOLD})\n"
                f"- источник: `agents/evidence/outcomes.jsonl`\n\n"
                f"{pat['rule']}\n\n## Tests\n- [ ] All required CI checks pass\n"
                f"## Security\n- [ ] No secrets, tokens, or credentials in the diff\n")
        pr = sh(["gh", "pr", "create", "--base", "n2s", "--head", branch,
                 "--title", f"agents: авто-урок L-{lid:03d} — {reason}", "--body", body,
                 "--label", "agent:learn"], timeout=180)
        url = (pr.stdout or pr.stderr or "").strip().splitlines()[-1] if (pr.stdout or pr.stderr) else ""
        print(f"learn: PR {url}")
        return url
    finally:
        sh(["git", "worktree", "remove", "--force", str(wt)])
        sh(["git", "worktree", "prune"])


SKILLS_USED = STATE / "skills-used.jsonl"
SKILLS_MD = "agents/memory/skills.md"


def open_skills_pr(dry: bool) -> str:
    """Переносит накопленные скилы (STATE/skills-used.jsonl) в agents/memory/skills.md.

    Зачем: агент помечает `SKILL: <имя>` в ответе, когда скил реально помог.
    Без этого шага знание «какие скилы у нас работают» живёт только в STATE и
    очередной агент снова ищет то же самое в сети.
    """
    if not SKILLS_USED.is_file():
        return ""
    counts: Counter[str] = Counter()
    for line in SKILLS_USED.read_text(errors="ignore").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("skill"):
            counts[row["skill"]] += 1
    if not counts:
        return ""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    branch = f"learn/{ts}-skills"
    wt = WORKTREES / f"learn-skills-{ts}"
    print(f"накопленные скилы ({len(counts)}) → ветка {branch}")
    if dry:
        return ""
    sh(["git", "fetch", "-q", "origin", "n2s"], timeout=240)
    WORKTREES.mkdir(parents=True, exist_ok=True)
    r = sh(["git", "worktree", "add", "--detach", str(wt), "origin/n2s"], timeout=300)
    if r.returncode != 0:
        print(f"learn: не удалось создать worktree: {(r.stderr or '').strip()[:200]}", file=sys.stderr)
        return ""
    try:
        sh(["git", "switch", "-q", "-c", branch], cwd=wt)
        f = wt / SKILLS_MD
        known = f.read_text(errors="ignore") if f.is_file() else "# Скилы, проверенные в работе\n"
        known_names = set(re.findall(r"^- `([a-z0-9_-]+)`", known, re.M))
        new = [(n, c) for n, c in counts.most_common() if n not in known_names]
        if not new:
            print("learn: новых скилов нет")
            return ""
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(known.rstrip() + "\n" + "\n".join(
            f"- `{n}` — использован {c} раз, помог" for n, c in new) + "\n")
        sh(["git", "add", "--", SKILLS_MD], cwd=wt)
        c = sh(["git", *IDENTITY, "commit", "-q", "-m",
                f"agents: накопленная экспертиза — {len(new)} скилов в работе"], cwd=wt)
        if c.returncode != 0:
            print(f"learn: коммит не создан: {(c.stderr or '').strip()[:200]}", file=sys.stderr)
            return ""
        p = sh(["git", "push", "-q", "-u", "origin", branch], cwd=wt, timeout=240)
        if p.returncode != 0:
            print(f"learn: push не прошёл: {(p.stderr or '').strip()[:200]}", file=sys.stderr)
            return ""
        body = ("Авто-накопление экспертизы: скилы, которыми агенты реально воспользовались.\n\n"
                + "\n".join(f"- `{n}` — {c} раз" for n, c in new)
                + "\n\n## Tests\n- [ ] All required CI checks pass\n"
                  "## Security\n- [ ] No secrets, tokens, or credentials in the diff\n")
        pr = sh(["gh", "pr", "create", "--base", "n2s", "--head", branch,
                 "--title", f"agents: накопленная экспертиза — {len(new)} скилов",
                 "--body", body, "--label", "agent:learn"], timeout=180)
        url = (pr.stdout or pr.stderr or "").strip().splitlines()[-1] if (pr.stdout or pr.stderr) else ""
        print(f"learn: PR {url}")
        return url
    finally:
        sh(["git", "worktree", "remove", "--force", str(wt)])
        sh(["git", "worktree", "prune"])

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="оформлять уроки PR-ом")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    rows = load_outcomes()
    stats = aggregate(rows)
    if not args.dry_run:
        STATS.parent.mkdir(parents=True, exist_ok=True)
        STATS.write_text(json.dumps(stats, ensure_ascii=False, indent=2))

    print(f"задач: {stats['tasks_total']}, успешно: {stats['tasks_done']} "
          f"({stats['success_rate']:.0%}), стоимость: ${stats['cost_total_usd']} "
          f"(средняя ${stats['cost_avg_usd']})")
    if stats["failures"]:
        print("отказы: " + ", ".join(f"{k}={v}" for k, v in stats["failures"].items()))

    # накопление экспертизы: скилы, которые реально помогли (см. remember_skill)
    if args.apply:
        open_skills_pr(args.dry_run)

    applied = applied_map()
    todo = [r for r, n in stats["failures"].items()
            if n >= THRESHOLD and r in PATTERNS and r not in applied]
    if not todo:
        return 0
    if not args.apply:
        print("готовы к оформлению (нужен --apply): " + ", ".join(todo))
        return 0
    for reason in todo:
        url = open_lesson_pr(reason, stats["failures"][reason], args.dry_run)
        if url:
            applied[reason] = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "pr": url, "count": stats["failures"][reason]}
    save_applied(applied)
    return 0


if __name__ == "__main__":
    sys.exit(main())
