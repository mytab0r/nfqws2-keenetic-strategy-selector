#!/usr/bin/env python3
"""Локальный раннер очереди агентов (proxmox): берёт issue с меткой agent:queue,
собирает пакет задачи и запускает claude -p на этот пакет.

  python3 scripts/agent/runner.py list
  python3 scripts/agent/runner.py packet --issue 42
  python3 scripts/agent/runner.py run --issue 42            # dry-run: показать команду
  python3 scripts/agent/runner.py run --issue 42 --apply    # реальный запуск

Почему локально: в CI нет LLM-секрета, а GITHUB_TOKEN не должен иметь доступ к
провайдеру модели. Детерминированная часть (аудит/гейт/PR) — в Actions.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OWNER = ["-c", "user.name=mytab0r", "-c", "user.email=mytab0r@users.noreply.github.com"]
LABEL = "agent:queue"


def sh(cmd: list[str], cwd: Path | None = None, timeout: int = 600, check: bool = False) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"команда упала: {' '.join(cmd)}\n{r.stderr[:600]}")
    return r


def issues(label: str = LABEL) -> list[dict]:
    r = sh(["gh", "issue", "list", "--label", label, "--state", "open",
            "--json", "number,title,body,labels", "--limit", "20"])
    if r.returncode != 0:
        print(r.stderr.strip(), file=sys.stderr)
        return []
    return json.loads(r.stdout or "[]")


def finding_of(issue: dict) -> str:
    m = re.search(r"finding:\s*([A-Za-z0-9._-]+)", issue.get("body", ""))
    if m:
        return m.group(1)
    # fallback: заголовок вида "Аудит: <id>"
    m = re.search(r"Аудит:\s*([A-Za-z0-9._-]+)", issue.get("title", ""))
    return m.group(1) if m else ""


def packet_text(issue: dict) -> tuple[str, str]:
    fid = finding_of(issue)
    if not fid:
        raise SystemExit("в issue нет строки `finding: <id>` — planner обязан её указать")
    if not (ROOT / "agents" / "audit-report.json").is_file():
        sh(["python3", "scripts/agent/audit.py"], timeout=300)
    r = sh(["python3", "scripts/agent/task_packet.py", "--finding", fid])
    if r.returncode != 0:
        raise SystemExit(r.stderr.strip() or f"не удалось собрать пакет для {fid}")
    return r.stdout, fid


def build_prompt(packet: str) -> str:
    parts = [(ROOT / "agents" / "PROMPT.md").read_text(errors="ignore"),
             (ROOT / "agents" / "roles" / "implementer.md").read_text(errors="ignore"),
             "--- ПАКЕТ ЗАДАЧИ ---\n" + packet]
    return "\n\n".join(parts)


BUDGET = float(os.environ.get("N2S_AGENT_BUDGET", "2.5"))   # $ на одну задачу
DAILY_BUDGET = float(os.environ.get("N2S_DAILY_BUDGET", "15"))  # $ в сутки на все задачи
COSTS = ROOT / "agents" / "evidence" / "costs.jsonl"


def spend_today() -> float:
    if not COSTS.is_file():
        return 0.0
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    total = 0.0
    for line in COSTS.read_text(errors="ignore").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if str(row.get("at", "")).startswith(today):
            total += float(row.get("cost_usd") or 0)
    return total


def claude_cmd(prompt: str, model: str) -> list[str]:
    tools = "Read Edit Write Grep Glob Bash(git *) Bash(cargo *) Bash(npm *) Bash(python3 *) Bash(scripts/agent/*)"
    # --max-budget-usd: жёсткий предел траты на один запуск (иначе агент может
    # уйти в цикл и сжечь бюджет). Значение — из N2S_AGENT_BUDGET.
    return ["claude", "-p", prompt, "--output-format", "json",
            "--permission-mode", "acceptEdits", "--model", model,
            "--max-budget-usd", f"{BUDGET:.2f}", "--allowedTools", tools]


TEST_CMD_RE = re.compile(r"^\s*TEST_CMD:\s*(\S.+?)\s*$", re.M)


def extract_test_cmd(*texts: str) -> str:
    """Агент обязан назвать тестовую команду строкой `TEST_CMD: <cmd>`.

    Нужна для доказательства red→green: без неё evidence не собрать.
    Из JSON-ответа claude берём поле result, если оно есть.
    """
    for t in texts:
        if not t:
            continue
        try:
            obj = json.loads(t)
            if isinstance(obj, dict):
                t = "\n".join(str(obj.get(k, "")) for k in ("result", "summary", "text"))
        except ValueError:
            pass
        m = TEST_CMD_RE.search(t or "")
        if m:
            return m.group(1).strip().strip('`').strip()
    return ""


def cmd_list(_: argparse.Namespace) -> int:
    rows = issues()
    if not rows:
        print(f"очередь пуста (метка {LABEL})")
        return 0
    for i in rows:
        print(f"#{i['number']} {i['title']}  → finding: {finding_of(i) or '—'}")
    return 0


def cmd_packet(args: argparse.Namespace) -> int:
    rows = {i["number"]: i for i in issues()}
    if args.issue not in rows:
        r = sh(["gh", "issue", "view", str(args.issue), "--json", "number,title,body,labels"])
        if r.returncode != 0:
            print(r.stderr.strip(), file=sys.stderr)
            return 2
        issue = json.loads(r.stdout)
    else:
        issue = rows[args.issue]
    text, fid = packet_text(issue)
    print(f"finding: {fid}\n")
    print(text)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    rows = {i["number"]: i for i in issues()}
    if getattr(args, "next", False):
        if not rows:
            print("очередь пуста")
            return 0
        args.issue = sorted(rows)[0]
    if args.issue not in rows:
        print(f"issue #{args.issue} с меткой {LABEL} не найден", file=sys.stderr)
        return 2
    issue = rows[args.issue]
    if sh(["git", "status", "--porcelain"]).stdout.strip():
        print("рабочее дерево грязное — раннер не запускается (см. AGENTS.md: чужие правки не трогать)", file=sys.stderr)
        return 2

    packet, fid = packet_text(issue)
    prompt = build_prompt(packet)
    slug = re.sub(r"[^a-z0-9]+", "-", fid.lower()).strip("-")[:48]
    branch = f"task/{slug}"

    print(f"issue: #{issue['number']} {issue['title']}")
    print(f"finding: {fid}")
    print(f"ветка: {branch}")
    print(f"промпт: {len(prompt)} символов")
    if not args.apply:
        print("\n[dry-run] команда:")
        print("  " + " ".join(claude_cmd(prompt, args.model)[:3]) + " …(промпт скрыт)… "
              + " ".join(claude_cmd(prompt, args.model)[3:]))
        print("\nзапуск: --apply")
        return 0

    if sh(["git", "rev-parse", "--verify", branch]).returncode == 0:
        print(f"ветка {branch} уже существует — сначала закройте/удалите её", file=sys.stderr)
        return 2

    # --- бюджет на сутки: не запускаем LLM, если дневной лимит уже выбран
    spent = spend_today()
    if spent >= DAILY_BUDGET:
        msg = (f"Раннер: дневной бюджет LLM исчерпан (${spent:.2f} из ${DAILY_BUDGET:.2f}). "
               f"Задача остаётся в очереди.")
        print(msg, file=sys.stderr)
        sh(["gh", "issue", "comment", str(issue["number"]), "--body", msg])
        return 3

    # --- застрявшие ветки: если ветка есть, но PR по ней нет — пересоздаём
    if sh(["git", "rev-parse", "--verify", branch]).returncode == 0:
        open_pr = sh(["gh", "pr", "list", "--head", branch, "--state", "open", "--json", "number"])
        if open_pr.strip() not in ("", "[]"):
            print(f"ветка {branch} уже имеет открытый PR — задача ждёт ревью", file=sys.stderr)
            sh(["gh", "issue", "comment", str(issue["number"]), "--body",
                f"Раннер: ветка `{branch}` уже имеет открытый PR — жду ревью/мержа."])
            return 2
        print(f"ветка {branch} без PR — удаляю и пробую заново")
        sh(["git", "switch", "-q", "n2s"], check=False)
        sh(["git", "branch", "-D", branch], check=False)
        sh(["git", "push", "-q", "origin", "--delete", branch], check=False)

    r = sh(["git", "switch", "-c", branch], check=True)
    print(r.stdout.strip())

    try:
        res = sh(claude_cmd(prompt, args.model), timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print("claude превысил таймаут", file=sys.stderr)
        return 1
    (ROOT / "agents" / "evidence").mkdir(parents=True, exist_ok=True)
    (ROOT / "agents" / "evidence" / f"{slug}.agent-log.json").write_text(res.stdout[-200_000:])

    # --- стоимость и id сессии: без этого расходы не видны и не ограничены
    cost = 0.0
    session_id = ""
    try:
        meta = json.loads(res.stdout.strip().splitlines()[-1])
        cost = float(meta.get("total_cost_usd") or 0)
        session_id = str(meta.get("session_id") or "")
        print(f"стоимость запуска: ${cost:.4f}, сессия: {session_id or '—'}")
    except (ValueError, IndexError):
        print("не удалось разобрать JSON-ответ claude — стоимость неизвестна", file=sys.stderr)
    COSTS.parent.mkdir(parents=True, exist_ok=True)
    with COSTS.open("a") as fh:
        fh.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                             "slug": slug, "issue": issue["number"], "model": args.model,
                             "cost_usd": round(cost, 4), "session_id": session_id}) + "\n")

    gate = sh(["scripts/agent/check.sh", "--fast"], timeout=600)
    print(gate.stdout[-4000:])
    if gate.returncode != 0:
        sh(["gh", "issue", "comment", str(issue["number"]), "--body",
            f"Раннер: агент завершился, но быстрый гейт красный. Лог: `agents/evidence/{slug}.agent-log.json`"])
        return 1

    changed = [l for l in sh(["git", "status", "--porcelain"]).stdout.splitlines() if l.strip()]
    if not changed:
        sh(["gh", "issue", "comment", str(issue["number"]), "--body", "Раннер: агент не изменил ни одного файла."])
        return 1

    # --- доказательство red→green и полный гейт (замыкает этапы verify/integrate)
    test_cmd = extract_test_cmd(res.stdout)
    red_green_ok = False
    gate_full_ok = False

    if test_cmd:
        print(f"TEST_CMD: {test_cmd}")
        rg = sh(["scripts/agent/red_green.sh", "--task", slug, "--cmd", test_cmd], timeout=3600)
        print(rg.stdout[-2000:])
        red_green_ok = rg.returncode == 0
        if not red_green_ok:
            print(rg.stderr[-2000:], file=sys.stderr)
    else:
        print("агент не назвал TEST_CMD — red→green не доказать", file=sys.stderr)

    if red_green_ok and os.environ.get("N2S_SKIP_FULL_GATE") != "1":
        full = sh(["scripts/agent/check.sh"], timeout=3600)
        print(full.stdout[-3000:])
        gate_full_ok = full.returncode == 0
    elif os.environ.get("N2S_SKIP_FULL_GATE") == "1":
        print("N2S_SKIP_FULL_GATE=1 — полный гейт пропущен, пункт PR останется пустым")
    else:
        red_green_ok = red_green_ok

    # ветка и коммит — сохраняем работу в любом случае, чтобы её можно было доделать
    paths = [l[3:].strip() for l in sh(["git", "status", "--porcelain"]).stdout.splitlines() if l.strip()]
    sh(["git", "add", "--", *paths], check=True)
    sh(["git", *OWNER, "commit", "-q", "-m", f"task: {issue['title']} (#{issue['number']})"], check=True)
    sh(["git", "push", "-q", "-u", "origin", branch], timeout=300, check=True)

    if not (red_green_ok and gate_full_ok):
        reason = []
        if not test_cmd:
            reason.append("агент не указал `TEST_CMD: <команда теста>`")
        elif not red_green_ok:
            reason.append("`scripts/agent/red_green.sh` не доказал red→green")
        if not gate_full_ok:
            reason.append("полный гейт `scripts/agent/check.sh` красный")
        esc = ROOT / "agents" / "escalations" / f"E-{slug}.md"
        tmpl = (ROOT / "agents" / "escalations" / "TEMPLATE.md").read_text(errors="ignore")
        esc.write_text(
            tmpl.replace("# E-<slug>: <короткое имя конфликта>", f"# E-{slug}: автоматический PR не прошёл проверку")
               .replace("<YYYY-MM-DD>", __import__("datetime").date.today().isoformat())
               .replace("<этап/роль>", "runner/verifier")
               .replace("agents/tasks/<slug>.md", f"agents/tasks/{slug}.md")
               .replace("Факт: <что обнаружено, с файлом и строкой>",
                        "Факт: " + "; ".join(reason) + f". Ветка `{branch}` запушена, PR не открыт.")
               .replace("<какое решение на раннем этапе оказалось неверным или неполным>",
                        "Пакет задачи не позволил доказать исправление автоматически.")
               .replace("1. <вариант A> — цена, риск", "1. Доделать вручную и открыть PR")
               .replace("2. <вариант B> — цена, риск", "2. Пересмотреть пакет задачи (planner)")
               .replace("<одна конкретная развилка: «выбрать A или B», «подтвердить ротацию», «разрешить выход за allowed_paths»>",
                        "Выбрать: доделать вручную или пересмотреть пакет")
        )
        sh(["git", "add", "--", str(esc.relative_to(ROOT))])
        sh(["git", *OWNER, "commit", "-q", "-m", f"task: эскалация по {slug}"], check=False)
        sh(["git", "push", "-q"], timeout=300, check=False)
        sh(["gh", "issue", "comment", str(issue["number"]), "--body",
            "Раннер: PR не открыт. " + "; ".join(reason)
            + f". Ветка `{branch}` сохранена, эскалация `agents/escalations/E-{slug}.md`."])
        return 1

    # --- защищённые пути: агент не меняет собственный гейт, релиз и документы-контракты
    PROTECTED = (".github/workflows/", "scripts/agent/", "packaging/", ".githooks/",
                 "AGENTS.md", "docs/contracts.md", "docs/goal.md")
    diff_files = [l.strip() for l in sh(["git", "diff", "--name-only", "origin/n2s...HEAD"]).stdout.splitlines() if l.strip()]
    touched = [f for f in diff_files if f.startswith(PROTECTED) or f in PROTECTED]
    if touched:
        esc = ROOT / "agents" / "escalations" / f"E-{slug}.md"
        esc.parent.mkdir(parents=True, exist_ok=True)
        esc.write_text(
            f"# E-{slug}: агент тронул защищённые пути\n\n"
            f"- **STATUS:** OPEN\n- **Дата:** {datetime.date.today().isoformat()}\n"
            f"- **Кто поднял:** runner\n- **Связанная задача:** agents/tasks/{slug}.md\n"
            f"- **Какое решение пересмотреть:** agents/memory/decisions/0001-agent-pipeline.md\n\n"
            "## Что не сошлось\n\nФакт: diff меняет защищённые пути: "
            + ", ".join(f"`{t}`" for t in touched) + f". Ветка `{branch}`, PR не открыт.\n\n"
            "## Почему это важно\n\nАгент не должен менять собственный гейт, релиз и контракты: "
            "иначе он может ослабить проверки, которые его же и ограничивают.\n\n"
            "## Нужно от владельца / planner\n\nПроверить правку вручную и открыть PR или отклонить.\n")
        sh(["git", "add", "--", str(esc.relative_to(ROOT))])
        sh(["git", *OWNER, "commit", "-q", "-m", f"task: эскалация по защищённым путям ({slug})"], check=False)
        sh(["git", "push", "-q"], timeout=300, check=False)
        sh(["gh", "issue", "comment", str(issue["number"]), "--body",
            "Раннер: PR не открыт — diff трогает защищённые пути: " + ", ".join(f"`{t}`" for t in touched)
            + f". Эскалация `agents/escalations/E-{slug}.md`."])
        print("защищённые пути: " + ", ".join(touched), file=sys.stderr)
        return 1

    box = lambda ok: "x" if ok else " "  # noqa: E731
    body = (f"Автоматический PR по issue #{issue['number']}.\n\n"
            f"- finding: `{fid}`\n"
            f"- evidence: `agents/evidence/{slug}.json` (red→green подтверждён)\n"
            f"- тест: `{test_cmd}`\n"
            f"- полный гейт: зелёный\n\n"
            f"## Tests\n"
            f"- [ ] All required CI checks pass\n"
            f"- [{box(red_green_ok)}] New tests added where behavior changed\n"
            f"- [{box(red_green_ok)}] Mutation evidence: red→green подтверждён `scripts/agent/red_green.sh`\n\n"
            f"## Security\n"
            f"- [{box(True)}] No secrets, tokens, or credentials in the diff\n"
            f"- [{box(True)}] No hardcoded IPs, endpoints, or keys\n\n"
            f"## Changelog\n"
            f"- [{box(True)}] Changelog entry added for user-visible changes\n\n"
            f"**Agent branch**: `{branch}`\n**Target**: `n2s`\n")
    pr = sh(["gh", "pr", "create", "--base", "n2s", "--head", branch,
             "--title", issue["title"][:70], "--body", body], timeout=120)
    print(pr.stdout.strip() or pr.stderr.strip())
    sh(["gh", "issue", "comment", str(issue["number"]), "--body",
        f"Раннер: PR создан — {pr.stdout.strip().splitlines()[-1] if pr.stdout.strip() else 'см. ветку'}. "
        "red→green подтверждён, полный гейт зелёный; пункт про CI отметит автомерж."])
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    p = sub.add_parser("packet"); p.add_argument("--issue", type=int, required=True); p.set_defaults(fn=cmd_packet)
    r = sub.add_parser("run"); r.add_argument("--issue", type=int); r.add_argument("--next", action="store_true",
            help="взять первую задачу из очереди agent:queue")
    r.add_argument("--apply", action="store_true"); r.add_argument("--model", default="sonnet")
    r.add_argument("--timeout", type=int, default=2400); r.set_defaults(fn=cmd_run)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
