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


def claude_cmd(prompt: str, model: str) -> list[str]:
    tools = "Read Edit Write Grep Glob Bash(git *) Bash(cargo *) Bash(npm *) Bash(python3 *) Bash(scripts/agent/*)"
    return ["claude", "-p", prompt, "--output-format", "json",
            "--permission-mode", "acceptEdits", "--model", model, "--allowedTools", tools]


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

    r = sh(["git", "switch", "-c", branch], check=True)
    print(r.stdout.strip())

    try:
        res = sh(claude_cmd(prompt, args.model), timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print("claude превысил таймаут", file=sys.stderr)
        return 1
    (ROOT / "agents" / "evidence").mkdir(parents=True, exist_ok=True)
    (ROOT / "agents" / "evidence" / f"{slug}.agent-log.json").write_text(res.stdout[-200_000:])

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
    paths = [l[3:].strip() for l in changed]
    sh(["git", "add", "--", *paths], check=True)
    sh(["git", *OWNER, "commit", "-q", "-m", f"task: {issue['title']} (#{issue['number']})"], check=True)
    sh(["git", "push", "-q", "-u", "origin", branch], timeout=300, check=True)

    body = (f"Автоматический PR по issue #{issue['number']}.\n\n"
            f"- finding: `{fid}`\n- evidence: `agents/evidence/{slug}.json`\n\n"
            "## Tests\n- [ ] All required CI checks pass\n- [ ] New tests added where behavior changed\n"
            "- [ ] Mutation evidence: red→green подтверждён `scripts/agent/red_green.sh`\n\n"
            "## Security\n- [ ] No secrets, tokens, or credentials in the diff\n- [ ] No hardcoded IPs, endpoints, or keys\n\n"
            "## Changelog\n- [ ] Changelog entry added for user-visible changes\n\n"
            f"**Agent branch**: `{branch}`\n**Target**: `n2s`\n")
    pr = sh(["gh", "pr", "create", "--base", "n2s", "--head", branch,
             "--title", issue["title"][:70], "--body", body], timeout=120)
    print(pr.stdout.strip() or pr.stderr.strip())
    sh(["gh", "issue", "comment", str(issue["number"]), "--body",
        f"Раннер: PR создан — {pr.stdout.strip().splitlines()[-1] if pr.stdout.strip() else 'см. ветку'} . "
        f"Осталось: `scripts/agent/red_green.sh --task {slug} --cmd '<тест>'` и полный гейт."])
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
