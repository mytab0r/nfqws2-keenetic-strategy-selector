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
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))
WORKTREES = Path(os.environ.get("N2S_WORKTREES", "/mnt/data/n2s-lab/worktrees"))
OUTCOMES = STATE / "outcomes.jsonl"
OWNER = ["-c", "user.name=mytab0r", "-c", "user.email=mytab0r@users.noreply.github.com"]
LABEL = "agent:queue"


def sh(cmd: list[str], cwd: Path | None = None, timeout: int = 600, check: bool = False,
       env: dict | None = None) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, **(env or {})})
    if check and r.returncode != 0:
        raise SystemExit(f"команда упала: {' '.join(cmd)}\n{r.stderr[:600]}")
    return r


def cargo_env() -> dict:
    """Окружение для cargo из раннера: target-каталог этого worktree, неотладочная сборка,
    tmp на /mnt/data  # machine-scan: allow."""
    import hashlib
    base = os.environ.get("N2S_CARGO_CACHE") or "/mnt/data/caches/n2s-target"  # machine-scan: allow
    target = f"{base}/wt-{hashlib.sha1(str(ROOT).encode()).hexdigest()[:10]}"
    return {
        "N2S_CARGO_CACHE": base,
        "CARGO_TARGET_DIR": target,
        "CARGO_PROFILE_DEV_DEBUG": os.environ.get("CARGO_PROFILE_DEV_DEBUG") or "0",
        "TMPDIR": os.environ.get("TMPDIR") or "/mnt/data/caches/tmp",  # machine-scan: allow
    }


def has_agent_changes(base_head: str) -> bool:
    """Агент мог закоммитить работу — тогда рабочее дерево уже чистое."""
    status = sh(["git", "status", "--porcelain"]).stdout.strip()
    head = sh(["git", "rev-parse", "HEAD"]).stdout.strip()
    return bool(status) or head != base_head


def issues(label: str = LABEL) -> list[dict]:
    r = sh(["gh", "issue", "list", "--label", label, "--state", "open",
            "--json", "number,title,body,labels,createdAt", "--limit", "50"])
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
    # audit.py детерминирован и быстрый (~2 с): пересобираем перед каждым пакетом,
    # иначе устаревший отчёт отбрасывает находку «не найдена в audit-report.json».
    sh(["python3", "scripts/agent/audit.py"], timeout=300)
    r = sh(["python3", "scripts/agent/task_packet.py", "--finding", fid])
    if r.returncode != 0:
        raise SystemExit(r.stderr.strip() or f"не удалось собрать пакет для {fid}")
    return r.stdout, fid


def remember_skill(raw: str, slug: str, issue: int) -> None:
    """Скил, которым агент реально воспользовался, — в копилку экспертизы.

    Пишем в STATE, а не в репозиторий: файл в дереве пачкал бы следующий тик
    (см. docs/agent-autonomy.md). `learn.py --apply` переносит накопленное в
    agents/memory/skills.md отдельным PR — как уроки.
    """
    names = {m.group(1).lower() for m in SKILL_RE.finditer(raw or "")}
    if not names:
        return
    f = STATE / "skills-used.jsonl"
    f.parent.mkdir(parents=True, exist_ok=True)
    with f.open("a") as fh:
        for n in sorted(names):
            fh.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                 "skill": n, "slug": slug, "issue": issue}) + "\n")
    print(f"скилы в работе: {', '.join(sorted(names))}")

def build_prompt(packet: str, continuing: bool = False, branch: str = "") -> str:
    parts = [(ROOT / "agents" / "PROMPT.md").read_text(errors="ignore"),
             (ROOT / "agents" / "roles" / "implementer.md").read_text(errors="ignore"),
             "--- ПАКЕТ ЗАДАЧИ ---\n" + packet]
    if continuing:
        parts.append(
            f"--- ПРОДОЛЖЕНИЕ РАБОТЫ ({branch}) ---\n"
            "Предыдущая попытка прервана (таймаут/бюджет/гейт), её правки и коммиты уже в этой ветке. "
            "Не начинай заново: посмотри `git diff origin/n2s` и `git status`, продолжи с места остановки "
            "и доведи до зелёных проверок.")
    parts.append(
        "## Напоминание перед ответом\n"
        "Последние строки ответа обязательно: `TEST_CMD: <команда>`, `FILES: ...`, `LESSON: ...`, "
        "`SELF_REVIEW: ...` — без `TEST_CMD` PR не откроется. "
        "В `TEST_CMD` не пиши `CARGO_TARGET_DIR=` — раннер задаёт свой target-каталог.")
    return "\n\n".join(parts)


# Лимиты моделей задаёт провайдер (9router/OpenCode Go). Локальный бюджет
# выключен по умолчанию; 0 или inf в N2S_AGENT_BUDGET — без --max-budget-usd.
BUDGET = float(os.environ.get("N2S_AGENT_BUDGET") or 0)
DAILY_BUDGET = float(os.environ.get("N2S_DAILY_BUDGET") or "inf")
COSTS = STATE / "costs.jsonl"


def record_outcome(**kw) -> None:
    """Пишет исход задачи в STATE/outcomes.jsonl — сырьё для scripts/agent/learn.py."""
    kw["at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    kw.setdefault("thread_id", os.environ.get("N2S_THREAD_ID", ""))
    try:
        OUTCOMES.parent.mkdir(parents=True, exist_ok=True)
        with OUTCOMES.open("a") as fh:
            fh.write(json.dumps(kw, ensure_ascii=False) + "\n")
    except OSError:
        pass


def priority_key(issue: dict) -> tuple[float, int]:
    """Severity + age (starvation-protection) — та же формула, что в autonomy.py."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from autonomy import priority_score  # noqa: PLC0415
    except ImportError:
        def priority_score(sev: str, _created: str, _now: float) -> float:
            return {"blocker": 50.0, "warn": 10.0}.get(sev.lower(), 0.0)
    body = issue.get("body") or ""
    sev = next((l.split(":", 1)[1].strip() for l in body.splitlines()
                if l.startswith("severity: ")), "")
    return (-priority_score(sev, issue.get("createdAt", ""), datetime.now(timezone.utc).timestamp()),
            issue["number"])


def push_branch(branch: str) -> bool:
    """Пушит ветку с одним повтором; ошибку печатает (а не глотает)."""
    for attempt in (1, 2):
        r = sh(["git", "push", "-q", "-u", "origin", branch], timeout=300)
        if r.returncode == 0:
            return True
        print(f"git push {branch}: попытка {attempt} не прошла: {(r.stderr or '').strip()[:300]}",
              file=sys.stderr)
    return False

def save_branch(branch: str, message: str) -> tuple[list[str], bool]:
    """Коммитит всё изменённое (если есть) и пушит ветку. Возвращает (файлы, push_ok)."""
    paths = [l[3:].strip() for l in sh(["git", "status", "--porcelain"]).stdout.splitlines() if l.strip()]
    if paths:
        sh(["git", "add", "--", *paths], check=True)
        sh(["git", *OWNER, "commit", "-q", "-m", message], check=True)
    return paths, push_branch(branch)


def detach_worktree(branch: str) -> None:
    """Освободить task-ветку в worktree-режиме, чтобы её могли удалить/пересоздать.

    Вызывать только в конце прогона: до save_branch/red_green/review нельзя —
    has_agent_changes, зелёный прогон и diff ревью смотрят на HEAD с фиксом.
    """
    if os.environ.get("N2S_IN_WORKTREE") != "1":
        return
    cur = sh(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    if cur == branch:
        sh(["git", "switch", "-q", "--detach", "origin/n2s"], check=False)


def escalation_text(slug: str, branch: str, why: list[str], stage: str = "runner/verifier") -> str:
    tmpl_p = ROOT / "agents" / "escalations" / "TEMPLATE.md"
    tmpl = tmpl_p.read_text(errors="ignore") if tmpl_p.is_file() else "# E-<slug>: <короткое имя конфликта>\n\n- **STATUS:** OPEN\n"
    text = (tmpl.replace("# E-<slug>: <короткое имя конфликта>",
                        f"# E-{slug}: автоматический прогон не прошёл проверку")
                .replace("<YYYY-MM-DD>", date.today().isoformat())
                .replace("<этап/роль>", stage)
                .replace("agents/tasks/<slug>.md", f"agents/tasks/{slug}.md")
                .replace("Факт: <что обнаружено, с файлом и строкой>",
                         "Факт: " + "; ".join(why) + f". Ветка `{branch}` запушена, PR не открыт.")
                .replace("<какое решение на раннем этапе оказалось неверным или неполным>",
                         "Автоматический прогон не смог доказать исправление.")
                .replace("1. <вариант A> — цена, риск", "1. Доделать вручную и открыть PR")
                .replace("2. <вариант B> — цена, риск", "2. Пересмотреть пакет задачи (planner)")
                .replace("<одна конкретная развилка: «выбрать A или B», «подтвердить ротацию», «разрешить выход за allowed_paths»>",
                         "Выбрать: доделать вручную или пересмотреть пакет"))
    if "STATUS:** OPEN" not in text and "STATUS: OPEN" not in text:
        text += "\n- **STATUS:** OPEN\n"
    return text


def pick_branch(base: str, taken: bool = False) -> str:
    """Вернуть свободное имя ветки.

    Если base ещё не занята — возвращаем base.
    Если занята — добавляем суффикс -r<таймстемп>, чтобы другой worktree
    мог создать свою ветку без конфликтов.
    """
    import time
    if not taken:
        return base
    return f"{base}-r{int(time.time())}"


def fail_task(issue_no: int, slug: str, branch: str, reason: str, why: list[str],
              cost: float = 0.0, commit_first: bool = False) -> int:
    """Единая точка отказа: коммит работы, эскалация E-<slug>.md, комментарий, outcome.

    Без неё ранние выходы (таймаут, fast_gate_red, no_changes) не писали
    E-*.md и задача молча возвращалась в очередь.
    """
    if commit_first:
        save_branch(branch, f"task: {slug} — сохранена работа до эскалации")
    esc_dir = ROOT / "agents" / "escalations"
    esc_dir.mkdir(parents=True, exist_ok=True)
    esc = esc_dir / f"E-{slug}.md"
    esc.write_text(escalation_text(slug, branch, why))
    rel = str(esc.relative_to(ROOT))
    sh(["git", "add", "--", rel])
    sh(["git", *OWNER, "commit", "-q", "-m", f"task: эскалация по {slug}"], check=False)
    push_branch(branch)
    detach_worktree(branch)
    sh(["gh", "issue", "comment", str(issue_no), "--body",
        "Раннер: PR не открыт. " + "; ".join(why)
        + f". Ветка `{branch}` сохранена, эскалация `agents/escalations/E-{slug}.md`."])
    record_outcome(slug=slug, issue=issue_no, ok=False, reason=reason, cost=cost, details=why)
    return 1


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
    # Skill — инструмент вызова установленных скилов (~/.claude/skills, скилы
    # проекта). Без него headless-агент физически не мог ничего подгрузить, а
    # значит и «наращивать экспертизу». npx skills — поиск/установка из сети.
    tools = ("Read Edit Write Grep Glob Skill "
             "Bash(git *) Bash(cargo *) Bash(npm *) Bash(python3 *) Bash(scripts/agent/*) "
             "Bash(bash scripts/agent/*) Bash(sh scripts/agent/*) "
             "Bash(npx skills *)")
    cmd = [os.environ.get("N2S_CLAUDE_BIN", "claude"), "-p", prompt, "--output-format", "json",
           "--permission-mode", "acceptEdits", "--model", model]
    if BUDGET > 0 and BUDGET != float("inf"):
        cmd += ["--max-budget-usd", f"{BUDGET:.2f}"]
    return cmd + ["--allowedTools", tools]


TEST_CMD_RE = re.compile(r"^\s*TEST_CMD:\s*(\S.+?)\s*$", re.M)
SELF_REVIEW_RE = re.compile(r"^\s*SELF_REVIEW:\s*(\S.*?)\s*$", re.M)
ALLOWED_RE = re.compile(r"\*\*allowed_paths:\*\*\s*`([^`]+)`")
SKILL_RE = re.compile(r"^\s*SKILL:\s*([a-z0-9][a-z0-9_-]{2,40})\s*$", re.M|re.I)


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
            cmd = m.group(1).strip().strip('`').strip()
            # target-каталог выставляет раннер (свой на путь worktree)
            return re.sub(r"\bCARGO_TARGET_DIR=\S+\s*", "", cmd)
    return ""


def extract_self_review(texts: str) -> str:
    t = texts or ""
    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            t = "\n".join(str(obj.get(k, "")) for k in ("result", "summary", "text"))
    except ValueError:
        pass
    m = SELF_REVIEW_RE.search(t)
    return m.group(1).strip() if m else ""

def review_gate(slug: str, packet: str, agent_log: str) -> tuple[bool, list[str]]:
    """Автоматический reviewer: границы diff, evidence, саморевью, контрактный гейт."""
    m = ALLOWED_RE.search(packet or "")
    allowed = m.group(1).strip() if m else ""
    cmd = ["python3", "scripts/agent/review.py", "--slug", slug, "--base", "origin/n2s",
           "--allowed", allowed, "--agent-log", agent_log]
    r = sh(cmd, timeout=600)
    if r.returncode == 0:
        return True, []
    errs = [l.strip(" -") for l in (r.stdout + "\n" + r.stderr).splitlines() if l.strip()]
    return False, errs or ["review.py вернул ошибку"]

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
            return 3
        issue = json.loads(r.stdout)
    else:
        issue = rows[args.issue]
    text, fid = packet_text(issue)
    print(f"finding: {fid}\n")
    print(text)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    r = sh(["gh", "issue", "list", "--label", LABEL, "--state", "open",
            "--json", "number,title,body,labels,createdAt", "--limit", "50"])
    try:
        if r.returncode != 0:
            raise ValueError(r.stderr.strip())
        rows = {i["number"]: i for i in json.loads(r.stdout or "[]")}
    except ValueError as e:
        # сеть/gh моргнули — это не отказ задачи, попытку не тратим
        print(f"gh недоступен, откладываю (rc=4): {e}", file=sys.stderr)
        return 4
    if getattr(args, "next", False):
        if not rows:
            print("очередь пуста")
            return 0
        args.issue = sorted(rows.values(), key=priority_key)[0]["number"]
    if args.issue not in rows:
        print(f"issue #{args.issue} с меткой {LABEL} не найден (rc=3: предусловие, повторить позже)", file=sys.stderr)
        return 3
    issue = rows[args.issue]
    if sh(["git", "status", "--porcelain"]).stdout.strip():
        print("рабочее дерево грязное — раннер не запускается (см. AGENTS.md: чужие правки не трогать). "
              "rc=3: предусловие, задача остаётся в agent:queue и не теряется", file=sys.stderr)
        return 3

    try:
        packet, fid = packet_text(issue)
    except SystemExit as e:
        msg = str(e)
        slug = re.sub(r"[^a-z0-9]+", "-", (finding_of(issue) or "unknown").lower()).strip("-")[:48]
        if "не найдена в audit-report.json" in msg:
            # задача change ещё не стала «следующей» в tasks.md — ждём предыдущий пункт,
            # попытку не жжём
            print(f"{msg} — откладываю (rc=4)", file=sys.stderr)
            record_outcome(slug=slug, issue=issue["number"], ok=False, reason="finding_not_ready")
            return 4
        raise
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

    # --- бюджет на сутки: не запускаем LLM, если дневной лимит уже выбран
    spent = spend_today()
    if DAILY_BUDGET != float("inf") and spent >= DAILY_BUDGET:
        msg = (f"Раннер: дневной бюджет LLM исчерпан (${spent:.2f} из ${DAILY_BUDGET:.2f}). "
               f"Задача остаётся в очереди.")
        print(msg, file=sys.stderr)
        sh(["gh", "issue", "comment", str(issue["number"]), "--body", msg])
        record_outcome(slug="", issue=issue["number"], ok=False, reason="budget_exhausted")
        return 4  # deferred: budget is not a task failure (no attempt counted)

    # --- застрявшие ветки: открытый PR = задача в waiting-review (rc=2).
    # Ветка без PR — результат прерванной попытки (таймаут/бюджет): продолжаем
    # с неё, а не удаляем/пересоздаём, иначе потраченные токены и работа пропадают.
    taken = sh(["git", "rev-parse", "--verify", branch]).returncode == 0
    taken = taken or bool(sh(["git", "ls-remote", "--heads", "origin", branch]).stdout.strip())
    continuing = taken
    if taken:
        open_pr = sh(["gh", "pr", "list", "--head", branch, "--state", "open", "--json", "number"])
        if open_pr.stdout.strip() not in ("", "[]"):
            print(f"ветка {branch} уже имеет открытый PR — задача ждёт ревью (rc=2)", file=sys.stderr)
            sh(["gh", "issue", "comment", str(issue["number"]), "--body",
                f"Раннер: ветка `{branch}` уже имеет открытый PR — жду ревью/мержа."])
            record_outcome(slug=slug, issue=issue["number"], ok=False, reason="pr_exists")
            return 2
        print(f"ветка {branch} без PR — продолжаю с сохранённой работы")
        if sh(["git", "rev-parse", "--verify", branch]).returncode == 0:
            sh(["git", "switch", "-q", branch], check=True)
        else:
            sh(["git", "fetch", "-q", "origin", branch], check=True)
            sh(["git", "switch", "-q", "-c", branch, "FETCH_HEAD"], check=True)
        # ветка могла отстать от origin/n2s (гейт/промпт/CI в базе уже новее)
        m = sh(["git", "merge", "--no-edit", "-m", f"merge: origin/n2s -> {branch}", "origin/n2s"])
        if m.returncode == 0:
            print("ветка подтянута к origin/n2s")
        else:
            sh(["git", "merge", "--abort"])
            print("origin/n2s не смержился с веткой — продолжаю как есть", file=sys.stderr)
    else:
        r = sh(["git", "switch", "-c", branch], check=True)
        print(r.stdout.strip())
    prompt = build_prompt(packet, continuing=continuing, branch=branch)
    base_head = sh(["git", "rev-parse", "origin/n2s"]).stdout.strip()

    try:
        res = sh(claude_cmd(prompt, args.model), timeout=args.timeout, env=cargo_env())
    except subprocess.TimeoutExpired:
        print("claude превысил таймаут", file=sys.stderr)
        return fail_task(issue["number"], slug, branch, "timeout",
                         [f"`claude` превысил таймаут {args.timeout} с"], commit_first=True)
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
        return fail_task(issue["number"], slug, branch, "fast_gate_red",
                         [f"`scripts/agent/check.sh --fast` красный; лог `agents/evidence/{slug}.agent-log.json`"],
                         cost=cost, commit_first=True)

    if not has_agent_changes(base_head):
        sh(["gh", "issue", "comment", str(issue["number"]), "--body", "Раннер: агент не изменил ни одного файла."])
        return fail_task(issue["number"], slug, branch, "no_changes",
                         ["агент не изменил ни одного файла"], cost=cost)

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

    self_review = extract_self_review(res.stdout)
    ev_path = ROOT / "agents" / "evidence" / f"{slug}.json"
    if self_review and ev_path.is_file():
        try:
            ev = json.loads(ev_path.read_text())
            ev["self_review"] = self_review
            ev_path.write_text(json.dumps(ev, ensure_ascii=False, indent=2) + "\n")
        except (OSError, ValueError):
            pass

    # ветка и коммит — сохраняем работу в любом случае, чтобы её можно было доделать
    paths, pushed = save_branch(branch, f"task: {issue['title']} (#{issue['number']})")
    if not pushed:
        # инфра-сбой push: работа осталась в локальной ветке, попытку не жжём
        print(f"push ветки {branch} не прошёл — откладываю (rc=4)", file=sys.stderr)
        record_outcome(slug=slug, issue=issue["number"], ok=False, reason="push_failed", cost=cost)
        return 4

    if not (red_green_ok and gate_full_ok):
        reason = []
        if not test_cmd:
            reason.append("агент не указал `TEST_CMD: <команда теста>`")
        elif not red_green_ok:
            reason.append("`scripts/agent/red_green.sh` не доказал red→green")
        if red_green_ok and not gate_full_ok:
            reason.append("полный гейт `scripts/agent/check.sh` красный")
        why = ("no_test_cmd" if not test_cmd else
               "red_green_failed" if not red_green_ok else "full_gate_red")
        return fail_task(issue["number"], slug, branch, why, reason, cost=cost)

    # --- автоматический review-гейт (роль reviewer, без человека/LLM)
    review_ok, review_errors = review_gate(
        slug, packet, f"agents/evidence/{slug}.agent-log.json")
    if not review_ok:
        return fail_task(issue["number"], slug, branch, "review_failed", review_errors, cost=cost)

    box = lambda ok: "x" if ok else " "  # noqa: E731
    body = (f"Автоматический PR по issue #{issue['number']}.\n\nCloses #{issue['number']}\n\n"
            f"- finding: `{fid}`\n"
            f"- evidence: `agents/evidence/{slug}.json` (red→green подтверждён)\n"
            f"- тест: `{test_cmd}`\n"
            f"- полный гейт: зелёный\n"
            f"- review-гейт: автоматический APPROVE (`scripts/agent/review.py`)\n"
            f"- SELF_REVIEW: {self_review or '—'}\n\n"
            f"## Tests\n"
            f"- [ ] All required CI checks pass\n"
            f"- [{box(red_green_ok)}] New tests added where behavior changed\n"
            f"- [{box(red_green_ok)}] Mutation evidence: red→green подтверждён `scripts/agent/red_green.sh`\n"
            f"- [{box(review_ok)}] Self-review и контрактная проверка пройдены (`scripts/agent/review.py`)\n\n"
            f"## Security\n"
            f"- [{box(True)}] No secrets, tokens, or credentials in the diff\n"
            f"- [{box(True)}] No hardcoded IPs, endpoints, or keys\n\n"
            f"## Changelog\n"
            f"- [{box(True)}] Changelog entry added for user-visible changes\n\n"
            f"**Agent branch**: `{branch}`\n**Target**: `n2s`\n")
    pr = sh(["gh", "pr", "create", "--base", "n2s", "--head", branch,
             "--title", issue["title"][:70], "--body", body], timeout=120)
    print(pr.stdout.strip() or pr.stderr.strip())
    if pr.returncode != 0:
        # гонка с параллельно созданным PR (ручной или другой слот): PR уже есть
        existing = sh(["gh", "pr", "list", "--head", branch, "--state", "open", "--json", "number"])
        if existing.returncode == 0 and existing.stdout.strip() not in ("", "[]"):
            print(f"PR для ветки {branch} уже открыт — задача ждёт ревью (rc=2)")
            record_outcome(slug=slug, issue=issue["number"], ok=False, reason="pr_exists", cost=cost)
            return 2
        return fail_task(issue["number"], slug, branch, "pr_create_failed",
                         [f"`gh pr create` упал: {(pr.stderr or pr.stdout).strip()[:200]}"], cost=cost)
    sh(["gh", "issue", "comment", str(issue["number"]), "--body",
        f"Раннер: PR создан — {pr.stdout.strip().splitlines()[-1] if pr.stdout.strip() else 'см. ветку'}. "
        "red→green подтверждён, полный гейт зелёный; пункт про CI отметит автомерж."])
    record_outcome(slug=slug, issue=issue["number"], ok=True, reason="pr_created", cost=cost,
                   test_cmd=test_cmd, files=paths[:40])
    remember_skill(res.stdout, slug, issue["number"])
    detach_worktree(branch)
    return 0


def run_in_worktree(argv: list[str], issue: int) -> int:
    """Создаёт отдельный worktree на origin/n2s и перезапускает себя внутри него.

    Так слоты работают параллельно и не занимают главное дерево (в нём сидят
    живые сессии). Внутри worktree ROOT указывает на него — все пути локальны.
    """
    # Путь worktree фиксирован на слот (slot-1, slot-2 …), а не на задачу:
    # cargo переиспользует свой кэш, пока путь дерева тот же.
    slot = os.environ.get("N2S_SLOT", "")
    wt = WORKTREES / (f"slot-{slot}" if slot else f"issue-{issue}")
    sh(["git", "fetch", "-q", "origin", "n2s"], timeout=180)
    if wt.exists():
        # Переиспользуем каталог слота: mtime неизменённых файлов сохраняются,
        # и cargo не пересобирает крейты с нуля (кэш в /mnt/data/caches/n2s-target).
        sh(["git", "-C", str(wt), "fetch", "-q", "origin", "n2s"], timeout=180)
        sh(["git", "-C", str(wt), "switch", "-q", "--detach", "origin/n2s"])
        sh(["git", "-C", str(wt), "reset", "-q", "--hard", "origin/n2s"])
        sh(["git", "-C", str(wt), "clean", "-qfd"])
    else:
        WORKTREES.mkdir(parents=True, exist_ok=True)
        r = sh(["git", "worktree", "add", "--detach", str(wt), "origin/n2s"], timeout=300)
        if r.returncode != 0:
            print(f"не удалось создать worktree: {(r.stderr or '').strip()[:300]} (rc=3)", file=sys.stderr)
            return 3
    # Отчёт аудита всегда пересобираем в worktree: скопированный из главного
    # дерева бывает устаревшим, и задача падала на «находка не найдена
    # в audit-report.json» (issue #18, 2026-12-20 18:52).
    sh(["python3", str(wt / "scripts" / "agent" / "audit.py")], cwd=wt, timeout=300)
    # Зависимости фронтенда не копируем (172 МБ), а подцепляем из главного дерева:
    # иначе полный гейт в свежем worktree всегда красный («npm ... No such file»).
    for rel in ("frontend/node_modules",):
        src, dst = ROOT / rel, wt / rel
        if src.is_dir() and not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.symlink_to(src)
    print(f"worktree: {wt}")
    env = dict(os.environ, N2S_IN_WORKTREE="1")
    res = subprocess.run([sys.executable, str(wt / "scripts" / "agent" / "runner.py"), *argv],
                         cwd=str(wt), env=env)
    return res.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    p = sub.add_parser("packet"); p.add_argument("--issue", type=int, required=True); p.set_defaults(fn=cmd_packet)
    r = sub.add_parser("run"); r.add_argument("--issue", type=int); r.add_argument("--next", action="store_true",
            help="взять первую задачу из очереди agent:queue")
    r.add_argument("--apply", action="store_true"); r.add_argument("--model", default="sonnet")
    r.add_argument("--worktree", action="store_true",
                   help="работать в отдельном git worktree (для параллельных слотов)")
    r.add_argument("--timeout", type=int,
                   default=int(os.environ.get("N2S_AGENT_TIMEOUT") or 5400)); r.set_defaults(fn=cmd_run)
    args = ap.parse_args()
    # --worktree: разворачиваем отдельный checkout и перезапускаемся внутри него
    if (args.cmd == "run" and getattr(args, "worktree", False)
            and os.environ.get("N2S_IN_WORKTREE") != "1"):
        issue_no = getattr(args, "issue", None)
        if issue_no is None:
            rows = issues()
            if not rows:
                print("очередь пуста", file=sys.stderr)
                return 0
            issue_no = sorted(rows, key=priority_key)[0]["number"]
        argv = [a for a in sys.argv[1:] if a != "--worktree"]
        return run_in_worktree(argv, int(issue_no))
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
