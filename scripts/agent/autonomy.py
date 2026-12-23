#!/usr/bin/env python3
"""Пул агентов: супервизор тика.

Один тик делает всё, что нужно для автономной работы без человека:

  1. doctor    — предполётные проверки (gh, claude, диск, место, git, синхронизация);
  2. sessions  — видит ли работающие сейчас сессии и НЕ мешает им;
  3. leftovers — висяки: если живой сессии нет, а правки лежат дольше STALE_MIN,
                 они сохраняются в ветку salvage/<ts>, дерево очищается;
  4. slots     — свободные слоты забирают задачи agent:queue и запускают раннер
                 в отдельном git worktree: параллельно и не трогая main-дерево;
  5. learn     — статистика + авто-уроки (scripts/agent/learn.py);
  6. status    — панель прогресса (scripts/agent/status.py --publish).

    python3 scripts/agent/autonomy.py tick [--dry-run]
    python3 scripts/agent/autonomy.py doctor|sessions|leftovers|slots|prune

Всё внешнее состояние (логи, блокировки, стоимость) — вне репозитория,
в N2S_STATE, чтобы не пачкать рабочее дерево и не блокировать раннер.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capacity  # noqa: E402

REPO = Path(os.environ.get("N2S_REPO", "/mnt/data/n2s-lab/src"))
STATE = Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))
WORKTREES = Path(os.environ.get("N2S_WORKTREES", "/mnt/data/n2s-lab/worktrees"))
LOG = Path(os.environ.get("N2S_LOG", "/var/log/n2s-agent-runner.log"))
SLOTS = int(os.environ.get("N2S_SLOTS", "2"))
ACTIVE_MIN = int(os.environ.get("N2S_ACTIVE_MIN", "15"))
# Висяк = незакоммиченные файлы БЕЗ живой сессии. Пока сессия жива, её правки
# не трогаем (см. live_sessions) — поэтому здесь короткий порог, а не 3 часа:
# долгое ожидание просто держит пул в простое (тик 2026-12-20 18:24: «жду до
# 180 мин», слоты не заполнены, issue #18 стояла в очереди).
STALE_MIN = int(os.environ.get("N2S_STALE_MIN", "30"))
# Зависший agent:wip: слот/раннер умер после установки метки и не снял её.
# Больше таймаута раннера (2400 с = 40 мин) с запасом; задача возвращается в
# очередь, а не висит вечно.
WIP_STALE_MIN = int(os.environ.get("N2S_WIP_STALE_MIN", "60"))
ATTEMPTS_CAP = int(os.environ.get("N2S_ATTEMPTS_CAP", "3"))
RETRY_BASE_MIN = int(os.environ.get("N2S_RETRY_BASE_MIN", "5"))
DAILY_BUDGET = float(os.environ.get("N2S_DAILY_BUDGET", "15"))
MIN_FREE_GB = float(os.environ.get("N2S_MIN_FREE_GB", "5"))
MODEL = os.environ.get("N2S_AGENT_MODEL", "sonnet")
SLOT_RUN = Path(os.environ.get("N2S_SLOT_RUN", str(REPO / "scripts" / "agent" / "slot-run.sh")))
IDENTITY = ["-c", "user.name=mytab0r", "-c", "user.email=mytab0r@users.noreply.github.com"]
BRAIN = "n2s-agent-autonomy"  # метка-подпись issue, которые заводит сам супервизор
# Приоритет очереди: severity + возраст (FIFO), старые задачи получают
# starvation-protection: age-бонус растёт до 96 ч и перекрывает свежий blocker.
STARVATION_CAP_H = 96.0
SEVERITY_WEIGHT = {"blocker": 50.0, "warn": 10.0, "info": 0.0}


# --------------------------------------------------------------- утилиты

def say(msg: str) -> None:
    line = f"{datetime.now(timezone.utc).strftime('%FT%TZ')} {msg}"
    print(line, flush=True)
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


class R:
    def __init__(self, rc: int, out: str, err: str):
        self.returncode, self.stdout, self.stderr = rc, out, err


def sh(cmd: list[str], cwd: Path | None = None, timeout: int = 90) -> R:
    try:
        r = subprocess.run(cmd, cwd=str(cwd or REPO), capture_output=True, text=True, timeout=timeout)
        return R(r.returncode, r.stdout, r.stderr)
    except (OSError, subprocess.TimeoutExpired) as e:
        return R(1, "", str(e))


def append_jsonl(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def gh_issue(title: str, body: str, label: str) -> str:
    """Создаёт issue, если с таким заголовком открытой нет. Возвращает номер или ''.
    label='escalation' — то, что требует человека/planner, НЕ попадает в agent:queue."""
    r = sh(["gh", "issue", "list", "--state", "open", "--label", label,
            "--json", "number,title", "--limit", "100"])
    try:
        for i in json.loads(r.stdout or "[]"):
            if i["title"] == title:
                sh(["gh", "issue", "comment", str(i["number"]), "--body", body[:4000]])
                return str(i["number"])
    except ValueError:
        pass
    sh(["gh", "label", "create", label, "--color",
        "b60205" if label == "escalation" else "d93f0b", "--force"])
    c = sh(["gh", "issue", "create", "--title", title, "--body", body[:60000], "--label", label])
    return (c.stdout or "").strip().rsplit("/", 1)[-1]


# --------------------------------------------------------------- 1. doctor

def doctor(verbose: bool = True) -> list[str]:
    problems: list[str] = []
    if not (REPO / ".git").exists():
        problems.append(f"нет репозитория {REPO}")
        return problems

    if shutil.which("gh") is None:
        problems.append("нет gh CLI")
    elif sh(["gh", "auth", "status"], timeout=30).returncode != 0:
        problems.append("gh не авторизован на proxmox (`gh auth status`)")

    if shutil.which("claude") is None:
        problems.append("нет claude CLI")
    elif sh(["claude", "--version"], timeout=60).returncode != 0:
        problems.append("claude CLI не запускается")

    usage = shutil.disk_usage(str(REPO))
    free_gb = usage.free / 1024 ** 3
    if free_gb < MIN_FREE_GB:
        problems.append(f"мало места на /mnt/data: {free_gb:.1f} GB < {MIN_FREE_GB} GB")

    if sh(["git", "remote", "get-url", "origin"]).returncode != 0:
        problems.append("у репозитория нет remote origin")

    f = sh(["git", "fetch", "-q", "origin", "n2s"], timeout=120)
    if f.returncode != 0:
        problems.append(f"git fetch не проходит: {(f.stderr or '').strip()[:200]}")

    if verbose and problems:
        for p in problems:
            say(f"doctor: ✗ {p}")
    return problems


def report_problems(problems: list[str]) -> None:
    body = "\n".join([
        "Супервизор агентов не может работать. Проверки, которые не прошли:",
        "",
        *[f"- {p}" for p in problems],
        "",
        "Что делать:",
        "```sh",
        "gh auth status",
        "claude --version",
        "df -h /mnt/data",
        "cd /mnt/data/n2s-lab/src && git fetch origin n2s",
        "```",
        "",
        f"Тик: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
    ])
    num = gh_issue("Агенты: супервизор не может работать", body, "escalation")
    if num:
        say(f"doctor: заведён/обновлён issue #{num} для владельца")


# --------------------------------------------------------------- 2. sessions

def live_sessions() -> dict:
    """Что сейчас работает в репозитории: процессы и свежие транскрипты Claude."""
    procs, transcripts = [], []
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            cmd = (p / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="ignore").strip()
        except OSError:
            continue
        if not cmd or ("claude" not in cmd and "t3" not in cmd.split()[0]):
            continue
        if "runner.py" in cmd or "autonomy.py" in cmd or "learn.py" in cmd:
            continue
        try:
            cwd = os.readlink(p / "cwd")
        except OSError:
            continue
        if cwd.startswith(str(REPO)):
            procs.append({"pid": int(p.name), "cmd": cmd[:140], "cwd": cwd})

    proj = Path.home() / ".claude" / "projects" / str(REPO).replace("/", "-")
    now = time.time()
    if proj.is_dir():
        for f in proj.glob("*.jsonl"):
            try:
                age = (now - f.stat().st_mtime) / 60
            except OSError:
                continue
            if age <= ACTIVE_MIN:
                transcripts.append({"file": f.name, "age_min": round(age, 1)})
    # «Сессия жива» = есть процесс claude/t3 с cwd внутри репозитория.
    # Свежий транскрипт САМ ПО СЕБЕ не признак: headless-прогоны
    # (`claude -p` из раннера, ручные проверки, субагенты) пишут jsonl и
    # завершаются — пул из-за них стоял, считая дерево занятым (тик
    # 2026-12-20 18:42: «свежих транскриптов 2 — не мешаю», слоты пустые).
    return {"procs": procs, "jsonl": transcripts, "active": bool(procs)}


# --------------------------------------------------------------- 3. leftovers

def dirty_paths() -> list[str]:
    r = sh(["git", "status", "--porcelain"])
    out = []
    for line in (r.stdout or "").splitlines():
        if line.strip():
            out.append(line[3:].strip())
    return out


def newest_mtime(path: str) -> float:
    p = REPO / path
    if not p.exists():
        return 0.0
    if p.is_file():
        return p.stat().st_mtime
    latest = 0.0
    for f in p.rglob("*"):
        try:
            if f.is_file():
                latest = max(latest, f.stat().st_mtime)
        except OSError:
            pass
    return latest


def salvage(paths: list[str], dry: bool) -> None:
    """Сохраняет чужую незакоммиченную работу в ветку salvage/<ts> и чистит дерево."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    branch = f"salvage/{ts}"
    say(f"висяки без живой сессии ({len(paths)}): {', '.join(paths[:6])}{' …' if len(paths) > 6 else ''} → {branch}")
    if dry:
        return
    if sh(["git", "rev-parse", "--verify", branch]).returncode == 0:
        say(f"salvage: ветка {branch} уже есть — пропуск")
        return
    if sh(["git", "switch", "-q", "-c", branch]).returncode != 0:
        say("salvage: не удалось создать ветку — оставляю дерево как есть")
        return
    sh(["git", "add", "--", *paths])
    c = sh(["git", *IDENTITY, "commit", "-q", "-m",
            f"salvage: незакоммиченная работа сессии ({datetime.now(timezone.utc).date()})"])
    if c.returncode != 0:
        say(f"salvage: коммит не создан: {(c.stderr or '').strip()[:200]}")
        sh(["git", "switch", "-q", "n2s"])
        return
    p = sh(["git", "push", "-q", "origin", branch], timeout=180)
    if p.returncode != 0:
        say(f"salvage: push не прошёл: {(p.stderr or '').strip()[:200]}")
    sh(["git", "switch", "-q", "n2s"])
    append_jsonl(STATE / "salvage.jsonl", {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                           "branch": branch, "paths": paths})
    body = "\n".join([
        "В рабочем дереве `n2s-lab` лежала незакоммиченная работа без живой сессии.",
        "Чтобы она не пропала и не блокировала агентов, супервизор сохранил её в ветку и очистил дерево.",
        "",
        f"- ветка: `{branch}`",
        "- файлы:",
        *[f"  - `{x}`" for x in paths[:40]],
        "",
        "Забрать обратно:",
        "```sh",
        f"cd /mnt/data/n2s-lab/src && git fetch origin {branch} && git switch -c my-work origin/{branch}",
        "```",
        "",
        "Правило на будущее: сессия, которая уходит, оставляет дерево чистым — "
        "иначе тик агента пропускается (см. `docs/agent-autonomy.md`).",
    ])
    num = gh_issue(f"Висяки в рабочем дереве — сохранены в {branch}", body, "escalation")
    say(f"salvage: сохранено в {branch}, issue #{num}")


def handle_leftovers(sess: dict, dry: bool) -> bool:
    """True — дерево чистое (или очищено), можно работать слотам."""
    dirty = dirty_paths()
    if not dirty:
        return True
    now = time.time()
    ages = {p: (now - newest_mtime(p)) / 60 for p in dirty}
    stale = [p for p, a in ages.items() if a > STALE_MIN]
    if sess["active"]:
        say(f"в дереве {len(dirty)} незакоммиченных файлов, сессия жива — не мешаю "
            f"(самый свежий менялся {min(ages.values()):.0f} мин назад)")
        return False
    if len(stale) == len(dirty):
        salvage(dirty, dry)
        return dry is False and not dirty_paths()
    say(f"{len(dirty)} файлов без живой сессии, но свежие (мин. возраст {min(ages.values()):.0f} мин) — "
        f"жду до {STALE_MIN} мин")
    return False


# --------------------------------------------------------------- 4. slots

def slot_lock_path(n: int) -> Path:
    return STATE / "locks" / f"slot-{n}.lock"


def slot_free(n: int) -> bool:
    slot_lock_path(n).parent.mkdir(parents=True, exist_ok=True)
    with slot_lock_path(n).open("a") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        fcntl.flock(fh, fcntl.LOCK_UN)
    return True


def slot_state_path(n: int) -> Path:
    return STATE / "slots" / f"slot-{n}.json"


def slot_state(n: int) -> dict:
    try:
        return json.loads(slot_state_path(n).read_text())
    except (OSError, ValueError):
        return {}


def write_slot_state(n: int, data: dict) -> None:
    slot_state_path(n).parent.mkdir(parents=True, exist_ok=True)
    slot_state_path(n).write_text(json.dumps(data, ensure_ascii=False))


def spend_today() -> float:
    f = STATE / "costs.jsonl"
    if not f.is_file():
        return 0.0
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    total = 0.0
    for line in f.read_text(errors="ignore").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if str(row.get("at", "")).startswith(today):
            total += float(row.get("cost_usd") or 0)
    return total


def attempts_state(issue: int) -> tuple[int, int]:
    """(число попыток, epoch следующей попытки) из STATE/attempts/<issue>[.next]."""
    try:
        n = int((STATE / "attempts" / str(issue)).read_text().strip())
    except (OSError, ValueError):
        n = 0
    try:
        nxt = int((STATE / "attempts" / f"{issue}.next").read_text().strip())
    except (OSError, ValueError):
        nxt = 0
    return n, nxt


def priority_score(severity: str, created_at: str, now: float) -> float:
    """severity + 2 балла за час ожидания (не больше STARVATION_CAP_H).

    Старая warn-задача (>= 72 ч) обгоняет свежий blocker: starvation-protection,
    очереди с WIP-лимитом иначе морят голодом всё, что не blocker.
    """
    base = SEVERITY_WEIGHT.get((severity or "").lower(), 0.0)
    try:
        created = datetime.fromisoformat((created_at or "").replace("Z", "+00:00")).timestamp()
        age_h = max(0.0, (now - created) / 3600.0)
    except ValueError:
        age_h = 0.0
    return base + 2.0 * min(age_h, STARVATION_CAP_H)


def candidates(now: float | None = None) -> list[dict]:
    r = sh(["gh", "issue", "list", "--state", "open", "--label", "agent:queue",
            "--json", "number,title,body,labels,createdAt", "--limit", "100"])
    try:
        issues = json.loads(r.stdout or "[]")
    except ValueError:
        return []
    now = time.time() if now is None else now
    queued_g1 = {row.get("number") for row in capacity.queued() if row.get("number") is not None}
    out = []
    for i in issues:
        names = {l["name"] for l in i.get("labels", [])}
        # Терминальные/служебные состояния: задача не берётся снова.
        if names & {"agent:wip", "agent:waiting-review", "escalation"}:
            continue
        if i["number"] in queued_g1:
            continue  # уже в очереди G1zm0: терминально для локального слота
        _, nxt = attempts_state(i["number"])
        if nxt and nxt > now:
            continue  # exponential backoff после отказа
        where = ""
        severity = ""
        for line in (i.get("body") or "").splitlines():
            if line.startswith("where: "):
                where = line.split(":", 1)[1].strip().split(":")[0].strip()
            elif line.startswith("severity: "):
                severity = line.split(":", 1)[1].strip().lower()
        out.append({
            "number": i["number"], "title": i["title"], "where": where,
            "severity": severity, "body": i.get("body") or "",
            "labels": [l["name"] for l in i.get("labels", []) if isinstance(l, dict)],
            "score": priority_score(severity, i.get("createdAt", ""), now),
        })
    out.sort(key=lambda x: (-x["score"], x["number"]))
    return out


def reclaim_stale_wip(dry: bool = False, now: float | None = None) -> list[int]:
    """Возвращает в очередь задачи, застрявшие в agent:wip без живого слота."""
    now = time.time() if now is None else now
    r = sh(["gh", "issue", "list", "--state", "open", "--label", "agent:wip",
            "--json", "number,title,updatedAt,labels", "--limit", "100"])
    try:
        issues = json.loads(r.stdout or "[]")
    except ValueError:
        return []
    live = {b.get("issue") for b in inflight() if b.get("issue")}
    reclaimed: list[int] = []
    for i in issues:
        num = i["number"]
        if num in live:
            continue
        try:
            ts = datetime.fromisoformat((i.get("updatedAt") or "").replace("Z", "+00:00")).timestamp()
        except ValueError:
            ts = 0.0
        if (now - ts) / 60 < WIP_STALE_MIN:
            continue
        reclaimed.append(num)
        say(f"reclaim: issue #{num} завис в agent:wip {(now - ts) / 60:.0f} мин — возвращаю в очередь")
        if dry:
            continue
        n, _ = attempts_state(num)
        n += 1
        if n >= ATTEMPTS_CAP:
            sh(["gh", "issue", "edit", str(num), "--remove-label", "agent:queue",
                "--remove-label", "agent:wip", "--remove-label", "agent:waiting-review",
                "--add-label", "escalation"])
            sh(["gh", "issue", "comment", str(num), "--body",
                f"Супервизор: слот пропал в agent:wip, попыток {n}/{ATTEMPTS_CAP} — задача снята с очереди, нужен разбор владельцем/planner."])
            for f in (STATE / "attempts" / str(num), STATE / "attempts" / f"{num}.next"):
                try:
                    f.unlink()
                except OSError:
                    pass
        else:
            delay = min(RETRY_BASE_MIN << (n - 1), 60)
            (STATE / "attempts").mkdir(parents=True, exist_ok=True)
            (STATE / "attempts" / str(num)).write_text(f"{n}\n")
            (STATE / "attempts" / f"{num}.next").write_text(f"{int(now + delay * 60)}\n")
            sh(["gh", "issue", "edit", str(num), "--remove-label", "agent:wip",
                "--add-label", "agent:queue"])
            sh(["gh", "issue", "comment", str(num), "--body",
                f"Супервизор: слот пропал в agent:wip — возвращаю в agent:queue (попытка {n}/{ATTEMPTS_CAP}, пауза {delay} мин)."])
    return reclaimed

def inflight() -> list[dict]:
    res = []
    for n in range(1, SLOTS + 1):
        if not slot_free(n):
            st = slot_state(n)
            if st:
                res.append({"slot": n, **st})
    return res


def conflicting(cand: dict, busy: list[dict]) -> bool:
    """Две задачи в одну и ту же область одновременно не берём."""
    w = cand.get("where") or ""
    if not w:
        return False
    for b in busy:
        bw = b.get("where") or ""
        if bw and (w == bw or w.startswith(bw + "/") or bw.startswith(w + "/")):
            return True
    return False


def spawn(n: int, issue: int, where: str, dry: bool) -> bool:
    say(f"слот {n}: беру issue #{issue}" + (f" ({where})" if where else ""))
    if dry:
        return True
    if not SLOT_RUN.exists():
        say(f"слот {n}: нет {SLOT_RUN} — запуск невозможен")
        return False
    # wip ставим ДО старта процесса: иначе быстрый rc=2 успевал снять wip,
    # а супервизор потом возвращал его навсегда (утечка состояния).
    sh(["gh", "issue", "edit", str(issue), "--add-label", "agent:wip"])
    write_slot_state(n, {"issue": issue, "where": where, "model": MODEL,
                         "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    try:
        subprocess.Popen([str(SLOT_RUN), str(n), str(issue)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
    except OSError as e:
        say(f"слот {n}: не удалось запустить: {e}")
        sh(["gh", "issue", "edit", str(issue), "--remove-label", "agent:wip"])
        try:
            slot_state_path(n).unlink()
        except OSError:
            pass
        return False
    return True


def fill_slots(dry: bool) -> int:
    free = [n for n in range(1, SLOTS + 1) if slot_free(n)]
    busy = inflight()
    load1 = capacity.read_load()
    alert = capacity.read_alert()
    budget_ok = spend_today() < DAILY_BUDGET
    if not free:
        say(f"слоты заняты: {', '.join(str(b['slot']) + '→#' + str(b.get('issue')) for b in busy)}")
    if not budget_ok:
        say(f"дневной бюджет LLM исчерпан: ${spend_today():.2f} / ${DAILY_BUDGET:.2f} — локальные слоты не запускаю")
    cands = candidates()
    if not cands:
        say("очередь пуста — слоты свободны")
        return 0
    started = 0
    busy_slots = SLOTS - len(free)
    g1_url = None
    already_queued = {row.get("number") for row in capacity.queued()
                      if row.get("number") is not None}
    for cand in cands:
        if cand["number"] in already_queued:
            continue  # уже ждёт G1zm0: локально не запускаем
        decision = capacity.decide(cand, load1=load1, alert=alert,
                                   busy_slots=busy_slots, total_slots=SLOTS)
        if decision == "escalate":
            say(f"escalate: issue #{cand['number']} — секреты/деньги/доступы, "
                f"не делегирую и не запускаю (нужно решение владельца)")
            continue
        if decision == "g1zm0":
            if dry:
                say(f"[dry-run] G1zm0: issue #{cand['number']} → очередь (без записи)")
                continue
            if g1_url is None:
                g1_url = capacity.choose_url()
            path = capacity.enqueue(cand, url=g1_url,
                                    reason=f"load={load1:.1f} alert={int(alert)} "
                                           f"slots={busy_slots}/{SLOTS}")
            if path:
                already_queued.add(cand["number"])
                say(f"G1zm0: issue #{cand['number']} → очередь {path} "
                    f"(environmentId {capacity.G1ZM0_ENVIRONMENT_ID}, url {g1_url})")
            continue
        if decision == "defer":
            say(f"defer: issue #{cand['number']} — локальное дерево ждёт "
                f"(load {load1:.1f}{', ALERT' if alert else ''}, слоты {busy_slots}/{SLOTS})")
            continue
        if not free or not budget_ok:
            continue
        if any(b.get("issue") == cand["number"] for b in busy):
            continue
        if conflicting(cand, busy):
            continue
        n = free.pop(0)
        if spawn(n, cand["number"], cand.get("where", ""), dry):
            busy.append({"slot": n, "issue": cand["number"], "where": cand.get("where", "")})
            busy_slots += 1
            started += 1
    if not started:
        say("очередь пуста — слоты свободны" if free and budget_ok else "слоты не запущены")
    return started


def prune_worktrees(dry: bool) -> None:
    """Сносит worktree, в которых не осталось живых слотов."""
    r = sh(["git", "worktree", "list", "--porcelain"])
    cur, entries = None, []
    for line in (r.stdout or "").splitlines():
        if line.startswith("worktree "):
            cur = line.split(" ", 1)[1]
        elif line == "" and cur:
            entries.append(cur)
            cur = None
    if cur:
        entries.append(cur)
    for e in entries:
        if not e.startswith(str(WORKTREES)):
            continue
        # каталоги слотов (slot-N) постоянные: в них живёт кэш сборки
        if re.fullmatch(r"slot-\d+", Path(e).name):
            continue
        say(f"prune: удаляю worktree {e}")
        if not dry:
            sh(["git", "worktree", "remove", "--force", e])
    if not dry:
        sh(["git", "worktree", "prune"])


# --------------------------------------------------------------- tick

def _gh(args: list[str]) -> str:
    return sh(["gh", *args], timeout=120).stdout


def close_merged(dry: bool = False) -> int:
    """Закрывает issue, чьи PR уже смержены в `n2s`.

    GitHub НЕ закрывает их сам: `Closes #N` срабатывает только для PR в
    default-ветку (`main`), а конвейер целится в `n2s`. Без этого шага issue
    копились бы вечно, а панель показывала бы сделанное как «в очереди».
    """
    out = _gh(["pr", "list", "--state", "merged", "--base", "n2s", "--limit", "20",
              "--json", "number,body,mergeCommit"])
    try:
        prs = json.loads(out or "[]")
    except json.JSONDecodeError:
        return 0
    closed = 0
    for pr in prs:
        pattern = r"(?:Closes|Fixes|Resolves)\s+#(\d+)"
        for n in sorted(set(re.findall(pattern, pr.get("body") or ""))):
            st = _gh(["issue", "view", n, "--json", "state", "--jq", ".state"]).strip()
            if st != "OPEN":
                continue
            sha = ((pr.get("mergeCommit") or {}).get("oid") or "")[:7]
            say(f"PR #{pr['number']} смержен ({sha}) -> закрываю issue #{n}")
            if dry:
                continue
            _gh(["issue", "comment", n, "--body",
                f"Смержено: PR #{pr['number']} ({sha}) в ветку `n2s`."])
            _gh(["issue", "close", n])
            closed += 1
    return closed


def tick(dry: bool) -> int:
    problems = doctor()
    if problems:
        report_problems(problems)
        return 1

    sess = live_sessions()
    say(f"сессии: процессов {len(sess['procs'])}, свежих транскриптов {len(sess['jsonl'])}"
        + (f" ({sess['jsonl'][0]['file'][:8]}… {sess['jsonl'][0]['age_min']} мин)" if sess['jsonl'] else ""))

    ready = handle_leftovers(sess, dry)
    prune_worktrees(dry)
    reclaimed = reclaim_stale_wip(dry)
    if reclaimed:
        say(f"reclaim: возвращено в очередь {len(reclaimed)} задач(и): {reclaimed}")

    if ready:
        fill_slots(dry)
    else:
        say("слоты не заполняю: дерево занято (см. выше)")

    close_merged(dry)

    if not dry:
        sh(["python3", "scripts/agent/status.py", "--publish"], timeout=180)
        sh(["python3", "scripts/agent/learn.py", "--apply"], timeout=180)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["tick", "doctor", "sessions", "leftovers", "slots", "prune", "reclaim-wip", "close-merged"])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if args.cmd == "tick":
        return tick(args.dry_run)
    if args.cmd == "doctor":
        p = doctor()
        print("doctor: проблем нет" if not p else f"doctor: {len(p)} проблем")
        return 0 if not p else 1
    if args.cmd == "sessions":
        print(json.dumps(live_sessions(), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "leftovers":
        print(json.dumps([{"path": p, "age_min": round((time.time() - newest_mtime(p)) / 60, 1)}
                          for p in dirty_paths()], ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "slots":
        print(json.dumps({"slots": SLOTS, "free": [n for n in range(1, SLOTS + 1) if slot_free(n)],
                          "busy": inflight(), "spend_today": round(spend_today(), 3),
                          "daily_budget": DAILY_BUDGET}, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "close-merged":
        print(f"закрыто issue: {close_merged(dry=args.dry_run)}")
        return 0
    if args.cmd == "prune":
        prune_worktrees(args.dry_run)
        return 0
    if args.cmd == "reclaim-wip":
        print(json.dumps(reclaim_stale_wip(dry=args.dry_run), ensure_ascii=False))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
