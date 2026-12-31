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
# Потолок моделей — у провайдера (9router); локальный лимит по умолчанию выключен.
DAILY_BUDGET = float(os.environ.get("N2S_DAILY_BUDGET") or "inf")
MIN_FREE_GB = float(os.environ.get("N2S_MIN_FREE_GB", "5"))
MODEL = os.environ.get("N2S_AGENT_MODEL", "sonnet")
SLOT_RUN = Path(os.environ.get("N2S_SLOT_RUN", str(REPO / "scripts" / "agent" / "slot-run.sh")))
IDENTITY = ["-c", "user.name=mytab0r", "-c", "user.email=mytab0r@users.noreply.github.com"]
# Гигиена диска и git: все корни worktree и пороги TTL (docs/storage-hygiene.md).
T3_WORKTREES = Path(os.environ.get("N2S_T3_WORKTREES", "/mnt/data/t3/worktrees"))  # machine-scan: allow
WORKTREE_TTL_DAYS = int(os.environ.get("N2S_WORKTREE_TTL_DAYS", "14"))
BRANCH_TTL_DAYS = int(os.environ.get("N2S_BRANCH_TTL_DAYS", "14"))
SALVAGE_TTL_DAYS = int(os.environ.get("N2S_SALVAGE_TTL_DAYS", "3"))
CARGO_TARGET_DIRS = [Path(os.environ.get("N2S_CARGO_CACHE", "/mnt/data/caches/n2s-target"))]  # machine-scan: allow
CARGO_TARGET_MAX_GB = float(os.environ.get("N2S_CARGO_TARGET_MAX_GB", "60"))
CARGO_TARGET_AGE_DAYS = int(os.environ.get("N2S_CARGO_TARGET_AGE_DAYS", "7"))  # machine-scan: allow
TMP_TTL_DAYS = int(os.environ.get("N2S_TMP_TTL_DAYS", "3"))
TMP_PURGE_DIRS = [Path(os.environ.get("N2S_TMP_CACHE", "/mnt/data/caches/tmp"))]  # machine-scan: allow
TMP_PURGE_TREES = [Path(os.environ.get("N2S_ACCEPT_DIR", "/mnt/data/n2s-lab/agent-accept"))]  # machine-scan: allow
# /mnt/data/tmp/flash_rec — ddrescue-образы владельца, не кэш панели: не трогаем.  # machine-scan: allow
PROTECTED_BRANCHES = {"n2s", "main", "main-sync", "gh-pages", "HEAD"}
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


def gh_ok(cmd: list[str], retries: int = 3, pause: float = 2.0, timeout: int = 30) -> bool:
    """True, если команда gh удалась хотя бы раз (переиспытание на транзиентный сетевой сбой).

    Пауза только между попытками — после последней неудачи возвращаем False без лишней спячки.
    """
    last = retries - 1
    for i in range(retries):
        if sh(cmd, timeout=timeout).returncode == 0:
            return True
        if i < last:
            time.sleep(pause)
    return False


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
    elif not gh_ok(["gh", "auth", "status"]):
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


def candidates(now: float | None = None) -> list[dict] | None:
    """None — gh не ответил (сеть), пустой список — очередь пуста."""
    r = sh(["gh", "issue", "list", "--state", "open", "--label", "agent:queue",
            "--json", "number,title,body,labels,createdAt", "--limit", "100"])
    try:
        if r.returncode != 0:
            raise ValueError(r.stderr.strip())
        issues = json.loads(r.stdout or "[]")
    except ValueError as e:
        say(f"очередь не прочитана (gh): {str(e)[:120]}")
        return None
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
    budget_ok = DAILY_BUDGET == float("inf") or spend_today() < DAILY_BUDGET
    if not free:
        say(f"слоты заняты: {', '.join(str(b['slot']) + '→#' + str(b.get('issue')) for b in busy)}")
    if not budget_ok:
        say(f"дневной бюджет LLM исчерпан: ${spend_today():.2f} / ${DAILY_BUDGET:.2f} — локальные слоты не запускаю")
    cands = candidates()
    if cands is None:
        return 0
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


def _worktree_entries() -> list[dict]:
    """Разбор `git worktree list --porcelain` в словари path/branch/head/detached."""
    r = sh(["git", "worktree", "list", "--porcelain"])
    entries, cur = [], {}
    for line in (r.stdout or "").splitlines():
        if not line.strip():
            if cur:
                entries.append(cur)
                cur = {}
            continue
        if line.startswith("worktree "):
            cur = {"path": line.split(" ", 1)[1], "branch": "", "head": "", "detached": False}
        elif line.startswith("branch "):
            cur["branch"] = line.split(" ", 1)[1].removeprefix("refs/heads/")
        elif line.startswith("HEAD "):
            cur["head"] = line.split(" ", 1)[1]
        elif line.strip() == "detached":
            cur["detached"] = True
    if cur:
        entries.append(cur)
    return entries

def live_process_cwds() -> set[str]:
    """cwd всех живых процессов (включая T3/claude вне REPO) — worktree с ними не трогаем."""
    out: set[str] = set()
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            out.add(os.readlink(p / "cwd"))
        except OSError:
            continue
    return out

def _wt_alive(path: str, cwds: set[str]) -> bool:
    real = str(Path(path).resolve())
    real_cwds = (str(Path(c).resolve()) for c in cwds)
    return any(c == real or c.startswith(real + os.sep) for c in real_cwds)

def _wt_dirty(path: str) -> bool:
    if not Path(path).is_dir():
        return False
    return bool((sh(["git", "-C", path, "status", "--porcelain"]).stdout or "").strip())

def _commit_ts(sha: str) -> float:
    r = sh(["git", "log", "-1", "--format=%ct", sha])
    try:
        return float((r.stdout or "").strip())
    except ValueError:
        return 0.0

def _in_worktree_roots(path: Path) -> bool:
    # git worktree list отдаёт физические пути: сравниваем через resolve (TMPDIR может быть симлинком)
    path = path.resolve()
    roots = [WORKTREES, REPO / ".claude" / "worktrees", T3_WORKTREES]
    for root in roots:
        try:
            path.relative_to(root.resolve())
            return True
        except ValueError:
            continue
    return False

def worktree_dead_reason(entry: dict, merged: set[str], cwds: set[str], now: float,
                         merged_branches: set[str] | None = None) -> str:
    """Пустая строка — worktree живой; иначе причина, по которой его можно снести.

    merged — sha влитых коммитов; squash-мерж ловим по имени ветки через merged_branches.
    """
    path = Path(entry["path"])
    if not path.is_dir():
        return "каталога уже нет"
    if _wt_alive(str(path), cwds):
        return ""
    if _wt_dirty(str(path)):
        return ""
    head = entry.get("head") or ""
    branch = entry.get("branch") or ""
    if head and (head in merged or sh(["git", "merge-base", "--is-ancestor", head, "origin/n2s"]).returncode == 0):
        return "коммит влит в n2s"
    if branch and merged_branches and branch in merged_branches:
        return "ветка влита через PR"
    ts = _commit_ts(head) if head else 0.0
    if not ts:
        return ""  # возраст неизвестен — не трогаем
    age_days = (now - ts) / 86400
    if age_days > WORKTREE_TTL_DAYS:
        return f"старше {WORKTREE_TTL_DAYS} дн ({age_days:.0f})"
    return ""

def prune_worktrees(dry: bool) -> list[str]:
    """Сносит мёртвые worktree во всех корнях (WORKTREES, .claude/worktrees, t3/worktrees).

    Живые (процесс с cwd внутри), грязные и постоянные slot-N не трогаем.
    """
    cwds = live_process_cwds()
    now = time.time()
    merged: set[str] = set()
    r = sh(["git", "branch", "--merged", "origin/n2s", "--format=%(objectname)"])
    merged = set((r.stdout or "").split())
    merged_branches = set((sh(["git", "branch", "--merged", "origin/n2s",
                              "--format=%(refname:short)"]).stdout or "").splitlines())
    pr_merged = _merged_pr_heads() or set()
    removed: list[str] = []
    for e in _worktree_entries():
        p = Path(e["path"])
        if p.resolve() == REPO.resolve() or not _in_worktree_roots(p):
            continue
        # каталоги слотов (slot-N) постоянные: в них живёт кэш сборки
        if p.resolve().parent == WORKTREES.resolve() and re.fullmatch(r"slot-\d+", p.name):
            continue
        reason = worktree_dead_reason(e, merged, cwds, now, merged_branches | pr_merged)
        if not reason:
            continue
        say(f"prune: удаляю worktree {p} ({reason})")
        if not dry:
            sh(["git", "worktree", "remove", "--force", str(p)], timeout=300)
        removed.append(str(p))
    if not dry:
        sh(["git", "worktree", "prune"])
    return removed

def _open_pr_heads() -> set[str] | None:
    """head-ветки открытых PR; None при сбое gh — устаревшие неархивные ветки не удаляем."""
    r = sh(["gh", "pr", "list", "--state", "open", "--json", "headRefName", "--limit", "200"], timeout=60)
    if r.returncode != 0:
        return None
    try:
        return {x["headRefName"] for x in json.loads(r.stdout or "[]")}
    except (ValueError, KeyError, TypeError):
        return None

def _merged_pr_heads() -> set[str] | None:
    """head-ветки смерженных PR (squash-мерж не является предком n2s). None при сбое gh."""
    r = sh(["gh", "pr", "list", "--state", "merged", "--limit", "200",
            "--json", "headRefName"], timeout=60)
    if r.returncode != 0:
        return None
    try:
        return {x["headRefName"] for x in json.loads(r.stdout or "[]")}
    except (ValueError, KeyError, TypeError):
        return None

def _archive_tag(branch: str, sha: str) -> bool:
    tag = f"archive/{branch}"
    if sh(["git", "rev-parse", "--verify", "-q", f"refs/tags/{tag}"]).returncode == 0:
        return True
    return sh(["git", "tag", tag, sha]).returncode == 0

def prune_branches(dry: bool = False, now: float | None = None,
                   open_heads: set[str] | None = None,
                   merged_heads: set[str] | None = None) -> list[str]:
    """Удаляет влитые в origin/n2s ветки и архивирует+удаляет устаревшие (> TTL).

    Перед удалением неархивной ветки ставится тег archive/<branch>; защищённые
    ветки (n2s/main/main-sync/gh-pages), текущая, занятые worktree и PR — не трогаем.
    """
    now = time.time() if now is None else now
    if open_heads is None:
        open_heads = _open_pr_heads()
    if merged_heads is None:
        merged_heads = _merged_pr_heads() or set()
    current = (sh(["git", "branch", "--show-current"]).stdout or "").strip()
    wt_branches = {e["branch"] for e in _worktree_entries() if e.get("branch")}
    merged_local = set((sh(["git", "branch", "--merged", "origin/n2s",
                           "--format=%(refname:short)"]).stdout or "").splitlines())
    merged_remote = set((sh(["git", "branch", "-r", "--merged", "origin/n2s",
                            "--format=%(refname:short)"]).stdout or "").splitlines())
    removed: list[str] = []
    local = sh(["git", "for-each-ref", "refs/heads",
                "--format=%(refname:short) %(objectname)"]).stdout or ""
    for line in local.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        br, sha = parts
        if br in PROTECTED_BRANCHES or br == current or br in wt_branches:
            continue
        reason = ""
        if br in merged_local or br in merged_heads:
            reason = "влита в n2s"
        elif open_heads is not None and br not in open_heads:
            ts = _commit_ts(sha)
            ttl = SALVAGE_TTL_DAYS if br.startswith("salvage/") else BRANCH_TTL_DAYS
            if ts and (now - ts) / 86400 > ttl:
                if not dry and not _archive_tag(br, sha):
                    say(f"prune-branches: не удалось поставить тег archive/{br} — оставляю")
                    continue
                reason = f"старше {ttl} дн → archive/{br}"
        if not reason:
            continue
        say(f"prune-branches: удаляю локальную {br} ({reason})")
        if not dry:
            sh(["git", "branch", "-D", br])
        removed.append(br)
    remote = sh(["git", "for-each-ref", "refs/remotes/origin",
                 "--format=%(refname:short) %(objectname)"]).stdout or ""
    batch_delete: list[str] = []
    for line in remote.splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] in ("origin/HEAD",):
            continue
        ref, sha = parts
        br = ref.removeprefix("origin/")
        if br in PROTECTED_BRANCHES or br in wt_branches:
            continue
        reason = ""
        if ref in merged_remote or br in merged_remote or br in merged_heads:
            reason = "влита в n2s"
        elif open_heads is not None and br not in open_heads:
            ts = _commit_ts(sha)
            ttl = SALVAGE_TTL_DAYS if br.startswith("salvage/") else BRANCH_TTL_DAYS
            if ts and (now - ts) / 86400 > ttl:
                reason = f"старше {ttl} дн → archive/{br}"
                if not dry:
                    if not _archive_tag(br, sha) or sh(["git", "push", "-q", "origin",
                            f"refs/tags/archive/{br}"], timeout=120).returncode != 0:
                        say(f"prune-branches: тег archive/{br} не запушен — {ref} оставляю")
                        continue
        if not reason:
            continue
        say(f"prune-branches: удаляю удалённую {ref} ({reason})")
        if reason == "влита в n2s":
            batch_delete.append(br)
        elif not dry:
            sh(["git", "push", "-q", "origin", "--delete", br], timeout=120)
        removed.append(ref)
    for i in range(0, len(batch_delete), 50):
        chunk = batch_delete[i:i + 50]
        if not dry:
            sh(["git", "push", "-q", "origin", *[f":refs/heads/{b}" for b in chunk]], timeout=300)
    return removed

def _dir_size_gb(path: Path) -> float:
    r = sh(["du", "-sk", str(path)], timeout=300)
    try:
        return int((r.stdout or "0").split()[0]) / 1024 ** 2
    except (ValueError, IndexError):
        return 0.0

def _worktree_target_dirs() -> list[Path]:
    """target-каталоги внутри worktree (WORKTREES/* и .claude/worktrees/*).

    Кэш сборки общий (/mnt/data/caches/n2s-target  # machine-scan: allow), у каждого worktree свой подкаталог wt-<hash>
    строит холодный target прямо в worktree — тот и чистим, не жалея: общий кэш
    не теряется.
    """
    out: list[Path] = []
    for root in (WORKTREES, REPO / ".claude" / "worktrees"):
        if not root.is_dir():
            continue
        for wt in root.iterdir():
            t = wt / "target"
            if t.is_dir():
                out.append(t)
    return out


def _remove_tree(path: Path, dry: bool = False) -> None:
    """Удаляет файл/дерево, игнорируя занятость и ошибки прав — не падать."""
    if dry:
        return
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
    except OSError:
        pass


def _prune_shared_cache(d: Path, dry: bool) -> None:
    """Общий кэш не обнулять: инкрементное целиком, старые файлы — по возрасту.

    одна проходка достаточно; cargo clean общего кэша не вызывается даже если
    после чистки размер всё ещё выше лимита (холодная сборка слота дешевле,
    чем потеря всего кэша).
    """
    # target-каталоги пути worktree: wt-<hash>/ (scripts/agent/cargo-target.sh)
    for root in [d, *sorted(d.glob("wt-*"))]:
        for prof in ("debug", "release"):
            inc = root / prof / "incremental"
            if inc.is_dir():
                _remove_tree(inc, dry)
        now = time.time()
        for prof in ("debug", "release"):
            for name in ("deps", "build", ".fingerprint"):
                p = root / prof / name
                if not p.exists():
                    continue
                for child in p.iterdir():
                    try:
                        age_d = (now - child.stat().st_mtime) / 86400
                    except OSError:
                        continue
                    if age_d > CARGO_TARGET_AGE_DAYS:
                        _remove_tree(child, dry)
    gb = _dir_size_gb(d)
    if gb > CARGO_TARGET_MAX_GB:
        say(f"prune-caches: {d} {gb:.1f} GB > {CARGO_TARGET_MAX_GB} GB после чистки по возрасту — cargo clean не вызываю")


def prune_caches(dry: bool = False) -> list[str]:
    """Ограничивает общий cargo-кэш по возрасту и удаляет локальные target целиком."""
    freed: list[str] = []
    # общий кэш (check.sh/CI) — чистка по возрасту, никогда cargo clean целиком
    for d in CARGO_TARGET_DIRS:
        if not d.is_dir():
            continue
        if _dir_size_gb(d) <= CARGO_TARGET_MAX_GB:
            continue
        say(f"prune-caches: {d} {_dir_size_gb(d):.1f} GB > {CARGO_TARGET_MAX_GB} GB → чистка по возрасту")
        if not dry:
            _prune_shared_cache(d, dry)
        freed.append(str(d))
    # локальные target в worktree и корне репо — не нужны, общий кэш есть.
    for d in [REPO / "target", *_worktree_target_dirs()]:
        if not d.is_dir():
            continue
        say(f"prune-caches: {d} → удаляю целиком")
        if not dry:
            _remove_tree(d, dry)
        freed.append(str(d))
    now = time.time()
    for d in TMP_PURGE_DIRS:
        if not d.is_dir():
            continue
        for child in d.iterdir():
            try:
                age_d = (now - child.stat().st_mtime) / 86400
            except OSError:
                continue
            if age_d <= TMP_TTL_DAYS:
                continue
            say(f"prune-caches: tmp {child} старше {TMP_TTL_DAYS} дн ({age_d:.0f}) → удаляю")
            if not dry:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
            freed.append(str(child))
    for d in TMP_PURGE_TREES:
        if not d.is_dir():
            continue
        try:
            age_d = (now - d.stat().st_mtime) / 86400
        except OSError:
            continue
        if age_d <= TMP_TTL_DAYS:
            continue
        say(f"prune-caches: каталог {d} старше {TMP_TTL_DAYS} дн ({age_d:.0f}) → удаляю")
        if not dry:
            shutil.rmtree(d, ignore_errors=True)
        freed.append(str(d))
    return freed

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
    prune_branches(dry)
    return closed


def tick(dry: bool) -> int:
    prune_caches(dry)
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
    ap.add_argument("cmd", choices=["tick", "doctor", "sessions", "leftovers", "slots", "prune",
                                    "prune-branches", "prune-caches", "reclaim-wip", "close-merged"])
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
                          "daily_budget": None if DAILY_BUDGET == float("inf") else DAILY_BUDGET}, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "close-merged":
        print(f"закрыто issue: {close_merged(dry=args.dry_run)}")
        return 0
    if args.cmd == "prune":
        prune_worktrees(args.dry_run)
        prune_branches(dry=args.dry_run)
        prune_caches(args.dry_run)
        return 0
    if args.cmd == "prune-branches":
        print(json.dumps(prune_branches(dry=args.dry_run), ensure_ascii=False))
        return 0
    if args.cmd == "prune-caches":
        print(json.dumps(prune_caches(args.dry_run), ensure_ascii=False))
        return 0
    if args.cmd == "reclaim-wip":
        print(json.dumps(reclaim_stale_wip(dry=args.dry_run), ensure_ascii=False))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
