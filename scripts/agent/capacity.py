#!/usr/bin/env python3
"""Ёмкость proxmox: локальный слот или делегирование на linked-окружение G1zm0.

Решение владельца 23.12: прокси/агенты на proxmox распределяют нагрузку на
Windows-хост G1zm0 (environmentId ниже), а не тащат всё локально. Модуль
детерминированный: вход — load1, ALERT в orphan-reaper, занятость слотов и
признак «задаче нужно локальное дерево репозитория».
"""
from __future__ import annotations

import fcntl
import json
import math
import os
import re
import time
import urllib.request
from pathlib import Path

# Адреса/идентификаторы конкретной машины — не в коде, а в окружении
# (/opt/hermes-ops/agent.env). Дефолты ниже — только для этой инсталляции.
G1ZM0_ENVIRONMENT_ID = os.environ.get("N2S_G1ZM0_ENV_ID", "")  # machine-scan: allow
G1ZM0_URL = os.environ.get("N2S_G1ZM0_URL", "")  # machine-scan: allow
G1ZM0_FALLBACK_URL = os.environ.get("N2S_G1ZM0_FALLBACK_URL", "")  # machine-scan: allow
LOCAL_ROOT = os.environ.get("N2S_REPO", "/mnt/data/n2s-lab/src")  # machine-scan: allow
LOAD_THRESHOLD = float(os.environ.get("N2S_LOAD_THRESHOLD", "8"))
WINDOWS_RE = re.compile(
    r"(?i)(?<![a-z0-9])(windows|winpe|win-recovery|powershell|firewall|uac)(?![a-z0-9])")
RESTRICTED_RE = re.compile(
    r"(?i)(?:\bсекрет\w*|\bтокен\w*|\bпарол\w*|\bденеж\w*|\bоплат\w*|"
    r"\bдоступ(?:ы|ов|ам|ами|ах)?\b|\bsecret\w*|\btoken\w*|\bpassword\b|"
    r"\bpasswd\b|\bcredential\w*|\bapi[ -]?key\w*|\bprivate[ -]?key\w*|"
    r"\bmoney\b|\bpayment\w*|\bbilling\b|\baccess\b)")
HEAVY_LABELS = ("delegate:g1zm0", "heavy-build")
# Hygiene: remove "секреты не ..." и другие гигиенические обороты про секреты
# ("без секретов", "маскирование секретов", "отсутствие секретов", "утечка секретов")
# так, чтобы они не triggering restricted.
HYGIENE_RE = re.compile(
    r"(?i)(?:\bсекрет\w*\s+не\s+(?:пиш\w*|в\b|попада\w*|выводи\w*|логир\w*|печат\w*|храни\w*|уход\w*)|"
    r"\b(?:без|маскирован\w*|отсутстви\w*|утеч\w*)\s+секрет\w*)")

def state_dir() -> Path:
    return Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))

def queue_path() -> Path:
    return state_dir() / "g1zm0-queue.jsonl"

def read_load(path: Path | None = None) -> float:
    """load1 из /proc/loadavg; нет/битый файл — 0.0, NaN/inf — inf (сигнал перегрузки)."""
    p = Path(path) if path else Path("/proc/loadavg")
    try:
        v = float(p.read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0
    return v if math.isfinite(v) else float("inf")

def read_alert(path: Path | None = None, lines: int = 20) -> bool:
    """ALERT в последних строках orphan-reaper; читает только хвост файла."""
    p = Path(path) if path else Path("/var/log/orphan-reaper.log")
    try:
        with p.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 8192))
            tail = fh.read().decode("utf-8", "ignore").splitlines()[-lines:]
    except OSError:
        return False
    return any("ALERT" in line for line in tail)

def _labels(task: dict) -> list[str]:
    raw = task.get("labels") or []
    out = []
    for item in raw:
        name = item.get("name") if isinstance(item, dict) else item
        if name:
            out.append(str(name).lower())
    return out

def _text(task: dict) -> str:
    return " ".join([str(task.get("title") or ""), *_labels(task)])

def is_windows_task(task: dict) -> bool:
    labels = _labels(task)
    if any(x in labels for x in ("windows", "winpe", "win-recovery", "powershell")):
        return True
    return bool(WINDOWS_RE.search(_text(task)))

def is_restricted_task(task: dict) -> bool:
    """Секреты/токены/деньги/доступы: только эскалация владельцу, не G1zm0."""
    text = " ".join([_text(task), str(task.get("body") or "")])
    # Remove hygienic "секреты не ..." phrases first
    text = HYGIENE_RE.sub(" ", text)
    return bool(RESTRICTED_RE.search(text))

def is_heavy_delegable(task: dict) -> bool:
    labels = _labels(task)
    if any(x in labels for x in HEAVY_LABELS):
        return True
    return bool(re.search(r"(?i)(?<![a-z0-9])(delegate:g1zm0|heavy-build)(?![a-z0-9])",
                          str(task.get("title") or "")))

def _is_repo_path(path: str) -> bool:
    p = path.strip().strip("`")
    if not p:
        return False
    if p.startswith("\\\\") or p.startswith("//"):
        return False  # UNC \\host\share — не локальное дерево
    if p.startswith(LOCAL_ROOT):
        return True
    if p.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", p):
        return False  # абсолютный путь вне репозитория
    return True  # относительный путь = файл репозитория на proxmox

def _allowed_paths(task: dict) -> list[str] | None:
    paths = task.get("allowed_paths")
    if paths is None:
        m = re.search(r"allowed_paths\**\s*:\s*\**\s*`?([^`\n]+)`?",
                      str(task.get("body") or ""), re.I)
        paths = m.group(1) if m else None
    if paths is None:
        return None
    if isinstance(paths, str):
        paths = [x.strip() for x in paths.replace(",", " ").split() if x.strip()]
    return list(paths)

def task_needs_local_tree(task: dict) -> bool:
    """Нужно ли задаче локальное дерево /mnt/data/n2s-lab/src на proxmox."""
    paths = _allowed_paths(task)
    if paths:
        return any(_is_repo_path(p) for p in paths)
    labels = _labels(task)
    title = str(task.get("title") or "").lower()
    if "audit-only" in labels or "audit-only" in title:
        return False
    if is_windows_task(task):
        return False
    return True

def decide(task: dict, *, load1: float = 0.0, alert: bool = False,
           busy_slots: int = 0, total_slots: int = 2) -> str:
    """local | g1zm0 | defer | escalate.

    Правки локального дерева репозитория — никогда g1zm0 (кроме явной метки
    `delegate:g1zm0`/`heavy-build` при перегрузке: сборка/read-only прогон).
    """
    if is_restricted_task(task):
        return "escalate"
    overloaded = (not math.isfinite(load1)) or load1 > LOAD_THRESHOLD or alert
    if not task_needs_local_tree(task):
        if is_windows_task(task) or overloaded or busy_slots >= total_slots:
            return "g1zm0"
        return "local"
    if is_heavy_delegable(task) and overloaded:
        return "g1zm0"
    if overloaded or busy_slots >= total_slots:
        return "defer"
    return "local"

def _http_ok(url: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return 200 <= getattr(r, "status", 0) < 300
    except Exception:
        return False

def choose_url(probe=None) -> str:
    """Сначала https primary; на исключении/таймауте/non-2xx — LAN-фолбэк.

    Если недоступны оба, всё равно возвращает фолбэк: делегирование не отменяем.
    """
    if not (G1ZM0_URL or G1ZM0_FALLBACK_URL):
        return ""  # не настроено окружение — делегировать некуда
    probe = probe or _http_ok
    try:
        if probe(G1ZM0_URL):
            return G1ZM0_URL
    except Exception:
        pass
    try:
        probe(G1ZM0_FALLBACK_URL)
    except Exception:
        pass
    return G1ZM0_FALLBACK_URL

def _is_duplicate(line: str, num, title: str) -> bool:
    try:
        row = json.loads(line)
    except ValueError:
        return False
    if row.get("status") != "queued":
        return False
    if num is not None:
        return row.get("number") == num
    return row.get("title") == title

def enqueue(task: dict, *, reason: str = "", url: str = G1ZM0_URL,
            path: Path | None = None) -> Path | None:
    """Пишет задачу в персистентную очередь G1zm0 под flock; дубль не плодит."""
    if not url:
        return None  # адрес G1zm0 не настроен (env) — fail-closed, задачу не теряем
    path = Path(path) if path else queue_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    num = task.get("number")
    title = str(task.get("title") or "")
    with path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            fh.seek(0)
            if any(_is_duplicate(line, num, title) for line in fh.read().splitlines()):
                return None
            row = {
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "number": num,
                "title": title,
                "reason": reason,
                "environmentId": G1ZM0_ENVIRONMENT_ID,
                "url": url,
                "status": "queued",
            }
            fh.seek(0, os.SEEK_END)
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)
    return path

def queued(path: Path | None = None) -> list[dict]:
    p = Path(path) if path else queue_path()
    out = []
    if p.is_file():
        for line in p.read_text(errors="ignore").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("status") == "queued":
                out.append(row)
    return out
