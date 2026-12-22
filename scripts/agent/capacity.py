#!/usr/bin/env python3
"""Ёмкость proxmox: локальный слот или делегирование на linked-окружение G1zm0.

Решение владельца 23.12: прокси/агенты на proxmox распределяют нагрузку на
Windows-хост G1zm0 (environmentId ниже), а не тащат всё локально. Модуль
детерминированный: вход — load1, ALERT в orphan-reaper, занятость слотов и
признак «задаче нужно локальное дерево репозитория».
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from pathlib import Path

G1ZM0_ENVIRONMENT_ID = "db0a9629-239f-444c-bec0-9622f954eb33"
G1ZM0_URL = "https://t3-pc.pxbt.app"
G1ZM0_FALLBACK_URL = "http://192.168.1.144:3773"
LOCAL_ROOT = "/mnt/data/n2s-lab/src"
LOAD_THRESHOLD = 8.0
WINDOWS_MARKERS = ("windows", "winpe", "win-recovery", "powershell", "firewall", "uac")

def state_dir() -> Path:
    return Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))

def queue_path() -> Path:
    return state_dir() / "g1zm0-queue.jsonl"

def read_load(path: Path | None = None) -> float:
    """load1 из /proc/loadavg; нет/битый файл — 0.0 (нет сигнала перегрузки)."""
    p = Path(path) if path else Path("/proc/loadavg")
    try:
        return float(p.read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0

def read_alert(path: Path | None = None, lines: int = 20) -> bool:
    """ALERT в последних строках orphan-reaper; отсутствие файла = нет ALERT."""
    p = Path(path) if path else Path("/var/log/orphan-reaper.log")
    try:
        tail = p.read_text(errors="ignore").splitlines()[-lines:]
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

def is_windows_task(task: dict) -> bool:
    labels = _labels(task)
    if any(x in labels for x in ("windows", "winpe", "win-recovery", "powershell")):
        return True
    text = " ".join([str(task.get("title") or ""), *labels]).lower()
    return any(m in text for m in WINDOWS_MARKERS)

def _in_repo(path: str) -> bool:
    p = path.strip().strip("`")
    if not p:
        return False
    if p.startswith(LOCAL_ROOT):
        return True
    if p.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", p):
        return False
    return True  # относительный путь = файл репозитория на proxmox

def task_needs_local_tree(task: dict) -> bool:
    """Нужно ли задаче локальное дерево /mnt/data/n2s-lab/src на proxmox."""
    labels = _labels(task)
    title = str(task.get("title") or "").lower()
    if "audit-only" in labels or "audit-only" in title:
        return False
    if is_windows_task(task):
        return False
    paths = task.get("allowed_paths")
    if paths is None:
        m = re.search(r"allowed_paths\**\s*:\s*\**\s*`?([^`\n]+)`?",
                      str(task.get("body") or ""), re.I)
        paths = m.group(1) if m else None
    if isinstance(paths, str):
        paths = [x.strip() for x in paths.replace(",", " ").split() if x.strip()]
    if paths:
        return any(_in_repo(p) for p in paths)
    return True

def decide(task: dict, *, load1: float = 0.0, alert: bool = False,
           busy_slots: int = 0, total_slots: int = 2) -> str:
    """local | g1zm0 | defer. Локальные правки репозитория — никогда g1zm0."""
    if is_windows_task(task):
        return "g1zm0"
    if not task_needs_local_tree(task):
        if load1 > LOAD_THRESHOLD or alert or busy_slots >= total_slots:
            return "g1zm0"
        return "local"
    if load1 > LOAD_THRESHOLD or alert or busy_slots >= total_slots:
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

def enqueue(task: dict, *, reason: str = "", url: str = G1ZM0_URL,
            path: Path | None = None) -> Path | None:
    """Пишет задачу в персистентную очередь G1zm0; дубль одной issue не плодит."""
    path = Path(path) if path else queue_path()
    num = task.get("number")
    if num is not None and path.is_file():
        for line in path.read_text(errors="ignore").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("number") == num and row.get("status") == "queued":
                return None
    row = {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "number": num,
        "title": task.get("title", ""),
        "reason": reason,
        "environmentId": G1ZM0_ENVIRONMENT_ID,
        "url": url,
        "status": "queued",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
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
