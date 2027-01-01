#!/usr/bin/env python3
"""Автоматический review-гейт конвейера (роль reviewer, без LLM и человека).

Проверяет: границы diff (allowed_paths, запретные пути), evidence red→green,
саморевью агента (`SELF_REVIEW:`) и обязательный прогон `scripts/agent/check.sh --fast`.
Запускается раннером перед созданием PR и в CI (`agent-guard.yml`) для веток `task/*`.

  python3 scripts/agent/review.py --slug <slug> --base origin/n2s [--allowed rust/panel]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SELF_REVIEW_RE = re.compile(r"^\s*SELF_REVIEW:\s*(\S.*)$", re.M)
FORBIDDEN = (
    (re.compile(r"^cmd/"), "legacy-Go cmd/"),
    (re.compile(r"^internal/"), "legacy-Go internal/"),
    (re.compile(r"\.go$"), "legacy-Go *.go"),
    (re.compile(r"^go\.(mod|sum)$"), "legacy-Go go.mod/go.sum"),
    (re.compile(r"^dist/"), "generated dist/"),
    (re.compile(r"^target/"), "generated target/"),
    (re.compile(r"(^|/)node_modules/"), "generated node_modules/"),
    (re.compile(r"\.ipk$"), "бинарник *.ipk"),
    (re.compile(r"\.bak$"), "бэкап *.bak"),
    (re.compile(r"(^|/)(awg[0-9]*|store[0-9]*|store[0-9]*\.raw)\.json$"), "данные роутера"),
)

def _text(raw: str) -> str:
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return "\n".join(str(obj.get(k, "")) for k in ("result", "summary", "text"))
    except ValueError:
        pass
    return raw

SERVICE_PREFIXES = ("agents/evidence/", "agents/memory/", "agents/escalations/", "agents/tasks/")
SERVICE_FILES = ("CHANGELOG.md",)

def allowed_from_packet(root: Path, slug: str) -> str:
    try:
        text = (root / "agents" / "tasks" / f"{slug}.md").read_text()
    except OSError:
        return ""
    m = re.search(r"\*\*allowed_paths:\*\*\s*`([^`]+)`", text)
    return m.group(1).strip() if m else ""

def _allowed_list(allowed: str) -> list[str]:
    """"rust/, frontend/src/" — список путей через запятую (без ведущих/хвостовых /)."""
    return [a.strip().strip("/") for a in (allowed or "").split(",") if a.strip().strip("/")]


def validate_files(root: Path, files: list[str], allowed: str = "") -> list[str]:
    errors: list[str] = []
    allowed_raw = (allowed or "").strip().strip("/")
    prefixes = _allowed_list(allowed_raw)
    for f in files:
        for rx, why in FORBIDDEN:
            if rx.search(f):
                errors.append(f"{f}: запрещённый путь ({why})")
                break
        if prefixes and not any(f == a or f.startswith(a + "/") for a in prefixes) \
                and not f.startswith(SERVICE_PREFIXES) and f not in SERVICE_FILES:
            errors.append(f"{f}: вне allowed_paths `{allowed_raw}`")
    return errors

def validate_evidence(root: Path, slug: str) -> list[str]:
    p = root / "agents" / "evidence" / f"{slug}.json"
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        return [f"нет/битый evidence `agents/evidence/{slug}.json`"]
    if not (data.get("red_failed") and data.get("green_passed")):
        return [f"evidence `{slug}`: нужны red_failed=true и green_passed=true"]
    if data.get("weak"):
        return [f"evidence `{slug}`: слабое доказательство — {data['weak']}"]
    return []

def validate_self_review(raw: str) -> bool:
    return bool(SELF_REVIEW_RE.search(_text(raw or "")))

def self_review_text(raw: str) -> str:
    m = SELF_REVIEW_RE.search(_text(raw or ""))
    return m.group(1).strip() if m else ""

def self_review_source(root: Path, slug: str, agent_log: str = "") -> str:
    raw = ""
    log = Path(agent_log)
    if agent_log and not log.is_absolute():
        log = root / log
    if agent_log and log.is_file():
        raw = log.read_text(errors="ignore")
    if raw and SELF_REVIEW_RE.search(_text(raw)):
        return raw
    try:
        value = json.loads((root / "agents" / "evidence" / f"{slug}.json").read_text()).get("self_review", "")
        if isinstance(value, str) and value.strip():
            return "SELF_REVIEW: " + value.strip()
    except (OSError, ValueError):
        pass
    return raw

def changed_files(root: Path, base: str) -> list[str]:
    # удалённые файлы (git status D) — не правки legacy-Go, исключаем из проверки
    r = subprocess.run(["git", "diff", "--name-only", "--diff-filter=d", f"{base}...HEAD"],
                       cwd=root, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"не удалось получить diff относительно `{base}`: {r.stderr.strip()}")
    return [l.strip() for l in r.stdout.splitlines() if l.strip()]

def contract_check(root: Path) -> list[str]:
    r = subprocess.run(["scripts/agent/check.sh", "--fast"], cwd=root,
                       capture_output=True, text=True)
    if r.returncode != 0:
        return ["контрактная проверка `scripts/agent/check.sh --fast` красная"]
    return []

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slug", required=True)
    ap.add_argument("--base", default="origin/n2s")
    ap.add_argument("--allowed", default="")
    ap.add_argument("--agent-log", default="")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--skip-contract-check", action="store_true",
                    help="только если check.sh --fast уже выполнен выше в этом же job")
    args = ap.parse_args()
    root = Path(args.root)
    errors: list[str] = []
    allowed = args.allowed.strip() or allowed_from_packet(root, args.slug)
    errors += validate_files(root, changed_files(root, args.base), allowed)
    errors += validate_evidence(root, args.slug)
    raw = self_review_source(root, args.slug, args.agent_log)
    if not validate_self_review(raw):
        errors.append("нет саморевью: строка `SELF_REVIEW: <что перепроверено>` в ответе агента")
    if not args.skip_contract_check:
        errors += contract_check(root)
    if errors:
        print("REVIEW CHANGES:")
        for e in errors:
            print(" -", e)
        return 1
    print(f"REVIEW APPROVE: {args.slug}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
