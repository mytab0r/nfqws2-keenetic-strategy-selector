#!/usr/bin/env python3
"""Оркестратор как процесс в репозитории: наблюдает, делегирует, ищет деградации.

    python3 scripts/agent/orchestrator.py status            # треды t3, открытые PR, очередь
    python3 scripts/agent/orchestrator.py audit             # деградации (exit 1 если есть)
    python3 scripts/agent/orchestrator.py report            # markdown для владельца/issue
    python3 scripts/agent/orchestrator.py delegate --title T --task FILE

Не исполнитель: сам код/фичи не пишет. Внешние вызовы — только stdlib subprocess.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_PROJECT = "1e0ea8e9-311e-47fa-be49-cfee249e1801"
DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_PROVIDER = "claudeAgent"
T3_VERSIONS = Path("/root/.t3/runtime/versions")

# Пороги деградации (переопределяются флагами audit/report).
PR_STALE_HOURS = 2.0
RUNNING_STALE_MIN = 30.0
MIN_ITEMS = 5
REPEAT_MIN = 2

FAIL_CONCLUSIONS = {"FAILURE", "ERROR", "TIMED_OUT", "CANCELLED",
                    "ACTION_REQUIRED", "STARTUP_FAILURE", "FAIL"}


class SourceUnavailable(RuntimeError):
    """Источник данных недоступен (сеть/CLI/не-JSON) — это не «пусто»."""

    def __init__(self, source: str, detail: str = ""):
        self.source = source
        super().__init__(f"источник недоступен: {source}" + (f" ({detail})" if detail else ""))


def default_project() -> str:
    return os.environ.get("N2S_T3_PROJECT") or DEFAULT_PROJECT


def default_outcomes() -> Path:
    state = Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))
    return state / "outcomes.jsonl"


def parse_dt(value) -> datetime | None:
    """ISO-строка → aware UTC; мусор → None."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def short_id(thread_id: str) -> str:
    """Короткий id треда: хвост после `:` (mcp:...) или первые 8 символов."""
    tid = str(thread_id or "")
    tail = tid.rsplit(":", 1)[-1]
    return tail[:8] or tid[:8] or "—"


def _int_or_none(value):
    """Терпимое int(): int/float/числовая строка → int, иначе None."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            try:
                return int(float(text))
            except ValueError:
                return None
    return None


def _md(value) -> str:
    """Экранирование ячейки markdown-таблицы: `|` и переводы строк."""
    text = str(value if value is not None else "")
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("|", "\\|")


def parse_threads(data) -> list[dict]:
    """Нормализует `t3 thread list --json`. Битые записи пропускаются поштучно."""
    if isinstance(data, dict):
        data = data.get("threads") or data.get("items") or data.get("data") or []
    if not isinstance(data, list):
        return []
    out = []
    for t in data:
        if not isinstance(t, dict):
            continue
        try:
            rec = dict(t)
            tid = str(t.get("threadId") or t.get("id") or "")
            raw_prs = t.get("pullRequests") or []
            numbers = []
            if isinstance(raw_prs, list):
                for p in raw_prs:
                    if isinstance(p, dict):
                        n = _int_or_none(p.get("number"))
                        if n is not None:
                            numbers.append(n)
            items = _int_or_none(t.get("itemCount"))
            if items is None:
                if t.get("itemCount") in (None, ""):
                    items = 0
                elif not isinstance(t.get("itemCount"), (dict, list)):
                    items = 0
                else:
                    continue
            pr_count = _int_or_none(t.get("pullRequestCount"))
            if pr_count is None:
                pr_count = len(numbers)
            rec.update({
                "id": tid,
                "short": short_id(tid),
                "title": str(t.get("title") or ""),
                "status": str(t.get("status") or ""),
                "model": str(t.get("model") or ""),
                "itemCount": items,
                "updatedAt": str(t.get("updatedAt") or t.get("createdAt") or ""),
                "prs": numbers,
                "pullRequestCount": pr_count,
                "link": str(t.get("link") or ""),
            })
            out.append(rec)
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def check_state(check: dict) -> str:
    """Состояние одного check-run / status-context: ok | pending | fail."""
    if not isinstance(check, dict):
        return "pending"
    concl = str(check.get("conclusion") or "").upper()
    state = str(check.get("state") or "").upper()
    status = str(check.get("status") or "").upper()
    if concl in FAIL_CONCLUSIONS or state in FAIL_CONCLUSIONS:
        return "fail"
    if concl in {"SUCCESS", "NEUTRAL", "SKIPPED"}:
        return "ok"
    if state in {"SUCCESS", "NEUTRAL"}:
        return "ok"
    if status in {"", "COMPLETED"} and not concl and not state:
        return "pending"
    return "pending"


def parse_prs(data) -> list[dict]:
    """Нормализует `gh pr list --json ...`. Проверки сворачиваются в `checks`."""
    if isinstance(data, dict):
        data = data.get("prs") or data.get("data") or []
    if not isinstance(data, list):
        return []
    out = []
    for p in data:
        if not isinstance(p, dict):
            continue
        try:
            number = _int_or_none(p.get("number"))
            if number is None:
                continue
            rec = dict(p)
            rollup = p.get("statusCheckRollup") or []
            checks = []
            if isinstance(rollup, list):
                for c in rollup:
                    if not isinstance(c, dict):
                        continue
                    name = str(c.get("name") or c.get("context") or "?")
                    checks.append({"name": name, "state": check_state(c)})
            rec.update({
                "number": number,
                "title": str(p.get("title") or ""),
                "head": str(p.get("headRefName") or p.get("head") or ""),
                "createdAt": str(p.get("createdAt") or ""),
                "updatedAt": str(p.get("updatedAt") or ""),
                "mergeStateStatus": str(p.get("mergeStateStatus") or ""),
                "checks": checks,
            })
            rec["checks_state"] = (
                "fail" if any(c["state"] == "fail" for c in checks)
                else "pending" if any(c["state"] == "pending" for c in checks)
                else "ok" if checks else "none"
            )
            out.append(rec)
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def parse_issues(data) -> list[dict]:
    """Нормализует `gh issue list --json ...`; имена меток в `label_names`."""
    if isinstance(data, dict):
        data = data.get("issues") or data.get("data") or []
    if not isinstance(data, list):
        return []
    out = []
    for i in data:
        if not isinstance(i, dict):
            continue
        try:
            number = _int_or_none(i.get("number"))
            if number is None:
                continue
            rec = dict(i)
            labels = i.get("labels") or []
            names = []
            if isinstance(labels, list):
                for l in labels:
                    if isinstance(l, dict) and l.get("name"):
                        names.append(str(l.get("name")))
                    elif isinstance(l, str) and l:
                        names.append(l)
            rec.update({
                "number": number,
                "title": str(i.get("title") or ""),
                "labels": labels,
                "label_names": names,
            })
            out.append(rec)
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def parse_outcomes(lines) -> list[dict]:
    """JSONL-строки `outcomes.jsonl` → список записей; битые строки пропускаются."""
    if lines is None:
        return []
    if isinstance(lines, str):
        lines = lines.splitlines()
    out = []
    for line in lines:
        if isinstance(line, dict):
            out.append(line)
            continue
        text = str(line).strip()
        if not text:
            continue
        try:
            row = json.loads(text)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def load_outcomes(path: Path) -> list[dict]:
    """Читает файл исходов; отсутствие файла — пустой список, сбой чтения — SourceUnavailable."""
    try:
        return parse_outcomes(path.read_text(errors="ignore"))
    except FileNotFoundError:
        return []
    except OSError as e:
        raise SourceUnavailable("outcomes.jsonl", str(e)) from e


def fetch_outcomes(path: Path) -> list[dict]:
    """Синоним load_outcomes для единообразия fetch_* (ошибка чтения ≠ пусто)."""
    return load_outcomes(path)


def _finding(severity: str, kind: str, subject: str, reason: str) -> dict:
    return {"severity": severity, "kind": kind, "subject": subject, "reason": reason}


def find_degradations(threads, prs, outcomes=(), issues=(), now=None, *,
                      min_items: int = MIN_ITEMS,
                      pr_stale_hours: float = PR_STALE_HOURS,
                      running_stale_min: float = RUNNING_STALE_MIN,
                      repeat_min: int = REPEAT_MIN) -> list[dict]:
    """Ищет признаки деградации процесса. Чистая функция, без I/O.

    Возвращает список находок {severity, kind, subject, reason}.
    """
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    findings: list[dict] = []

    for t in threads or []:
        tid = str(t.get("id") or t.get("threadId") or "")
        label = t.get("short") or short_id(tid)
        title = str(t.get("title") or "")
        status = str(t.get("status") or "").lower()
        subject = f"тред {label}" + (f" «{title[:60]}»" if title else "")
        items = int(t.get("itemCount") or 0)
        prs_list = t.get("prs") or t.get("pullRequests") or []
        has_pr = bool(prs_list) or int(t.get("pullRequestCount") or 0) > 0

        if status == "failed":
            findings.append(_finding("blocker", "thread_failed", subject,
                                     "статус failed — тред упал, нужен разбор причины"))

        if items < min_items:
            findings.append(_finding("warn", "thread_no_items", subject,
                                     f"itemCount={items} < {min_items} — агент не завёлся"))

        updated = parse_dt(t.get("updatedAt"))
        if status == "running" and updated:
            age_min = (now - updated).total_seconds() / 60
            if age_min > running_stale_min:
                findings.append(_finding("warn", "thread_stale_running", subject,
                                         f"running, не обновлялся {age_min:.0f} мин > {running_stale_min:g} мин — длинный хвост"))

        if status in ("completed", "running") and items >= min_items and not has_pr:
            findings.append(_finding("warn", "thread_no_pr", subject,
                                     f"продуктивный тред ({status}, items={items}) без PR"))

    for p in prs or []:
        state = str(p.get("state") or p.get("mergeStateStatus") or "").upper()
        if state == "MERGED":
            continue
        created = parse_dt(p.get("createdAt"))
        if not created:
            continue
        age_h = (now - created).total_seconds() / 3600
        if age_h > pr_stale_hours:
            findings.append(_finding(
                "blocker", "pr_stale", f"PR #{p.get('number', '?')} {p.get('title', '')}".strip(),
                f"открыт {age_h:.1f} ч > {pr_stale_hours:g} ч (mergeStateStatus={p.get('mergeStateStatus') or '—'})"))

    failures = [o for o in (outcomes or []) if o.get("ok") is False]
    reasons = Counter(str(o.get("reason") or "unknown") for o in failures)
    for reason, count in sorted(reasons.items()):
        if count >= repeat_min:
            findings.append(_finding(
                "warn", "outcome_repeat", f"класс отказа {reason}",
                f"повторяется {count} раз >= {repeat_min} (включая одиночные причины без урока)"))

    return findings


def summarize(findings: list[dict]) -> dict:
    counts = Counter(str(f.get("severity") or "warn") for f in findings)
    return {"total": len(findings), "blocker": counts.get("blocker", 0),
            "warn": counts.get("warn", 0), "info": counts.get("info", 0)}


# ------------------------------------------------------------ внешние вызовы

def t3_bin() -> str:
    """PATH из окружения, иначе последняя версия в /root/.t3/runtime/versions."""
    found = shutil.which("t3")
    if found:
        return found
    try:
        def vkey(p: Path):
            return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", p.name)]
        dirs = sorted((p for p in T3_VERSIONS.iterdir() if p.is_dir()), key=vkey)
        for d in reversed(dirs):
            cand = d / "t3"
            if cand.exists():
                return str(cand)
    except OSError:
        pass
    return "t3"


def run_cmd(cmd: list[str], input_text: str | None = None, timeout: int = 60):
    """Единственная точка внешних вызовов (подменяется в тестах)."""
    return subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                          timeout=timeout, cwd=str(ROOT))


def _warn(msg: str) -> None:
    print(f"orchestrator: {msg}", file=sys.stderr)


def fetch_threads(project: str) -> list[dict]:
    src = "t3 thread list"
    try:
        r = run_cmd([t3_bin(), "thread", "list", "--project", project, "--json"], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SourceUnavailable(src, str(e)) from e
    if r.returncode != 0:
        raise SourceUnavailable(src, f"rc={r.returncode}: {(r.stderr or r.stdout or '').strip()[:200]}")
    try:
        data = json.loads(r.stdout or "[]")
    except ValueError as e:
        raise SourceUnavailable(src, "не JSON") from e
    if not isinstance(data, list):
        raise SourceUnavailable(src, "ожидался JSON-массив")
    return parse_threads(data)


def fetch_prs() -> list[dict]:
    src = "gh pr list"
    cmd = ["gh", "pr", "list", "--state", "open", "--json",
           "number,title,headRefName,createdAt,updatedAt,mergeStateStatus,statusCheckRollup",
           "--limit", "100"]
    try:
        r = run_cmd(cmd, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SourceUnavailable(src, str(e)) from e
    if r.returncode != 0:
        raise SourceUnavailable(src, f"rc={r.returncode}: {(r.stderr or r.stdout or '').strip()[:200]}")
    try:
        data = json.loads(r.stdout or "[]")
    except ValueError as e:
        raise SourceUnavailable(src, "не JSON") from e
    if not isinstance(data, list):
        raise SourceUnavailable(src, "ожидался JSON-массив")
    return parse_prs(data)


def fetch_issues() -> list[dict]:
    src = "gh issue list"
    cmd = ["gh", "issue", "list", "--state", "open", "--label", "agent:queue",
           "--json", "number,title,labels,createdAt,updatedAt", "--limit", "100"]
    try:
        r = run_cmd(cmd, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SourceUnavailable(src, str(e)) from e
    if r.returncode != 0:
        raise SourceUnavailable(src, f"rc={r.returncode}: {(r.stderr or r.stdout or '').strip()[:200]}")
    try:
        data = json.loads(r.stdout or "[]")
    except ValueError as e:
        raise SourceUnavailable(src, "не JSON") from e
    if not isinstance(data, list):
        raise SourceUnavailable(src, "ожидался JSON-массив")
    return parse_issues(data)


# ------------------------------------------------------------ форматирование

def _fmt_dt(value) -> str:
    dt = parse_dt(value)
    return dt.strftime("%Y-%m-%d %H:%M") if dt else (str(value)[:16] if value else "—")


def format_status(threads: list[dict], prs: list[dict], issues: list[dict]) -> str:
    lines = [f"## Треды ({len(threads)})"]
    if threads:
        lines += ["| id | статус | модель | items | обновлён | PR |",
                  "|---|---|---|---|---|---|"]
        for t in sorted(threads, key=lambda x: str(x.get("updatedAt") or ""), reverse=True):
            prs_s = ",".join(f"#{n}" for n in t.get("prs") or []) or "—"
            lines.append(f"| `{_md(t.get('short', '—'))}` | {_md(t.get('status') or '—')} | "
                         f"{_md(t.get('model') or '—')} | {t.get('itemCount', 0)} | "
                         f"{_fmt_dt(t.get('updatedAt'))} | {prs_s} |")
    else:
        lines.append("_нет данных_")

    lines += ["", f"## Открытые PR ({len(prs)})"]
    if prs:
        lines += ["| PR | ветка | merge | проверки | создан |", "|---|---|---|---|---|"]
        for p in prs:
            checks = " ".join(f"{_md(c['name'])}:{c['state']}"
                              for c in p.get("checks") or []) or "—"
            lines.append(f"| #{p.get('number', '?')} {_md(p.get('title', ''))} | "
                         f"`{_md(p.get('head') or '—')}` | "
                         f"{_md(p.get('mergeStateStatus') or '—')} | {checks} | "
                         f"{_fmt_dt(p.get('createdAt'))} |")
    else:
        lines.append("_нет открытых PR_")

    lines += ["", f"## Очередь `agent:queue` ({len(issues)})"]
    if issues:
        for i in issues:
            labels = ",".join(_md(x) for x in (i.get("label_names") or []))
            lines.append(f"- #{i.get('number')} {_md(i.get('title', ''))}"
                         + (f" [{labels}]" if labels else ""))
    else:
        lines.append("_очередь пуста_")
    return "\n".join(lines)


def format_audit(findings: list[dict]) -> str:
    if not findings:
        return "Деградаций не найдено."
    lines = [f"Находки деградации: {len(findings)}"]
    for f in findings:
        lines.append(f"- [{f.get('severity', 'warn')}] `{f.get('kind', '?')}` "
                     f"{_md(f.get('subject', ''))} — {_md(f.get('reason', ''))}")
    s = summarize(findings)
    lines.append(f"Итог: blocker {s['blocker']}, warn {s['warn']}, info {s['info']}")
    return "\n".join(lines)


def format_report(threads, prs, issues, findings, now=None) -> str:
    now = now or datetime.now(timezone.utc)
    statuses = Counter(str(t.get("status") or "?") for t in threads)
    s = summarize(findings)
    head = [
        "# Оркестратор: состояние и деградации",
        "",
        f"> Сгенерировано `scripts/agent/orchestrator.py report` в "
        f"{now.strftime('%Y-%m-%d %H:%M UTC')}.",
        "",
        "## Сводка",
        "",
        f"- тредов: {len(threads)}"
        + (f" ({', '.join(f'{_md(k)}: {v}' for k, v in sorted(statuses.items()))})" if threads else ""),
        f"- открытых PR: {len(prs)}",
        f"- задач в очереди (`agent:queue`): {len(issues)}",
        f"- находок деградации: {s['total']} (blocker {s['blocker']}, warn {s['warn']})",
        "",
        "## Деградации",
        "",
    ]
    return "\n".join(head + [format_audit(findings), "", format_status(threads, prs, issues)]) + "\n"


# ------------------------------------------------------------ делегирование

def validate_model(model: str, explicit: bool) -> None:
    """Только штатная модель по умолчанию; другая — с явным --model и предупреждением."""
    if not model or not re.fullmatch(r"[A-Za-z0-9._-]+", model):
        raise ValueError(f"некорректная модель: {model!r}")
    if model != DEFAULT_MODEL:
        if not explicit:
            raise ValueError(
                f"модель {model!r} отличается от штатной {DEFAULT_MODEL!r}: "
                "укажи её явно через --model")
        _warn(f"модель {model} отличается от штатной {DEFAULT_MODEL}")


def delegate(title: str, task: str | Path, project: str | None = None,
             model: str | None = None, *, explicit_model: bool | None = None,
             provider: str = DEFAULT_PROVIDER) -> dict:
    """Создаёт тред `t3 thread start <project> ... -` с задачей из stdin файла."""
    if not title or not str(title).strip():
        raise ValueError("нужен --title")
    project = project or default_project()
    model = model or DEFAULT_MODEL
    if explicit_model is None:
        explicit_model = model != DEFAULT_MODEL
    validate_model(model, explicit_model)
    text = Path(task).read_text()
    if not text.strip():
        raise ValueError(f"пустая задача: {task}")
    cmd = [t3_bin(), "thread", "start", project,
           "--provider", provider, "--model", model, "--title", title, "-"]
    try:
        r = run_cmd(cmd, input_text=text, timeout=120)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"t3 thread start превысил таймаут {e.timeout} с") from e
    if r.returncode != 0:
        raise RuntimeError(f"t3 thread start rc={r.returncode}: {(r.stderr or r.stdout or '').strip()[:400]}")
    out = (r.stdout or "").strip()
    link = ""
    tid = ""
    if out.startswith("{"):
        try:
            data = json.loads(out)
            tid = str(data.get("threadId") or data.get("id") or "")
            link = str(data.get("link") or "")
        except ValueError:
            pass
    if not tid:
        m = re.search(r"(?:mcp:)?[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", out)
        tid = m.group(0) if m else (out.splitlines()[0].strip() if out else "")
    if not tid:
        raise RuntimeError(f"t3 thread start не вернул id: {out[:200]!r}")
    if not link:
        link = _find_link(project, tid)
    return {"id": tid, "link": link, "project": project, "model": model, "title": title}


def _find_link(project: str, tid: str) -> str:
    """Best-effort ссылка на тред через `t3 thread list --json`; ошибки → ''."""
    try:
        r = run_cmd([t3_bin(), "thread", "list", "--project", project, "--json"], timeout=30)
        if r.returncode != 0:
            return ""
        for t in parse_threads(json.loads(r.stdout or "[]")):
            if t.get("id") == tid or (tid and tid in t.get("id", "")):
                return str(t.get("link") or "")
    except Exception:
        return ""
    return ""


# ------------------------------------------------------------ CLI

def _add_thresholds(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--pr-stale-hours", type=float, default=PR_STALE_HOURS)
    ap.add_argument("--running-stale-min", type=float, default=RUNNING_STALE_MIN)
    ap.add_argument("--min-items", type=int, default=MIN_ITEMS)
    ap.add_argument("--repeat-min", type=int, default=REPEAT_MIN)


def _load_sources(project: str, outcomes_path: Path | None = None) -> tuple[dict, list[str]]:
    """Собирает источники; недоступность любого — ошибка, а не пустой список."""
    data: dict = {}
    errors: list[str] = []
    calls = [("threads", lambda: fetch_threads(project)),
             ("prs", fetch_prs),
             ("issues", fetch_issues)]
    if outcomes_path is not None:
        calls.append(("outcomes", lambda: fetch_outcomes(outcomes_path)))
    for name, fn in calls:
        try:
            data[name] = fn()
        except SourceUnavailable as e:
            errors.append(str(e))
    return data, errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Оркестратор: наблюдение, аудит, делегирование")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="сводка: треды, PR, очередь")
    p_status.add_argument("--project", default=default_project())
    p_status.add_argument("--json", action="store_true")

    p_audit = sub.add_parser("audit", help="признаки деградации; exit 1 если есть")
    p_audit.add_argument("--project", default=default_project())
    p_audit.add_argument("--outcomes", default=str(default_outcomes()))
    p_audit.add_argument("--json", action="store_true")
    _add_thresholds(p_audit)

    p_report = sub.add_parser("report", help="markdown о состоянии и деградациях")
    p_report.add_argument("--project", default=default_project())
    p_report.add_argument("--outcomes", default=str(default_outcomes()))
    _add_thresholds(p_report)

    p_del = sub.add_parser("delegate", help="запустить тред с задачей")
    p_del.add_argument("--title", required=True)
    p_del.add_argument("--task", required=True, help="файл с текстом задачи")
    p_del.add_argument("--project", default=default_project())
    p_del.add_argument("--model", default=None,
                       help=f"по умолчанию только {DEFAULT_MODEL}")

    args = ap.parse_args(argv)

    if args.cmd == "delegate":
        try:
            res = delegate(args.title, args.task, args.project, args.model,
                           explicit_model=args.model is not None)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as e:
            _warn(str(e))
            return 2
        if args.model is None and res["model"] != DEFAULT_MODEL:  # pragma: no cover
            _warn("модель не штатная")
        print(f"id: {res['id']}")
        print(f"link: {res['link'] or '—'}")
        print(f"project: {res['project']}")
        print(f"model: {res['model']}")
        return 0

    if args.cmd == "status":
        data, errors = _load_sources(args.project)
        if errors:
            for e in errors:
                _warn(e)
            return 2
        threads, prs, issues = data["threads"], data["prs"], data["issues"]
        if args.json:
            print(json.dumps({"threads": threads, "prs": prs, "issues": issues},
                             ensure_ascii=False, indent=2, default=str))
        else:
            print(format_status(threads, prs, issues))
        return 0

    data, errors = _load_sources(args.project, Path(args.outcomes))
    if errors:
        for e in errors:
            _warn(e)
        return 2
    threads, prs, issues = data["threads"], data["prs"], data["issues"]
    outcomes = data["outcomes"]
    findings = find_degradations(
        threads, prs, outcomes, issues,
        min_items=args.min_items, pr_stale_hours=args.pr_stale_hours,
        running_stale_min=args.running_stale_min, repeat_min=args.repeat_min)

    if args.cmd == "audit":
        if args.json:
            print(json.dumps({
                "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "findings": findings,
                "summary": summarize(findings),
            }, ensure_ascii=False, indent=2))
        else:
            print(format_audit(findings))
        return 1 if findings else 0

    print(format_report(threads, prs, issues, findings), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
