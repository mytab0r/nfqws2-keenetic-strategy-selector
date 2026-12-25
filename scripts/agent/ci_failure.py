#!/usr/bin/env python3
"""CI-падение → issue `type:bug` с дедупом по `<!-- n2s-fingerprint -->`.

Запускается из `.github/workflows/ci-failure.yml` по `workflow_run` падения CI:
  python3 scripts/agent/ci_failure.py --apply

- сигнатура = отсортированные имена упавших job/step, нормализация как в
  issue-triage (lower, цифры→#, схлопывание пробелов) — номера прогонов и
  версии в неё не входят;
- fingerprint = sha256("ci\\n<сигнатура>") — та же формула, что у issue-triage
  (subsystem + signature), поэтому маркер общий;
- дедуп по всем состояниям issue fail-closed: не прочитал список — не создаю;
  открытая issue получает комментарий, закрытая — комментарий и reopen.

Без `--apply` — dry-run: печатает план, ничего не создаёт и не комментирует.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SUBSYSTEM = "ci"
LABELS = ("type:bug", "priority:P2", "severity:major")
FINGERPRINT_RE = re.compile(r"<!--\s*n2s-fingerprint:\s*([0-9a-f]{64})\s*-->")


def normalize(text: str) -> str:
    """Как в issue-triage: lower, цифры → #, схлопывание пробелов."""
    return re.sub(r"\s+", " ", re.sub(r"\d+", "#", text.lower())).strip()


def signature_of(jobs: list[dict]) -> str:
    """Стабильная сигнатура из имён упавших job/step (без номеров прогонов)."""
    parts: list[str] = []
    for j in jobs:
        if j.get("conclusion") != "failure":
            continue
        failed_steps = [s.get("name", "") for s in (j.get("steps") or [])
                        if s.get("conclusion") == "failure"]
        if failed_steps:
            parts.extend(f"{j.get('name', '')} / {name}" for name in failed_steps)
        else:
            parts.append(j.get("name", ""))
    return normalize("\n".join(sorted(parts))) or "ci failure"


def fingerprint_of(signature: str) -> str:
    return hashlib.sha256(f"{SUBSYSTEM}\n{signature}".encode()).hexdigest()


def issue_body(signature: str, run_url: str, branch: str, sha: str) -> str:
    """Поля формы issue-triage + маркер, чтобы не получить needs-info и дубль."""
    return "\n".join([
        "### Подсистема",
        SUBSYSTEM,
        "",
        "### Сигнатура ошибки",
        signature,
        "",
        "### Что произошло",
        f"CI упал: [прогон]({run_url}) на ветке `{branch}` @ `{sha}`.",
        "",
        f"<!-- n2s-fingerprint: {fingerprint_of(signature)} -->",
        "",
    ])


def gh(*a: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["gh", *a], cwd=ROOT, capture_output=True, text=True,
                          timeout=timeout)


def jobs_of(repo: str, run_id: str, gh_runner=None) -> list[dict]:
    gh_runner = gh_runner or gh
    r = gh_runner("api", f"repos/{repo}/actions/runs/{run_id}/jobs")
    if r.returncode != 0:
        print(f"ci_failure: не удалось прочитать jobs: {r.stderr.strip()[:200]}",
              file=sys.stderr)
        raise SystemExit(1)
    data = json.loads(r.stdout or "{}")
    return data.get("jobs", []) if isinstance(data, dict) else data


def find_existing(repo: str, fingerprint: str, gh_runner=None) -> dict | None:
    """Issue с тем же fingerprint-маркером среди всех состояний. None — нет."""
    gh_runner = gh_runner or gh
    r = gh_runner("issue", "list", "--repo", repo, "--state", "all", "--limit", "200",
                  "--json", "number,body,state")
    if r.returncode != 0:
        print(f"ci_failure: не удалось прочитать issue: {r.stderr.strip()[:200]}",
              file=sys.stderr)
        raise SystemExit(1)  # fail-closed: без списка существующих дублей нет
    for i in json.loads(r.stdout or "[]"):
        if fingerprint in FINGERPRINT_RE.findall(i.get("body") or ""):
            return i
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--repo", default=os.environ.get("REPO", ""))
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", ""))
    ap.add_argument("--run-url", default=os.environ.get("RUN_URL", ""))
    ap.add_argument("--branch", default=os.environ.get("RUN_BRANCH", ""))
    ap.add_argument("--sha", default=os.environ.get("RUN_SHA", ""))
    args = ap.parse_args(argv)
    if not args.repo or not args.run_id:
        print("ci_failure: нужны REPO и RUN_ID", file=sys.stderr)
        return 2

    signature = signature_of(jobs_of(args.repo, args.run_id))
    fp = fingerprint_of(signature)
    found = find_existing(args.repo, fp)
    if found:
        n = str(found["number"])
        if str(found.get("state", "")).upper() == "OPEN":
            text = (f"Повторное падение CI: [прогон]({args.run_url}) "
                    f"на ветке `{args.branch}` @ `{args.sha}`.")
            cmds = [("issue", "comment", n, "--repo", args.repo, "--body", text)]
            verb = "comment"
        else:
            text = (f"Регрессия CI, issue переоткрыта: [прогон]({args.run_url}) "
                    f"на ветке `{args.branch}` @ `{args.sha}`.")
            cmds = [("issue", "comment", n, "--repo", args.repo, "--body", text),
                    ("issue", "reopen", n, "--repo", args.repo)]
            verb = "reopen"
        if args.apply:
            for c in cmds:
                r = gh(*c)
                if r.returncode != 0:
                    print(f"ci_failure: не выполнено {c[:2]}: {r.stderr.strip()[:200]}",
                          file=sys.stderr)
                    return 1
        mode = "" if args.apply else "[dry-run] "
        print(f"{mode}{verb} #{n} {fp[:12]}")
        return 0

    title = f"CI: {signature}"[:120]
    if not args.apply:
        print(f"[dry-run] create {title}")
        return 0
    cmd = ["issue", "create", "--repo", args.repo, "--title", title,
           "--body", issue_body(signature, args.run_url, args.branch, args.sha)]
    for label in LABELS:
        cmd += ["--label", label]
    r = gh(*cmd)
    if r.returncode != 0:
        print(f"ci_failure: не создан issue: {r.stderr.strip()[:200]}", file=sys.stderr)
        return 1
    print(r.stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
