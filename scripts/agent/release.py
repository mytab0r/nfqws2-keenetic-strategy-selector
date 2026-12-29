#!/usr/bin/env python3
"""Релиз-менеджер n2s: каналы dev/stable и версии X.Y.Z.

Ветка = канал: push в n2s собирает dev-сборку (без тега) и инкрементит patch
в VERSION; push в main публикует stable-сборку, тег vX.Y.Z и GitHub Release.
Скрипт детерминирован, stdlib only; см. docs/release-policy.md.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")

SMOKE_REPORT_RE = re.compile(r"^(format|version|channel|finished_at|result|failed)=(.*)$", re.M)


def parse_smoke_report(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k] = v
    return data


def validate_router_report(path: str, version: str, now: int | None = None,
                           max_age_days: int = 7) -> None:
    """Валидация key=value-отчёта router-смоука (scripts/panel-smoke.sh)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise SystemExit(f"router-отчёт не найден: {path} ({e})")
    data = parse_smoke_report(text)
    if data.get("format") != "n2s-router-smoke/v1":
        raise SystemExit(f"router-отчёт: неверный формат format={data.get('format')!r}")
    if data.get("result") != "PASS":
        raise SystemExit(f"router-отчёт: result={data.get('result')!r}, ожидается PASS")
    if data.get("failed") != "0":
        raise SystemExit(f"router-отчёт: failed={data.get('failed')!r}, ожидается 0")
    if data.get("version") != version:
        raise SystemExit(
            f"router-отчёт: версия {data.get('version')!r} не совпадает с релизной {version!r}")
    try:
        finished_at = int(data.get("finished_at", ""))
    except ValueError:
        raise SystemExit(f"router-отчёт: finished_at не целое число: {data.get('finished_at')!r}")
    now = now or int(_dt.datetime.now(tz=_dt.timezone.utc).timestamp())
    oldest = now - max_age_days * 86400
    if finished_at < oldest or finished_at > now + 3600:
        raise SystemExit(
            f"router-отчёт: finished_at={finished_at} вне окна "
            f"[{oldest}, {now + 3600}] (свежесть {max_age_days} дн.)")


def valid_version(v: str) -> bool:
    return bool(VERSION_RE.match(v or ""))


def parse_version(v: str) -> tuple[int, int, int]:
    m = VERSION_RE.match(v or "")
    if not m:
        raise ValueError(f"версия должна быть X.Y.Z, получено: {v!r}")
    return tuple(int(x) for x in m.groups())  # type: ignore[return-value]


def next_version(v: str, bump: str) -> str:
    major, minor, patch = parse_version(v)
    if bump == "major":
        return f"{major + 1}.0.0"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    if bump == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"неизвестный bump: {bump}")


def read_version(root: Path = ROOT) -> str:
    v = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not valid_version(v):
        raise ValueError(f"VERSION: ожидается X.Y.Z, получено {v!r}")
    return v


def write_version(v: str, root: Path = ROOT) -> None:
    if not valid_version(v):
        raise ValueError(f"недопустимая версия: {v!r}")
    (root / "VERSION").write_text(v + "\n", encoding="utf-8")


def _section(text: str, heading_prefix: str) -> tuple[int, int] | None:
    """Границы секции (start: конец строки заголовка, end: начало следующей ##)."""
    lines = text.splitlines(keepends=True)
    pos = 0
    start = None
    for line in lines:
        if line.startswith("## "):
            if start is not None:
                return start, pos
            if line.rstrip().startswith(heading_prefix):
                start = pos + len(line)
        pos += len(line)
    if start is not None:
        return start, len(text)
    return None


def unreleased_body(changelog: str) -> str:
    bounds = _section(changelog, "## [Unreleased]")
    if not bounds:
        raise ValueError("в CHANGELOG.md нет секции «## [Unreleased]»")
    body = changelog[bounds[0]:bounds[1]].strip()
    # заголовки подразделов без содержимого не считаем записью
    entries = [l for l in body.splitlines() if l.strip() and not l.startswith("### ")]
    if not entries:
        raise ValueError("секция «## [Unreleased]» пуста — выпускать нечего")
    return body


def changelog_cut(changelog: str, version: str, date: str) -> str:
    """[Unreleased] -> [version] - date, сверху новый пустой [Unreleased]."""
    if not valid_version(version):
        raise ValueError(f"недопустимая версия: {version!r}")
    unreleased_body(changelog)
    bounds = _section(changelog, "## [Unreleased]")
    assert bounds is not None
    head = changelog[:bounds[0]]
    # заменяем строку-заголовок «## [Unreleased]» на релизную
    heading_start = head.rfind("## [Unreleased]")
    rest = changelog[bounds[0]:]
    return (
        changelog[:heading_start]
        + f"## [Unreleased]\n\n## [{version}] - {date}"
        + rest
    )


def changelog_merge(main_text: str, n2s_text: str) -> str:
    """Разрешить конфликт CHANGELOG при sync main -> n2s.

    История выпущенных версий берётся из main, [Unreleased] — из n2s.
    """
    main_unrel = _section(main_text, "## [Unreleased]")
    n2s_unrel = _section(n2s_text, "## [Unreleased]")
    if not n2s_unrel:
        return main_text
    n2s_block = "## [Unreleased]" + n2s_text[n2s_unrel[0]:n2s_unrel[1]]
    if main_unrel:
        heading_start = main_text.rfind("## [Unreleased]", 0, main_unrel[0])
        return (
            main_text[:heading_start]
            + n2s_block
            + main_text[main_unrel[1]:]
        )
    idx = main_text.find("## [")
    if idx < 0:
        return main_text.rstrip() + "\n\n" + n2s_block
    return main_text[:idx] + n2s_block + main_text[idx:]


def _run(cmd: list[str], cwd: Path = ROOT, check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True,
                          check=check)


def _latest_tag(repo: Path = ROOT) -> str | None:
    r = subprocess.run(["git", "tag", "-l", "v*"], cwd=repo, text=True,
                       capture_output=True)
    versions = []
    for line in r.stdout.split():
        m = TAG_RE.match(line)
        if m:
            versions.append(parse_version(m.group(1)))
    if not versions:
        return None
    return ".".join(str(x) for x in max(versions))


def commit_identity_args() -> list[str]:
    return ["-c", "user.name=mytab0r", "-c", "user.email=mytab0r@users.noreply.github.com"]


def cmd_bump(args: argparse.Namespace) -> int:
    cur = read_version(args.root)
    nxt = next_version(cur, args.bump)
    write_version(nxt, args.root)
    print(nxt)
    return 0


def cmd_bump_push(args: argparse.Namespace) -> int:
    cur = read_version(args.root)
    nxt = next_version(cur, "patch")
    write_version(nxt, args.root)
    _run(["git", "add", "VERSION"], args.root)
    _run(["git", *commit_identity_args(), "commit", "-q", "-m",
          f"version: {nxt} [skip-version]"], args.root)
    _run(["git", "pull", "--rebase", "-q", "origin", args.branch], args.root, check=False)
    _run(["git", "push", "-q", "origin", f"HEAD:{args.branch}"], args.root)
    print(nxt)
    return 0


def cmd_release(args: argparse.Namespace) -> int:
    root = Path(args.root)
    cur = read_version(root)
    last = _latest_tag(root)
    if args.bump and args.bump != "current":
        base = last or cur
        version = next_version(base, args.bump)
    else:
        version = cur
    if last and parse_version(version) <= parse_version(last):
        raise SystemExit(
            f"версия {version} не выше последнего стабильного тега v{last}")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased_body(changelog)
    date = args.date or _dt.date.today().isoformat()
    branch = f"release/{version}"
    print(f"release {version}: ветка {branch} -> main (base {args.base})")
    if args.dry_run:
        changelog_cut(changelog, version, date)
        print("dry-run: CHANGELOG и VERSION не изменены")
        if args.router_report:
            print(f"dry-run: router-отчёт нужен: {args.router_report}")
        return 0
    if not args.skip_gate and args.router_report:
        validate_router_report(args.router_report, version)
    elif not args.skip_gate:
        raise SystemExit(
            "release: нужен --router-report <файл> (свежий PASS-отчёт router-смоука, "
            "см. docs/release-policy.md Flow канала); --skip-gate отключает проверку")
    _run(["git", "fetch", "-q", "origin"], root, check=False)
    _run(["git", "checkout", "-q", "-B", branch, f"origin/{args.base}"], root)
    if not args.skip_gate:
        _run(["sh", "scripts/agent/check.sh"], root)
    write_version(version, root)
    (root / "CHANGELOG.md").write_text(
        changelog_cut(changelog, version, date), encoding="utf-8")
    _run(["git", "add", "VERSION", "CHANGELOG.md"], root)
    _run(["git", *commit_identity_args(), "commit", "-q", "-m",
          f"release: {version}"], root)
    _run(["git", "push", "-q", "-u", "origin", branch], root)
    template = (root / ".github/pull_request_template.md").read_text(encoding="utf-8")
    body = template.replace("- [ ]", "- [x]")
    body += f"\n\nРелиз {version}: `scripts/agent/release.py release`.\n"
    _run(["gh", "pr", "create", "--repo", args.repo, "--base", "main",
          "--head", branch, "--title", f"release: {version}", "--body", body], root)
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    root = Path(args.root)
    version = args.version or read_version(root)
    _run(["git", "fetch", "-q", "origin"], root, check=False)
    branch = f"release/sync-v{version}"
    _run(["git", "checkout", "-q", "-B", branch, f"origin/{args.base}"], root)
    m = subprocess.run(["git", "merge", "--no-commit", "--no-ff",
                        f"origin/{args.main}"], cwd=root, text=True,
                       capture_output=True)
    if m.returncode != 0:
        conflicts = subprocess.run(["git", "diff", "--name-only", "--diff-filter=U"],
                                   cwd=root, text=True, capture_output=True).stdout.split()
        if any(c != "CHANGELOG.md" for c in conflicts):
            raise SystemExit("sync: конфликты не только в CHANGELOG.md: " + ", ".join(conflicts))
        main_text = subprocess.run(["git", "show", f"origin/{args.main}:CHANGELOG.md"],
                                   cwd=root, text=True, capture_output=True, check=True).stdout
        n2s_text = subprocess.run(["git", "show", f"HEAD:CHANGELOG.md"],
                                  cwd=root, text=True, capture_output=True, check=True).stdout
        (root / "CHANGELOG.md").write_text(changelog_merge(main_text, n2s_text), encoding="utf-8")
        _run(["git", "add", "CHANGELOG.md"], root)
    main_version = subprocess.run(["git", "show", f"origin/{args.main}:VERSION"],
                                  cwd=root, text=True, capture_output=True, check=True).stdout.strip()
    write_version(main_version, root)
    _run(["git", "add", "VERSION"], root)
    changed = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=root)
    if changed.returncode != 0:
        _run(["git", *commit_identity_args(), "commit", "-q", "-m",
              f"sync: main -> {args.base} (release {main_version})"], root)
    if args.no_pr:
        return 0
    _run(["git", "push", "-q", "-u", "origin", branch], root)
    _run(["gh", "pr", "create", "--repo", args.repo, "--base", args.base,
          "--head", branch, "--title", f"sync: main -> {args.base} ({main_version})",
          "--body", f"Синхронизация stable-истории после релиза {main_version}.\n"], root)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=ROOT)
    p.add_argument("--repo", default="mytab0r/nfqws2-keenetic-strategy-selector")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("version")
    b = sub.add_parser("bump")
    b.add_argument("--bump", choices=["patch", "minor", "major"], default="patch")
    bp = sub.add_parser("bump-push")
    bp.add_argument("--branch", default="n2s")
    r = sub.add_parser("release")
    r.add_argument("--bump", choices=["current", "patch", "minor", "major"], default="current")
    r.add_argument("--base", default="n2s")
    r.add_argument("--date")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--skip-gate", action="store_true")
    r.add_argument("--router-report")
    s = sub.add_parser("sync")
    s.add_argument("--main", default="main")
    s.add_argument("--base", default="n2s")
    s.add_argument("--version")
    s.add_argument("--no-pr", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "version":
        print(read_version(Path(args.root)))
        return 0
    if args.cmd == "bump":
        return cmd_bump(args)
    if args.cmd == "bump-push":
        return cmd_bump_push(args)
    if args.cmd == "release":
        return cmd_release(args)
    if args.cmd == "sync":
        return cmd_sync(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
