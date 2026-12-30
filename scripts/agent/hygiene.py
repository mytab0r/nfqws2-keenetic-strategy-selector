#!/usr/bin/env python3
"""Гигиена репозитория: секреты, запретные пути, синтаксис, контракты.

Запускается из scripts/agent/check.sh и из CI. Код возврата 1 = есть ошибки.
Проверки:
  C1 секреты в добавленных строках (diff) или в указанных файлах
  C2 запрет правок legacy-Go
  C3 generated-пути и слишком большие файлы
  C4 shell-скрипты: sh -n
  C5 YAML: валидность
  C6 Python: компиляция
  C12 CHANGELOG к изменениям rust/ frontend/
  C13 структура openspec/changes/*
  C14 отсутствие AI-атрибуции в сообщениях коммитов
  C15 авторство коммитов владельца (warning)
  C16 отслеживаемые данные с роутера (warning до чистки)
  C17 пакеты задач не отправляют исполнителя в ресёрч
  C20 изменённый change-план содержит раздел «Рассмотренные варианты»
  C23 изменение rust/awg-engine требует обновления пинов AWG_ENGINE_SHA256
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

RED, YEL, GRN, DIM, RST = "\033[31m", "\033[33m", "\033[32m", "\033[2m", "\033[0m"
if not sys.stdout.isatty():
    RED = YEL = GRN = DIM = RST = ""

errors: list[str] = []
warnings: list[str] = []


def err(code: str, msg: str) -> None:
    errors.append(f"{code} {msg}")
    print(f"{RED}  ✗ {code}{RST} {msg}")


def warn(code: str, msg: str) -> None:
    warnings.append(f"{code} {msg}")
    print(f"{YEL}  ! {code}{RST} {msg}")


def ok(code: str, msg: str) -> None:
    print(f"{GRN}  ✓ {code}{RST} {msg}")


def git(*args: str) -> str:
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return r.stdout


# ---------------------------------------------------------------- секреты (C1)

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "приватный ключ PEM"),
    (re.compile(r'"(private_key|preshared_key|header_protection_key)"\s*:\s*"[A-Za-z0-9+/=]{16,}"'),
     "поле с ключом в JSON"),
    (re.compile(r'"(password|passwd|token|api_key|secret)"\s*:\s*"[^"]{6,}"'), "поле с паролем/токеном в JSON"),
    (re.compile(r"\bPASSWORD\s*=\s*\S{6,}"), "переменная-пароль"),
    (re.compile(r"\b[A-Z_]*(TOKEN|SECRET|API_KEY|PASSWORD)\s*=\s*\S{8,}"), "секрет в присваивании"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "токен GitHub"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "API-ключ LLM-провайдера"),
    (re.compile(r"Authorization:\s*Bearer\s+\S{8,}"), "Bearer-токен"),
]
SECRET_ALLOW = "secret-scan: allow"


def scan_lines(where: str, lines: list[tuple[int, str]], errors_on_hit: bool = True) -> int:
    hits = 0
    for no, line in lines:
        if SECRET_ALLOW in line:
            continue
        for rx, why in SECRET_PATTERNS:
            if rx.search(line):
                hits += 1
                (err if errors_on_hit else warn)("C1", f"{where}:{no}: похоже на секрет — {why}")
                break
    return hits


def added_lines(base: str) -> dict[str, list[tuple[int, str]]]:
    """Добавленные строки diff: файл -> [(номер в новом файле, текст)]."""
    diff = git("diff", "--unified=0", f"{base}...HEAD", "--", ".")
    cur = None
    pending = 1
    files: dict[str, list[tuple[int, str]]] = {}
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            cur = line[6:]
            files.setdefault(cur, [])
        elif line.startswith("@@") and cur:
            m = re.search(r"\+(\d+)", line)
            pending = int(m.group(1)) if m else 1
        elif line.startswith("+") and not line.startswith("+++") and cur:
            files[cur].append((pending, line[1:]))
            pending += 1
    return files


def check_secrets_diff(base: str) -> None:
    files = added_lines(base)
    total = sum(scan_lines(f, ls) for f, ls in files.items())
    if total == 0:
        ok("C1", f"секретов в добавленных строках нет ({len(files)} файлов)")

def check_secrets_files(paths: list[str]) -> None:
    hits = 0
    for p in paths:
        f = Path(p)
        if not f.is_file() or f.stat().st_size > 2_000_000:
            continue
        try:
            lines = f.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        hits += scan_lines(p, list(enumerate(lines, 1)), errors_on_hit=True)
    if hits == 0:
        ok("C1", f"секретов в файлах нет ({len(paths)})")


# --------------------------------------------------- запретные пути (C2, C3)

LEGACY = [
    re.compile(r"^cmd/"), re.compile(r"^internal/"), re.compile(r"\.go$"),
    re.compile(r"^go\.mod$"), re.compile(r"^go\.sum$"),
]
GENERATED = [
    re.compile(r"^dist/"), re.compile(r"^target/"), re.compile(r"^rust/target/"),
    re.compile(r"node_modules/"), re.compile(r"^frontend/dist/"),
    re.compile(r"\.ipk$"), re.compile(r"\.exe$"), re.compile(r"\.bin$"),
]
ROUTER_DATA = [
    re.compile(r"^awg\d*\.json$"), re.compile(r"^store\d.*\.json"), re.compile(r"^bad_rules\.json$"),
    re.compile(r"^restore_rules\.json$"), re.compile(r"^test-config\.json$"),
    re.compile(r"^geo_names\.txt$"), re.compile(r"^start_panel.*\.py$"), re.compile(r"^test_panel\.py$"),
    re.compile(r"^rustc-ice-.*\.txt$"), re.compile(r"^\.source-checksums\.json$"),
]

ALLOW_LEGACY_ENV = "AGENT_ALLOW_LEGACY"
MAX_FILE = 2_000_000


def changed_files(base: str) -> list[str]:
    out = git("diff", "--name-only", "--diff-filter=d", f"{base}...HEAD")
    return [l for l in out.splitlines() if l.strip()]


def check_forbidden(files: list[str]) -> None:
    allow_legacy = bool(__import__("os").environ.get(ALLOW_LEGACY_ENV))
    legacy = [f for f in files if any(r.search(f) for r in LEGACY)]
    if legacy and not allow_legacy:
        err("C2", "правка legacy-Go (запрещено, см. AGENTS.md §5): " + ", ".join(legacy[:6]))
    elif legacy:
        warn("C2", f"legacy-Go затронут явно ({ALLOW_LEGACY_ENV}=1): {len(legacy)} файлов")
    else:
        ok("C2", "legacy-Go не затронут")

    gen = [f for f in files if any(r.search(f) for r in GENERATED)]
    if gen:
        err("C3", "generated-пути в коммите: " + ", ".join(gen[:6]))
    else:
        ok("C3", "generated-путей нет")

    big = [f for f in files if (ROOT / f).is_file() and (ROOT / f).stat().st_size > MAX_FILE]
    if big:
        err("C3", f"файлы больше {MAX_FILE // 1_000_000} МБ: " + ", ".join(big[:6]))
    else:
        ok("C3", "больших файлов нет")


def check_router_data_tracked() -> None:
    tracked = [f for f in git("ls-files").splitlines() if any(r.search(f) for r in ROUTER_DATA)]
    if tracked:
        warn("C16", f"отслеживаются данные с роутера ({len(tracked)}): " + ", ".join(tracked[:6])
             + " — план чистки: docs/runbook-secrets.md")


# -------------------------------------------------------- синтаксис (C4-C6)

def check_shell(files: list[str]) -> None:
    sh_files = [f for f in files if f.endswith(".sh") and (ROOT / f).is_file()]
    bad = []
    for f in sh_files:
        first = (ROOT / f).read_bytes().split(b"\n", 1)[0].decode(errors="ignore")
        interp = "bash" if "bash" in first else "sh"
        r = subprocess.run([interp, "-n", f], cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            bad.append(f"{f}: {r.stderr.strip().splitlines()[:1]}")
        if b"\r\n" in (ROOT / f).read_bytes():
            bad.append(f"{f}: CRLF (нужен LF)")
    if bad:
        err("C4", "shell-проблемы: " + "; ".join(bad[:4]))
    else:
        ok("C4", f"shell-скрипты валидны ({len(sh_files)})")


def check_yaml(files: list[str]) -> None:
    yml = [f for f in files if f.endswith((".yml", ".yaml")) and (ROOT / f).is_file()]
    if not yml:
        ok("C5", "YAML не менялся")
        return
    try:
        import yaml  # type: ignore
    except ImportError:
        warn("C5", "PyYAML не установлен — валидация YAML пропущена")
        return
    bad = []
    for f in yml:
        try:
            yaml.safe_load((ROOT / f).read_text())
        except Exception as e:  # noqa: BLE001
            bad.append(f"{f}: {e}")
    if bad:
        err("C5", "невалидный YAML: " + "; ".join(bad[:3]))
    else:
        ok("C5", f"YAML валиден ({len(yml)})")


def check_python(files: list[str]) -> None:
    py = [f for f in files if f.endswith(".py") and (ROOT / f).is_file()]
    bad = []
    for f in py:
        r = subprocess.run([sys.executable, "-m", "py_compile", f], cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            bad.append(f"{f}: {r.stderr.strip().splitlines()[-1:]}")
    if bad:
        err("C6", "Python не компилируется: " + "; ".join(bad[:3]))
    else:
        ok("C6", f"Python компилируется ({len(py)})")


# ----------------------------------------------------- контракты (C12-C15)

def check_changelog(files: list[str]) -> None:
    touched = [f for f in files if f.startswith(("rust/", "frontend/")) and not f.endswith((".md",))]
    if touched and "CHANGELOG.md" not in files:
        err("C12", f"изменены {len(touched)} файлов кода, но CHANGELOG.md не обновлён")
    elif touched:
        ok("C12", "CHANGELOG.md обновлён")
    else:
        ok("C12", "код не менялся")


def check_awg_engine_pins(files: list[str]) -> None:
    """C23: бинарь n2s-awg-engine пересобирается из rust/awg-engine; его SHA256-пины
    (scripts/build-compact-feed.py) должны обновляться в том же PR."""
    engine = [f for f in files if f.startswith("rust/awg-engine/") and not f.endswith(".md")]
    if engine and "scripts/build-compact-feed.py" not in files:
        err("C23", f"изменены {len(engine)} файлов rust/awg-engine, но "
                   "AWG_ENGINE_SHA256 в scripts/build-compact-feed.py не обновлены")
    elif engine:
        ok("C23", "AWG_ENGINE_SHA256 обновлены вместе с rust/awg-engine")
    else:
        ok("C23", "rust/awg-engine не менялся")


RESEARCH_WORDS = re.compile(r"\b(исследуй|исследовать|выясни|разберись|разобраться|проверь, что не так|посмотри, что не так)\b", re.I)


def check_tasks() -> None:
    """C17: пакет задачи не должен отправлять исполнителя в ресёрч."""
    d = ROOT / "agents" / "tasks"
    if not d.is_dir():
        return
    bad = []
    for f in sorted(d.glob("*.md")):
        if f.name == "TEMPLATE.md":
            continue
        text = f.read_text(errors="ignore")
        m = RESEARCH_WORDS.search(text)
        if m:
            bad.append(f"{f.name}: «{m.group(0)}»")
        for need in ("## Контекст", "## Что сделать", "allowed_paths"):
            if need not in text:
                bad.append(f"{f.name}: нет раздела {need}")
    if bad:
        err("C17", "пакеты задач нарушают контракт: " + "; ".join(bad[:4]))
    else:
        ok("C17", "пакеты задач корректны")


def check_openspec() -> None:
    base = ROOT / "openspec" / "changes"
    if not base.is_dir():
        warn("C13", "каталога openspec/changes нет")
        return
    bad = []
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        if not (d / "proposal.md").is_file():
            bad.append(f"{d.name}: нет proposal.md")
        t = d / "tasks.md"
        if not t.is_file():
            bad.append(f"{d.name}: нет tasks.md")
        elif "- [ ]" not in t.read_text() and "- [x]" not in t.read_text():
            bad.append(f"{d.name}: tasks.md без чекбоксов")
    if bad:
        err("C13", "структура change нарушена: " + "; ".join(bad[:4]))
    else:
        ok("C13", "структура openspec/changes корректна")


RESEARCH_SECTION = re.compile(
    r"(?im)^(?:#{1,6}\s*|\*\*)(?:[0-9]+[.)]\s*)?"
    r"(?:рассмотренн\w*\s+вариант\w*|альтернатив\w*|варианты\s+и\s+выбор|alternatives?)\b"
)
PLAN_FILE = re.compile(r"^openspec/changes/([^/]+)/(proposal|design)\.md$")


def has_research_section(text: str) -> bool:
    return bool(RESEARCH_SECTION.search(text))


def research_violations(root: Path, files: list[str]) -> list[str]:
    """Slug-и change-планов из files, где ни proposal.md, ни design.md не
    содержат раздела о рассмотренных вариантах (C20)."""
    bad = []
    for slug in sorted({m.group(1) for f in files if (m := PLAN_FILE.match(f))}):
        d = root / "openspec" / "changes" / slug
        plans = [d / name for name in ("proposal.md", "design.md") if (d / name).is_file()]
        if not any(has_research_section(p.read_text(errors="ignore")) for p in plans):
            bad.append(slug)
    return bad


def check_research(files: list[str]) -> None:
    bad = research_violations(ROOT, files)
    if bad:
        err("C20", "в изменённых change-планах нет раздела «Рассмотренные варианты»: "
            + ", ".join(bad[:4]) + " — см. docs/research-policy.md")
    else:
        ok("C20", "раздел о рассмотренных вариантах в изменённых change-планах есть")


AI_ATTR = re.compile(r"(Co-Authored-By:|Generated with|Created by Claude|noreply@anthropic\.com|🤖)", re.I)


def check_commit_messages(base: str) -> None:
    log = git("log", "--format=%an%x1f%B%x1e", f"{base}..HEAD")
    bad_attr, foreign_author = [], []
    for rec in log.split("\x1e"):
        rec = rec.strip()
        if not rec:
            continue
        author, _, body = rec.partition("\x1f")
        subject = body.strip().splitlines()[0][:60] if body.strip() else ""
        if AI_ATTR.search(body):
            bad_attr.append(subject)
        if author.strip().lower() not in ("mytab0r", "root", ""):
            foreign_author.append(f"{author}: {subject}")
    if bad_attr:
        err("C14", "AI-атрибуция в коммитах: " + "; ".join(bad_attr[:3]))
    else:
        ok("C14", "AI-атрибуции в коммитах нет")
    if foreign_author:
        warn("C15", "автор не mytab0r: " + "; ".join(foreign_author[:3]))


# ------------------------------------------- машинозависимые данные (C21)

MACHINE_PATTERNS = [
    (re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"), "локальный IP"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "uuid окружения"),
    (re.compile(r"\b[A-Za-z0-9-]+\.pxbt\.app\b"), "личный домен"),
    (re.compile(r"/mnt/data/"), "путь хоста"),  # machine-scan: allow
]
MACHINE_ALLOW = "machine-scan: allow"
MACHINE_CODE = (".py", ".sh", ".yml", ".yaml")


def machine_hits(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """[(номер, причина)] для строк с машинозависимыми значениями (без allow-метки)."""
    out: list[tuple[int, str]] = []
    for no, line in lines:
        if MACHINE_ALLOW in line:
            continue
        for rx, why in MACHINE_PATTERNS:
            if rx.search(line):
                out.append((no, why))
                break
    return out


def check_machine_diff(base: str) -> None:
    """C21: машинозависимые значения (IP/домен/uuid/путь хоста) не хардкодим в код."""
    hits = 0
    for f, ls in added_lines(base).items():
        if not f.endswith(MACHINE_CODE):
            continue
        for no, why in machine_hits(ls):
            hits += 1
            err("C21", f"{f}:{no}: машинозависимое значение в коде ({why}) — "
                f"читай из окружения (env/agent.env), см. docs/contracts.md C21")
    if not hits:
        ok("C21", "машинозависимых значений в добавленном коде нет")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="origin/n2s", help="референс для сравнения (по умолчанию origin/n2s)")
    ap.add_argument("--files", nargs="*", help="проверить указанные файлы вместо diff")
    args = ap.parse_args()

    base = args.base
    if subprocess.run(["git", "rev-parse", "--verify", base], cwd=ROOT, capture_output=True).returncode != 0:
        base = "HEAD~1"
    files = args.files if args.files else changed_files(base)

    print(f"{DIM}hygiene: база {base}, файлов в diff: {len(files)}{RST}")
    if args.files:
        check_secrets_files(files)
    else:
        check_secrets_diff(base)
        check_machine_diff(base)
    check_forbidden(files)
    check_router_data_tracked()
    check_shell(files)
    check_yaml(files)
    check_python(files)
    check_changelog(files)
    check_awg_engine_pins(files)
    check_tasks()
    check_openspec()
    check_research(files)
    check_commit_messages(base)

    print()
    if errors:
        print(f"{RED}Гигиена: {len(errors)} ошибок{RST}, {len(warnings)} предупреждений")
        return 1
    print(f"{GRN}Гигиена: чисто{RST} ({len(warnings)} предупреждений)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
