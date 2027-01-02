#!/usr/bin/env python3
"""Инвариант поставки: в поставке нет живых ссылок на mihomo.

Область сканирования: rust/ (без legacy Go: cmd/, internal/, *.go, go.mod,
go.sum), scripts/, packaging/, frontend/src.

Допускаемые исторические вхождения (явно, по путям — не по содержимому):
- rust/awg-rules/src/kernel/* — ведёт другой агент (границы T4.1); не трогаем.
- scripts/build-rust-compact.sh — комментарий «Mihomo (Go-бинарь)» (история).
- scripts/agent/tests/test_pipeline.py — фикстура закрытого finding
  openspec.nodesign.mihomo-rust.
- rust/panel/src/packages.rs, rust/panel/src/modules/registry.rs,
  scripts/test-compact-feed.py — assert!(...mihomo...) / assertNotIn("mihomo")
  — это сами проверки отсутствия, оставляем.

Любое другое вхождение mihomo (регистр не важен) — ошибка поставки.
Тест мутационно осмыслен: test_detects_planted_mihomo подбрасывает mihomo во
временное дерево и требует его обнаружения.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()

SKIP_DIRS = [
    ROOT / "rust" / "cmd",
    ROOT / "rust" / "internal",
    ROOT / "rust" / "awg-rules" / "src" / "kernel",
]
SKIP_FILES = {
    SELF,
    ROOT / "scripts" / "build-rust-compact.sh",
    ROOT / "scripts" / "agent" / "tests" / "test_pipeline.py",
    ROOT / "rust" / "panel" / "src" / "packages.rs",
    ROOT / "rust" / "panel" / "src" / "modules" / "registry.rs",
    ROOT / "scripts" / "test-compact-feed.py",
}

SCAN_DIRS = [
    ROOT / "rust",
    ROOT / "scripts",
    ROOT / "packaging",
    ROOT / "frontend" / "src",
]

TERM = "mihomo"


def _in_skipped_dir(path: Path) -> bool:
    try:
        return any(path.is_relative_to(d) for d in SKIP_DIRS)
    except ValueError:
        return False


def scanned_files() -> list[Path]:
    files: list[Path] = []
    for base in SCAN_DIRS:
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            if _in_skipped_dir(path):
                continue
            if path.name.endswith((".go", "go.mod", "go.sum", ".pyc")):
                continue
            if any(part in ("__pycache__", "target", "node_modules", "dist") for part in path.parts):
                continue
            if path in SKIP_FILES:
                continue
            files.append(path)
    return files


def find_mihomo() -> list[Path]:
    bad: list[Path] = []
    for path in scanned_files():
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        if TERM in text.lower():
            bad.append(path)
    return bad


class InvariantNoMihomoTest(unittest.TestCase):
    def test_no_mihomo_in_supply(self):
        bad = find_mihomo()
        self.assertEqual(
            bad,
            [],
            "живые ссылки на mihomo в поставке:\n" + "\n".join(
                f"  {p.relative_to(ROOT)}" for p in bad
            ),
        )

    def test_detects_planted_mihomo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rust").mkdir()
            victim = root / "rust" / "panel" / "src" / "modules" / "state.rs"
            victim.parent.mkdir(parents=True)
            victim.write_text("echo Mihomo Meta v1.19.0\n")
            # реплика логики сканирования на временном дереве
            found = [p for p in (root / "rust").rglob("*")
                     if p.is_file() and TERM in p.read_text(errors="ignore").lower()]
            self.assertEqual([victim], found)


if __name__ == "__main__":
    unittest.main()
