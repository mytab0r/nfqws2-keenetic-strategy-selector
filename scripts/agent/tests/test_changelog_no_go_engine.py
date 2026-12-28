#!/usr/bin/env python3
"""Тест change 2.6.2 (rust-awg-selfheal): CHANGELOG.md содержит запись об
отказе от Go-движка `amneziawg-go` со ссылкой на пункт 2.6.2.

Запуск: python3 scripts/agent/tests/test_changelog_no_go_engine.py
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHANGELOG = ROOT / "CHANGELOG.md"


def main() -> int:
    text = CHANGELOG.read_text(encoding="utf-8")
    errors = []

    if "отказ от Go-движка" not in text and "отказ от Go" not in text:
        errors.append("нет записи об отказе от Go-движка")
    if "amneziawg-go" not in text:
        errors.append("запись не упоминает amneziawg-go")
    if "2.6.2" not in text:
        errors.append("запись не ссылается на пункт 2.6.2")

    if errors:
        print("FAIL:")
        for e in errors:
            print("  -", e)
        return 1
    print("OK: CHANGELOG.md содержит запись об отказе от Go-движка со ссылкой на 2.6.2")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
