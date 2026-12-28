#!/usr/bin/env python3
"""Тест change 2.6.1 (rust-awg-selfheal): docs/rust-native.md не утверждает,
что Go-движок amneziawg-go поддерживается, и содержит раздел миграции.

Запуск: python3 scripts/agent/tests/test_rust_native_no_go_engine.py
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DOC = ROOT / "docs" / "rust-native.md"


def main() -> int:
    text = DOC.read_text(encoding="utf-8")
    errors = []

    # Документ не должен утверждать, что Go-движок поддерживается или необходим.
    if "пока нужна" in text and "Go-реализация" in text:
        errors.append("документ утверждает, что исходная Go-реализация ещё нужна")
    if "Движком туннеля на роутере остаётся официальный" in text:
        errors.append("документ оставляет Go-движок движком по умолчанию")

    # Раздел миграции должен присутствовать.
    if "Отказ от Go-движка / миграция" not in text:
        errors.append("нет раздела «Отказ от Go-движка / миграция»")

    if errors:
        print("FAIL:")
        for e in errors:
            print("  -", e)
        return 1
    print("OK: Go-движок не заявлен как поддерживаемый, раздел миграции есть")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
