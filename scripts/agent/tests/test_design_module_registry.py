#!/usr/bin/env python3
"""Тест задачи 4.2 (module-registry): живой дизайн описывает реестр модулей.

Проверяет: раздел реестра модулей и API `/api/modules` в
`openspec/design/architecture.md`, формат `<data>/modules.json` в
`openspec/design/data-model.md`, путь `rust/panel/src/modules` в
`openspec/design/map.md`.

Запуск: python3 scripts/agent/tests/test_design_module_registry.py
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DESIGN = ROOT / "openspec" / "design"


def main() -> int:
    arch = (DESIGN / "architecture.md").read_text(encoding="utf-8")
    data = (DESIGN / "data-model.md").read_text(encoding="utf-8")
    rmap = (DESIGN / "map.md").read_text(encoding="utf-8")

    errors = []
    if "Реестр модулей" not in arch:
        errors.append("architecture.md: нет раздела «Реестр модулей»")
    if "/api/modules" not in arch:
        errors.append("architecture.md: нет упоминания API /api/modules")
    if "modules.json" not in data:
        errors.append("data-model.md: нет формата <data>/modules.json")
    if '"modules"' not in data:
        errors.append("data-model.md: нет поля modules в формате modules.json")
    if "rust/panel/src/modules" not in rmap:
        errors.append("map.md: нет пути rust/panel/src/modules")

    if errors:
        print("FAIL:")
        for e in errors:
            print("  -", e)
        return 1
    print("OK: живой дизайн описывает реестр модулей, modules.json и путь кода")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
