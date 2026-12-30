#!/usr/bin/env python3
"""Тест C23: изменение rust/awg-engine требует обновления пинов AWG_ENGINE_SHA256.

Запуск: python3 -m unittest discover -s scripts/agent/tests -p 'test_*.py'
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("hygiene", ROOT / "scripts" / "agent" / "hygiene.py")
hygiene = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(hygiene)


class AwgEnginePinsTest(unittest.TestCase):
    def check(self, files: list[str]) -> list[str]:
        saved = list(hygiene.errors)
        hygiene.errors.clear()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                hygiene.check_awg_engine_pins(files)
            return [e for e in hygiene.errors if e.startswith("C23")]
        finally:
            hygiene.errors[:] = saved

    def test_engine_change_without_pin_update_fails(self):
        self.assertEqual(len(self.check(["rust/awg-engine/src/lib.rs"])), 1)

    def test_engine_change_with_pin_update_passes(self):
        self.assertEqual(self.check(
            ["rust/awg-engine/src/lib.rs", "scripts/build-compact-feed.py"]), [])

    def test_no_engine_change_passes(self):
        self.assertEqual(self.check(["docs/release-policy.md"]), [])


if __name__ == "__main__":
    unittest.main()
