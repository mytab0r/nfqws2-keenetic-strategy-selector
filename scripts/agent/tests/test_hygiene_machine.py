#!/usr/bin/env python3
"""Тесты контракта C21: машинозависимые значения (IP/домен/uuid/путь хоста)
не хардкодятся в код — читаются из окружения.

Запуск: python3 -m unittest discover -s scripts/agent/tests -p 'test_*.py'
Без сети, только stdlib.
"""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "scripts" / "agent"

spec = importlib.util.spec_from_file_location("c21_hygiene", AGENT / "hygiene.py")
hygiene = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(hygiene)


class MachineScanTest(unittest.TestCase):
    def hits(self, line: str) -> list[str]:
        return [why for _, why in hygiene.machine_hits([(1, line)])]

    def test_flags_hardcoded_values(self):
        self.assertTrue(self.hits('URL = "http://192.168.1.144:3773"'))  # machine-scan: allow
        self.assertTrue(self.hits('ENV = "db0a9629-239f-444c-bec0-9622f954eb33"'))  # machine-scan: allow
        self.assertTrue(self.hits('URL = "https://t3-pc.pxbt.app"'))  # machine-scan: allow
        self.assertTrue(self.hits('ROOT = "/mnt/data/n2s-lab/src"'))  # machine-scan: allow

    def test_ignores_clean_code(self):
        self.assertEqual(self.hits('threshold = os.environ.get("N2S_LOAD_THRESHOLD", "8")'), [])
        self.assertEqual(self.hits('IP_RE = re.compile(r"\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.\\\\d+")'), [])

    def test_allow_marker_escapes(self):
        self.assertEqual(self.hits('URL = "http://192.168.1.144:3773"  # machine-scan: allow'), [])  # machine-scan: allow

    def test_only_code_files_are_checked(self):
        files = {".py": "x = '192.168.1.144'", ".md": "host 192.168.1.144", ".sh": "IP=10.0.0.1"}  # machine-scan: allow
        checked = [f for f in files if f.endswith(hygiene.MACHINE_CODE)]
        self.assertEqual(sorted(checked), [".py", ".sh"])


if __name__ == "__main__":
    unittest.main()
