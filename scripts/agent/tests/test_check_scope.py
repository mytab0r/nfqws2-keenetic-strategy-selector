#!/usr/bin/env python3
"""check.sh должен быть path-aware как CI: rust/frontend только при изменениях (fail-closed)."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHECK = ROOT / "scripts" / "agent" / "check.sh"


class CheckScopeTest(unittest.TestCase):
    def test_uses_ci_scope_and_merge_base(self):
        s = CHECK.read_text()
        self.assertIn("scripts/ci-scope.py", s)
        self.assertIn("merge-base", s)
        self.assertIn("scope_rust", s)
        self.assertIn("scope_frontend", s)


if __name__ == "__main__":
    unittest.main()
