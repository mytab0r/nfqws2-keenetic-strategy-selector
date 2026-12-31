#!/usr/bin/env python3
"""Границы allowed_paths для openspec-задач вне rust/frontend."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("task_packet", ROOT / "scripts/agent/task_packet.py")
tp = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(tp)


class AllowedPaths(unittest.TestCase):
    def test_bug_reporting_covers_ci_and_agent_scripts(self):
        p = tp.allowed_paths({"id": "openspec.next.bug-reporting.1-1",
                              "where": "openspec/changes/bug-reporting/tasks.md:3"})
        self.assertIn(".github/workflows/", p)
        self.assertIn("scripts/agent/", p)

    def test_bug_reporting_panel_task_allows_panel_code(self):
        p = tp.allowed_paths({"id": "openspec.next.bug-reporting.2-3",
                              "where": "openspec/changes/bug-reporting/tasks.md:7"})
        self.assertIn("rust/", p)
        self.assertIn("frontend/", p)
        self.assertIn("scripts/agent/", p)

    def test_bug_reporting_24_allows_panel_code(self):
        p = tp.allowed_paths({"id": "openspec.next.bug-reporting.2-4",
                              "where": "openspec/changes/bug-reporting/tasks.md:8"})
        self.assertIn("rust/", p)
        self.assertIn("frontend/", p)
        self.assertIn("scripts/agent/", p)

    def test_process_entities_covers_agent_scripts(self):
        p = tp.allowed_paths({"id": "openspec.next.process-entities.2-1",
                              "where": "openspec/changes/process-entities/tasks.md:9"})
        self.assertIn("scripts/agent/", p)

    def test_default_unchanged(self):
        p = tp.allowed_paths({"id": "openspec.next.rust-awg-engine.2-1",
                              "where": "openspec/changes/rust-awg-engine/tasks.md:39"})
        self.assertEqual(p, "rust/, frontend/src/, openspec/changes/rust-awg-engine/, openspec/design/, "
                            "packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md")

    def test_default_allows_packaging_scripts_ci_docs(self):
        p = tp.allowed_paths({"id": "openspec.next.rust-awg-selfheal.2-4",
                              "where": "openspec/changes/rust-awg-selfheal/tasks.md:91"})
        self.assertIn("packaging/", p)
        self.assertIn("scripts/", p)
        self.assertIn(".github/workflows/", p)
        self.assertIn("docs/", p)
        self.assertIn("CHANGELOG.md", p)

    def test_extra_paths_prefixed(self):
        p = tp.allowed_paths({"id": "openspec.next.bug-reporting.2-3",
                              "where": "openspec/changes/bug-reporting/tasks.md:7"})
        self.assertTrue(p.startswith("rust/, frontend/, "))
        self.assertIn(".github/workflows/", p)

    def test_non_openspec_uses_where(self):
        self.assertEqual(tp.allowed_paths({"id": "x", "where": "docs/a.md:1"}), "docs/a.md")


if __name__ == "__main__":
    unittest.main()
