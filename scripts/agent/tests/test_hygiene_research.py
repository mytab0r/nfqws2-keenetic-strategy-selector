#!/usr/bin/env python3
"""Тесты контракта C20: раздел «Рассмотренные варианты» в change-плане.

Запуск: python3 -m unittest discover -s scripts/agent/tests -p 'test_*.py'
Без сети, только временные каталоги и stdlib.
"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "scripts" / "agent"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"c20_{name}", AGENT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


hygiene = load("hygiene")
audit = load("audit")


def write_plan(root: Path, slug: str, name: str, text: str) -> None:
    d = root / "openspec" / "changes" / slug
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")


class ResearchSectionTest(unittest.TestCase):
    def test_headings_accepted(self):
        for heading in (
            "## Рассмотренные варианты",
            "## Рассмотренные варианты и выбор",
            "## Альтернативы",
            "## Варианты и выбор",
            "## Alternatives",
            "### 1. Рассмотренные варианты",
            "**Альтернативы**",
        ):
            self.assertTrue(hygiene.has_research_section(f"{heading}\n\n- A\n"), heading)

    def test_body_text_is_not_a_section(self):
        self.assertFalse(hygiene.has_research_section("## Зачем\n\nрассмотренные варианты не нужны\n"))

    def test_changed_plan_requires_section(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_plan(root, "demo", "proposal.md", "# Change\n\n## Зачем\n")
            files = ["openspec/changes/demo/proposal.md"]
            self.assertEqual(hygiene.research_violations(root, files), ["demo"])
            write_plan(root, "demo", "proposal.md", "# Change\n\n## Рассмотренные варианты\n\n- A\n")
            self.assertEqual(hygiene.research_violations(root, files), [])

    def test_design_may_carry_section(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_plan(root, "demo", "proposal.md", "# Change\n")
            write_plan(root, "demo", "design.md", "# Design\n\n## Alternatives\n\n| A | B |\n")
            files = ["openspec/changes/demo/proposal.md", "openspec/changes/demo/design.md"]
            self.assertEqual(hygiene.research_violations(root, files), [])

    def test_untouched_old_plan_does_not_fail_hygiene(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_plan(root, "old", "proposal.md", "# Change\n\n## Зачем\n")
            self.assertEqual(hygiene.research_violations(root, []), [])
            self.assertEqual(hygiene.research_violations(root, ["docs/x.md"]), [])

    def test_audit_warns_for_missing_and_silent_for_present(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_plan(root, "old", "proposal.md", "# Change\n\n## Зачем\n")
            write_plan(root, "new", "proposal.md", "# Change\n\n## Альтернативы\n")
            old = audit.findings[:]
            audit.findings.clear()
            try:
                with mock.patch.object(audit, "ROOT", root):
                    audit.audit_openspec()
                by_id = {f["id"]: f for f in audit.findings}
            finally:
                audit.findings[:] = old
            self.assertIn("openspec.no_research.old", by_id)
            self.assertEqual(by_id["openspec.no_research.old"]["severity"], "warn")
            self.assertNotIn("openspec.no_research.new", by_id)

    def test_owner_only_open_tasks_do_not_mark_change_stale(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root / "openspec" / "changes" / "demo"
            d.mkdir(parents=True)
            (d / "design.md").write_text("# Design\n", encoding="utf-8")
            done = "".join(f"- [x] {i}.1 Готово\n" for i in range(1, 11))
            (d / "tasks.md").write_text(
                done + "- [ ] 11.1 Прогон на живом роутере по команде владельца\n",
                encoding="utf-8",
            )
            old = audit.findings[:]
            audit.findings.clear()
            try:
                with mock.patch.object(audit, "ROOT", root):
                    audit.audit_openspec()
                by_id = {f["id"]: f for f in audit.findings}
            finally:
                audit.findings[:] = old
            self.assertNotIn("openspec.stale.demo", by_id)

    def test_escalated_task_skipped_next_finding_generated(self):
        """Открытая эскалация на 1.7 пропускает её, доходит до 2.2 → finding 2-2."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            change = "rust-awg-selfheal"
            d = root / "openspec" / "changes" / change
            d.mkdir(parents=True)
            (d / "tasks.md").write_text(
                "- [ ] 1.7 Периодический детект (escalated)\n"
                "- [ ] 2.2 engine_order capability-проба\n",
                encoding="utf-8",
            )
            esc = root / "agents" / "escalations"
            esc.mkdir(parents=True)
            (esc / f"E-openspec-next-{change}-1-7.md").write_text(
                "# E-... \n\n- **STATUS:** OPEN\n", encoding="utf-8"
            )
            old = audit.findings[:]
            audit.findings.clear()
            try:
                with mock.patch.object(audit, "ROOT", root):
                    audit.audit_openspec()
                by_id = {f["id"]: f for f in audit.findings}
            finally:
                audit.findings[:] = old
            self.assertNotIn(f"openspec.next.{change}.1-7", by_id,
                             "эскалированная задача не должна порождать находку")
            self.assertIn(f"openspec.next.{change}.2-2", by_id,
                             "следующая неэскалированная задача должна стать находкой")


if __name__ == "__main__":
    unittest.main()
