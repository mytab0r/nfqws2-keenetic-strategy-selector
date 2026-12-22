#!/usr/bin/env python3
"""Регрессии аудита: gitignored артефакты не блокируют гейт; red_green не делит /tmp."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "scripts" / "agent"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"agent_{name}", AGENT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


audit = load("audit")


def _git_repo(tmp: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
    (tmp / ".gitignore").write_text("/frontend/node_modules\n/agents/audit-report.json\n/agents/evidence/*.agent-log.json\n")
    (tmp / "frontend").mkdir()


class AuditGitignoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        _git_repo(self.root)
        self._patch_root = mock.patch.object(audit, "ROOT", self.root)
        self._patch_root.start()
        audit.findings.clear()

    def tearDown(self):
        self._patch_root.stop()
        self._tmp.cleanup()

    def test_agent_log_evidence_is_skipped(self):
        ev = self.root / "agents" / "evidence"
        ev.mkdir(parents=True)
        (ev / "broken.agent-log.json").write_text("{не json", encoding="utf-8")
        (ev / "ok.json").write_text(json.dumps({"red_failed": True, "green_passed": True}), encoding="utf-8")
        audit.audit_evidence()
        ids = [f["id"] for f in audit.findings]
        self.assertFalse(any("agent-log" in i for i in ids), ids)
        self.assertFalse(any("broken" in i for i in ids), ids)
        self.assertEqual(ids, [])

    def test_gitignored_path_not_dead_and_missing_not_ignored_is_dead(self):
        (self.root / "AGENTS.md").write_text(
            "`frontend/node_modules` и `agents/audit-report.json` и `scripts/nope.sh`\n", encoding="utf-8")
        audit.audit_docs()
        wheres = [f["where"] for f in audit.findings]
        self.assertEqual(wheres, ["AGENTS.md: scripts/nope.sh"])

    def test_red_green_uses_unique_logs(self):
        script = (AGENT / "red_green.sh").read_text()
        self.assertNotIn("/tmp/rg-red.log", script)
        self.assertNotIn("/tmp/rg-green.log", script)
        self.assertIn("mktemp -d", script)


if __name__ == "__main__":
    unittest.main()
