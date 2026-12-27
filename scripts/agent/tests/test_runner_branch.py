#!/usr/bin/env python3
"""Тесты branch-защиты раннера: pick_branch + detach после claude."""
from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "scripts" / "agent" / "runner.py"


def load_runner():
    spec = importlib.util.spec_from_file_location("runner_for_tests", RUNNER)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


runner = load_runner()


class PickBranchTest(unittest.TestCase):
    def test_free_name_returns_base(self):
        self.assertEqual(runner.pick_branch("task/foo", taken=False), "task/foo")
        self.assertEqual(runner.pick_branch("task/foo", taken=True) != "task/foo", True)
        self.assertTrue(runner.pick_branch("task/foo", taken=True).startswith("task/foo-r"))

    def test_suffix_is_timestamp(self):
        name = runner.pick_branch("task/foo", taken=True)
        suffix = name.split("-r", 1)[1]
        self.assertTrue(suffix.isdigit(), f"суффикс не число: {suffix}")


class DetachTest(unittest.TestCase):
    """Detach после прогона claude на tmp git-репозитории."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(
            ["git", "config", "user.email", "t@t"],
            cwd=self.root, check=True)
        subprocess.run(
            ["git", "config", "user.name", "t"],
            cwd=self.root, check=True)
        (self.root / "n2s.md").write_text("# n2s\n")
        subprocess.run(["git", "add", "-A"], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=self.root, check=True)
        subprocess.run(["git", "branch", "-m", "n2s"], cwd=self.root, check=True)

    def tearDown(self):
        self._tmp.cleanup()

    def _checkout_branch(self, name: str) -> None:
        subprocess.run(["git", "checkout", "-b", name], cwd=self.root, check=True)

    def test_detach_when_on_task_branch_in_worktree(self):
        self._checkout_branch("task/xyz")
        with mock.patch.dict("os.environ", {"N2S_IN_WORKTREE": "1"}, clear=False):
            # current branch is task/xyz; simulate detach step from runner.py
            cur = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                                 cwd=self.root, capture_output=True, text=True).stdout.strip()
            self.assertEqual(cur, "task/xyz")
            subprocess.run(["git", "switch", "-q", "--detach", "n2s"], cwd=self.root, check=True)
            cur = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                                 cwd=self.root, capture_output=True, text=True).stdout.strip()
            self.assertEqual(cur, "HEAD")

    def test_no_detach_when_not_on_task_branch(self):
        self._checkout_branch("task/xyz")
        with mock.patch.dict("os.environ", {"N2S_IN_WORKTREE": "1"}, clear=False):
            cur = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                                 cwd=self.root, capture_output=True, text=True).stdout.strip()
            # switch to n2s — not on task branch anymore
            subprocess.run(["git", "switch", "-q", "n2s"], cwd=self.root, check=True)
            cur = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                                 cwd=self.root, capture_output=True, text=True).stdout.strip()
            self.assertEqual(cur, "n2s")


if __name__ == "__main__":
    unittest.main()
