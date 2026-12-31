#!/usr/bin/env python3
"""Тесты branch-защиты раннера: pick_branch + detach в конце прогона."""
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


class DetachWorktreeHelperTest(DetachTest):
    """detach_worktree освобождает ветку только в worktree-режиме и только с неё."""

    def setUp(self):
        super().setUp()
        self._orig_root = runner.ROOT
        runner.ROOT = self.root
        subprocess.run(["git", "update-ref", "refs/remotes/origin/n2s", "HEAD"],
                       cwd=self.root, check=True)

    def tearDown(self):
        runner.ROOT = self._orig_root
        super().tearDown()

    def _git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, capture_output=True, text=True).stdout.strip()

    def test_detach_on_task_branch_in_worktree(self):
        self._checkout_branch("task/xyz")
        with mock.patch.dict("os.environ", {"N2S_IN_WORKTREE": "1"}, clear=False):
            runner.detach_worktree("task/xyz")
        self.assertEqual(self._git("rev-parse", "--abbrev-ref", "HEAD"), "HEAD")

    def test_no_detach_outside_worktree_mode(self):
        self._checkout_branch("task/xyz")
        with mock.patch.dict("os.environ", {"N2S_IN_WORKTREE": "0"}, clear=False):
            runner.detach_worktree("task/xyz")
        self.assertEqual(self._git("rev-parse", "--abbrev-ref", "HEAD"), "task/xyz")

    def test_no_detach_on_other_branch(self):
        self._checkout_branch("task/xyz")
        with mock.patch.dict("os.environ", {"N2S_IN_WORKTREE": "1"}, clear=False):
            runner.detach_worktree("task/other")
        self.assertEqual(self._git("rev-parse", "--abbrev-ref", "HEAD"), "task/xyz")


class ContinuationPromptTest(unittest.TestCase):
    """Прерванная попытка продолжается с ветки, а промпт это явно говорит."""

    def test_continuing_prompt_mentions_previous_work(self):
        p = runner.build_prompt("пакет", continuing=True, branch="task/demo")
        self.assertIn("ПРОДОЛЖЕНИЕ РАБОТЫ (task/demo)", p)
        self.assertIn("TEST_CMD", p)

    def test_fresh_prompt_has_test_cmd_reminder_without_continuation(self):
        p = runner.build_prompt("пакет")
        self.assertNotIn("ПРОДОЛЖЕНИЕ РАБОТЫ", p)
        self.assertIn("Напоминание перед ответом", p)

    def test_runner_keeps_branch_without_pr(self):
        src = RUNNER.read_text()
        run_src = src[src.index("def cmd_run("):]
        self.assertNotIn('"branch", "-D"', run_src)
        self.assertIn("продолжаю с сохранённой работы", run_src)
        self.assertIn("N2S_AGENT_TIMEOUT", src)


class DetachOrderingTest(unittest.TestCase):
    """Регрессия #341: detach до red_green/save_branch терял закоммиченный фикс."""

    def test_main_detaches_after_red_green_and_save_branch(self):
        src = RUNNER.read_text()
        main_src = src[src.index("def cmd_run("):]
        pos_rg = main_src.index("red_green.sh")
        pos_save = main_src.index("save_branch(branch,")
        pos_detach = main_src.index("detach_worktree(branch)")
        self.assertLess(pos_rg, pos_detach)
        self.assertLess(pos_save, pos_detach)

    def test_no_detach_before_gate(self):
        src = RUNNER.read_text()
        main_src = src[src.index("def cmd_run("):]
        gate = main_src.index('check.sh", "--fast')
        self.assertNotIn('"--detach", "origin/n2s"', main_src[:gate])




class PrCreateRaceTest(unittest.TestCase):
    def test_existing_pr_returns_2_not_escalation(self):
        src = (Path(__file__).resolve().parents[1] / "runner.py").read_text()
        self.assertIn('existing = sh(["gh", "pr", "list", "--head", branch', src)
        self.assertIn('reason="pr_exists"', src)

class PushFailureTest(unittest.TestCase):
    """Сбой push — не повод жечь попытку: push_branch повторяет, cmd_run откладывает (rc=4)."""

    def test_push_retries_once_and_reports_failure(self):
        with mock.patch.object(runner, "sh") as m:
            m.return_value = mock.Mock(returncode=1, stdout="", stderr="fatal: rejected")
            self.assertFalse(runner.push_branch("task/x"))
            self.assertEqual(m.call_count, 2)

    def test_push_succeeds_first_time(self):
        with mock.patch.object(runner, "sh") as m:
            m.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            self.assertTrue(runner.push_branch("task/x"))
            self.assertEqual(m.call_count, 1)

    def test_cmd_run_defers_on_push_failure(self):
        src = RUNNER.read_text()
        self.assertIn("if not pushed:", src)
        self.assertIn('reason="push_failed"', src)
        self.assertIn("return 4", src)

class FindingNotReadyTest(unittest.TestCase):
    def test_missing_finding_defers_without_attempt(self):
        src = RUNNER.read_text()
        self.assertIn('reason="finding_not_ready"', src)
        self.assertIn("не найдена в audit-report.json", src)

if __name__ == "__main__":
    unittest.main()
