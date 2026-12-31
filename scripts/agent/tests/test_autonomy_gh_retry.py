#!/usr/bin/env python3
"""Тест повтора gh auth status в autonomy.doctor: stdlib unittest, без сети."""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "scripts" / "agent"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"agent_{name}", AGENT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


class FakeR:
    def __init__(self, rc: int, out: str = "", err: str = ""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class GhAuthRetryTest(unittest.TestCase):
    def setUp(self):
        self.aut = load("autonomy")
        self.td = tempfile.TemporaryDirectory()
        self.repo = Path(self.td.name) / "repo"
        self.repo.mkdir(parents=True)
        (self.repo / ".git").mkdir()
        self.patches = [
            mock.patch.object(self.aut, "REPO", self.repo),
            mock.patch.object(self.aut, "MIN_FREE_GB", 0.0),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.td.cleanup()

    def _run(self, sh_sequence, which_gh: bool = True, which_claude: bool = True,
             disk_free_gb: float = 50.0, remote_ok: bool = True, fetch_ok: bool = True):
        aut = self.aut
        calls: list[list[str]] = []
        sleep_calls: list[float] = []

        def fake_sh(cmd, cwd=None, timeout=90):
            calls.append(list(cmd))
            if cmd[:2] == ["gh", "auth"]:
                return sh_sequence.pop(0)
            if cmd[0] == "git" and cmd[1] == "remote":
                return FakeR(0 if remote_ok else 1)
            if cmd[0] == "git" and cmd[1] == "fetch":
                return FakeR(0 if fetch_ok else 1)
            return FakeR(0)

        def fake_disk_usage(p):
            class U:
                free = int(disk_free_gb * 1024 ** 3)
            return U()

        def fake_which(cmd, *a, **k):
            if cmd == "gh":
                return "/usr/bin/gh" if which_gh else None
            if cmd == "claude":
                return "/usr/bin/claude" if which_claude else None
            return None

        fake_time = SimpleNamespace(sleep=lambda s: sleep_calls.append(s))
        with mock.patch.object(aut, "sh", fake_sh), \
             mock.patch.object(aut.shutil, "which", fake_which), \
             mock.patch.object(aut.shutil, "disk_usage", fake_disk_usage), \
             mock.patch.object(aut, "time", fake_time):
            problems = aut.doctor(verbose=False)
        return problems, calls, sleep_calls

    def test_gh_auth_retry_then_ok_no_problem(self):
        # первый вызов падает с транзиентной сетевой ошибкой, второй — успешен
        seq = [
            FakeR(1, "", "error connecting to api.github.com"),
            FakeR(0, "", ""),
        ]
        problems, calls, sleeps = self._run(seq)
        gh_calls = [c for c in calls if c[:2] == ["gh", "auth"]]
        self.assertEqual(gh_calls, [["gh", "auth", "status"], ["gh", "auth", "status"]])
        self.assertEqual(len(sleeps), 1)  # одна пауза между попытками
        self.assertFalse(any("gh не авторизован" in p for p in problems), problems)

    def test_gh_auth_all_fail_reports_problem(self):
        # все три попытки падают — escalation-сообщение присутствует
        seq = [FakeR(1, "", "error connecting to api.github.com") for _ in range(3)]
        problems, calls, sleeps = self._run(seq)
        gh_calls = [c for c in calls if c[:2] == ["gh", "auth"]]
        self.assertEqual(len(gh_calls), 3)
        self.assertEqual(len(sleeps), 2)  # пауза после первой и второй попытки
        self.assertTrue(any("gh не авторизован" in p for p in problems), problems)


if __name__ == "__main__":
    sys.exit(unittest.main())
