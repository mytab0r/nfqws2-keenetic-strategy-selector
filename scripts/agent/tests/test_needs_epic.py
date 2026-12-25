#!/usr/bin/env python3
"""Тесты needs:epic: P0/P1 type:bug без epic не попадает в agent:queue."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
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

eg = load("epic_guard")
qi = load("queue_issue")

P1 = {"type:bug", "priority:P1"}

class RuleTest(unittest.TestCase):
    def test_p0_p1_bug_without_epic_needs_epic(self):
        self.assertTrue(eg.needs_epic(P1, "### Что произошло\nупало"))
        self.assertTrue(eg.needs_epic({"type:bug", "priority:P0"}, ""))
        self.assertFalse(eg.needs_epic({"type:bug", "priority:P2"}, ""))
        self.assertFalse(eg.needs_epic({"type:chore", "priority:P1"}, ""))

    def test_epic_link_exempts(self):
        for text in ("epic: #12", "Epic: bug-reporting",
                     "<!-- n2s:entity kind=epic slug=demo -->"):
            self.assertTrue(eg.has_epic(text), text)
            self.assertFalse(eg.needs_epic(P1, text), text)

    def test_queue_route(self):
        f = {"id": "x", "severity": "blocker", "kind": "drift", "owner": "implementer",
             "where": "x", "hint": "h"}
        label, labels = qi.route(f)
        self.assertEqual(label, "escalation")
        self.assertIn("needs:epic", labels)
        self.assertIn("type:bug", labels)
        label2, labels2 = qi.route({**f, "epic": "#7"})
        self.assertEqual(label2, "agent:queue")
        self.assertNotIn("needs:epic", labels2)

def fake_gh(issue, calls, view_rc=0):
    def run(*a, **k):
        calls.append(a)
        if a[:2] == ("issue", "view"):
            if view_rc:
                return subprocess.CompletedProcess(["gh"], view_rc, "", "boom")
            return subprocess.CompletedProcess(["gh"], 0, json.dumps(issue), "")
        return subprocess.CompletedProcess(["gh"], 0, "", "")
    return run

def quiet(argv):
    with contextlib.redirect_stdout(io.StringIO()), \
         contextlib.redirect_stderr(io.StringIO()):
        return eg.main(argv)

ISSUE = {"state": "OPEN", "body": "упало",
         "labels": [{"name": "type:bug"}, {"name": "priority:P1"},
                    {"name": "agent:queue"}]}

class GuardTest(unittest.TestCase):
    def test_adds_needs_epic_and_removes_queue(self):
        calls = []
        with mock.patch.object(eg, "gh", fake_gh(ISSUE, calls)):
            self.assertEqual(quiet(["--apply", "--repo", "o/r", "--issue", "5"]), 0)
        edits = [a for a in calls if a[:2] == ("issue", "edit")]
        self.assertEqual(len(edits), 1)
        self.assertIn("--add-label", edits[0])
        self.assertIn("needs:epic", edits[0])
        self.assertIn("--remove-label", edits[0])
        self.assertIn("agent:queue", edits[0])

    def test_epic_linked_untouched(self):
        calls = []
        issue = {**ISSUE, "body": "epic: #12"}
        with mock.patch.object(eg, "gh", fake_gh(issue, calls)):
            self.assertEqual(quiet(["--apply", "--repo", "o/r", "--issue", "5"]), 0)
        self.assertFalse(any(a[:2] == ("issue", "edit") for a in calls))

    def test_dry_run_and_fail_closed(self):
        calls = []
        with mock.patch.object(eg, "gh", fake_gh(ISSUE, calls)):
            self.assertEqual(quiet(["--repo", "o/r", "--issue", "5"]), 0)
        self.assertFalse(any(a[:2] == ("issue", "edit") for a in calls))
        with mock.patch.object(eg, "gh", fake_gh(ISSUE, calls, view_rc=1)):
            with self.assertRaises(SystemExit):
                quiet(["--apply", "--repo", "o/r", "--issue", "5"])

if __name__ == "__main__":
    unittest.main()
