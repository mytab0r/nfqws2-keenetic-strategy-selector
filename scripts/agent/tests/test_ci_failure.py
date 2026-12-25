#!/usr/bin/env python3
"""Тесты CI-репортёра: сигнатура, fingerprint, дедуп по маркеру, fail-closed."""
from __future__ import annotations

import contextlib
import hashlib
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

cf = load("ci_failure")

JOBS = [
    {"name": "rust", "conclusion": "success",
     "steps": [{"name": "test", "conclusion": "success"}]},
    {"name": "frontend", "conclusion": "failure", "steps": [
        {"name": "Install", "conclusion": "success"},
        {"name": "Run tests 12", "conclusion": "failure"}]},
    {"name": "contracts", "conclusion": "failure", "steps": [
        {"name": "Review", "conclusion": "success"}]},
]
SIG = "contracts frontend / run tests #"
ARGS = ["--apply", "--repo", "o/r", "--run-id", "42",
        "--run-url", "https://github.example/o/r/actions/runs/42",
        "--branch", "n2s", "--sha", "abc123"]

def fake_gh(issues, calls, list_rc: int = 0, api_rc: int = 0):
    def run(*a, **k):
        calls.append(a)
        if a[:2] == ("issue", "list"):
            if list_rc:
                return subprocess.CompletedProcess(["gh"], list_rc, "", "boom")
            return subprocess.CompletedProcess(["gh"], 0, json.dumps(issues), "")
        if a and a[0] == "api":
            if api_rc:
                return subprocess.CompletedProcess(["gh"], api_rc, "", "boom")
            return subprocess.CompletedProcess(["gh"], 0, json.dumps({"jobs": JOBS}), "")
        return subprocess.CompletedProcess(["gh"], 0, "https://github.example/o/r/issues/9", "")
    return run

def marker(sig: str = SIG) -> str:
    return f"<!-- n2s-fingerprint: {cf.fingerprint_of(sig)} -->"

class SignatureTest(unittest.TestCase):
    def test_signature_uses_failed_jobs_and_normalizes(self):
        self.assertEqual(cf.signature_of(JOBS), SIG)
        # номер прогона/версия не участвуют в сигнатуре
        renamed = json.loads(json.dumps(JOBS).replace("Run tests 12", "Run tests 99"))
        self.assertEqual(cf.signature_of(renamed), SIG)

    def test_signature_falls_back_to_job_name(self):
        jobs = [{"name": "rust", "conclusion": "failure", "steps": []}]
        self.assertEqual(cf.signature_of(jobs), "rust")

    def test_fingerprint_matches_issue_triage_formula(self):
        expected = hashlib.sha256(f"ci\n{SIG}".encode()).hexdigest()
        self.assertEqual(cf.fingerprint_of(SIG), expected)

    def test_issue_body_has_triage_fields_and_marker(self):
        body = cf.issue_body(SIG, "https://github.example/o/r/actions/runs/42",
                             "n2s", "abc123")
        self.assertIn("### Подсистема\nci\n", body)
        self.assertIn(f"### Сигнатура ошибки\n{SIG}\n", body)
        self.assertIn("### Что произошло\n", body)
        self.assertIn(marker(), body)

def quiet_main(argv):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return cf.main(argv)

class MainTest(unittest.TestCase):
    def test_open_issue_gets_comment_not_duplicate(self):
        calls = []
        issues = [{"number": 7, "state": "OPEN", "body": "x\n" + marker()}]
        with mock.patch.object(cf, "gh", fake_gh(issues, calls)):
            self.assertEqual(quiet_main(ARGS), 0)
        self.assertTrue(any(a[:3] == ("issue", "comment", "7") for a in calls))
        self.assertFalse(any(a[:2] == ("issue", "create") for a in calls))

    def test_closed_issue_reopened_no_duplicate(self):
        calls = []
        issues = [{"number": 7, "state": "CLOSED", "body": "x\n" + marker()}]
        with mock.patch.object(cf, "gh", fake_gh(issues, calls)):
            self.assertEqual(quiet_main(ARGS), 0)
        self.assertTrue(any(a[:3] == ("issue", "comment", "7") for a in calls))
        self.assertTrue(any(a[:3] == ("issue", "reopen", "7") for a in calls))
        self.assertFalse(any(a[:2] == ("issue", "create") for a in calls))

    def test_other_fingerprint_creates_issue_with_labels(self):
        calls = []
        other = "f" * 64
        issues = [{"number": 7, "state": "OPEN",
                   "body": f"<!-- n2s-fingerprint: {other} -->"}]
        with mock.patch.object(cf, "gh", fake_gh(issues, calls)):
            self.assertEqual(quiet_main(ARGS), 0)
        creates = [a for a in calls if a[:2] == ("issue", "create")]
        self.assertEqual(len(creates), 1)
        args = creates[0]
        for label in ("type:bug", "priority:P2", "severity:major"):
            self.assertIn(label, args)
        body = args[args.index("--body") + 1]
        self.assertIn(marker(), body)

    def test_dry_run_does_not_mutate(self):
        calls = []
        issues = [{"number": 7, "state": "OPEN", "body": "x\n" + marker()}]
        with mock.patch.object(cf, "gh", fake_gh(issues, calls)):
            self.assertEqual(quiet_main(ARGS[1:]), 0)
        self.assertFalse(any(a[:2] in (("issue", "comment"), ("issue", "create"),
                                       ("issue", "reopen")) for a in calls))

    def test_issue_list_error_fails_closed(self):
        calls = []
        with mock.patch.object(cf, "gh", fake_gh([], calls, list_rc=1)):
            with self.assertRaises(SystemExit):
                quiet_main(ARGS)
        self.assertFalse(any(a[:2] == ("issue", "create") for a in calls))

    def test_jobs_api_error_fails_closed(self):
        calls = []
        with mock.patch.object(cf, "gh", fake_gh([], calls, api_rc=1)):
            with self.assertRaises(SystemExit):
                quiet_main(ARGS)
        self.assertFalse(any(a[:2] == ("issue", "create") for a in calls))

if __name__ == "__main__":
    unittest.main()
