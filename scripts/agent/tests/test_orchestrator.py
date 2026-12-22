#!/usr/bin/env python3
"""Юнит-тесты оркестратора (stdlib unittest, без живого t3/gh/сети)."""
from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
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


orch = load("orchestrator")
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def iso(delta_minutes: float) -> str:
    return (NOW + timedelta(minutes=delta_minutes)).isoformat().replace("+00:00", "Z")


def thread(tid="mcp:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", status="completed",
           items=10, updated=-5, prs=None, **extra):
    rec = {"threadId": tid, "title": "Задача", "status": status, "model": "claude-opus-5-5",
           "itemCount": items, "updatedAt": iso(updated), "pullRequests": prs or [],
           "pullRequestCount": len(prs or []), "link": "https://app.t3.codes/x"}
    rec.update(extra)
    return rec


def pr(number=1, created=-30, **extra):
    rec = {"number": number, "title": "PR", "headRefName": "task/x",
           "createdAt": iso(created), "updatedAt": iso(-1),
           "mergeStateStatus": "CLEAN", "statusCheckRollup": []}
    rec.update(extra)
    return rec


class ParseTest(unittest.TestCase):
    def test_parse_threads_normalizes_and_shortens(self):
        data = [thread(prs=[{"number": 7}], itemCount=12),
                {"threadId": "plain-id", "status": "running"}]
        out = orch.parse_threads(data)
        self.assertEqual(out[0]["id"], "mcp:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(out[0]["short"], "aaaaaaaa")
        self.assertEqual(out[0]["prs"], [7])
        self.assertEqual(out[0]["pullRequestCount"], 1)
        self.assertEqual(out[1]["itemCount"], 0)
        self.assertEqual(out[1]["short"], "plain-id")
        self.assertEqual(orch.parse_threads({"threads": data}), out)
        self.assertEqual(orch.parse_threads("bad"), [])

    def test_parse_threads_tolerates_bad_items_and_fields(self):
        data = [
            {"threadId": "bad-items", "itemCount": {}},
            "not-a-dict",
            {"threadId": "good", "itemCount": "3.0",
             "pullRequests": [{"number": {}}, {"number": "5"}]},
        ]
        out = orch.parse_threads(data)
        self.assertEqual([t["id"] for t in out], ["good"])
        self.assertEqual(out[0]["itemCount"], 3)
        self.assertEqual(out[0]["prs"], [5])

    def test_parse_prs_tolerates_bad_records(self):
        data = [
            {"number": "3.0", "statusCheckRollup": []},
            {"number": {}},
            {"number": 5, "statusCheckRollup": [
                None,
                {"name": "c|a\nb", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ]},
        ]
        out = orch.parse_prs(data)
        self.assertEqual([p["number"] for p in out], [3, 5])
        self.assertEqual(out[1]["checks"], [{"name": "c|a\nb", "state": "ok"}])

    def test_parse_issues_tolerates_bad_records(self):
        data = [{"number": {}}, {"number": "7", "title": "t",
                                 "labels": [{"name": "agent:queue"}, "x"]}]
        out = orch.parse_issues(data)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["number"], 7)
        self.assertEqual(out[0]["label_names"], ["agent:queue", "x"])

    def test_parse_prs_checks_states(self):
        data = [pr(statusCheckRollup=[
            {"name": "contracts", "status": "COMPLETED", "conclusion": "FAILURE"},
            {"name": "rust", "status": "IN_PROGRESS", "conclusion": ""},
            {"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"},
        ])]
        out = orch.parse_prs(data)
        p = out[0]
        self.assertEqual(p["checks_state"], "fail")
        states = {c["name"]: c["state"] for c in p["checks"]}
        self.assertEqual(states, {"contracts": "fail", "rust": "pending", "test": "ok"})
        self.assertEqual(orch.parse_prs([pr()])[0]["checks_state"], "none")

    def test_parse_issues_labels(self):
        out = orch.parse_issues([{"number": 5, "title": "t",
                                  "labels": [{"name": "agent:queue"}]}])
        self.assertEqual(out[0]["label_names"], ["agent:queue"])
        self.assertEqual(orch.parse_issues(None), [])

    def test_parse_outcomes_skips_garbage(self):
        lines = ['{"slug": "a", "ok": false, "reason": "timeout"}', "not json", "",
                 '{"slug": "b", "ok": true, "reason": "pr_created"}']
        out = orch.parse_outcomes(lines)
        self.assertEqual([o["slug"] for o in out], ["a", "b"])
        self.assertEqual(orch.parse_outcomes(""), [])
        self.assertEqual(orch.parse_outcomes(None), [])

    def test_load_outcomes_missing_file_is_empty(self):
        self.assertEqual(orch.load_outcomes(Path("/nonexistent/outcomes.jsonl")), [])


class DegradationTest(unittest.TestCase):
    def test_normal_state_has_no_findings(self):
        threads = orch.parse_threads([thread(prs=[{"number": 8}], items=20, updated=-2)])
        prs = orch.parse_prs([pr(number=8, created=-20)])
        outcomes = [{"ok": True, "reason": "pr_created"}]
        self.assertEqual(orch.find_degradations(threads, prs, outcomes, now=NOW), [])

    def test_failed_thread(self):
        threads = orch.parse_threads([thread(status="failed", items=10,
                                             prs=[{"number": 1}])])
        f = orch.find_degradations(threads, [], [], now=NOW)
        self.assertEqual([x["kind"] for x in f], ["thread_failed"])
        self.assertEqual(f[0]["severity"], "blocker")

    def test_thread_without_pr(self):
        threads = orch.parse_threads([thread(status="completed", items=10)])
        kinds = [x["kind"] for x in orch.find_degradations(threads, [], [], now=NOW)]
        self.assertIn("thread_no_pr", kinds)

    def test_low_item_count(self):
        threads = orch.parse_threads([
            thread(tid="mcp:zero", status="running", items=0, updated=-1),
            thread(tid="mcp:few", status="completed", items=3, prs=[{"number": 2}]),
            thread(tid="mcp:ok", status="completed", items=5, prs=[{"number": 3}]),
        ])
        f = orch.find_degradations(threads, [], [], now=NOW)
        low = [x for x in f if x["kind"] == "thread_no_items"]
        self.assertEqual(len(low), 2)
        self.assertTrue(any("itemCount=0" in x["reason"] for x in low))
        self.assertTrue(any("itemCount=3" in x["reason"] for x in low))

    def test_running_long_tail(self):
        threads = orch.parse_threads([
            thread(tid="mcp:old", status="running", items=10, updated=-31,
                   prs=[{"number": 4}]),
            thread(tid="mcp:fresh", status="running", items=10, updated=-10,
                   prs=[{"number": 5}]),
        ])
        f = orch.find_degradations(threads, [], [], now=NOW)
        tails = [x for x in f if x["kind"] == "thread_stale_running"]
        self.assertEqual(len(tails), 1)
        self.assertIn("old", tails[0]["subject"])
        self.assertNotIn("fresh", tails[0]["subject"])

    def test_pr_stale_over_two_hours(self):
        prs = orch.parse_prs([pr(number=6, created=-121), pr(number=7, created=-60)])
        f = orch.find_degradations([], prs, [], now=NOW)
        stale = [x for x in f if x["kind"] == "pr_stale"]
        self.assertEqual(len(stale), 1)
        self.assertIn("#6", stale[0]["subject"])

    def test_merged_pr_is_not_stale(self):
        prs = orch.parse_prs([pr(number=6, created=-300, state="MERGED")])
        self.assertEqual(orch.find_degradations([], prs, [], now=NOW), [])

    def test_repeated_failure_reason(self):
        outcomes = [
            {"ok": False, "reason": "fast_gate_red"},
            {"ok": False, "reason": "fast_gate_red"},
            {"ok": False, "reason": "timeout"},
            {"ok": True, "reason": "timeout"},
        ]
        f = orch.find_degradations([], [], outcomes, now=NOW)
        rep = [x for x in f if x["kind"] == "outcome_repeat"]
        self.assertEqual(len(rep), 1)
        self.assertIn("fast_gate_red", rep[0]["subject"])
        self.assertIn("2 раз", rep[0]["reason"])

    def test_single_failure_not_repeated(self):
        outcomes = [{"ok": False, "reason": "timeout"}]
        self.assertEqual(orch.find_degradations([], [], outcomes, now=NOW), [])

    def test_thresholds_are_overridable(self):
        threads = orch.parse_threads([thread(items=4, status="completed",
                                             prs=[{"number": 9}])])
        self.assertFalse(orch.find_degradations(threads, [], [], now=NOW,
                                                min_items=3))
        self.assertTrue(orch.find_degradations(threads, [], [], now=NOW,
                                               min_items=5))


class FormatTest(unittest.TestCase):
    def test_status_table_has_threads_prs_issues(self):
        threads = orch.parse_threads([thread(items=7, status="running", updated=-3,
                                             prs=[{"number": 39}])])
        prs = orch.parse_prs([pr(number=39, created=-15,
                                 statusCheckRollup=[{"name": "contracts",
                                                     "status": "COMPLETED",
                                                     "conclusion": "FAILURE"}])])
        issues = orch.parse_issues([{"number": 41, "title": "Починить",
                                     "labels": [{"name": "agent:queue"}]}])
        text = orch.format_status(threads, prs, issues)
        self.assertIn("aaaaaaaa", text)
        self.assertIn("running", text)
        self.assertIn("claude-opus-5-5", text)
        self.assertIn("contracts:fail", text)
        self.assertIn("#39", text)
        self.assertIn("#41 Починить [agent:queue]", text)

    def test_status_empty(self):
        text = orch.format_status([], [], [])
        self.assertIn("нет данных", text)
        self.assertIn("нет открытых PR", text)
        self.assertIn("очередь пуста", text)

    def test_audit_text_and_report(self):
        findings = [orch._finding("blocker", "thread_failed", "тред x", "упал")]
        audit_text = orch.format_audit(findings)
        self.assertIn("[blocker]", audit_text)
        self.assertIn("blocker 1", audit_text)
        self.assertEqual(orch.format_audit([]), "Деградаций не найдено.")
        report = orch.format_report([], [], [], findings, now=NOW)
        self.assertIn("# Оркестратор", report)
        self.assertIn("2026-12-22 12:00 UTC", report)
        self.assertIn("thread_failed", report)

    def test_markdown_escapes_pipes_and_newlines(self):
        prs = orch.parse_prs([pr(number=1, title="a|b\nc", headRefName="task/x|y",
                                 statusCheckRollup=[{"name": "chk|1\n2",
                                                     "status": "COMPLETED",
                                                     "conclusion": "SUCCESS"}])])
        issues = orch.parse_issues([{"number": 2, "title": "q|r\ns",
                                     "labels": [{"name": "a|b"}]}])
        text = orch.format_status([], prs, issues)
        self.assertIn("a\\|b c", text)
        self.assertIn("task/x\\|y", text)
        self.assertIn("chk\\|1 2:ok", text)
        self.assertIn("q\\|r s", text)
        self.assertIn("a\\|b", text)
        findings = [orch._finding("warn", "k", "s|t\nu", "r|1\n2")]
        audit_text = orch.format_audit(findings)
        self.assertIn("s\\|t u", audit_text)
        self.assertIn("r\\|1 2", audit_text)


class CliTest(unittest.TestCase):
    def test_status_cli_uses_fetchers(self):
        threads = orch.parse_threads([thread(prs=[{"number": 1}])])
        buf = io.StringIO()
        with mock.patch.object(orch, "fetch_threads", return_value=threads), \
             mock.patch.object(orch, "fetch_prs", return_value=[]), \
             mock.patch.object(orch, "fetch_issues", return_value=[]), \
             redirect_stdout(buf):
            rc = orch.main(["status", "--project", "p"])
        self.assertEqual(rc, 0)
        self.assertIn("aaaaaaaa", buf.getvalue())

    def test_audit_cli_exit_codes(self):
        bad = orch.parse_threads([thread(status="failed", items=10)])
        with mock.patch.object(orch, "fetch_threads", return_value=bad), \
             mock.patch.object(orch, "fetch_prs", return_value=[]), \
             mock.patch.object(orch, "fetch_issues", return_value=[]), \
             mock.patch.object(orch, "load_outcomes", return_value=[]), \
             redirect_stdout(io.StringIO()):
            self.assertEqual(orch.main(["audit", "--project", "p"]), 1)
        good = orch.parse_threads([thread(items=10, prs=[{"number": 1}])])
        with mock.patch.object(orch, "fetch_threads", return_value=good), \
             mock.patch.object(orch, "fetch_prs", return_value=[]), \
             mock.patch.object(orch, "fetch_issues", return_value=[]), \
             mock.patch.object(orch, "load_outcomes", return_value=[]), \
             redirect_stdout(io.StringIO()):
            self.assertEqual(orch.main(["audit", "--project", "p"]), 0)

    def test_audit_cli_json(self):
        bad = orch.parse_threads([thread(status="failed", items=10)])
        buf = io.StringIO()
        with mock.patch.object(orch, "fetch_threads", return_value=bad), \
             mock.patch.object(orch, "fetch_prs", return_value=[]), \
             mock.patch.object(orch, "fetch_issues", return_value=[]), \
             mock.patch.object(orch, "load_outcomes", return_value=[]), \
             redirect_stdout(buf):
            rc = orch.main(["audit", "--project", "p", "--json"])
        payload = json.loads(buf.getvalue())
        self.assertEqual(rc, 1)
        self.assertEqual(payload["findings"][0]["kind"], "thread_failed")

    def test_source_unavailable_fails_closed(self):
        def boom():
            raise orch.SourceUnavailable("gh pr list", "rc=1: boom")

        for argv in (["status", "--project", "p"],
                     ["audit", "--project", "p"],
                     ["report", "--project", "p"]):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(orch, "fetch_threads", return_value=[]), \
                 mock.patch.object(orch, "fetch_prs", side_effect=boom), \
                 mock.patch.object(orch, "fetch_issues", return_value=[]), \
                 mock.patch.object(orch, "load_outcomes", return_value=[]), \
                 redirect_stdout(out), redirect_stderr(err):
                rc = orch.main(argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn("источник недоступен: gh pr list", err.getvalue())
            self.assertEqual(out.getvalue(), "")

    def test_fetch_threads_rc_error_raises_source_unavailable(self):
        cp = subprocess.CompletedProcess(["t3"], 1, "", "нет сервера")
        with mock.patch.object(orch, "run_cmd", return_value=cp):
            with self.assertRaises(orch.SourceUnavailable) as ctx:
                orch.fetch_threads("p")
        self.assertIn("источник недоступен: t3 thread list", str(ctx.exception))

    def test_fetch_non_json_raises_source_unavailable(self):
        cp = subprocess.CompletedProcess(["gh"], 0, "not json", "")
        with mock.patch.object(orch, "run_cmd", return_value=cp):
            with self.assertRaises(orch.SourceUnavailable):
                orch.fetch_prs()
            with self.assertRaises(orch.SourceUnavailable):
                orch.fetch_issues()

    def test_outcomes_missing_ok_unreadable_fails(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(orch.fetch_outcomes(Path(td) / "absent.jsonl"), [])
            with self.assertRaises(orch.SourceUnavailable):
                orch.fetch_outcomes(Path(td))


class DelegateTest(unittest.TestCase):
    def _cp(self, rc=0, stdout="", stderr=""):
        return subprocess.CompletedProcess(["t3"], rc, stdout, stderr)

    def test_delegate_builds_command_with_positional_project_and_stdin(self):
        with tempfile.TemporaryDirectory() as td:
            task = Path(td) / "task.md"
            task.write_text("сделай задачу\nподробности\n")
            calls = []

            def fake_run(cmd, **kw):
                calls.append((cmd, kw))
                if len(calls) == 1:
                    return self._cp(stdout="mcp:12345678-aaaa-bbbb-cccc-ddddeeeeffff\n")
                return self._cp(stdout=json.dumps([{
                    "threadId": "mcp:12345678-aaaa-bbbb-cccc-ddddeeeeffff",
                    "link": "https://app.t3.codes/threads/srv/mcp%3A123",
                }]))

            with mock.patch.object(orch.subprocess, "run", side_effect=fake_run):
                res = orch.delegate("Моя задача", task, project="proj-1")

        cmd, kw = calls[0]
        self.assertEqual(cmd[1:], [
            "thread", "start", "proj-1",
            "--provider", "claudeAgent", "--model", "claude-opus-5-5",
            "--title", "Моя задача", "-",
        ])
        self.assertEqual(kw["input"], "сделай задачу\nподробности\n")
        self.assertEqual(res["id"], "mcp:12345678-aaaa-bbbb-cccc-ddddeeeeffff")
        self.assertEqual(res["link"], "https://app.t3.codes/threads/srv/mcp%3A123")

    def test_non_default_model_requires_explicit_flag_and_warns(self):
        with tempfile.TemporaryDirectory() as td:
            task = Path(td) / "task.md"
            task.write_text("x")
            with self.assertRaises(ValueError):
                orch.delegate("T", task, project="p", model="other-model",
                              explicit_model=False)
            err = io.StringIO()
            calls = []

            def fake_run(cmd, **kw):
                calls.append(cmd)
                return self._cp(stdout='{"threadId": "tid-1", "link": "L"}')

            with mock.patch.object(orch.subprocess, "run", side_effect=fake_run), \
                 redirect_stderr(err):
                res = orch.delegate("T", task, project="p", model="other-model",
                                    explicit_model=True)
        self.assertIn("--model", calls[0])
        self.assertEqual(calls[0][calls[0].index("--model") + 1], "other-model")
        self.assertIn("отличается от штатной", err.getvalue())
        self.assertEqual(res["id"], "tid-1")

    def test_delegate_requires_title_and_nonempty_task(self):
        with tempfile.TemporaryDirectory() as td:
            task = Path(td) / "task.md"
            task.write_text("   ")
            with self.assertRaises(ValueError):
                orch.delegate("", task, project="p")
            with self.assertRaises(ValueError):
                orch.delegate("T", task, project="p")

    def test_delegate_fails_loud_on_nonzero_rc(self):
        with tempfile.TemporaryDirectory() as td:
            task = Path(td) / "task.md"
            task.write_text("x")
            with mock.patch.object(orch.subprocess, "run",
                                   return_value=self._cp(rc=1, stderr="boom")):
                with self.assertRaises(RuntimeError):
                    orch.delegate("T", task, project="p")

    def test_delegate_timeout_is_clear_error_and_cli_rc2(self):
        with tempfile.TemporaryDirectory() as td:
            task = Path(td) / "task.md"
            task.write_text("x")
            err = subprocess.TimeoutExpired(cmd=["t3"], timeout=120)
            with mock.patch.object(orch.subprocess, "run", side_effect=err):
                with self.assertRaises(RuntimeError) as ctx:
                    orch.delegate("T", task, project="p")
            self.assertIn("таймаут", str(ctx.exception))
            out, errbuf = io.StringIO(), io.StringIO()
            with mock.patch.object(orch.subprocess, "run", side_effect=err), \
                 redirect_stdout(out), redirect_stderr(errbuf):
                rc = orch.main(["delegate", "--title", "T", "--task", str(task),
                                "--project", "p"])
        self.assertEqual(rc, 2)
        self.assertIn("таймаут", errbuf.getvalue())
        self.assertNotIn("Traceback", errbuf.getvalue())

    def test_cli_delegate_prints_id_and_link(self):
        with tempfile.TemporaryDirectory() as td:
            task = Path(td) / "task.md"
            task.write_text("x")
            buf = io.StringIO()
            with mock.patch.object(orch, "delegate",
                                   return_value={"id": "tid-9", "link": "https://l",
                                                 "project": "p", "model": "claude-opus-5-5"}), \
                 redirect_stdout(buf):
                rc = orch.main(["delegate", "--title", "T", "--task", str(task),
                                "--project", "p"])
        self.assertEqual(rc, 0)
        self.assertIn("id: tid-9", buf.getvalue())
        self.assertIn("link: https://l", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
