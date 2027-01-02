#!/usr/bin/env python3
"""Регрессионные тесты конвейера агентов (stdlib unittest, без сети).

Покрывают FSM/идемпотентность, приоритеты, эскалации и hardening workflow.
Запуск: python3 -m unittest discover -s scripts/agent/tests -p 'test_*.py'
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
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


qi = load("queue_issue")
aut = load("autonomy")
status = load("status")
audit = load("audit")
runner = load("runner")
eg = load("epic_guard")
review = load("review")


class QueueIssueTest(unittest.TestCase):
    def test_existing_covers_closed_and_relabelled(self):
        payload = [
            {"number": 17, "state": "CLOSED", "labels": [{"name": "agent:waiting-review"}],
             "body": "finding: openspec.nodesign.mihomo-rust\n"},
            {"number": 18, "state": "OPEN", "labels": [{"name": "escalation"}],
             "body": "finding: openspec.stale.rust-awg-openwrt\n"},
            {"number": 19, "state": "OPEN", "labels": [],
             "body": f"x\n<!-- n2s-fingerprint: {qi.fingerprint_of('f.fp')} -->\n"},
        ]
        calls = []

        def fake_gh(*a, **k):
            calls.append(a)
            return subprocess.CompletedProcess(["gh", *a], 0, json.dumps(payload), "")

        with mock.patch.object(qi, "gh", fake_gh):
            known = qi.existing()
        self.assertIn("--state", calls[0])
        self.assertIn("all", calls[0])
        self.assertEqual(known["openspec.nodesign.mihomo-rust"][0], 17)
        self.assertEqual(known["openspec.nodesign.mihomo-rust"][1], "CLOSED")
        self.assertEqual(known["openspec.stale.rust-awg-openwrt"][0], 18)
        self.assertIn(qi.fingerprint_of("f.fp"), known)

    def test_existing_fail_closed_on_error(self):
        with mock.patch.object(qi, "gh", lambda *a, **k: subprocess.CompletedProcess(["gh"], 1, "", "boom")):
            with self.assertRaises(SystemExit):
                qi.existing()

    def test_owner_routing_and_no_resurrection(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            known_payload = [
                {"number": 18, "state": "OPEN", "labels": [{"name": "escalation"}],
                 "body": "finding: old.human\n"},
                {"number": 17, "state": "CLOSED", "labels": [],
                 "body": "finding: old.closed\n"},
            ]
            calls = []

            def fake_gh(*a, **k):
                calls.append(a)
                if a[:2] == ("issue", "list"):
                    return subprocess.CompletedProcess(["gh", *a], 0, json.dumps(known_payload), "")
                return subprocess.CompletedProcess(["gh", *a], 0, "ok", "")

            report = {
                "head": "abc", "generated_at": "2026-12-21T00:00:00Z",
                "findings": [
                    {"id": "old.human", "severity": "warn", "kind": "drift", "owner": "planner",
                     "where": "x", "hint": "h"},
                    {"id": "old.closed", "severity": "warn", "kind": "drift", "owner": "implementer",
                     "where": "x", "hint": "h"},
                    {"id": "new.human", "severity": "blocker", "kind": "security", "owner": "human",
                     "where": "x", "hint": "h"},
                    {"id": "new.bug-p1", "severity": "blocker", "kind": "drift", "owner": "implementer",
                     "where": "x", "hint": "h"},
                    {"id": "new.agent-p2", "severity": "warn", "kind": "drift", "owner": "implementer",
                     "where": "x", "hint": "h"},
                    {"id": "new.agent-epic", "severity": "blocker", "kind": "drift", "owner": "implementer",
                     "where": "x", "hint": "h", "epic": "#7"},
                ],
            }
            rp = tmp / "report.json"
            rp.write_text(json.dumps(report))
            argv = ["queue_issue.py", "--report", str(rp), "--dry-run", "--include-warn"]
            buf = []
            with mock.patch.object(qi, "gh", fake_gh), \
                 mock.patch.object(sys, "argv", argv), \
                 mock.patch("builtins.print", lambda *a, **k: buf.append(" ".join(map(str, a)))):
                self.assertEqual(qi.main(), 0)
            out = "\n".join(buf)
        self.assertIn("[dry-run] create [escalation] Аудит: new.human", out)
        self.assertIn("[dry-run] create [escalation] Аудит: new.bug-p1", out)
        self.assertIn("[dry-run] create [agent:queue] Аудит: new.agent-p2", out)
        self.assertIn("[dry-run] create [agent:queue] Аудит: new.agent-epic", out)
        self.assertNotIn("old.human", "\n".join(l for l in out.splitlines() if "create" in l))
        self.assertNotIn("old.closed", "\n".join(l for l in out.splitlines() if "create" in l))
        self.assertIn("[dry-run] comment #18 old.human", out)
        self.assertNotIn("create [escalation] Аудит: old.human", out)
        self.assertIn("skip #17 old.closed", out)

    def test_body_has_fingerprint(self):
        body = qi.body_for({"id": "x.y", "severity": "warn", "kind": "drift", "owner": "planner",
                            "where": "a", "hint": "h"},
                           {"head": "h", "generated_at": "t"})
        m = qi.FINGERPRINT_RE.search(body)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), qi.fingerprint_of("x.y"))
        self.assertIn("finding: x.y", body)


class AutonomyTest(unittest.TestCase):
    def test_priority_starvation(self):
        now = 1_800_000_000.0
        fresh_blocker = aut.priority_score("blocker", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), now)
        old = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 100 * 3600))
        old_warn = aut.priority_score("warn", old, now)
        self.assertGreater(old_warn, fresh_blocker)

    def test_candidates_filters_and_orders(self):
        now = time.time()
        def iso(age_h):
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - age_h * 3600))
        issues = [
            {"number": 1, "title": "fresh blocker", "createdAt": iso(0),
             "labels": [], "body": "severity: blocker\nwhere: rust/a\n"},
            {"number": 2, "title": "old warn", "createdAt": iso(100),
             "labels": [], "body": "severity: warn\nwhere: rust/b\n"},
            {"number": 3, "title": "wip", "createdAt": iso(1),
             "labels": [{"name": "agent:wip"}], "body": "severity: blocker\n"},
            {"number": 4, "title": "esc", "createdAt": iso(1),
             "labels": [{"name": "escalation"}], "body": "severity: blocker\n"},
            {"number": 5, "title": "review", "createdAt": iso(1),
             "labels": [{"name": "agent:waiting-review"}], "body": "severity: blocker\n"},
            {"number": 6, "title": "backoff", "createdAt": iso(500),
             "labels": [], "body": "severity: blocker\n"},
            {"number": 7, "title": "fresh warn", "createdAt": iso(0),
             "labels": [], "body": "severity: warn\n"},
        ]
        with tempfile.TemporaryDirectory() as td, mock.patch.object(aut, "STATE", Path(td)):
            (Path(td) / "attempts").mkdir()
            (Path(td) / "attempts" / "6.next").write_text(str(int(now + 3600)))
            with mock.patch.object(aut, "sh", lambda *a, **k: aut.R(0, json.dumps(issues), "")):
                cands = aut.candidates(now=now)
        self.assertEqual([c["number"] for c in cands], [2, 1, 7])

    def test_spawn_adds_wip_before_and_rolls_back(self):
        calls = []
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            slot = repo / "slot.sh"
            slot.write_text("#!/bin/sh\n")
            with mock.patch.object(aut, "SLOT_RUN", slot), \
                 mock.patch.object(aut, "STATE", Path(td) / "state"), \
                 mock.patch.object(aut, "sh", lambda cmd, **k: (calls.append(cmd), aut.R(0, "", ""))[1]), \
                 mock.patch.object(aut.subprocess, "Popen", side_effect=OSError("boom")):
                ok = aut.spawn(1, 42, "", dry=False)
        self.assertFalse(ok)
        flat = [" ".join(c) for c in calls]
        self.assertTrue(any("--add-label agent:wip" in c for c in flat))
        self.assertTrue(any("--remove-label agent:wip" in c for c in flat))
        idx_add = next(i for i, c in enumerate(flat) if "--add-label agent:wip" in c)
        idx_rm = next(i for i, c in enumerate(flat) if "--remove-label agent:wip" in c)
        self.assertLess(idx_add, idx_rm)


class StatusAuditTest(unittest.TestCase):
    def test_queue_section_excludes_done_states(self):
        def fake_sh(cmd, timeout=40):
            if cmd[:3] == ["gh", "issue", "list"] and "agent:queue" in cmd:
                return json.dumps([
                    {"number": 1, "title": "waiting", "labels": [{"name": "agent:queue"}, {"name": "agent:waiting-review"}]},
                    {"number": 2, "title": "wip", "labels": [{"name": "agent:queue"}, {"name": "agent:wip"}]},
                    {"number": 3, "title": "queued", "labels": [{"name": "agent:queue"}]},
                    {"number": 4, "title": "esc", "labels": [{"name": "agent:queue"}, {"name": "escalation"}]},
                ])
            if cmd[:3] == ["gh", "issue", "list"] and "agent:waiting-review" in cmd:
                return json.dumps([{"number": 1, "title": "waiting", "labels": [{"name": "agent:waiting-review"}]}])
            if cmd[:2] == ["gh", "pr"]:
                return "#9 open pr"
            return "[]"

        with mock.patch.object(status, "sh", fake_sh):
            text = "\n".join(status.queue_section())
        self.assertIn("**в очереди (`agent:queue`):** 1", text)
        self.assertIn("- #3 queued", text)
        self.assertNotIn("- #1 waiting", text.split("**в работе")[0])
        self.assertIn("**в работе (`agent:wip`):** 1", text)
        self.assertIn("**ждут ревью/мержа (`agent:waiting-review`):** 1", text)

    def test_escalation_detection_markdown_bold(self):
        self.assertTrue(audit.has_open_status("- **STATUS:** OPEN            <!-- -->"))
        self.assertTrue(status.has_open_status("- **STATUS:** OPEN"))
        self.assertFalse(audit.has_open_status("- **STATUS:** RESOLVED"))
        self.assertFalse(audit.has_open_status(""))

    def test_escalation_detection_cyrillic_label(self):
        cyr_open_audit = "- **Статус:** OPEN"
        cyr_open_status = "**Статус:** OPEN"
        self.assertTrue(audit.has_open_status(cyr_open_audit), cyr_open_audit)
        self.assertTrue(status.has_open_status(cyr_open_status), cyr_open_status)
        self.assertFalse(audit.has_open_status("- **Статус:** RESOLVED"))
        self.assertFalse(status.has_open_status("- **Статус:** RESOLVED"))
        self.assertFalse(audit.has_open_status("- Статус: RESOLVED"))

    def test_resolved_escalation_body_mentioning_open_is_closed(self):
        resolved = (
            "- **STATUS:** RESOLVED\n"
            "\n"
            "Тело упоминает `**Статус:** OPEN` в простом тексте и в "
            "`**Статус:** OPEN` жирным, но это не делает эскалацию открытой.\n"
        )
        self.assertFalse(audit.has_open_status(resolved))
        self.assertFalse(status.has_open_status(resolved))

    def test_real_resolved_escalation_is_closed(self):
        p = ROOT / "agents" / "escalations" / "E-rust-awg-selfheal-4-3-2.md"
        self.assertTrue(p.is_file(), p)
        self.assertFalse(audit.has_open_status(p.read_text(errors="ignore")))
        self.assertFalse(status.has_open_status(p.read_text(errors="ignore")))

    def test_claude_cmd_omits_invented_budget_by_default(self):
        with mock.patch.object(runner, "BUDGET", 0.0):
            cmd = runner.claude_cmd("prompt", "sonnet")
        self.assertNotIn("--max-budget-usd", cmd)
        with mock.patch.object(runner, "BUDGET", 2.5):
            cmd = runner.claude_cmd("prompt", "sonnet")
        self.assertIn("--max-budget-usd", cmd)
        self.assertIn("2.50", cmd)

    def test_publish_closes_status_duplicates(self):
        calls = []
        counter = {"i": 0}

        def fake_sh(cmd, timeout=40):
            calls.append(cmd)
            if cmd[:3] == ["gh", "issue", "list"]:
                counter["i"] += 1
                if counter["i"] == 1:
                    return json.dumps([{"number": 1}, {"number": 2}, {"number": 3}])
                return ""
            return ""

        with mock.patch.object(status, "sh", fake_sh):
            status.publish("# STATUS\n")
        closes = [c for c in calls if c[:3] == ["gh", "issue", "close"]]
        removes = [c for c in calls if c[:3] == ["gh", "issue", "edit"] and "--remove-label" in c]
        comments = [c for c in calls if c[:3] == ["gh", "issue", "comment"]]
        edits = [c for c in calls if c[:3] == ["gh", "issue", "edit"] and "--body-file" in c]
        self.assertEqual(len(closes), 2, f"ожидалось 2 close, получено {closes}")
        self.assertIn(["gh", "issue", "close", "2", "--reason", "completed"], closes)
        self.assertIn(["gh", "issue", "close", "3", "--reason", "completed"], closes)
        self.assertEqual(len(comments), 2)
        self.assertTrue(any("актуальная панель — #1" in c[-1] for c in comments))
        self.assertEqual(len(edits), 1)
        self.assertEqual(edits[0][3], "1")

    def test_has_agent_changes_detects_committed_work(self):
        def fake_sh(cmd, **k):
            out = "" if cmd[:2] == ["git", "status"] else "newsha\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")

        with mock.patch.object(runner, "sh", fake_sh):
            self.assertTrue(runner.has_agent_changes("oldsha"))
            self.assertFalse(runner.has_agent_changes("newsha"))

    def test_runner_escalation_text_seen_by_audit(self):
        txt = runner.escalation_text("demo-slug", "task/demo-slug", ["гейт красный"])
        self.assertTrue(audit.has_open_status(txt), txt)
        self.assertIn("E-demo-slug", txt)
        self.assertIn("Ветка `task/demo-slug`", txt)

    def test_audit_detects_generated_escalation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root / "agents" / "escalations"
            d.mkdir(parents=True)
            (d / "E-demo.md").write_text(runner.escalation_text("demo", "task/demo", ["гейт"]))
            old = audit.findings[:]
            audit.findings.clear()
            try:
                with mock.patch.object(audit, "ROOT", root):
                    audit.audit_escalations()
                ids = [f["id"] for f in audit.findings]
            finally:
                audit.findings[:] = old
        self.assertIn("escalation.open.E-demo", ids)

    def test_fail_task_writes_escalation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            esc = root / "agents" / "escalations"
            esc.mkdir(parents=True)
            (esc / "TEMPLATE.md").write_text(
                (ROOT / "agents/escalations/TEMPLATE.md").read_text())
            calls = []
            with mock.patch.object(runner, "ROOT", root), \
                 mock.patch.object(runner, "sh", lambda cmd, **k: (calls.append(cmd), subprocess.CompletedProcess(cmd, 0, "", ""))[1]), \
                 mock.patch.object(runner, "record_outcome", lambda **kw: calls.append(["outcome", kw])):
                rc = runner.fail_task(42, "demo-slug", "task/demo-slug", "no_changes", ["нет изменений"])
            self.assertEqual(rc, 1)
            text = (esc / "E-demo-slug.md").read_text()
            self.assertTrue(audit.has_open_status(text))
            self.assertTrue(any(c[:2] == ["gh", "issue"] for c in calls))
            self.assertTrue(any(c[:2] == ["git", "push"] for c in calls))


class AuditBodyContinuationTest(unittest.TestCase):
    """hint задачи берёт только непрерывный блок 6-пробеловых continuations,
    не захватывая текст следующей задачи (fix: подстановка чужого DoD)."""

    def run_audit(self, tasks: str) -> list[dict]:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ch = root / "openspec" / "changes" / "demo"
            ch.mkdir(parents=True)
            (ch / "tasks.md").write_text(textwrap.dedent(tasks))
            (ch / "design.md").write_text("# design\n")
            old_root, old_findings = audit.ROOT, audit.findings
            audit.ROOT, audit.findings = root, []
            try:
                audit.audit_openspec()
                return [f for f in audit.findings if f["id"].startswith("openspec.next.")]
            finally:
                audit.ROOT, audit.findings = old_root, old_findings

    def test_hint_23_excludes_24_text(self):
        tasks = """- [x] 2.2 Готово.
- [ ] 2.3 Установить awgtun в фиде, бэкап в /opt/root/pre-rust-*.
      Проверка: cargo test -p nfqws2-awg-profile.
- [ ] 2.4 Удалить amneziawg-go, его сокеты и Go-хуки.
      Проверка: sh -n packaging/install.sh.
"""
        got = self.run_audit(tasks)
        self.assertEqual(len(got), 1, got)
        self.assertEqual(got[0]["id"], "openspec.next.demo.2-3", got[0]["id"])
        self.assertIn("2.3", got[0]["hint"])
        self.assertNotIn("Удалить amneziawg-go", got[0]["hint"], got[0]["hint"])
        self.assertNotIn("2.4", got[0]["hint"], got[0]["hint"])


class SlotRunTest(unittest.TestCase):
    def _run(self, rc, attempts=None, cap="2"):
        td = tempfile.mkdtemp()
        base = Path(td)
        repo = base / "repo"
        (repo / "scripts" / "agent").mkdir(parents=True)
        (repo / "scripts" / "agent" / "runner.py").write_text(
            "import os, sys\nsys.exit(int(os.environ['FAKE_RC']))\n")
        (base / "state" / "attempts").mkdir(parents=True)
        if attempts is not None:
            (base / "state" / "attempts" / "42").write_text(str(attempts))
        bindir = base / "bin"
        bindir.mkdir()
        ghlog = base / "gh.log"
        gh = bindir / "gh"
        gh.write_text(f"#!/bin/sh\necho \"$@\" >> {ghlog}\nexit 0\n")
        gh.chmod(0o755)
        env = dict(os.environ, N2S_REPO=str(repo), N2S_STATE=str(base / "state"),
                   N2S_SLOT_LOG=str(base / "slot.log"), N2S_ATTEMPTS_CAP=cap,
                   N2S_RETRY_BASE_MIN="5", FAKE_RC=str(rc),
                   PATH=f"{bindir}:{os.environ['PATH']}")
        subprocess.run(["sh", str(AGENT / "slot-run.sh"), "1", "42"], env=env, timeout=30)
        att = (base / "state" / "attempts" / "42")
        nextf = (base / "state" / "attempts" / "42.next")
        return (att.read_text().strip() if att.exists() else None,
                nextf.exists(),
                ghlog.read_text() if ghlog.exists() else "")

    def test_rc1_counts_and_escalates_at_cap(self):
        n, nxt, log = self._run(1, attempts=None, cap="2")
        self.assertEqual(n, "1")
        self.assertTrue(nxt)
        self.assertNotIn("--add-label escalation", log)
        n, nxt, log = self._run(1, attempts=1, cap="2")
        self.assertIsNone(n)
        self.assertFalse(nxt)
        self.assertIn("--add-label escalation", log)
        self.assertIn("--remove-label agent:queue", log)

    def test_rc2_waiting_review_removes_queue_and_resets(self):
        n, nxt, log = self._run(2, attempts=2, cap="2")
        self.assertIsNone(n)
        self.assertIn("--remove-label agent:queue", log)
        self.assertIn("--remove-label agent:wip", log)
        self.assertIn("--add-label agent:waiting-review", log)

    def test_rc0_resets_attempts(self):
        n, nxt, log = self._run(0, attempts=1, cap="2")
        self.assertIsNone(n)
        self.assertIn("--add-label agent:waiting-review", log)

    def test_rc4_deferred_no_attempt(self):
        n, nxt, log = self._run(4, attempts=1, cap="2")
        self.assertEqual(n, "1")
        self.assertNotIn("--add-label escalation", log)
        self.assertIn("--remove-label agent:wip", log)


class WorkflowHardeningTest(unittest.TestCase):
    def test_actions_pinned_and_pr_closed_handler(self):
        import yaml
        wf = ROOT / ".github" / "workflows"
        for name in ("agent-audit.yml", "agent-guard.yml", "agent-watchdog.yml",
                     "agent-pr-closed.yml", "issue-triage.yml"):
            text = (wf / name).read_text()
            for line in text.splitlines():
                if "uses:" in line:
                    self.assertRegex(line, r"@[0-9a-f]{40}( # v\d+)?$", f"{name}: {line}")
        pr_closed = yaml.safe_load((wf / "agent-pr-closed.yml").read_text())
        on = pr_closed.get("on", pr_closed.get(True))
        self.assertIn("closed", on["pull_request"]["types"])
        self.assertIn("agent:queue", (wf / "agent-pr-closed.yml").read_text())
        auto = yaml.safe_load((wf / "automerge.yml").read_text())
        self.assertEqual(auto.get("permissions"), {})

    def test_pipeline_roles_are_automatic(self):
        import yaml
        p = yaml.safe_load((ROOT / "agents" / "pipeline.yml").read_text())
        stages = {s["id"]: s for s in p["stages"]}
        for name in ("plan", "review", "learn"):
            self.assertEqual(stages[name]["runner"], "deterministic", name)
            self.assertNotIn("manual", str(stages[name].get("note", "")).lower(), name)
        self.assertIn("review.py", stages["review"]["command"])
        self.assertIn("rust + frontend + contracts + test", stages["integrate"]["gate"])
        self.assertNotIn("blocker", str(p["escalation"].get("blocks", "")).lower())
        transitions = " ".join(str(t) for t in p["fsm"]["transitions"])
        self.assertIn("reclaim_stale_wip", transitions)
        self.assertIn("fsm", p)

    def test_audit_open_escalation_is_not_blocker(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root / "agents" / "escalations"
            d.mkdir(parents=True)
            (d / "E-demo.md").write_text(runner.escalation_text("demo", "task/demo", ["гейт"]))
            old = audit.findings[:]
            audit.findings.clear()
            try:
                with mock.patch.object(audit, "ROOT", root):
                    audit.audit_escalations()
                sev = [f["severity"] for f in audit.findings if f["id"] == "escalation.open.E-demo"]
            finally:
                audit.findings[:] = old
        self.assertEqual(sev, ["warn"])

    def test_automerge_requires_live_checks_and_docs(self):
        auto = (ROOT / ".github" / "workflows" / "automerge.yml").read_text()
        self.assertIn('required="rust frontend contracts test"', auto)
        self.assertNotIn('required="rust frontend contracts"', auto)
        self.assertIn("rust`+`frontend`+`contracts`+`test`", (ROOT / "docs" / "contracts.md").read_text())
        self.assertIn("+ 7200", auto)
        self.assertIn("timeout-minutes: 180", auto)

    def test_compact_test_job_has_no_legacy_go_and_builds_only_needed_binaries(self):
        import yaml
        wf = yaml.safe_load((ROOT / ".github" / "workflows" / "compact.yml").read_text())
        gate = ("test-host", "mips")
        release = ("test-arm64", "test-armv7", "test-standalone")
        job = {k: wf["jobs"][k] for k in (*gate, *release)}
        text = yaml.safe_dump(job, sort_keys=False, width=1000)
        agg = wf["jobs"]["test"]
        self.assertEqual(agg["needs"], list(gate))
        self.assertEqual(agg["if"], "always()")
        agg_text = yaml.safe_dump(agg)
        for name in gate:
            self.assertIn(f"needs.{name}.result", agg_text)
        for name in ("openwrt", *release):
            self.assertIn("refs/tags/v", wf["jobs"][name]["if"], name)
            self.assertIn("workflow_dispatch", wf["jobs"][name]["if"], name)
        self.assertNotIn("setup-go", text)
        self.assertNotIn("go test ./", text)
        self.assertNotIn("go test -tags", text)
        self.assertNotIn("scripts/build-compact.sh", text)
        self.assertNotIn("cargo build --workspace --release", text)
        self.assertIn("npm --prefix frontend run build:compact", text)
        for pkg in ("nfqws2-strategy", "nfqws2-runs", "nfqws2-strategies", "nfqws2-tgws", "nfqws2-geo"):
            self.assertIn(f"-p {pkg}", text)
        self.assertIn("CARGO_PROFILE_RELEASE_LTO", text)
        self.assertIn("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", text)
        self.assertIn("export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16", text)
        self.assertIn("CARGO_BUILD_JOBS", text)
        self.assertIn("CARGO_INCREMENTAL", text)
        self.assertIn("N2S_MODULE_DIR", text)
        self.assertIn("$RUNNER_TEMP/n2s-modules/strategies", text)
        self.assertIn("$RUNNER_TEMP/n2s-modules/runs", text)

    def test_review_gate_checks_scope_evidence_and_self_review(self):
        rev = load("review")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "agents" / "evidence").mkdir(parents=True)
            (root / "agents" / "evidence" / "demo.json").write_text(
                json.dumps({"red_failed": True, "green_passed": True}))
            log = root / "agents" / "evidence" / "demo.agent-log.json"
            log.write_text('{"result": "сделано\nSELF_REVIEW: перепроверил тест и границы"}')
            errs = rev.validate_files(root, ["rust/panel/src/lib.rs"], allowed="rust/panel")
            self.assertEqual(errs, [])
            self.assertTrue(any("allowed_paths" in e for e in
                               rev.validate_files(root, ["docs/x.md"], allowed="rust/panel")))
            self.assertTrue(any("запрещ" in e.lower() for e in
                               rev.validate_files(root, ["internal/app/x.go"])))
            self.assertEqual(rev.validate_evidence(root, "demo"), [])
            self.assertTrue(rev.validate_self_review(log.read_text()))
            self.assertFalse(rev.validate_self_review('{"result": "без ревью"}'))
            (root / "agents" / "evidence" / "demo.json").write_text(
                json.dumps({"red_failed": False, "green_passed": True}))
            self.assertTrue(rev.validate_evidence(root, "demo"))
            with self.assertRaises(RuntimeError):
                rev.changed_files(root, "no-such-base-ref")
            (root / "agents" / "evidence" / "demo.json").write_text(json.dumps(
                {"red_failed": True, "green_passed": True, "self_review": "перепроверил"}))
            raw = rev.self_review_source(root, "demo", "missing.log")
            self.assertTrue(rev.validate_self_review(raw))
            self.assertEqual(rev.validate_files(root, [
                "rust/panel/src/lib.rs", "agents/evidence/demo.json", "CHANGELOG.md"], "rust/panel"), [])
            (root / "agents" / "tasks").mkdir(parents=True)
            (root / "agents" / "tasks" / "demo.md").write_text(
                "- **allowed_paths:** `rust/panel`\n")
            self.assertEqual(rev.allowed_from_packet(root, "demo"), "rust/panel")
            (root / "agents" / "evidence" / "demo.agent-log.json").write_text(
                '{"result": "обрезанный лог\\nSELF_REVIEW: не закрыт')
            raw2 = rev.self_review_source(root, "demo", "agents/evidence/demo.agent-log.json")
            self.assertTrue(rev.validate_self_review(raw2))

    def test_review_deleted_files_are_not_forbidden_paths(self):
        rev = load("review")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@t"],
                           cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo,
                           check=True, capture_output=True)
            (repo / "internal" / "x").mkdir(parents=True)
            (repo / "internal" / "x" / "go.go").write_text("package x\n")
            (repo / "internal" / "app").mkdir(parents=True)
            (repo / "internal" / "app" / "x.go").write_text("package app\n")
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                                  capture_output=True, text=True, check=True).stdout.strip()
            subprocess.run(["git", "rm", "-q", "internal/x/go.go"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "del legacy"], cwd=repo, check=True)
            changed = rev.changed_files(repo, base)
            self.assertNotIn("internal/x/go.go", changed, changed)
            self.assertTrue(any("запрещённый путь" in e for e in
                                 rev.validate_files(repo, ["internal/app/x.go"])))

    def test_task_packet_has_no_research_trigger_words(self):
        tp = load("task_packet")
        hy = load("hygiene")
        finding = {"id": "demo.finding", "kind": "bug", "severity": "major",
                   "hint": "неверная проверка", "where": "scripts/agent/review.py:1"}
        packet = tp.build(finding)
        self.assertIsNone(hy.RESEARCH_WORDS.search(packet))

    def test_compact_workflow_version_comes_from_changelog(self):
        wf = (ROOT / ".github" / "workflows" / "compact.yml").read_text()
        self.assertNotIn("N2S_FEED_VERSION", wf)
        cmd = "sed -n 's/^## \\[\\([0-9][^]]*\\)\\].*/\\1/p' CHANGELOG.md | head -n1"
        version = subprocess.run(
            ["sh", "-c", cmd], cwd=ROOT, text=True, capture_output=True, check=True
        ).stdout.strip()
        self.assertTrue(version)
        self.assertIn(f"version=$({cmd})", wf)
        self.assertIn(f"## [{version}]", (ROOT / "CHANGELOG.md").read_text())

    def test_red_green_rejects_weak_evidence(self):
        script = (AGENT / "red_green.sh").read_text()
        self.assertIn("running 0 tests", script)
        self.assertIn('cmp -s "$LOGS/red.log" "$LOGS/green.log"', script)
        self.assertIn("WEAK_JSON", script)
        review = (AGENT / "review.py").read_text()
        self.assertIn('data.get("weak")', review)

    def test_red_green_writes_valid_json_with_multiline_logs(self):
        script = (AGENT / "red_green.sh").read_text()
        self.assertIn("json_str()", script)
        self.assertIn('RED_TAIL=$(tail -5', script)
        self.assertIn('GREEN_TAIL=$(tail -5', script)
        self.assertIn('sys.stdin.buffer.read().decode("utf-8","replace")', script)
        snippet = 'import json,sys;print(json.dumps(sys.stdin.buffer.read().decode("utf-8","replace")))'
        out = subprocess.run([sys.executable, "-c", snippet], input='line1\nline2"\\'.encode(),
                             capture_output=True, check=True).stdout.decode()
        self.assertEqual(json.loads(out), 'line1\nline2"\\')
        cut = subprocess.run([sys.executable, "-c", snippet], input="привет".encode()[:1],
                             capture_output=True, check=True).stdout.decode()
        self.assertIsInstance(json.loads(cut), str)

    def test_stale_wip_reclaimed_without_blocking_queue(self):
        now = time.time()
        old = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 120 * 60))
        fresh = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 5 * 60))
        issues = [
            {"number": 7, "title": "old wip", "updatedAt": old,
             "labels": [{"name": "agent:wip"}]},
            {"number": 8, "title": "fresh wip", "updatedAt": fresh,
             "labels": [{"name": "agent:wip"}]},
            {"number": 9, "title": "inflight wip", "updatedAt": old,
             "labels": [{"name": "agent:wip"}]},
        ]
        calls = []
        with tempfile.TemporaryDirectory() as td,              mock.patch.object(aut, "STATE", Path(td)),              mock.patch.object(aut, "inflight", lambda: [{"slot": 1, "issue": 9}]),              mock.patch.object(aut, "sh", lambda cmd, **k: (
                 calls.append(cmd),
                 aut.R(0, json.dumps(issues), "") if cmd[:3] == ["gh", "issue", "list"] else aut.R(0, "", ""))[1]):
            reclaimed = aut.reclaim_stale_wip(dry=False, now=now)
        self.assertEqual(reclaimed, [7])
        flat = [" ".join(c) for c in calls]
        self.assertTrue(any("7" in c and "--remove-label agent:wip" in c for c in flat))
        self.assertFalse(any("8" in c and "--remove-label agent:wip" in c for c in flat))
        self.assertFalse(any("9" in c and "--remove-label agent:wip" in c for c in flat))
        self.assertTrue(any("7" in c and "--add-label agent:queue" in c for c in flat))


class PathAwareCITest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("ci_scope", ROOT / "scripts" / "ci-scope.py")
        self.scope = importlib.util.module_from_spec(spec)
        assert spec.loader
        spec.loader.exec_module(self.scope)

    def test_classify_areas(self):
        c = self.scope.classify
        self.assertEqual(c(["frontend/src/App.tsx"]),
                         {"rust": False, "frontend": True, "packaging": False, "full": False})
        self.assertEqual(c(["rust/panel/src/lib.rs", "Cargo.lock"]),
                         {"rust": True, "frontend": False, "packaging": False, "full": False})
        self.assertEqual(c(["scripts/build-rust-compact.sh", "packaging/test-update.sh"]),
                         {"rust": False, "frontend": False, "packaging": True, "full": False})
        self.assertEqual(c(["docs/contracts.md", "agents/memory/lessons.md", "CHANGELOG.md",
                            "scripts/agent/runner.py"]),
                         {"rust": False, "frontend": False, "packaging": False, "full": False})

    def test_classify_full_fail_closed(self):
        c = self.scope.classify
        full = {"rust": True, "frontend": True, "packaging": True, "full": True}
        for paths in ([".github/workflows/ci.yml"], ["scripts/ci-scope.py"], ["unknown/file.txt"]):
            self.assertEqual(c(paths), full, paths)

    def test_base_errors_are_full(self):
        self.assertIsNone(self.scope.changed("", "HEAD"))
        self.assertIsNone(self.scope.changed("0" * 40, "HEAD"))
        with mock.patch.object(self.scope.subprocess, "run",
                               return_value=subprocess.CompletedProcess(["git"], 128, "", "bad rev")):
            self.assertIsNone(self.scope.changed("deadbeef", "HEAD"))
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "gh_out"
            with mock.patch.object(sys, "argv", ["ci-scope.py"]), \
                 mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(out)}), \
                 mock.patch("builtins.print"):
                self.assertEqual(self.scope.main(), 0)
            text = out.read_text()
        self.assertIn("full=true", text)
        self.assertIn("rust=true", text)
        self.assertIn("frontend=true", text)
        self.assertIn("packaging=true", text)

    def test_compact_workflow_scope_conditions(self):
        import yaml
        wf = yaml.safe_load((ROOT / ".github" / "workflows" / "compact.yml").read_text())
        on = wf.get("on", wf.get(True))
        self.assertNotIn("paths", on.get("pull_request") or {})
        self.assertNotIn("paths", on.get("push") or {})
        release = ("test-arm64", "test-armv7", "test-standalone")
        self.assertTrue({"openwrt", "test", "mips", "test-host", *release} <= set(wf["jobs"]))
        self.assertEqual((on.get("push") or {}).get("tags"), ["v*"])
        agg = wf["jobs"]["test"]
        self.assertEqual(agg["needs"], ["test-host", "mips"])
        self.assertEqual(agg["if"], "always()")
        agg_run = agg["steps"][0]["run"]
        for name in ("test-host", "mips"):
            self.assertIn(f"needs.{name}.result", agg_run)
        for name in ("openwrt", *release):
            self.assertIn("refs/tags/v", wf["jobs"][name]["if"], name)
            self.assertIn("workflow_dispatch", wf["jobs"][name]["if"], name)

        host_steps = wf["jobs"]["test-host"]["steps"]
        mips_steps = wf["jobs"]["mips"]["steps"]
        arm_steps = {k: wf["jobs"][k]["steps"] for k in release}
        for steps in (host_steps, mips_steps, *arm_steps.values()):
            checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout"))
            self.assertEqual(checkout["with"]["fetch-depth"], 0)
            detect = next(s for s in steps if s.get("id") == "scope")
            self.assertIn("scripts/ci-scope.py", detect["run"])

        host = {s["name"]: s for s in host_steps if "name" in s}
        self.assertEqual(host["Test Rust modules"]["if"],
                         "steps.scope.outputs.rust == 'true' || steps.scope.outputs.packaging == 'true'")
        fe = host["Build compact frontend assets"]
        self.assertIn("steps.scope.outputs.frontend == 'true'", fe["if"])
        self.assertIn("steps.scope.outputs.rust == 'true'", fe["if"])
        self.assertIn("steps.scope.outputs.packaging == 'true'", fe["if"])
        self.assertIn('if [ "${{ steps.scope.outputs.frontend }}" = "true" ]', fe["run"])
        self.assertIn("npm --prefix frontend test", fe["run"])
        self.assertIn("npm --prefix frontend run build:compact", fe["run"])
        self.assertIn("steps.scope.outputs.packaging == 'true'",
                      host["Test module installation and compatibility"]["if"])
        self.assertIn("steps.scope.outputs.rust == 'true'",
                      host["Test module installation and compatibility"]["if"])
        host_panel = host["Test compact host panel and integrations"]
        self.assertIn("steps.scope.outputs.rust == 'true'", host_panel["if"])
        self.assertIn("steps.scope.outputs.packaging == 'true'", host_panel["if"])
        for cmd in ("test-rust-tgws.py", "test-rust-runs.py", "test-rust-panel.py"):
            self.assertIn(cmd, host_panel["run"])
        self.assertNotIn("build-rust-compact.sh", host_panel["run"])

        mips = {s["name"]: s for s in mips_steps if "name" in s}
        build_mips = mips["Build and run the static soft-float mipsel router binaries"]
        self.assertIn("steps.scope.outputs.rust == 'true'", build_mips["if"])
        self.assertIn("steps.scope.outputs.packaging == 'true'", build_mips["if"])
        self.assertEqual(build_mips["env"]["N2S_MIPS_TARGET"], "mipsel")
        for cmd in ("build-rust-compact.sh", "cargo fetch --locked", "qemu-$N2S_MIPS_TARGET"):
            self.assertIn(cmd, build_mips["run"])
        self.assertIn("steps.scope.outputs.rust == 'true'", mips["Save tested mipsel package feed"]["if"])
        self.assertIn("*/scripts/rust-mips-cc.py",
                      (ROOT / "scripts" / "build-rust-compact.sh").read_text())

        arm64 = {s["name"]: s for s in arm_steps["test-arm64"] if "name" in s}
        armv7 = {s["name"]: s for s in arm_steps["test-armv7"] if "name" in s}
        standalone = {s["name"]: s for s in arm_steps["test-standalone"] if "name" in s}
        for job_steps in (arm64, armv7, standalone):
            for step in job_steps.values():
                if "name" in step and step.get("if"):
                    self.assertIn("steps.scope.outputs.rust == 'true'", step["if"], step["name"])
                    self.assertIn("steps.scope.outputs.packaging == 'true'", step["if"], step["name"])
        self.assertIn("Install frontend dependencies for ARM64 builds", arm64)
        self.assertIn("Install frontend dependencies for ARMv7 builds", armv7)
        self.assertNotIn("Install frontend dependencies", " ".join(standalone))
        self.assertIn("build-rust-compact.sh arm64", arm64["Build and test ARM64 packages"]["run"])
        self.assertIn("qemu-aarch64", arm64["Build and test ARM64 packages"]["run"])
        self.assertNotIn("armv7", arm64["Build and test ARM64 packages"]["run"])
        self.assertIn("build-rust-compact.sh armv7", armv7["Build and test ARMv7 packages"]["run"])
        self.assertIn("qemu-arm ", armv7["Build and test ARMv7 packages"]["run"])
        self.assertNotIn("aarch64", armv7["Build and test ARMv7 packages"]["run"])
        full = standalone["Build and test standalone ARM64 panel"]
        full_run = full["run"]
        for cmd in ("cargo fetch --locked", "build-rust-full.py", "SHA256SUMS",
                    "test-rust-full.py", "qemu-aarch64"):
            self.assertIn(cmd, full_run)
        self.assertNotIn("build-rust-compact.sh", full_run)
        for job_name, steps in (("test-arm64", arm64), ("test-armv7", armv7),
                                ("test-standalone", standalone)):
            install = next(s["run"] for s in steps.values()
                           if "apt-get install" in s.get("run", ""))
            for pkg in ("clang", "llvm", "qemu-user"):
                self.assertIn(pkg, install, job_name)
            self.assertIn("cargo fetch --locked", install, job_name)
        self.assertEqual(full["env"]["CC_aarch64_unknown_linux_musl"], "clang")
        for name in ("Build and test ARM64 packages", "Build and test ARMv7 packages",
                     "Build and test standalone ARM64 panel"):
            self.assertNotIn("test-rust-panel.py", name)

    def test_ci_workflow_scope_conditions(self):
        import yaml
        wf = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
        on = wf.get("on", wf.get(True))
        self.assertNotIn("paths", on.get("pull_request") or {})
        self.assertIn("paths", on.get("push") or {})
        self.assertTrue({"rust", "frontend"} <= set(wf["jobs"]))
        for job_name in ("rust", "frontend"):
            steps = wf["jobs"][job_name]["steps"]
            checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout"))
            self.assertEqual(checkout["with"]["fetch-depth"], 0, job_name)
            self.assertTrue(any(s.get("id") == "scope" and "scripts/ci-scope.py" in s["run"]
                                for s in steps), job_name)
        rust = {s["name"]: s for s in wf["jobs"]["rust"]["steps"] if "name" in s}
        for name in ("Check formatting", "Lint with clippy", "Run core tests"):
            self.assertEqual(rust[name]["if"], "steps.scope.outputs.rust == 'true'", name)
        fe = {s["name"]: s for s in wf["jobs"]["frontend"]["steps"] if "name" in s}
        for name in ("Install dependencies", "Build compact",
                     "Check the compact feature the router build uses"):
            self.assertIn("steps.scope.outputs.frontend == 'true'", fe[name]["if"], name)
            self.assertIn("steps.scope.outputs.rust == 'true'", fe[name]["if"], name)
        self.assertEqual(fe["Run tests"]["if"], "steps.scope.outputs.frontend == 'true'")


P1 = {"type:bug", "priority:P1"}


class EpicNeedsTest(unittest.TestCase):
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


class EpicGuardTest(unittest.TestCase):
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


class ReviewAllowedListTest(unittest.TestCase):
    def test_allowed_paths_comma_list(self):
        files = ["rust/panel/src/modules/storage.rs", "openspec/changes/module-registry/tasks.md",
                 "agents/evidence/x.json", "scripts/agent/autonomy.py"]
        allowed = "rust/, openspec/changes/module-registry/, scripts/"
        self.assertEqual(review.validate_files(ROOT, files, allowed), [])
        err = review.validate_files(ROOT, ["docs/agent-autonomy.md"], allowed)
        self.assertTrue(err and "вне allowed_paths" in err[0])

class RunnerCacheTest(unittest.TestCase):
    def test_cargo_env_defaults_and_respects_set(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            e = runner.cargo_env()
        self.assertTrue(e["CARGO_TARGET_DIR"].startswith("/mnt/data/caches/n2s-target/wt-"))  # machine-scan: allow
        self.assertEqual(e["CARGO_PROFILE_DEV_DEBUG"], "0")
        self.assertEqual(e["TMPDIR"], "/mnt/data/caches/tmp")  # machine-scan: allow
        with mock.patch.dict(os.environ, {"N2S_CARGO_CACHE": "/my/cache",
                                          "CARGO_PROFILE_DEV_DEBUG": "1",
                                          "TMPDIR": "/my/tmp"}):
            e = runner.cargo_env()
        self.assertTrue(e["CARGO_TARGET_DIR"].startswith("/my/cache/wt-"))
        self.assertEqual(e["CARGO_PROFILE_DEV_DEBUG"], "1")
        self.assertEqual(e["TMPDIR"], "/my/tmp")

    def test_claude_cmd_allows_scripts_agent_shell_forms(self):
        with mock.patch.object(runner, "BUDGET", 0.0):
            cmd = runner.claude_cmd("prompt", "sonnet")
        self.assertIn("--allowedTools", cmd)
        tools = cmd[cmd.index("--allowedTools") + 1]
        self.assertIn("Bash(bash scripts/agent/*)", tools)
        self.assertIn("Bash(sh scripts/agent/*)", tools)


if __name__ == "__main__":
    unittest.main()
