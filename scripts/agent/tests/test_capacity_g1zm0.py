#!/usr/bin/env python3
"""Тесты ёмкости proxmox: делегирование на G1zm0 и LAN-фолбэк (без сети)."""
from __future__ import annotations

import importlib.util
import json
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

cap = load("capacity")

LOCAL_TASK = {"number": 1, "title": "fix rust", "where": "rust/panel/src/lib.rs",
              "labels": ["agent:queue"], "body": "allowed_paths: rust/panel"}
WIN_TASK = {"number": 2, "title": "WinPE recovery: проверить сборку", "labels": ["agent:queue"]}
AUDIT_TASK = {"number": 3, "title": "audit-only прогон", "labels": ["agent:queue", "audit-only"],
              "body": "allowed_paths: /mnt/data/winpe"}

class CapacityDecisionTest(unittest.TestCase):
    def test_high_load_nonlocal_goes_g1zm0(self):
        self.assertEqual(cap.decide(AUDIT_TASK, load1=9.5, busy_slots=0, total_slots=2), "g1zm0")

    def test_low_load_free_slots_local(self):
        self.assertEqual(cap.decide(AUDIT_TASK, load1=1.0, busy_slots=0, total_slots=2), "local")
        self.assertEqual(cap.decide(LOCAL_TASK, load1=1.0, busy_slots=0, total_slots=2), "local")

    def test_all_slots_busy_nonlocal_goes_g1zm0(self):
        self.assertEqual(cap.decide(AUDIT_TASK, load1=1.0, busy_slots=2, total_slots=2), "g1zm0")

    def test_local_task_never_g1zm0(self):
        self.assertEqual(cap.decide(LOCAL_TASK, load1=12.0, busy_slots=0, total_slots=2), "defer")
        self.assertEqual(cap.decide(LOCAL_TASK, load1=1.0, busy_slots=2, total_slots=2), "defer")
        self.assertEqual(cap.decide(LOCAL_TASK, alert=True, busy_slots=0, total_slots=2), "defer")

    def test_windows_task_g1zm0_even_low_load(self):
        self.assertEqual(cap.decide(WIN_TASK, load1=0.1, busy_slots=0, total_slots=2), "g1zm0")

    def test_alert_counts_as_overload_for_nonlocal(self):
        self.assertEqual(cap.decide(AUDIT_TASK, load1=0.5, alert=True, busy_slots=0, total_slots=2), "g1zm0")

    def test_load_and_alert_readers(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "loadavg"
            p.write_text("9.25 1.00 0.50 1/100 123\n")
            self.assertEqual(cap.read_load(p), 9.25)
            self.assertEqual(cap.read_load(Path(td) / "missing"), 0.0)
            log = Path(td) / "orphan-reaper.log"
            log.write_text("INFO ok\nALERT disk full\n")
            self.assertTrue(cap.read_alert(log))
            log.write_text("INFO ok\n")
            self.assertFalse(cap.read_alert(log))
            self.assertFalse(cap.read_alert(Path(td) / "missing.log"))

class G1zm0UrlFallbackTest(unittest.TestCase):
    def test_primary_ok(self):
        seen = []
        def probe(url):
            seen.append(url)
            return True
        self.assertEqual(cap.choose_url(probe), cap.G1ZM0_URL)
        self.assertEqual(seen, [cap.G1ZM0_URL])

    def test_primary_error_falls_back_to_lan(self):
        seen = []
        def probe(url):
            seen.append(url)
            if url == cap.G1ZM0_URL:
                raise TimeoutError("timeout")
            return True
        self.assertEqual(cap.choose_url(probe), cap.G1ZM0_FALLBACK_URL)
        self.assertEqual(seen, [cap.G1ZM0_URL, cap.G1ZM0_FALLBACK_URL])

    def test_primary_non_2xx_falls_back(self):
        self.assertEqual(cap.choose_url(lambda u: u != cap.G1ZM0_URL), cap.G1ZM0_FALLBACK_URL)

    def test_both_down_still_returns_fallback(self):
        self.assertEqual(cap.choose_url(lambda u: False), cap.G1ZM0_FALLBACK_URL)

class G1zm0QueueTest(unittest.TestCase):
    def test_enqueue_writes_persistent_record_and_dedups(self):
        with tempfile.TemporaryDirectory() as td:
            q = Path(td) / "g1zm0-queue.jsonl"
            path = cap.enqueue(WIN_TASK, reason="windows task", url=cap.G1ZM0_FALLBACK_URL, path=q)
            self.assertEqual(path, q)
            self.assertIsNone(cap.enqueue(WIN_TASK, reason="windows task", path=q))
            rows = [json.loads(l) for l in q.read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["number"], 2)
            self.assertEqual(rows[0]["environmentId"], cap.G1ZM0_ENVIRONMENT_ID)
            self.assertEqual(rows[0]["url"], cap.G1ZM0_FALLBACK_URL)
            self.assertEqual(rows[0]["status"], "queued")
            self.assertEqual(len(cap.queued(q)), 1)

if __name__ == "__main__":
    unittest.main()

class AutonomyG1zm0IntegrationTest(unittest.TestCase):
    def _run_fill(self, task, load1=9.0, free=True):
        aut = load("autonomy")
        with tempfile.TemporaryDirectory() as td:
            q = Path(td) / "g1zm0-queue.jsonl"
            calls, said = [], []
            with mock.patch.object(aut.capacity, "read_load", lambda: load1), \
                 mock.patch.object(aut.capacity, "read_alert", lambda: False), \
                 mock.patch.object(aut.capacity, "choose_url", lambda: aut.capacity.G1ZM0_FALLBACK_URL), \
                 mock.patch.object(aut.capacity, "enqueue",
                                   lambda task, **kw: cap.enqueue(task, path=q, **kw)), \
                 mock.patch.object(aut, "slot_free", lambda n: free), \
                 mock.patch.object(aut, "inflight", lambda: []), \
                 mock.patch.object(aut, "spend_today", lambda: 0.0), \
                 mock.patch.object(aut, "candidates", lambda: [task]), \
                 mock.patch.object(aut, "spawn", lambda *a, **k: calls.append(a) or True), \
                 mock.patch.object(aut, "say", lambda msg: said.append(msg)):
                started = aut.fill_slots(dry=True)
            return started, calls, said, cap.queued(q)

    def test_overload_nonlocal_enqueued_not_spawned(self):
        started, calls, said, rows = self._run_fill(AUDIT_TASK, load1=9.5)
        self.assertEqual(started, 0)
        self.assertEqual(calls, [])
        self.assertEqual([r["number"] for r in rows], [3])
        self.assertTrue(any("G1zm0" in s and "#3" in s for s in said), said)

    def test_overload_local_deferred_not_enqueued(self):
        started, calls, said, rows = self._run_fill(LOCAL_TASK, load1=9.5)
        self.assertEqual(started, 0)
        self.assertEqual(calls, [])
        self.assertEqual(rows, [])
        self.assertTrue(any("defer" in s and "#1" in s for s in said), said)
