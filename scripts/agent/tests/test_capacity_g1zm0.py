#!/usr/bin/env python3
"""Тесты ёмкости proxmox: делегирование на G1zm0 и LAN-фолбэк (без сети)."""
from __future__ import annotations

import importlib.util
import json
import math
import os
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

# Адреса G1zm0 — машинозависимые (C21), в коде их нет: тест подставляет env.
os.environ.setdefault("N2S_G1ZM0_ENV_ID", "env-id-for-test")  # machine-scan: allow
os.environ.setdefault("N2S_G1ZM0_URL", "https://primary.example.test")  # machine-scan: allow
os.environ.setdefault("N2S_G1ZM0_FALLBACK_URL", "http://fallback.example.test:3773")  # machine-scan: allow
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

    def test_windows_title_with_repo_paths_stays_local_not_g1zm0(self):
        task = {"number": 4, "title": "fix windows firewall parser in rust/panel",
                "labels": ["agent:queue"], "body": "allowed_paths: rust/panel"}
        self.assertTrue(cap.task_needs_local_tree(task))
        self.assertEqual(cap.decide(task, load1=0.1, busy_slots=0, total_slots=2), "local")
        self.assertEqual(cap.decide(task, load1=20.0, busy_slots=0, total_slots=2), "defer")
        self.assertEqual(cap.decide(task, load1=0.1, busy_slots=2, total_slots=2), "defer")

    def test_windows_marker_word_boundary(self):
        self.assertFalse(cap.is_windows_task({"title": "antiquacoins parser"}))
        self.assertTrue(cap.is_windows_task({"title": "UAC prompt check"}))
        self.assertTrue(cap.is_windows_task({"labels": ["windows"]}))
        self.assertTrue(cap.is_windows_task({"title": "win-recovery тест"}))

    def test_unc_path_is_not_local_tree(self):
        task = {"number": 5, "title": "cleanup", "labels": ["agent:queue"],
                "body": "allowed_paths: \\\\host\\share\\win"}
        self.assertFalse(cap.task_needs_local_tree(task))
        self.assertEqual(cap.decide(task, load1=9.0, busy_slots=0, total_slots=2), "g1zm0")

    def test_restricted_task_escalates_never_g1zm0(self):
        for title in ("rotate API token на роутере", "секреты: обновить ключи",
                      "оплатить тариф", "доступы к серверу"):
            task = {"number": 6, "title": title, "labels": ["agent:queue"]}
            self.assertEqual(cap.decide(task, load1=20.0, busy_slots=2, total_slots=2),
                             "escalate", title)
            self.assertEqual(cap.decide(task, load1=0.1, busy_slots=0, total_slots=2),
                             "escalate", title)

    def test_hygienic_phrase_not_restricted(self):
        """issue #125: 'секреты не пишутся в логи/трейс/UI' should NOT escalate."""
        # Hygienic phrase - should stay local, not escalate
        task = {"number": 125, "title": "секреты не пишутся в логи/трейс/UI",
                "labels": ["agent:queue"]}
        # With low load and free slots, should decide "local" (not escalate)
        self.assertEqual(cap.decide(task, load1=0.1, busy_slots=0, total_slots=2), "local",
                         "hygienic phrase should not escalate")
        # Even with high load, should NOT be due to restricted, but due to load
        self.assertEqual(cap.decide(task, load1=9.5, busy_slots=0, total_slots=2), "defer",
                         "high load defers, never escalates as restricted")
        # Real restricted tasks still escalate
        task2 = {"number": 6, "title": "rotate API token", "labels": ["agent:queue"]}
        self.assertEqual(cap.decide(task2, load1=0.1, busy_slots=0, total_slots=2), "escalate")
        # Секрет вне гигиенической формулировки по-прежнему эскалируется
        self.assertTrue(cap.is_restricted_task({"title": "секреты не менять, нужен доступ"}))
        self.assertFalse(cap.is_restricted_task(
            {"title": "Подписка", "body": "секреты не пишутся в логи/трейс/UI"}))

    def test_hygienic_secret_phrases_not_restricted(self):
        """issue #321, #328: гигиенические обороты про секреты не эскалируют задачу."""
        hygienic = (
            "без секретов",
            "маскирование секретов",
            "маскирования секретов",
            "отсутствие секретов",
            "отсутствия секретов",
            "утечка секретов",
            "утечки секретов",
        )
        for phrase in hygienic:
            task = {"number": 100, "title": phrase, "labels": ["agent:queue"]}
            self.assertFalse(cap.is_restricted_task(task), phrase)
            self.assertEqual(cap.decide(task, load1=0.1, busy_slots=0, total_slots=2),
                             "local", phrase)

        # Реально ограниченные формулировки — по-прежнему escalate
        restricted = ("rotate API token", "секреты: обновить ключи", "оплатить тариф",
                      "доступы к серверу", "секреты не менять, нужен доступ")
        for title in restricted:
            task = {"number": 101, "title": title, "labels": ["agent:queue"]}
            self.assertTrue(cap.is_restricted_task(task), title)
            self.assertEqual(cap.decide(task, load1=0.1, busy_slots=0, total_slots=2),
                             "escalate", title)

    def test_heavy_build_marker_delegates_only_under_overload(self):
        task = {"number": 7, "title": "cargo build full", "labels": ["agent:queue", "heavy-build"],
                "body": "allowed_paths: rust/panel"}
        self.assertEqual(cap.decide(task, load1=9.0, busy_slots=0, total_slots=2), "g1zm0")
        self.assertEqual(cap.decide(task, load1=0.5, busy_slots=0, total_slots=2), "local")
        self.assertEqual(cap.decide(task, load1=0.5, alert=True, busy_slots=0, total_slots=2), "g1zm0")

    def test_alert_counts_as_overload_for_nonlocal(self):
        self.assertEqual(cap.decide(AUDIT_TASK, load1=0.5, alert=True, busy_slots=0, total_slots=2), "g1zm0")

    def test_nan_load_is_not_zero(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "loadavg"
            p.write_text("nan 1.00 0.50 1/100 123\n")
            self.assertTrue(math.isinf(cap.read_load(p)))
            self.assertGreater(cap.read_load(p), cap.LOAD_THRESHOLD)
        self.assertEqual(cap.decide(AUDIT_TASK, load1=float("nan"), busy_slots=0, total_slots=2), "g1zm0")
        self.assertEqual(cap.decide(LOCAL_TASK, load1=float("nan"), busy_slots=0, total_slots=2), "defer")

    def test_load_and_alert_readers(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "loadavg"
            p.write_text("9.25 1.00 0.50 1/100 123\n")
            self.assertEqual(cap.read_load(p), 9.25)
            self.assertEqual(cap.read_load(Path(td) / "missing"), 0.0)
            log = Path(td) / "orphan-reaper.log"
            log.write_text("INFO ok\nALERT disk full\n")
            self.assertTrue(cap.read_alert(log))
            log.write_text("ALERT old\nINFO ok\n")
            self.assertFalse(cap.read_alert(log, lines=1))  # только хвост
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

    def test_dedup_by_title_when_number_missing(self):
        with tempfile.TemporaryDirectory() as td:
            q = Path(td) / "q.jsonl"
            task = {"title": "no number task"}
            self.assertIsNotNone(cap.enqueue(task, path=q))
            self.assertIsNone(cap.enqueue({"title": "no number task"}, path=q))
            self.assertEqual(len(q.read_text().splitlines()), 1)

class AutonomyG1zm0IntegrationTest(unittest.TestCase):
    def _fill(self, tasks, *, td, load1=9.0, free=True, dry=False, url_calls=None):
        aut = load("autonomy")
        calls, said = [], []
        env = {"N2S_STATE": td}
        url_calls = url_calls if url_calls is not None else []
        def fake_choose():
            url_calls.append(1)
            return aut.capacity.G1ZM0_FALLBACK_URL
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(aut.capacity, "read_load", lambda: load1), \
             mock.patch.object(aut.capacity, "read_alert", lambda: False), \
             mock.patch.object(aut.capacity, "choose_url", fake_choose), \
             mock.patch.object(aut, "slot_free", lambda n: free), \
             mock.patch.object(aut, "inflight", lambda: []), \
             mock.patch.object(aut, "spend_today", lambda: 0.0), \
             mock.patch.object(aut, "candidates", lambda: list(tasks)), \
             mock.patch.object(aut, "spawn", lambda *a, **k: calls.append(a) or True), \
             mock.patch.object(aut, "say", lambda msg: said.append(msg)):
            started = aut.fill_slots(dry=dry)
        return started, calls, said, cap.queued(Path(td) / "g1zm0-queue.jsonl")

    def test_overload_nonlocal_enqueued_not_spawned(self):
        with tempfile.TemporaryDirectory() as td:
            started, calls, said, rows = self._fill([AUDIT_TASK], td=td, load1=9.5)
        self.assertEqual(started, 0)
        self.assertEqual(calls, [])
        self.assertEqual([r["number"] for r in rows], [3])
        self.assertTrue(any("G1zm0" in s and "#3" in s for s in said), said)

    def test_queued_not_spawned_locally_on_next_tick(self):
        with tempfile.TemporaryDirectory() as td:
            self._fill([AUDIT_TASK], td=td, load1=9.5)
            started, calls, said, rows = self._fill([AUDIT_TASK], td=td, load1=0.5)
        self.assertEqual(started, 0)
        self.assertEqual(calls, [])
        self.assertEqual(len(rows), 1)

    def test_candidates_skip_queued_g1zm0_issue(self):
        aut = load("autonomy")
        issue = {"number": 3, "title": "audit-only", "body": "severity: warn\nwhere: x",
                 "createdAt": "2026-12-23T00:00:00Z", "labels": [{"name": "agent:queue"}]}
        with tempfile.TemporaryDirectory() as td:
            cap.enqueue(AUDIT_TASK, path=Path(td) / "g1zm0-queue.jsonl")
            with mock.patch.dict(os.environ, {"N2S_STATE": td}), \
                 mock.patch.object(aut, "STATE", Path(td)), \
                 mock.patch.object(aut, "sh", lambda *a, **k: aut.R(0, json.dumps([issue]), "")):
                cands = aut.candidates()
        self.assertEqual(cands, [])

    def test_overload_local_deferred_not_enqueued(self):
        with tempfile.TemporaryDirectory() as td:
            started, calls, said, rows = self._fill([LOCAL_TASK], td=td, load1=9.5)
        self.assertEqual(started, 0)
        self.assertEqual(calls, [])
        self.assertEqual(rows, [])
        self.assertTrue(any("defer" in s and "#1" in s for s in said), said)

    def test_dry_run_no_queue_no_network(self):
        aut = load("autonomy")
        with tempfile.TemporaryDirectory() as td:
            said = []
            with mock.patch.dict(os.environ, {"N2S_STATE": td}), \
                 mock.patch.object(aut.capacity, "read_load", lambda: 9.5), \
                 mock.patch.object(aut.capacity, "read_alert", lambda: False), \
                 mock.patch.object(aut.capacity, "choose_url",
                                   side_effect=AssertionError("network in dry-run")), \
                 mock.patch.object(aut.capacity, "enqueue",
                                   side_effect=AssertionError("write in dry-run")), \
                 mock.patch.object(aut, "slot_free", lambda n: True), \
                 mock.patch.object(aut, "inflight", lambda: []), \
                 mock.patch.object(aut, "spend_today", lambda: 0.0), \
                 mock.patch.object(aut, "candidates", lambda: [AUDIT_TASK]), \
                 mock.patch.object(aut, "say", lambda msg: said.append(msg)):
                started = aut.fill_slots(dry=True)
            self.assertEqual(started, 0)
            self.assertFalse((Path(td) / "g1zm0-queue.jsonl").exists())
            self.assertTrue(any("[dry-run]" in s and "G1zm0" in s for s in said), said)

    def test_choose_url_lazy_once_for_many_candidates(self):
        tasks = [dict(WIN_TASK, number=10), dict(WIN_TASK, number=11)]
        with tempfile.TemporaryDirectory() as td:
            urls = []
            started, calls, said, rows = self._fill(tasks, td=td, url_calls=urls)
        self.assertEqual(started, 0)
        self.assertEqual(urls, [1])
        self.assertEqual(sorted(r["number"] for r in rows), [10, 11])

    def test_restricted_task_escalates_no_spawn_no_queue(self):
        task = {"number": 12, "title": "rotate secrets", "labels": ["agent:queue"]}
        with tempfile.TemporaryDirectory() as td:
            started, calls, said, rows = self._fill([task], td=td, load1=0.1)
        self.assertEqual(started, 0)
        self.assertEqual(calls, [])
        self.assertEqual(rows, [])
        self.assertTrue(any("escalate" in s and "#12" in s for s in said), said)

if __name__ == "__main__":
    unittest.main()
