#!/usr/bin/env python3
"""Тесты Cloudflare Worker bug-reporting 2.2: счётчик дублей и метки severity/priority."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_bug_report_worker import FP, PAYLOAD, req, run_worker  # noqa: E402

EXISTING = lambda labels, state="open": [{  # noqa: E731
    "number": 42, "state": state, "labels": labels,
    "body": f"текст\n<!-- n2s-fingerprint: {FP} -->",
}]


class SeverityPriorityLabelsTest(unittest.TestCase):
    def test_severity_maps_to_priority_on_create(self):
        cases = {"blocker": "P1", "major": "P2", "minor": "P3"}
        for severity, priority in cases.items():
            resp = run_worker([req({**PAYLOAD, "severity": severity})])["responses"][0]
            create = [c for c in resp["calls"] if c["method"] == "POST"][0]
            self.assertEqual(
                create["body"]["labels"],
                ["type:bug", f"priority:{priority}", f"severity:{severity}"],
            )

    def test_duplicate_upgrades_severity_and_priority(self):
        existing = EXISTING(["type:bug", "priority:P3", "severity:minor"])
        resp = run_worker([req({**PAYLOAD, "severity": "blocker"})], list=existing)["responses"][0]
        patch = [c for c in resp["calls"] if c["method"] == "PATCH"]
        self.assertEqual(len(patch), 1)
        labels = patch[0]["body"]["labels"]
        self.assertIn("severity:blocker", labels)
        self.assertIn("priority:P1", labels)
        self.assertIn("type:bug", labels)
        self.assertNotIn("severity:minor", labels)
        self.assertNotIn("priority:P3", labels)

    def test_duplicate_lower_severity_not_downgraded(self):
        existing = EXISTING(["type:bug", "priority:P1", "severity:blocker"])
        resp = run_worker([req(PAYLOAD)], list=existing)["responses"][0]
        self.assertEqual(resp["status"], 200)
        patches = [c for c in resp["calls"] if c["method"] == "PATCH"]
        self.assertEqual(patches, [])


class DuplicateCounterTest(unittest.TestCase):
    def test_duplicate_comment_counter_increments(self):
        existing = EXISTING(["type:bug", "priority:P2", "severity:major"])
        out = run_worker([req(PAYLOAD), req(PAYLOAD)], list=existing)
        comments = []
        for r in out["responses"]:
            self.assertEqual(r["status"], 200)
            comments += [c for c in r["calls"] if c["url"].endswith("/issues/42/comments")]
        self.assertEqual(len(comments), 2)
        self.assertIn("Повторный авто-репорт #1", comments[0]["body"]["body"])
        self.assertIn("Повторный авто-репорт #2", comments[1]["body"]["body"])
        dup_keys = [k for k in out["kvKeys"] if k.startswith("dup:")]
        self.assertEqual(len(dup_keys), 1)
        self.assertEqual(out["kvValues"][out["kvKeys"].index(dup_keys[0])], "2")
        dup_puts = [p for p in out["kvPuts"] if p["key"] == dup_keys[0]]
        self.assertTrue(all("expirationTtl" in p["opts"] for p in dup_puts))


if __name__ == "__main__":
    unittest.main()
