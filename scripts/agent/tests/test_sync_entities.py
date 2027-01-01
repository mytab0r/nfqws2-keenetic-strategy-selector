import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("sync_entities", ROOT / "scripts/agent/sync_entities.py")
import sys
from unittest import mock
se = importlib.util.module_from_spec(spec)
sys.modules["sync_entities"] = se
spec.loader.exec_module(se)


class FakeGh:
    def __init__(self, issues=None):
        self.issues = issues or []
        self.calls = []

    def ensure_label(self, name):
        self.calls.append(("label", name))

    def ensure_milestone(self, title):
        self.calls.append(("milestone", title))

    def create_issue(self, title, body, labels, milestone):
        n = max([i["number"] for i in self.issues] + [0]) + 1
        self.issues.append({"number": n, "title": title, "body": body, "state": "OPEN",
                            "labels": [{"name": l} for l in labels],
                            "milestone": {"title": milestone} if milestone else None})
        self.calls.append(("create", title))
        return n

    def update_issue(self, number, title, body, labels, milestone, close):
        self.calls.append(("edit", number, title, body, milestone, close))
        for i in self.issues:
            if i["number"] == number:
                if title is not None:
                    i["title"] = title
                if body is not None:
                    i["body"] = body
                if milestone is not None:
                    i["milestone"] = {"title": milestone}
                if close is True:
                    i["state"] = "CLOSED"
                elif close is False:
                    i["state"] = "OPEN"

    def set_labels_exact(self, number, current, wanted):
        self.calls.append(("set_labels", number, sorted(wanted)))
        for i in self.issues:
            if i["number"] == number:
                i["labels"] = [{"name": l} for l in wanted]

    def add_to_project(self, project, issue_number, fields):
        self.calls.append(("project", project, issue_number))
        return True


SPEC = {
    "proposal.md": "# Change: demo\n\nrelease: 2.1.0\n",
    "tasks.md": """# Tasks

## 1. Первая фаза

- [ ] 1.1 Сделать штуку, продолжение строки
      {priority:P1, area:rust}
- [x] 1.2 Готовое {area:ci}

## Фаза 2 — вторая

- [ ] 2.1 Ещё задача
- [ ] 2.2.1 Подзадача атомарная
      продолжение подзадачи
- [ ] 2.3 Следующая
""",
}


def write_spec(root: Path, slug="demo"):
    d = root / "openspec/changes" / slug
    d.mkdir(parents=True)
    for k, v in SPEC.items():
        (d / k).write_text(v, encoding="utf-8")


class ParserTests(unittest.TestCase):
    def test_parse_change_entities(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.parse_change(root, "demo")
            by_key = {e.key: e for e in ents}
            self.assertEqual(by_key["demo"].kind, "epic")
            self.assertEqual(by_key["demo/1"].kind, "story")
            self.assertIn("demo/2", by_key)  # заголовок «## Фаза 2 — ...»
            t = by_key["demo/1.1"]
            self.assertEqual(t.kind, "task")
            self.assertFalse(t.done)
            self.assertIn("продолжение строки", t.title)
            self.assertIn("priority:P1", t.labels)
            self.assertIn("area:rust", t.labels)
            self.assertTrue(by_key["demo/1.2"].done)
            self.assertEqual(t.milestone, "2.1.0")
            sub = by_key["demo/2.2.1"]
            self.assertEqual(sub.kind, "task")
            self.assertEqual(sub.parent, "demo/2")
            self.assertIn("продолжение подзадачи", sub.title)
            self.assertNotIn("2.2.1", by_key["demo/2.1"].title)
            self.assertEqual(by_key["demo/2.3"].title, "[task] Следующая")

    def test_story_and_epic_done_only_when_all_tasks_done(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            by_key = {e.key: e for e in se.parse_change(root, "demo")}
            self.assertFalse(by_key["demo"].done)
            self.assertFalse(by_key["demo/1"].done)
            self.assertFalse(by_key["demo/2"].done)
            (root / "openspec/changes/demo/tasks.md").write_text(
                "# Tasks\n\n## 1. Один\n\n- [x] 1.1 Готово\n\n## 2. Два\n\n- [ ] 2.1 Осталось\n\n"
                "## Зависимости\n\nпросто заметка\n", encoding="utf-8")
            by_key = {e.key: e for e in se.parse_change(root, "demo")}
            self.assertTrue(by_key["demo/1"].done)
            self.assertFalse(by_key["demo/2"].done)
            self.assertFalse(by_key["demo"].done)
            self.assertNotIn("demo/3", by_key)
            (root / "openspec/changes/demo/tasks.md").write_text(
                "# Tasks\n\n## 1. Один\n\n- [x] 1.1 Готово\n", encoding="utf-8")
            by_key = {e.key: e for e in se.parse_change(root, "demo")}
            self.assertTrue(by_key["demo/1"].done)
            self.assertTrue(by_key["demo"].done)

    def test_title_clipped_to_github_limit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            (root / "openspec/changes/demo/tasks.md").write_text(
                "# Tasks\n\n## 1. Ф\n\n- [ ] 1.1 " + "длинно " * 60 + "\n", encoding="utf-8")
            t = [e for e in se.parse_change(root, "demo") if e.kind == "task"][0]
            self.assertLessEqual(len(t.title), 256)
            self.assertTrue(t.title.endswith("…"))

    def test_repo_changes_parse(self):
        ents = se.all_entities(ROOT)
        keys = {e.key for e in ents}
        self.assertIn("rust-awg-engine/2.1.1", keys)
        self.assertTrue(any(k.startswith("rust-awg-selfheal/") for k in keys))

    def test_task_annotations_parse_status_depends_on(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            (root / "openspec/changes/demo/tasks.md").write_text(
                "# Tasks\n\n## 1. Фаза\n\n- [ ] 1.1 Задача со статусом и зависимостями "
                "{status:In Progress, dependsOn:demo/1.2, demo/1.3, priority:P1}\n", encoding="utf-8")
            ents = se.parse_change(root, "demo")
            t = [e for e in ents if e.key == "demo/1.1"][0]
            self.assertEqual(t.status, "In Progress")
            self.assertEqual(t.depends_on, ["demo/1.2", "demo/1.3"])

    def test_managed_block_includes_status_depends_on(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ent = [e for e in se.parse_change(root, "demo") if e.key == "demo/1.1"][0]
            ent.status = "In Progress"
            ent.depends_on = ["demo/1.2"]
            block = se.managed_block(ent, {"demo/1": 7})
            self.assertIn("Status: In Progress", block)
            self.assertIn("DependsOn: demo/1.2", block)

    def test_managed_block_preserves_manual_text(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ent = [e for e in se.parse_change(root, "demo") if e.key == "demo/1.1"][0]
            old = "Ручная заметка\n\n" + se.managed_block(ent, {"demo/1": 7})
            merged = se.merge_body(old, se.managed_block(ent, {"demo/1": 7}))
            self.assertIn("Ручная заметка", merged)
            self.assertIn("Story: #7", merged)
            self.assertEqual(merged.count(se.MANAGED_START), 1)


class SyncTests(unittest.TestCase):
    def setUp(self):
        # timeline() пишет в se.STATE по умолчанию (машино-зависимый /mnt/data) — изолируем в tmp
        import tempfile
        self._state = Path(tempfile.mkdtemp(prefix="n2s-state-test-"))
        self._saved = se.STATE
        se.STATE = self._state

    def tearDown(self):
        se.STATE = self._saved
        import shutil
        shutil.rmtree(self._state, ignore_errors=True)

    def test_create_then_idempotent(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            gh = FakeGh()
            ops, _ = se.plan_ops(ents, gh.issues)
            se.apply_ops(ops, gh, apply=True, project="n2s")
            self.assertEqual(len(gh.issues), len(ents))
            # первый повторный прогон дописывает ссылки на родителей, затем — ноль
            ops2, _ = se.plan_ops(ents, gh.issues)
            se.apply_ops(ops2, gh, apply=True)
            ops3, _ = se.plan_ops(ents, gh.issues)
            self.assertEqual(ops3, [])

    def test_done_task_created_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            gh = FakeGh()
            se.apply_ops(se.plan_ops(ents, gh.issues)[0], gh, apply=True)
            states = {se.marker_of(i["body"]).split("key=")[-1].removesuffix(" -->"): i["state"]
                      for i in gh.issues if se.marker_of(i["body"])}
            self.assertEqual(states["demo/1.2"], "CLOSED")
            self.assertEqual(states["demo/1.1"], "OPEN")

    def test_close_on_checkbox_and_reopen(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            gh = FakeGh()
            ops, _ = se.plan_ops(ents, gh.issues)
            se.apply_ops(ops, gh, apply=True)
            task = [e for e in ents if e.key == "demo/1.2"][0]
            se.apply_ops(se.plan_ops(ents, gh.issues)[0], gh, apply=True)
            closed_gh = FakeGh([dict(i) for i in gh.issues])
            for i in closed_gh.issues:
                if se.marker_of(i["body"]) and "key=demo/1.2" in se.marker_of(i["body"]):
                    i["state"] = "OPEN"
            ops2, _ = se.plan_ops([task], closed_gh.issues)
            self.assertEqual([o["op"] for o in ops2], ["close"])
            self.assertEqual(ops2[0]["number"], 4)

    def test_pipeline_labels_do_not_cause_repeated_label_ops(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            gh = FakeGh()
            se.apply_ops(se.plan_ops(ents, gh.issues)[0], gh, apply=True)
            se.apply_ops(se.plan_ops(ents, gh.issues)[0], gh, apply=True)
            for i in gh.issues:
                if "key=demo/1.1" in i["body"]:
                    i["labels"].append({"name": "agent:waiting-review"})
            ops, _ = se.plan_ops(ents, gh.issues)
            self.assertEqual(ops, [])

    def test_dry_run_no_mutations(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            gh = FakeGh()
            summary = se.apply_ops(se.plan_ops(ents, [])[0], gh, apply=False)
            self.assertGreater(summary["create"], 0)
            self.assertEqual(gh.calls, [])

    def test_partial_failure_retry(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)

            class Failing(FakeGh):
                def create_issue(self, title, body, labels, milestone):
                    if "Ещё задача" in title:
                        raise RuntimeError("403 rate limit")
                    return super().create_issue(title, body, labels, milestone)

            gh = Failing()
            with self.assertRaises(RuntimeError):
                se.apply_ops(se.plan_ops(ents, gh.issues)[0], gh, apply=True)
            created = len(gh.issues)
            self.assertGreater(created, 0)
            gh2 = FakeGh([dict(i) for i in gh.issues])
            se.apply_ops(se.plan_ops(ents, gh2.issues)[0], gh2, apply=True)
            self.assertEqual(len(gh2.issues), len(ents))
            self.assertEqual(se.plan_ops(ents, gh2.issues)[0], [])

    def test_require_project_without_env(self):
        self.assertNotEqual(se.main(["--require-project", "--project", ""]), 0)

    def test_apply_ops_ignores_unwritable_state(self):
        # STATE под обычным файлом → NotADirectoryError при mkdir. timeline() —
        # лучшее-усилие: apply_ops не должен прерываться, все issue создаются.
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            gh = FakeGh()
            unwritable = Path(td) / "blocker"
            unwritable.write_text("x", encoding="utf-8")
            se.STATE = unwritable / "timeline"
            try:
                ops, _ = se.plan_ops(ents, gh.issues)
                se.apply_ops(ops, gh, apply=True)
            finally:
                se.STATE = self._state
            self.assertEqual(len(gh.issues), len(ents),
                             "все сущности создались несмотря на неписаемое STATE")


class GhCommandTest(unittest.TestCase):
    def test_close_only_does_not_call_edit_without_fields(self):
        gh = se.Gh("o/r")
        calls = []
        with mock.patch.object(gh, "_run", lambda args, check=True: calls.append(args) or ""):
            gh.update_issue(5, None, None, None, None, True)
        self.assertEqual(calls, [["issue", "close", "5", "--repo", "o/r", "--reason", "completed"]])

    def test_project_fields(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_spec(root)
            ents = se.all_entities(root)
            t = [e for e in ents if e.key == "demo/1.1"][0]
        self.assertEqual(se.project_fields(t), {"Status": "Todo", "Priority": "P1", "Epic/Story": "demo/1"})
        done = [e for e in ents if e.key == "demo/1.2"][0]
        self.assertEqual(se.project_fields(done), {"Status": "Done", "Priority": "P2", "Epic/Story": "demo/1"})


if __name__ == "__main__":
    unittest.main()
