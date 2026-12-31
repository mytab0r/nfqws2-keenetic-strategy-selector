#!/usr/bin/env python3
"""Target-каталог cargo свой на путь worktree: чужой env!("CARGO_MANIFEST_DIR") не переиспользуется."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AG = ROOT / "scripts" / "agent"
sys.path.insert(0, str(AG))
import runner  # noqa: E402


def target_for(path: str) -> str:
    return subprocess.run(
        ["bash", "-c", f'. "{AG}/cargo-target.sh"; N2S_CARGO_CACHE=/base cargo_target_for "{path}"'],
        capture_output=True, text=True, check=True).stdout.strip()


class CargoTargetTest(unittest.TestCase):
    def test_distinct_paths_distinct_dirs(self):
        a, b = target_for("/w/slot-1"), target_for("/w/slot-2")
        self.assertNotEqual(a, b)
        self.assertEqual(a, target_for("/w/slot-1"))
        self.assertTrue(a.startswith("/base/wt-"))

    def test_all_callers_use_scoped_target(self):
        for name in ("check.sh", "red_green.sh"):
            self.assertIn("cargo-target.sh", (AG / name).read_text(), name)
        self.assertNotIn("/mnt/data/caches/n2s-target\"", (AG / "check.sh").read_text())  # machine-scan: allow
        self.assertIn("cargo_env", (AG / "runner.py").read_text())
        self.assertIn("cargo_target_for", (AG / "red_green.sh").read_text())

    def test_test_cmd_strips_target_dir(self):
        cmd = runner.extract_test_cmd(
            "TEST_CMD: cd rust && CARGO_TARGET_DIR=/x cargo test -p p && CARGO_TARGET_DIR=/y cargo test -p q")
        self.assertEqual(cmd, "cd rust && cargo test -p p && cargo test -p q")


    def test_prune_covers_worktree_subdirs(self):
        import tempfile
        import time
        from unittest import mock
        sys.path.insert(0, str(AG))
        import autonomy as aut
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "target"
            wt = base / "wt-abc"
            for prof in ("debug",):
                for name in ("deps", "build", ".fingerprint"):
                    (wt / prof / name).mkdir(parents=True)
                (wt / prof / "incremental").mkdir(parents=True)
            old = wt / "debug" / "deps" / "old.dep"
            old.write_text("x")
            os.utime(old, (time.time() - 30 * 86400,) * 2)
            with mock.patch.object(aut, "_dir_size_gb", lambda p: 99.0):
                aut._prune_shared_cache(base, False)
            self.assertFalse(old.exists())
            self.assertFalse((wt / "debug" / "incremental").exists())


if __name__ == "__main__":
    unittest.main()
