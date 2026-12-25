import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("release", ROOT / "scripts/agent/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

CHANGELOG = """# Changelog

## [Unreleased]

### Панель

- новая фича

## [2.1.0] - 2026-12-01

### Панель

- старое
"""


class VersionTests(unittest.TestCase):
    def test_valid_and_parse(self):
        self.assertTrue(release.valid_version("2.1.0"))
        self.assertFalse(release.valid_version("2.1.0-dev.1"))
        self.assertFalse(release.valid_version("2.1"))
        self.assertEqual(release.parse_version("2.1.0"), (2, 1, 0))

    def test_next_version(self):
        self.assertEqual(release.next_version("2.1.0", "patch"), "2.1.1")
        self.assertEqual(release.next_version("2.1.9", "minor"), "2.2.0")
        self.assertEqual(release.next_version("2.9.9", "major"), "3.0.0")

    def test_plain_versions_order_as_tuple(self):
        # opkg на Keenetic считает 2.0.1-dev.42 > 2.0.1, поэтому dev-суффиксы
        # запрещены; X.Y.Z сравниваются численно.
        self.assertGreater(release.parse_version("2.1.1"), release.parse_version("2.1.0"))
        self.assertGreater(release.parse_version("2.10.0"), release.parse_version("2.9.9"))


class ChangelogTests(unittest.TestCase):
    def test_cut(self):
        out = release.changelog_cut(CHANGELOG, "2.1.1", "2026-12-23")
        self.assertIn("## [Unreleased]\n\n## [2.1.1] - 2026-12-23", out)
        self.assertIn("- новая фича", out.split("## [2.1.0]")[0])
        self.assertEqual(out.count("## [2.1.1]"), 1)

    def test_cut_empty_unreleased_fails(self):
        empty = "# Changelog\n\n## [Unreleased]\n\n## [2.1.0] - 2026-12-01\n\n- x\n"
        with self.assertRaises(ValueError):
            release.changelog_cut(empty, "2.1.1", "2026-12-23")

    def test_merge_keeps_main_released_and_n2s_unreleased(self):
        main = CHANGELOG.replace("2.1.0", "2.1.1")
        n2s = CHANGELOG.replace("- новая фича", "- фича из dev")
        merged = release.changelog_merge(main, n2s)
        self.assertEqual(merged.count("## [Unreleased]"), 1)
        self.assertIn("- фича из dev", merged)
        self.assertIn("## [2.1.1] - 2026-12-01", merged)
        self.assertNotIn("## [2.1.0]", merged)

    def test_merge_without_unreleased_in_main(self):
        main = "# Changelog\n\n## [2.1.1] - 2026-12-01\n\n- x\n"
        merged = release.changelog_merge(main, CHANGELOG)
        self.assertIn("## [Unreleased]", merged)
        self.assertLess(merged.index("## [Unreleased]"), merged.index("## [2.1.1]"))


class BumpTests(unittest.TestCase):
    def test_bump_with_string_root_arg(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "VERSION").write_text("2.1.0\n")
            self.assertEqual(release.main(["--root", str(r), "bump"]), 0)
            self.assertEqual((r / "VERSION").read_text().strip(), "2.1.1")

class GitSyncTests(unittest.TestCase):
    def test_sync_resolves_changelog_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td) / "repo"
            r.mkdir()
            def git(*a):
                return subprocess.run(["git", *a], cwd=r, text=True,
                                      capture_output=True, check=True).stdout
            env_cfg = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
            git("init", "-q", "-b", "main")
            (r / "VERSION").write_text("2.1.0\n")
            (r / "CHANGELOG.md").write_text(CHANGELOG)
            git("add", ".")
            git(*env_cfg, "commit", "-q", "-m", "init")
            git("branch", "n2s")
            # stable release on main
            git("checkout", "-q", "main")
            (r / "VERSION").write_text("2.1.1\n")
            (r / "CHANGELOG.md").write_text(
                release.changelog_cut(CHANGELOG, "2.1.1", "2026-12-23"))
            git("add", ".")
            git(*env_cfg, "commit", "-q", "-m", "release 2.1.1")
            # new dev entry on n2s
            git("checkout", "-q", "n2s")
            (r / "CHANGELOG.md").write_text(
                CHANGELOG.replace("- новая фича", "- фича из dev"))
            git("add", ".")
            git(*env_cfg, "commit", "-q", "-m", "dev work")
            git("update-ref", "refs/remotes/origin/main", git("rev-parse", "main").strip())
            git("update-ref", "refs/remotes/origin/n2s", git("rev-parse", "n2s").strip())
            rc = release.main(["--root", str(r), "sync", "--no-pr"])
            self.assertEqual(rc, 0)
            merged = (r / "CHANGELOG.md").read_text()
            self.assertIn("- фича из dev", merged)
            self.assertIn("## [2.1.1] - 2026-12-23", merged)
            self.assertEqual((r / "VERSION").read_text().strip(), "2.1.1")


if __name__ == "__main__":
    unittest.main()
