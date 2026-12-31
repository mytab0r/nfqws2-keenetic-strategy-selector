#!/usr/bin/env python3
"""Тесты гигиены диска и веток (autonomy.py + workflows): stdlib unittest, без сети."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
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


aut = load("autonomy")


def git(cwd: Path, *args: str, env: dict | None = None) -> str:
    e = dict(os.environ, GIT_AUTHOR_NAME="T", GIT_AUTHOR_EMAIL="t@e.x",
             GIT_COMMITTER_NAME="T", GIT_COMMITTER_EMAIL="t@e.x")
    if env:
        e.update(env)
    r = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, env=e)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr}")
    return r.stdout.strip()


class RepoCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.origin = self.tmp / "origin.git"
        git(self.tmp, "init", "-q", "--bare", "-b", "n2s", str(self.origin))
        self.repo = self.tmp / "repo"
        git(self.tmp, "clone", "-q", str(self.origin), str(self.repo))
        git(self.repo, "config", "user.name", "T")
        git(self.repo, "config", "user.email", "t@e.x")
        (self.repo / "a.txt").write_text("base\n")
        git(self.repo, "add", "a.txt")
        git(self.repo, "commit", "-q", "-m", "base")
        git(self.repo, "push", "-q", "-u", "origin", "n2s")
        self.base = git(self.repo, "rev-parse", "HEAD")
        self.wt_root = self.tmp / "worktrees"
        self.wt_root.mkdir()
        self.t3_root = self.tmp / "t3worktrees"
        self.t3_root.mkdir()
        self.patches = [
            mock.patch.object(aut, "REPO", self.repo),
            mock.patch.object(aut, "WORKTREES", self.wt_root),
            mock.patch.object(aut, "T3_WORKTREES", self.t3_root),
            mock.patch.object(aut, "LOG", self.tmp / "autonomy.log"),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.td.cleanup()

    def commit(self, msg: str, days_ago: float = 0, parent: str | None = None) -> str:
        ts = int(time.time() - days_ago * 86400)
        env = {"GIT_AUTHOR_DATE": f"{ts} +0000", "GIT_COMMITTER_DATE": f"{ts} +0000"}
        if parent is None:
            return git(self.repo, "commit", "-q", "--allow-empty", "-m", msg, env=env) or git(self.repo, "rev-parse", "HEAD")
        tree = git(self.repo, "rev-parse", f"{parent}^{{tree}}")
        return git(self.repo, "commit-tree", tree, "-p", parent, "-m", msg, env=env)

    def add_wt(self, rel: str, ref: str, detach: bool = False) -> Path:
        wt = self.repo / rel
        wt.parent.mkdir(parents=True, exist_ok=True)
        args = ["worktree", "add", "-q"]
        if detach:
            args += ["--detach", str(wt), ref]
        else:
            args += [str(wt), ref]
        git(self.repo, *args)
        return wt


class WorktreePruneTest(RepoCase):
    def test_worktree_target_pruned(self):
        # worktree target в WORKTREES и в .claude/worktrees подлежит очистке при превышении лимита
        wt1 = self.wt_root / "slot-9"
        wt1.mkdir(parents=True)
        (wt1 / "target").mkdir()
        wt2 = self.repo / ".claude" / "worktrees" / "issue-1"
        wt2.mkdir(parents=True)
        (wt2 / "target").mkdir()
        small = self.wt_root / "slot-1"
        small.mkdir()
        (small / "target").mkdir()
        calls = []

        def fake_sh(cmd, **kw):
            calls.append(cmd)
            return aut.R(0, "", "")

        with mock.patch.object(aut, "REPO", self.repo), \
             mock.patch.object(aut, "WORKTREES", self.wt_root), \
             mock.patch.object(aut, "CARGO_TARGET_MAX_GB", 0.0), \
             mock.patch.object(aut, "_dir_size_gb", lambda p: 99.0), \
             mock.patch.object(aut, "sh", fake_sh):
            freed = aut.prune_caches(dry=False)
        self.assertIn(str(wt1 / "target"), freed)
        self.assertIn(str(wt2 / "target"), freed)
        self.assertFalse(any(c[:2] == ["cargo", "clean"] for c in calls), calls)

    def test_all_roots_merged_old_detached_dirty_live_slot(self):
        # влитая ветка в .claude/worktrees
        git(self.repo, "branch", "task/merged", self.base)
        wt_merged = self.add_wt(".claude/worktrees/issue-1", "task/merged")
        # старая невлитая ветка в t3/worktrees
        old_sha = self.commit("old work", days_ago=30, parent=self.base)
        git(self.repo, "branch", "task/old", old_sha)
        old_path = self.t3_root / "old"
        git(self.repo, "worktree", "add", "-q", str(old_path), "task/old")
        # свежая невлитая ветка в WORKTREES — живёт
        fresh_sha = self.commit("fresh", days_ago=0, parent=self.base)
        git(self.repo, "branch", "task/fresh", fresh_sha)
        fresh_path = self.wt_root / "slot-1"  # slot-N защищён по имени
        git(self.repo, "worktree", "add", "-q", str(fresh_path), "task/fresh")
        # detached старая
        det_path = self.wt_root / "learn-1"
        git(self.repo, "worktree", "add", "-q", "--detach", str(det_path), old_sha)
        # грязный влитый worktree — не трогаем
        git(self.repo, "branch", "task/dirty", self.base)
        dirty = self.add_wt(".claude/worktrees/issue-dirty", "task/dirty")
        (dirty / "untracked.txt").write_text("x")
        # живой влитый worktree (cwd процесса внутри) — не трогаем
        git(self.repo, "branch", "task/live", self.base)
        live = self.add_wt(".claude/worktrees/issue-live", "task/live")

        cwds = {str(live)}
        with mock.patch.object(aut, "live_process_cwds", lambda: cwds), \
             mock.patch.object(aut, "_merged_pr_heads", lambda: set()):
            removed = aut.prune_worktrees(dry=False)
        self.assertIn(str(wt_merged.resolve()), removed)
        self.assertIn(str(old_path.resolve()), removed)
        self.assertIn(str(det_path.resolve()), removed)
        self.assertNotIn(str(fresh_path.resolve()), removed)
        self.assertNotIn(str(dirty.resolve()), removed)
        self.assertNotIn(str(live.resolve()), removed)
        self.assertTrue(fresh_path.is_dir())
        self.assertTrue(dirty.is_dir())
        self.assertTrue(live.is_dir())
        self.assertFalse(wt_merged.exists())
        self.assertFalse(old_path.exists())
        self.assertFalse(det_path.exists())

    def test_dry_run_does_not_remove(self):
        git(self.repo, "branch", "task/merged", self.base)
        wt = self.add_wt(".claude/worktrees/issue-2", "task/merged")
        with mock.patch.object(aut, "live_process_cwds", lambda: set()), \
             mock.patch.object(aut, "_merged_pr_heads", lambda: set()):
            removed = aut.prune_worktrees(dry=True)
        self.assertIn(str(wt.resolve()), removed)
        self.assertTrue(wt.is_dir())


class BranchPruneTest(RepoCase):
    def test_merged_deleted_stale_archived_fresh_and_open_pr_kept(self):
        # влитая локальная
        git(self.repo, "branch", "task/merged", self.base)
        # stale невлитая
        old_sha = self.commit("old", days_ago=30, parent=self.base)
        git(self.repo, "branch", "task/stale", old_sha)
        # свежая невлитая
        fresh_sha = self.commit("fresh", days_ago=0, parent=self.base)
        git(self.repo, "branch", "task/fresh", fresh_sha)
        # stale, но с открытым PR
        git(self.repo, "branch", "task/pr", old_sha)
        # защищённые
        git(self.repo, "branch", "main", self.base)
        git(self.repo, "branch", "main-sync", self.base)
        # удалённая влитая и удалённая stale
        git(self.repo, "push", "-q", "origin", f"{self.base}:refs/heads/task/remote-merged")
        git(self.repo, "push", "-q", "origin", f"{old_sha}:refs/heads/task/remote-stale")
        git(self.repo, "fetch", "-q", "origin")
        now = time.time()
        removed = aut.prune_branches(dry=False, now=now, open_heads={"task/pr"})
        local = git(self.repo, "branch", "--format=%(refname:short)").splitlines()
        self.assertNotIn("task/merged", local)
        self.assertNotIn("task/stale", local)
        self.assertIn("task/pr", local)
        self.assertIn("task/fresh", local)
        self.assertIn("n2s", local)
        self.assertIn("main", local)
        self.assertIn("main-sync", local)
        self.assertEqual(git(self.repo, "rev-parse", "archive/task/stale"), old_sha)
        remote = git(self.repo, "ls-remote", "--heads", str(self.origin)).splitlines()
        remote_names = {l.split("refs/heads/")[1] for l in remote}
        self.assertNotIn("task/remote-merged", remote_names)
        self.assertNotIn("task/remote-stale", remote_names)
        self.assertEqual(git(self.repo, "rev-parse", "archive/task/remote-stale"), old_sha)

    def test_open_heads_unknown_fail_closed_for_unmerged(self):
        old_sha = self.commit("old", days_ago=30, parent=self.base)
        git(self.repo, "branch", "task/stale", old_sha)
        with mock.patch.object(aut, "_open_pr_heads", lambda: None), \
             mock.patch.object(aut, "_merged_pr_heads", lambda: set()):
            removed = aut.prune_branches(dry=False, now=time.time())
        self.assertEqual(removed, [])
        self.assertIn("task/stale", git(self.repo, "branch", "--format=%(refname:short)").splitlines())

    def test_squash_merged_pr_branch_deleted_by_gh_heads(self):
        sha = self.commit("sq", days_ago=0, parent=self.base)
        git(self.repo, "branch", "task/squash", sha)
        removed = aut.prune_branches(dry=False, now=time.time(), open_heads=set(),
                                     merged_heads={"task/squash"})
        self.assertIn("task/squash", removed)
        self.assertNotIn("task/squash", git(self.repo, "branch", "--format=%(refname:short)").splitlines())

    def test_salvage_ttl_is_shorter(self):
        old = self.commit("salvage", days_ago=4, parent=self.base)
        git(self.repo, "branch", "salvage/20261220-1844", old)
        removed = aut.prune_branches(dry=False, now=time.time(), open_heads=set(), merged_heads=set())
        self.assertIn("salvage/20261220-1844", removed)
        self.assertEqual(git(self.repo, "rev-parse", "archive/salvage/20261220-1844"), old)

    def test_dry_run_keeps_branches_and_tags(self):
        old_sha = self.commit("old", days_ago=30, parent=self.base)
        git(self.repo, "branch", "task/stale", old_sha)
        removed = aut.prune_branches(dry=True, now=time.time(), open_heads=set())
        self.assertIn("task/stale", removed)
        self.assertIn("task/stale", git(self.repo, "branch", "--format=%(refname:short)").splitlines())


class CacheTmpPruneTest(unittest.TestCase):
    def test_rotation_and_tmp_ttl(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            target = tmp / "target"
            target.mkdir()
            repo = tmp / "repo"
            (repo / "rust").mkdir(parents=True)
            (repo / "rust" / "Cargo.toml").write_text("[workspace]\n")
            tcache = tmp / "cache-tmp"
            tcache.mkdir()
            old = tcache / "old.tmp"
            old.write_text("x")
            new = tcache / "new.tmp"
            new.write_text("x")
            os.utime(old, (time.time() - 30 * 86400,) * 2)
            accept = tmp / "agent-accept"
            accept.mkdir()
            (accept / "f").write_text("x")
            os.utime(accept, (time.time() - 30 * 86400,) * 2)
            calls = []

            def fake_sh(cmd, **kw):
                calls.append(cmd)
                return aut.R(0, "", "")

            with mock.patch.object(aut, "REPO", repo), \
                 mock.patch.object(aut, "CARGO_TARGET_DIRS", [target]), \
                 mock.patch.object(aut, "TMP_PURGE_DIRS", [tcache]), \
                 mock.patch.object(aut, "TMP_PURGE_TREES", [accept]), \
                 mock.patch.object(aut, "_dir_size_gb", lambda p: 99.0), \
                 mock.patch.object(aut, "sh", fake_sh):
                freed = aut.prune_caches(dry=False)
            self.assertIn(str(target), freed)
            self.assertFalse(any(c[:2] == ["cargo", "clean"] for c in calls), calls)
            self.assertFalse(old.exists())
            self.assertTrue(new.exists())
            self.assertFalse(accept.exists())

    def test_dry_run_keeps(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            tcache = tmp / "cache-tmp"
            tcache.mkdir()
            old = tcache / "old.tmp"
            old.write_text("x")
            os.utime(old, (time.time() - 30 * 86400,) * 2)
            with mock.patch.object(aut, "CARGO_TARGET_DIRS", []), \
                 mock.patch.object(aut, "TMP_PURGE_DIRS", [tcache]), \
                 mock.patch.object(aut, "TMP_PURGE_TREES", []), \
                 mock.patch.object(aut, "REPO", tmp / "nope"):
                aut.prune_caches(dry=True)
            self.assertTrue(old.exists())


class UnifiedCargoPolicyTest(unittest.TestCase):
    def test_one_target_dir_and_tmpdir(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        rel = (ROOT / ".github/workflows/rust-release.yml").read_text()
        night = (ROOT / ".github/workflows/nightly.yml").read_text()
        chk = (ROOT / "scripts/agent/check.sh").read_text()
        self.assertIn("/mnt/data/caches/n2s-target", ci)  # machine-scan: allow
        self.assertIn("/mnt/data/caches/n2s-target", rel)  # machine-scan: allow
        self.assertIn("/mnt/data/caches/n2s-target", night)  # machine-scan: allow
        self.assertIn("cargo-target.sh", chk)
        self.assertIn("/mnt/data/caches/n2s-target", (ROOT / "scripts/agent/cargo-target.sh").read_text())  # machine-scan: allow
        self.assertNotIn("/mnt/data/ci/target", ci)  # machine-scan: allow
        self.assertNotIn("n2s-rust-release", rel)
        self.assertIn("TMPDIR", ci.split("jobs:", 1)[1].split("frontend:", 1)[0])
        self.assertIn("N2S_MIN_FREE_MB", chk)
        # rust-release не должен оставлять клон gh-pages в TMPDIR при падении
        self.assertIn("trap 'rm -rf \"$checkout\"' EXIT", rel)


class SharedCacheAgePruneTest(unittest.TestCase):
    def _mk_cache(self, tmp: Path) -> Path:
        target = tmp / "target"
        for prof in ("debug", "release"):
            for name in ("deps", "build", ".fingerprint"):
                (target / prof / name).mkdir(parents=True)
            (target / prof / "incremental").mkdir(parents=True)
        # старые файлы — старше CARGO_TARGET_AGE_DAYS (7 дн по умолчанию)
        for p in [target / "debug" / "deps" / "old.dep",
                  target / "debug" / ".fingerprint" / "old.fp",
                  target / "release" / "build" / "old.o"]:

            p.write_text("x")
            os.utime(p, (time.time() - 30 * 86400,) * 2)
        # свежие файлы — остаются
        for p in [target / "debug" / "deps" / "new.dep",
                  target / "debug" / ".fingerprint" / "new.fp",
                  target / "release" / "incremental" / "keep"]:

            p.write_text("y")
        return target

    def test_shared_cache_pruned_by_age_not_cargo_clean(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            target = self._mk_cache(tmp)
            repo = tmp / "repo"
            (repo / "rust" / "Cargo.toml").parent.mkdir(parents=True)
            (repo / "rust" / "Cargo.toml").write_text("[workspace]\n")
            calls = []

            def fake_sh(cmd, **kw):
                calls.append(cmd)
                return aut.R(0, "", "")

            with mock.patch.object(aut, "REPO", repo), \
                 mock.patch.object(aut, "CARGO_TARGET_DIRS", [target]), \
                 mock.patch.object(aut, "CARGO_TARGET_AGE_DAYS", 7), \
                 mock.patch.object(aut, "_dir_size_gb", lambda p: 99.0), \
                 mock.patch.object(aut, "sh", fake_sh):
                freed = aut.prune_caches(dry=False)
            self.assertIn(str(target), freed)
            self.assertTrue(target.is_dir(), "общий кэш не обнулён")
            self.assertFalse(any(c[:2] == ["cargo", "clean"] for c in calls), calls)
            self.assertFalse((target / "debug" / "incremental").exists())
            self.assertFalse((target / "release" / "incremental").exists())
            self.assertFalse((target / "debug" / "deps" / "old.dep").exists())
            self.assertFalse((target / "debug" / ".fingerprint" / "old.fp").exists())
            self.assertFalse((target / "release" / "build" / "old.o").exists())
            self.assertTrue((target / "debug" / "deps" / "new.dep").exists())
            self.assertTrue((target / "debug" / ".fingerprint" / "new.fp").exists())

    def test_worktree_target_removed_even_small(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wt = tmp / "worktrees" / "slot-1"
            wt.mkdir(parents=True)
            (wt / "target").mkdir()
            (wt / "target" / "x").write_text("x")
            repo = tmp / "repo"
            (repo / "rust" / "Cargo.toml").parent.mkdir(parents=True)
            (repo / "rust" / "Cargo.toml").write_text("[workspace]\n")
            calls = []

            def fake_sh(cmd, **kw):
                calls.append(cmd)
                return aut.R(0, "", "")

            with mock.patch.object(aut, "REPO", repo), \
                 mock.patch.object(aut, "WORKTREES", tmp / "worktrees"), \
                 mock.patch.object(aut, "CARGO_TARGET_DIRS", []), \
                 mock.patch.object(aut, "_dir_size_gb", lambda p: 0.0), \
                 mock.patch.object(aut, "sh", fake_sh):
                freed = aut.prune_caches(dry=False)
            self.assertIn(str(wt / "target"), freed)
            self.assertFalse((wt / "target").exists(), "worktree target удалён целиком, хоть и маленький")
            self.assertFalse(any(c[:2] == ["cargo", "clean"] for c in calls), calls)

    def test_shared_cache_under_limit_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            target = self._mk_cache(tmp)
            repo = tmp / "repo"
            (repo / "rust" / "Cargo.toml").parent.mkdir(parents=True)
            (repo / "rust" / "Cargo.toml").write_text("[workspace]\n")
            calls = []

            def fake_sh(cmd, **kw):
                calls.append(cmd)
                return aut.R(0, "", "")

            with mock.patch.object(aut, "REPO", repo), \
                 mock.patch.object(aut, "CARGO_TARGET_DIRS", [target]), \
                 mock.patch.object(aut, "CARGO_TARGET_AGE_DAYS", 7), \
                 mock.patch.object(aut, "_dir_size_gb", lambda p: 1.0), \
                 mock.patch.object(aut, "sh", fake_sh):
                freed = aut.prune_caches(dry=False)
            self.assertNotIn(str(target), freed)
            self.assertTrue((target / "debug" / "deps" / "old.dep").exists())
            self.assertTrue((target / "debug" / "incremental").exists())
            self.assertFalse(any(c[:2] == ["cargo", "clean"] for c in calls), calls)


if __name__ == "__main__":
    sys.exit(unittest.main())
