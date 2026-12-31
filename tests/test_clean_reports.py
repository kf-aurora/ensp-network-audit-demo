# -*- coding: utf-8 -*-
"""clean_reports 单元测试：按拓扑分目录保留、预演安全、兼容遗留平铺文件。"""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_cleaner():
    spec = importlib.util.spec_from_file_location("clean_reports_under_test", ROOT / "clean_reports.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CleanReportsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_cleaner()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "reports"
        self.root.mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def make_group(self, topology, stamp, files=("a.md", "a.json", "1.1.1.1_config.txt")):
        folder = self.root / topology / stamp
        folder.mkdir(parents=True)
        created = []
        for name in files:
            path = folder / name
            path.write_text("x", encoding="utf-8")
            created.append(path)
        return folder, created

    def test_scan_groups_by_topology_and_stamp(self):
        """同一拓扑同一次运行的文件归到一组。"""
        self.make_group("mstp_vrrp_exp", "20261120-140000")
        self.make_group("mstp_vrrp_exp", "20261120-150000")
        self.make_group("other_topo", "20261120-140000")
        groups, _ = self.mod.scan(self.root)
        self.assertEqual(len(groups), 3)
        self.assertIn(("mstp_vrrp_exp", "20261120-140000"), groups)
        self.assertIn(("other_topo", "20261120-140000"), groups)
        self.assertEqual(len(groups[("mstp_vrrp_exp", "20261120-140000")]), 3)

    def test_plan_keeps_latest_per_topology(self):
        """每个拓扑各自保留最近 N 组，互不挤占。"""
        for stamp in ("20260101-000000", "20260102-000000", "20260103-000000"):
            self.make_group("topo_a", stamp)
        self.make_group("topo_b", "20260101-000000")

        _, kept, dropped, _ = self.mod.plan(self.root, 2)
        self.assertIn(("topo_a", "20260103-000000"), kept)
        self.assertIn(("topo_b", "20260101-000000"), kept)
        self.assertEqual([key for key in dropped if key[0] == "topo_a"], [("topo_a", "20260101-000000")])
        self.assertEqual([key for key in dropped if key[0] == "topo_b"], [])

    def test_dry_run_deletes_nothing(self):
        """默认预演：只统计，文件必须原样还在。"""
        for stamp in ("20260101-000000", "20260102-000000", "20260103-000000"):
            self.make_group("topo_a", stamp)
        groups, kept, dropped, _ = self.mod.plan(self.root, 2)
        files = [path for key in dropped for path in groups[key]]
        total, removed, failed = self.mod.remove(files, apply=False)
        self.assertEqual((total, removed, failed), (len(files), 0, []))
        self.assertTrue(all(path.exists() for path in files))

    def test_apply_deletes_only_listed(self):
        """--apply 只删清单里的文件，保留组必须完好。"""
        for stamp in ("20260101-000000", "20260102-000000", "20260103-000000"):
            self.make_group("topo_a", stamp)
        groups, kept, dropped, _ = self.mod.plan(self.root, 2)
        drop_files = [path for key in dropped for path in groups[key]]
        keep_files = [path for key in kept for path in groups[key]]
        _, removed, failed = self.mod.remove(drop_files, apply=True)
        self.assertEqual(removed, len(drop_files))
        self.assertEqual(failed, [])
        self.assertTrue(all(not path.exists() for path in drop_files))
        self.assertTrue(all(path.exists() for path in keep_files))

    def test_legacy_flat_reports_scanned(self):
        """旧版平铺报告归入 _legacy，不会被忽略而永远清理不掉。"""
        legacy = self.root / "CSW2_100.100.20.12_20261119-175407.md"
        legacy.write_text("x", encoding="utf-8")
        groups, _ = self.mod.scan(self.root)
        self.assertIn(("_legacy", "20261119-175407"), groups)

    def test_scan_skips_word_lock_files(self):
        """Word 锁文件在时间戳目录里也不能被统计。"""
        folder, _ = self.make_group("topo_a", "20260101-000000")
        lock = folder / "~$a.md"
        lock.write_text("x", encoding="utf-8")
        groups, skipped = self.mod.scan(self.root)
        self.assertNotIn(lock, groups[("topo_a", "20260101-000000")])
        self.assertIn(lock, skipped)

    def test_scan_ignores_unknown_structure(self):
        """不符合约定结构的目录不能误判为报告组。"""
        (self.root / "topo_a" / "not_a_stamp").mkdir(parents=True)
        (self.root / "topo_a" / "not_a_stamp" / "x.md").write_text("x", encoding="utf-8")
        groups, _ = self.mod.scan(self.root)
        self.assertEqual(groups, {})

    def test_only_topology_filter(self):
        """--topo 只清理指定拓扑。"""
        for stamp in ("20260101-000000", "20260102-000000", "20260103-000000"):
            self.make_group("topo_a", stamp)
        for stamp in ("20260101-000000", "20260102-000000", "20260103-000000"):
            self.make_group("topo_b", stamp)
        _, _, dropped, _ = self.mod.plan(self.root, 2, only_topology="topo_a")
        self.assertEqual({key[0] for key in dropped}, {"topo_a"})

    def test_safety_accepts_reports_dir(self):
        """正常 reports 目录应通过安全校验。"""
        self.mod.check_safety(self.root)

    def test_safety_rejects_non_reports_dir(self):
        """目标目录不叫 reports 时直接拒绝执行。"""
        other = Path(self.tmp.name) / "backup"
        other.mkdir()
        with self.assertRaises(SystemExit):
            self.mod.check_safety(other)


if __name__ == "__main__":
    unittest.main(verbosity=2)
