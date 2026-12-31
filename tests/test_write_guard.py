# -*- coding: utf-8 -*-
""" C：写入幂等守卫（治"重复写同一文件死循环"）。"""
import tempfile
import unittest
from pathlib import Path

from core import write_guard


class TestWriteIdempotency(unittest.TestCase):
    """C：写文件前 stat + 哈希比对，一致即跳过。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wg_"))

    def test_first_write_written(self):
        out = write_guard.write_if_changed(self.tmp / "a.txt", "hello")
        self.assertTrue(out["written"])
        self.assertFalse(out["skipped"])
        self.assertEqual((self.tmp / "a.txt").read_text(encoding="utf-8"),
                         "hello")

    def test_second_write_skipped(self):
        path = self.tmp / "b.txt"
        self.assertFalse(
            write_guard.write_if_changed(path, "same")["skipped"])
        second = write_guard.write_if_changed(path, "same")
        self.assertTrue(second["skipped"])
        self.assertFalse(second["written"])
        self.assertIn("幂等", second["reason"])

    def test_changed_content_rewritten(self):
        path = self.tmp / "c.txt"
        write_guard.write_if_changed(path, "v1")
        out = write_guard.write_if_changed(path, "v2")
        self.assertTrue(out["written"])
        self.assertEqual(path.read_text(encoding="utf-8"), "v2")

    def test_no_rewrite_loop(self):
        """连续两次幂等写，第二次必须 skipped（治循环写）。"""
        out = write_guard.assert_no_rewrite_loop(
            self.tmp / "d.txt", "loop-guard")
        self.assertTrue(out["skipped"])

    def test_evidence_recorded(self):
        out = write_guard.write_if_changed(
            self.tmp / "e.txt", "x", evidence_dir=str(self.tmp / "ev"))
        self.assertTrue(out["written"])
        records = list((self.tmp / "ev").glob("write_guard_*.json"))
        self.assertTrue(records)

    def test_skip_record_not_growing(self):
        """跳过记档自身幂等（防守卫记录重复膨胀）。"""
        ev = self.tmp / "ev2"
        for _ in range(3):
            write_guard.write_if_changed(
                self.tmp / "f.txt", "same", evidence_dir=str(ev))
        records = list(ev.glob("write_guard_*.json"))
        self.assertEqual(len(records), 1)


if __name__ == "__main__":
    unittest.main()
