# -*- coding: utf-8 -*-
"""Phase 9 巡检批次测试：手动/定时触发、幂等、stop、六态统计、漂移、
证据包、stale、连接四分类、既有表零漂移。离线模拟，不依赖 eNSP。"""
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import inspection_batch, workflow  # noqa: E402

MANIFEST = {
    "frozen": True,
    "devices": [
        {"name": "AR1", "sha256": "a" * 64},
        {"name": "AR2", "sha256": "b" * 64},
    ],
}
MATRIX = {
    "items": [
        {"id": "ACC-001", "device": "AR1", "command": "display ospf peer brief",
         "expected": "Full neighbor", "implemented": True},
        {"id": "ACC-002", "device": "AR1", "command": "display ip interface brief",
         "expected": "absent-marker", "implemented": True},
        {"id": "ACC-003", "device": "AR2", "command": "display vlan",
         "expected": "never-matches", "implemented": False},
    ],
}
PROTECTED = {"items": [{"block_type": "aaa", "sha256": "c" * 64}]}


def _write_json(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2),
                         encoding="utf-8")


class BatchTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.manifest = self.root / "manifest.json"
        _write_json(self.manifest, MANIFEST)
        self.matrix = self.root / "matrix.yaml"
        self.matrix.write_text(
            "items:\n" + "".join(
                "- id: %s\n  device: %s\n  command: %s\n  expected: %s\n"
                "  implemented: %s\n" % (
                    it["id"], it["device"], it["command"], it["expected"],
                    it["implemented"])
                for it in MATRIX["items"]), encoding="utf-8")
        self.protected = self.root / "protected.yaml"
        _write_json(self.protected, PROTECTED)
        self.db = self.root / "workflow.sqlite"
        with workflow.WorkflowDB(self.db) as db:
            db.create_project("p", str(self.root))
        self.evidence = self.root / "evidence"
        self.baseline = self.root / "baseline"
        self.current = self.root / "current"
        self.baseline.mkdir()
        self.current.mkdir()
        (self.baseline / "AR1.txt").write_text(
            "ospf peer Full neighbor 10.0.0.1\npassword simple secret123\n",
            encoding="utf-8")
        (self.baseline / "AR2.txt").write_text("vlan 10\n", encoding="utf-8")
        (self.current / "AR1.txt").write_text(
            "ospf peer Full neighbor 10.0.0.1\npassword simple secret123\n"
            "sysname changed-line\n", encoding="utf-8")
        (self.current / "AR2.txt").write_text("vlan 10\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _profile(self):
        return {
            "manifest_path": self.manifest,
            "matrix_path": self.matrix,
            "protected_blocks_path": self.protected,
            "db_path": self.db,
        }

    def _batch(self, **kw):
        kw.setdefault("profile", self._profile())
        kw.setdefault("snapshot_dir", str(self.baseline))
        kw.setdefault("baseline_dir", str(self.baseline))
        kw.setdefault("current_dir", str(self.current))
        return inspection_batch.run_batch(**kw)

    # ---- 手动触发 + 落库 ----

    def test_manual_batch_persists_and_reports(self):
        batch = self._batch(triggered_by="manual")
        self.assertTrue(batch["batch_id"].startswith("batch-"))
        self.assertEqual(batch["triggered_by"], "manual")
        self.assertEqual(batch["drift_verdict"], "DRIFT")
        # 六态统计：ACC-001 PASS、ACC-002 FAIL、ACC-003 UNIMPLEMENTED
        self.assertEqual(batch["verdict_counts"]["PASS"], 1)
        self.assertEqual(batch["verdict_counts"]["FAIL"], 1)
        self.assertEqual(batch["verdict_counts"]["UNIMPLEMENTED"], 1)
        self.assertEqual(batch["verdict_counts"]["BLOCKED"], 0)
        self.assertEqual(batch["verdict_counts"]["ERROR"], 0)
        self.assertEqual(batch["verdict_counts"]["UNFROZEN"], 0)
        # 漂移 finding 落证据包
        drift_f = [f for f in batch["findings"]
                   if f["matrix_item"].startswith("drift:")]
        self.assertTrue(drift_f)
        ev = drift_f[0]["evidence"]
        self.assertIn("display current-configuration",
                      ev["evidence_commands"])
        self.assertTrue(ev["evidence_sha256"])
        self.assertTrue(ev["captured_at"])
        self.assertNotIn("secret123", ev["evidence_snippet"])
        # 报告文件存在
        for key in ("json", "markdown", "html", "evidence"):
            self.assertTrue(Path(batch["report_path"]).is_file())
        report = json.loads(Path(batch["report_path"]).with_name(
            "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["batch_id"], batch["batch_id"])
        self.assertIn("不保证语义等价", report["config_hash_note"])
        self.assertEqual(report["mcp_bulk_read_policy"]["policy"], "deny")
        # 批次与报告表落库
        conn = sqlite3.connect(str(self.db))
        conn.row_factory = sqlite3.Row
        try:
            batches = conn.execute(
                "SELECT * FROM inspection_batches").fetchall()
            reports = conn.execute(
                "SELECT * FROM inspection_reports").fetchall()
            self.assertEqual(len(batches), 1)
            self.assertGreaterEqual(len(reports), 3)
            row = dict(batches[0])
            self.assertEqual(json.loads(row["device_set"]),
                             ["AR1", "AR2"])
            self.assertEqual(row["drift_verdict"], "DRIFT")
            self.assertEqual(row["stale"], 0)
        finally:
            conn.close()

    def test_run_batch_topo_ref_evidence_dir(self):
        """topo_ref 批次：证据目录 {topo_ref}/{batch_id}；缺失回退旧扁平路径。"""
        b1 = self._batch(evidence_root=str(self.evidence),
                         topo_ref="topo-x")
        self.assertEqual(b1["topo_ref"], "topo-x")
        self.assertFalse(b1["idempotent_replay"])
        self.assertEqual(Path(b1["evidence_dir"]),
                         Path(self.evidence) / "topo-x" / b1["batch_id"])
        report = json.loads(Path(b1["report_path"]).with_name(
            "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["topo_ref"], "topo-x")
        # 无 topo_ref（历史批次口径）→ 旧扁平路径，不迁移
        b2 = self._batch(evidence_root=str(self.evidence),
                          device_subset=["AR2"])
        self.assertIsNone(b2["topo_ref"])
        self.assertFalse(b2["idempotent_replay"])
        self.assertEqual(Path(b2["evidence_dir"]),
                         Path(self.evidence) / b2["batch_id"])

    def test_idempotent_replay_same_second(self):
        first = self._batch(triggered_by="manual")
        second = self._batch(triggered_by="manual")
        self.assertTrue(second["idempotent_replay"])
        self.assertEqual(first["batch_id"], second["batch_id"])
        conn = sqlite3.connect(str(self.db))
        try:
            n = conn.execute(
                "SELECT COUNT(*) FROM inspection_batches").fetchone()[0]
            self.assertEqual(n, 1)
        finally:
            conn.close()

    # ---- 定时调度 ----

    def test_schedule_triggers_then_stop(self):
        calls = []

        def fake_run(**kw):
            calls.append(kw.get("triggered_by"))
            return {"batch_id": "batch-fake"}

        scheduler = inspection_batch.InspectionScheduler(
            0.05, fake_run)
        scheduler.start()
        time.sleep(0.3)
        scheduler.stop()
        after = len(calls)
        time.sleep(0.2)
        self.assertGreaterEqual(after, 2)
        self.assertEqual(len(calls), after)  # stop 后不再触发
        self.assertEqual(set(calls), {"schedule"})
        self.assertFalse(scheduler.is_running())
        scheduler.stop()  # 幂等 stop 不抛错

    def test_schedule_batch_entry(self):
        scheduler = inspection_batch.schedule_batch(
            0.05, profile=self._profile(), db_path=str(self.db),
            evidence_root=str(self.evidence),
            baseline_dir=str(self.baseline), current_dir=str(self.current))
        try:
            time.sleep(0.3)
            self.assertGreaterEqual(scheduler.run_count, 2)
            self.assertTrue(scheduler.last_error is None)
        finally:
            scheduler.stop()

    def test_invalid_interval_rejected(self):
        with self.assertRaises(ValueError):
            inspection_batch.InspectionScheduler(0)

    # ---- 连接失败四分类（禁止静默 PASS） ----

    def test_connect_failure_four_classes(self):
        classes = [
            (ConnectionRefusedError(111, "Connection refused"),
             "端口拒绝", "目标不可达"),
            (Exception("authentication failed for user"),
             "登录失败", "认证失败"),
            (TimeoutError("prompt timeout"), "提示符超时", "连接超时"),
            (Exception("session closed by peer"), "会话断开", "连接失败"),
        ]
        for exc, label, category in classes:
            def _cfail(dev, e=exc):
                if dev == "AR1":
                    raise e
            batch = self._batch(triggered_by="manual", connect_fn=_cfail)
            conn_findings = [f for f in batch["findings"]
                             if f["matrix_item"].startswith("connect:")]
            self.assertTrue(conn_findings, label)
            self.assertEqual(conn_findings[0]["failure_label"], label)
            self.assertEqual(conn_findings[0]["error_category"], category)
            self.assertEqual(conn_findings[0]["verdict"], "BLOCKED")
            self.assertEqual(batch["connect_failures"], 1)

    def test_connect_failure_written_into_report(self):
        def boom(dev):
            raise ConnectionRefusedError(111, "Connection refused")
        batch = self._batch(connect_fn=boom)
        report = json.loads(Path(batch["report_path"]).with_name(
            "report.json").read_text(encoding="utf-8"))
        labels = [f.get("failure_label") for f in report["findings"]]
        self.assertIn("端口拒绝", labels)

    # ---- stale ----

    def test_stale_marked_when_threshold_exceeded(self):
        batch = self._batch(stale_threshold_seconds=-1)
        self.assertEqual(batch["stale"], 1)
        self.assertTrue(all(f["evidence"]["stale"] == 1
                            for f in batch["findings"]))

    # ---- 既有表零漂移 ----

    def test_existing_tables_zero_drift(self):
        conn = sqlite3.connect(str(self.db))
        conn.row_factory = sqlite3.Row
        try:
            before_insp = conn.execute(
                "SELECT COUNT(*) FROM inspections").fetchone()[0]
            before_audit = conn.execute(
                "SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            before_rows = [dict(r) for r in conn.execute(
                "SELECT * FROM inspections ORDER BY id").fetchall()]
        finally:
            conn.close()
        self._batch()
        conn = sqlite3.connect(str(self.db))
        conn.row_factory = sqlite3.Row
        try:
            after_audit = conn.execute(
                "SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            after_rows = [dict(r) for r in conn.execute(
                "SELECT * FROM inspections ORDER BY id").fetchall()]
        finally:
            conn.close()
        self.assertEqual(after_audit, before_audit)  # audit_logs 零写入
        self.assertEqual(before_rows, after_rows[:len(before_rows)])
        self.assertGreater(len(after_rows), len(before_rows))  # 批次追加


if __name__ == "__main__":
    unittest.main()
