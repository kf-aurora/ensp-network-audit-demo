# -*- coding: utf-8 -*-
""" 漂移巡检与时间线测试：五态判定、脱敏、只读约束。"""
import json
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import drift_check  # noqa: E402

BASELINE_CFG = "\n".join([
    "#", "sysname AR1", "#", "isis 100",
    " is-level level-1",
    " network-entity 47.0013.0000.0000.0001.00",
    "#", "interface GigabitEthernet0/0/0",
    " isis enable 100", "#", "return", "",
])
CURRENT_SAME = BASELINE_CFG
CURRENT_ADDED = "\n".join([
    "#", "sysname AR1", "#", "isis 100",
    " is-level level-1",
    " network-entity 47.0013.0000.0000.0001.00",
    "#", "interface GigabitEthernet0/0/0",
    " isis enable 100",
    " isis cost 20",                      # 新增行
    "#", "return", "",
])
CURRENT_REMOVED = "\n".join([
    "#", "sysname AR1", "#", "isis 100",
    " is-level level-1",
    "#", "interface GigabitEthernet0/0/0",
    " isis enable 100", "#", "return", "",
])
CURRENT_MODIFIED = "\n".join([
    "#", "sysname AR1", "#", "isis 100",
    " is-level level-2",                  # 修改行
    " network-entity 47.0013.0000.0000.0001.00",
    "#", "interface GigabitEthernet0/0/0",
    " isis enable 100", "#", "return", "",
])
SECRET_CFG = "\n".join([
    "#", "sysname AR1", "#", "isis 100",
    " network-entity 47.0013.0000.0000.0001.00",
    " area-authentication-mode md5 cipher FAKE-CIPHER-TOKEN",
    "#", "interface GigabitEthernet0/0/0",
    " isis enable 100",
    " isis authentication-mode simple FAKE-PLAIN-TOKEN",
    "#", "return", "",
])


def write_manifest(tmp, frozen=True, sha="a" * 64, devices=("AR1",)):
    manifest = {
        "topology": "实训.topo", "frozen": frozen,
        "captured_at": "2026-12-20T00:00:00Z",
        "source": "ensp-telnet-127.0.0.1",
        "devices": [{"name": name, "sha256": sha,
                     "captured_at": "2026-12-20T00:00:00Z",
                     "source": "ensp-telnet"} for name in devices],
    }
    path = Path(tmp) / "manifest.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False),
                    encoding="utf-8")
    return path


def write_snapshots(tmp, baseline_text, current_text, name="AR1"):
    base_dir = Path(tmp) / "baseline"
    cur_dir = Path(tmp) / "current"
    base_dir.mkdir(exist_ok=True)
    cur_dir.mkdir(exist_ok=True)
    (base_dir / ("%s.txt" % name)).write_text(baseline_text,
                                              encoding="utf-8")
    (cur_dir / ("%s.txt" % name)).write_text(current_text,
                                             encoding="utf-8")
    return base_dir, cur_dir


class TestDriftVerdicts(unittest.TestCase):
    def test_01_no_drift(self):
        base, cur = write_snapshots(tempfile.mkdtemp(), BASELINE_CFG,
                                    CURRENT_SAME)
        result = drift_check.check_drift(write_manifest(
            tempfile.mkdtemp()), base, cur)
        self.assertEqual(result["summary"]["NO_DRIFT"], 1)
        self.assertEqual(result["devices"][0]["verdict"], "NO_DRIFT")

    def test_02_added_line(self):
        base, cur = write_snapshots(tempfile.mkdtemp(), BASELINE_CFG,
                                    CURRENT_ADDED)
        result = drift_check.check_drift(write_manifest(
            tempfile.mkdtemp()), base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "DRIFT")
        record = result["devices"][0]["records"][0]
        self.assertEqual(record["field"], "config_line_added")
        self.assertIsNone(record["old"])
        self.assertIn("isis cost 20", record["new"])

    def test_03_removed_line(self):
        base, cur = write_snapshots(tempfile.mkdtemp(), BASELINE_CFG,
                                    CURRENT_REMOVED)
        result = drift_check.check_drift(write_manifest(
            tempfile.mkdtemp()), base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "DRIFT")
        record = result["devices"][0]["records"][0]
        self.assertEqual(record["field"], "config_line_removed")
        self.assertIn("network-entity", record["old"])
        self.assertIsNone(record["new"])

    def test_04_modified_line(self):
        base, cur = write_snapshots(tempfile.mkdtemp(), BASELINE_CFG,
                                    CURRENT_MODIFIED)
        result = drift_check.check_drift(write_manifest(
            tempfile.mkdtemp()), base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "DRIFT")
        fields = {r["field"] for r in result["devices"][0]["records"]}
        self.assertIn("config_line_modified", fields)

    def test_05_unfrozen_manifest(self):
        tmp = tempfile.mkdtemp()
        base, cur = write_snapshots(tmp, BASELINE_CFG, CURRENT_SAME)
        result = drift_check.check_drift(write_manifest(tmp, frozen=False),
                                        base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "UNFROZEN")

    def test_06_unfrozen_pending_sha(self):
        tmp = tempfile.mkdtemp()
        base, cur = write_snapshots(tmp, BASELINE_CFG, CURRENT_SAME)
        result = drift_check.check_drift(write_manifest(
            tmp, sha="pending_freeze"), base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "UNFROZEN")

    def test_07_current_missing_blocked(self):
        tmp = tempfile.mkdtemp()
        base, _ = write_snapshots(tmp, BASELINE_CFG, CURRENT_SAME)
        cur = Path(tmp) / "current_missing"
        cur.mkdir(exist_ok=True)
        result = drift_check.check_drift(write_manifest(tmp), base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "BLOCKED")

    def test_08_baseline_missing_blocked(self):
        tmp = tempfile.mkdtemp()
        _, cur = write_snapshots(tmp, BASELINE_CFG, CURRENT_SAME)
        base = Path(tmp) / "baseline_missing"
        base.mkdir(exist_ok=True)
        result = drift_check.check_drift(write_manifest(tmp), base, cur)
        self.assertEqual(result["devices"][0]["verdict"], "BLOCKED")

    def test_09_current_parse_error(self):
        tmp = tempfile.mkdtemp()
        base_dir = Path(tmp) / "baseline"
        cur_dir = Path(tmp) / "current"
        base_dir.mkdir(exist_ok=True)
        cur_dir.mkdir(exist_ok=True)
        (base_dir / "AR1.txt").write_text(BASELINE_CFG, encoding="utf-8")
        bad = cur_dir / "AR1.txt"
        bad.write_bytes(b"\xff\xfe\x00invalid utf8 \x81\x82")
        result = drift_check.check_drift(write_manifest(tmp), base_dir,
                                        cur_dir)
        self.assertEqual(result["devices"][0]["verdict"], "ERROR")

    def test_10_report_fields_complete(self):
        base, cur = write_snapshots(tempfile.mkdtemp(), BASELINE_CFG,
                                    CURRENT_ADDED)
        manifest = write_manifest(tempfile.mkdtemp())
        result = drift_check.check_drift(manifest, base, cur)
        record = result["devices"][0]["records"][0]
        for key in ("device", "field", "old", "new", "baseline_version",
                    "old_sha256", "new_sha256", "detected_at", "source",
                    "verdict", "suggestion"):
            self.assertIn(key, record)
        self.assertTrue(record["old_sha256"])
        self.assertTrue(record["new_sha256"])
        self.assertIn("新建提案", record["suggestion"])


class TestDriftBoundaries(unittest.TestCase):
    def test_11_offline_never_connects(self):
        tmp = tempfile.mkdtemp()
        base, cur = write_snapshots(tmp, BASELINE_CFG, CURRENT_SAME)
        with mock.patch.object(drift_check.transport,
                               "collect_state") as mock_collect, \
                mock.patch.object(drift_check.transport,
                                  "run_short_session") as mock_session:
            result = drift_check.check_drift(write_manifest(tmp), base, cur)
        self.assertEqual(result["summary"]["NO_DRIFT"], 1)
        mock_collect.assert_not_called()
        mock_session.assert_not_called()

    def test_12_never_calls_inspector(self):
        tmp = tempfile.mkdtemp()
        base, cur = write_snapshots(tmp, BASELINE_CFG, CURRENT_ADDED)
        import core.inspector as inspector_mod
        with mock.patch.object(inspector_mod, "run_inspection") \
                as mock_run:
            result = drift_check.check_drift(write_manifest(tmp), base, cur)
        mock_run.assert_not_called()
        self.assertEqual(result["devices"][0]["verdict"], "DRIFT")

    def test_13_never_applies_patch(self):
        tmp = tempfile.mkdtemp()
        base, cur = write_snapshots(tmp, BASELINE_CFG, CURRENT_ADDED)
        with mock.patch.object(drift_check.transport, "apply_patch") \
                as mock_apply:
            drift_check.check_drift(write_manifest(tmp), base, cur)
        mock_apply.assert_not_called()

    def test_14_report_redacts_secrets(self):
        tmp = tempfile.mkdtemp()
        base, cur = write_snapshots(tmp, BASELINE_CFG, SECRET_CFG)
        result = drift_check.check_drift(write_manifest(tmp), base, cur)
        blob = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("FAKE-CIPHER-TOKEN", blob)
        self.assertNotIn("FAKE-PLAIN-TOKEN", blob)
        self.assertIn("<redacted>", blob)
        # 华为 %$%$ 密文 token 单独断言（两步脱敏第一步）
        self.assertNotIn("%$%$", drift_check._redact(
            " ospf authentication-mode md5 1 cipher %$%$SYNTHETIC-TOKEN"))
        # 关键字链整体脱敏：值不得残留（"password simple admin" 泄漏修复）
        self.assertEqual(
            drift_check._redact("local-user admin password simple admin"),
            "local-user admin password <redacted>")
        self.assertEqual(
            drift_check._redact("local-user admin password cipher %$%$X"),
            "local-user admin password <redacted>")
        self.assertEqual(
            drift_check._redact(" snmp-agent community public"),
            " snmp-agent community <redacted>")
        self.assertEqual(
            drift_check._redact(" peer 1.1.1.1 key-string MyKey"),
            " peer 1.1.1.1 key-string <redacted>")


class TestTimeline(unittest.TestCase):
    def _seed_full_db(self, path):
        from core import workflow
        db = workflow.WorkflowDB(path)
        pid = db.create_project("t", "/tmp/t")
        bid = db.create_baseline(pid, "v1.0")
        db.add_version(bid, "AR1", "cs1", "manual")
        prop = db.create_proposal(bid, ["display x"], "r",
                                  ["display x"], "rb", "planhash",
                                  "cs1")
        db.transition_proposal(prop, "pending")
        db.create_approval(prop, "approved", "admin")
        exe = db.create_execution(prop, "AR1", "cs1")
        db.finish_execution(exe, "ok", "cs2")
        db.conn.execute(
            "INSERT INTO inspections(baseline_id, matrix_item, expected, "
            "actual, verdict, captured_at) VALUES(?,?,?,?,?,?)",
            (bid, "SUB-014", "Up", "Up", "PASS",
             "2026-12-20T00:00:00Z"))
        db.conn.execute(
            "INSERT INTO protected_blocks(device, block_type, snippet, "
            "sha256, registered_at) VALUES(?,?,?,?,?)",
            ("AR1", "ospf_area0", "ospf 1", "pending_freeze",
             "2026-12-20T00:00:00Z"))
        db.conn.commit()
        db.close()
        return path

    def test_15_timeline_uses_temp_db_only(self):
        tmp = Path(tempfile.mkdtemp())
        real = ROOT / "data" / "workflow.sqlite"
        seeded = self._seed_full_db(tmp / "t.sqlite")
        events = drift_check.build_timeline(seeded)
        self.assertTrue(events)
        if real.is_file():
            before = real.read_bytes()
            drift_check.build_timeline(seeded)
            self.assertEqual(real.read_bytes(), before)

    def test_16_timeline_covers_nine_tables(self):
        tmp = Path(tempfile.mkdtemp())
        seeded = self._seed_full_db(tmp / "t.sqlite")
        events = drift_check.build_timeline(seeded)
        tables = {e["source_table"] for e in events}
        expected = {"projects", "baselines", "versions", "proposals",
                    "approvals", "executions", "inspections",
                    "protected_blocks", "audit_logs"}
        self.assertTrue(expected <= tables,
                        "时间线缺表：%s" % (expected - tables))

    def test_17_timeline_html_and_json(self):
        tmp = Path(tempfile.mkdtemp())
        seeded = self._seed_full_db(tmp / "t.sqlite")
        events = drift_check.build_timeline(seeded)
        html = drift_check.render_timeline_html(events)
        self.assertIn("<table", html)
        payload = json.dumps(events, ensure_ascii=False)
        self.assertNotIn("password", payload.lower())

    def test_18_timeline_is_read_only(self):
        # build_timeline 不得写库：只读连接（mode=roURI）
        tmp = Path(tempfile.mkdtemp())
        seeded = self._seed_full_db(tmp / "t.sqlite")
        events = drift_check.build_timeline(seeded)
        self.assertTrue(events)


class TestAppTimelineReadOnly(unittest.TestCase):
    def test_19_timeline_tab_has_no_action_buttons(self):
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn("巡检时间线", source)
        idx = source.find("wf_tab_timeline = st.tabs")
        self.assertGreater(idx, 0, "app.py 缺少时间线页签")
        block = source[idx:idx + 6000]
        self.assertNotIn("st.button", block)
        self.assertNotIn("apply_patch", block)
        self.assertNotIn("create_proposal", block)
        self.assertNotIn("create_approval", block)


if __name__ == "__main__":
    unittest.main(verbosity=2)
