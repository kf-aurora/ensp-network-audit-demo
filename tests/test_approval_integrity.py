# -*- coding: utf-8 -*-
""" 审批完整性测试：core/approval_integrity.py。

覆盖任务书 §6.1 的 9 项：正常链 valid / 改 payload_hash 篡改计数 /
删除重排失败 / approver==creator 违规 / 不违规 / 无 key signed=false
不报错 / 有测试 key signed=true 可验证 / 源码扫描无新 DB 列 /
不改 workflow 既有写入路径。
"""
import hashlib
import hmac as hmac_mod
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import approval_integrity, workflow

ROOT = Path(__file__).resolve().parent.parent


def _seed_db(creator="alice", approver="bob", approve=True):
    """种子库：提案 → 审批 → 执行，audit_logs 随之写入。"""
    tmp = Path(tempfile.mkdtemp()) / "wf.sqlite"
    db = workflow.WorkflowDB(tmp)
    pid = db.create_project("t", "/tmp/t")
    bid = db.create_baseline(pid, "v1.0")
    db.add_version(bid, "AR1", "cs1", "manual")
    prop_id = db.create_proposal(
        bid, ["vlan 10"], "r", ["display vlan"], "undo vlan 10",
        "ph", "cs1")
    db.transition_proposal(prop_id, "pending", actor=creator)
    if approve:
        db.create_approval(prop_id, "approved", approver, "ok")
    exec_id = db.create_execution(prop_id, "AR1", "cs1")
    db.finish_execution(exec_id, "success", "cs2")
    # workflow.create_proposal 的 actor 固定 "system"；测试把 creator
    # 写成具名 actor 以验证"从 audit_logs 推导 creator"的口径。
    db.conn.execute(
        "UPDATE audit_logs SET actor=? WHERE action='create_proposal' "
        "AND target='proposal:%d'" % prop_id, (creator,))
    db.conn.commit()
    return db, prop_id


class TestVerifyChain(unittest.TestCase):
    def test_01_normal_chain_valid(self):
        db, _ = _seed_db()
        try:
            out = approval_integrity.verify_audit_chain(db)
        finally:
            db.close()
        self.assertTrue(out["chain_valid"])
        self.assertEqual(out["tampered_event_count"], 0)
        self.assertIsInstance(out["chain_digest"], str)
        self.assertIn("details", out)
        # 无 key 环境：signed=false（如实记录，不报错）
        self.assertFalse(out["signed"])

    def test_02_tampered_payload_hash_counted(self):
        db, prop_id = _seed_db()
        try:
            db.conn.execute(
                "UPDATE audit_logs SET payload_hash=? "
                "WHERE action='create_proposal' AND target=?",
                ("0" * 64, "proposal:%d" % prop_id))
            db.conn.commit()
            out = approval_integrity.verify_audit_chain(db)
        finally:
            db.close()
        self.assertGreaterEqual(out["tampered_event_count"], 1)
        self.assertFalse(out["chain_valid"])
        self.assertTrue(
            any("create_proposal" in str(item)
                for item in out["details"].get("tampered_rows", [])),
            "篡改行必须定位到 create_proposal：%s" % out["details"])

    def test_03_delete_and_reorder_fail(self):
        # 删除中间行 → id 空洞
        db, _ = _seed_db()
        try:
            row = db.conn.execute(
                "SELECT id FROM audit_logs ORDER BY id").fetchall()
            mid = row[len(row) // 2]["id"]
            db.conn.execute("DELETE FROM audit_logs WHERE id=?", (mid,))
            db.conn.commit()
            out = approval_integrity.verify_audit_chain(db)
            self.assertFalse(out["chain_valid"])
            self.assertGreaterEqual(out["tampered_event_count"], 1)
        finally:
            db.close()
        # 重排：显式构造 created_at 时间倒序（同一秒内交换是空操作）
        db, _ = _seed_db()
        try:
            db.conn.execute(
                "UPDATE audit_logs SET created_at=? WHERE id=1",
                ("2026-12-21T00:00:05Z",))
            db.conn.execute(
                "UPDATE audit_logs SET created_at=? WHERE id=2",
                ("2026-12-21T00:00:01Z",))
            db.conn.commit()
            out = approval_integrity.verify_audit_chain(db)
            self.assertFalse(out["chain_valid"])
        finally:
            db.close()

    def test_06_no_key_signed_false_no_error(self):
        db, _ = _seed_db()
        try:
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ENSP_AUDIT_HMAC_KEY", None)
                out = approval_integrity.verify_audit_chain(db)
        finally:
            db.close()
        self.assertFalse(out["signed"])
        self.assertIsNone(out.get("hmac"))
        self.assertIn("ENSP_AUDIT_HMAC_KEY", out["details"].get(
            "hmac", {}).get("note", ""))

    def test_07_with_key_signed_verifiable(self):
        db, _ = _seed_db()
        key = "test-hmac-key-plat7d"
        try:
            with mock.patch.dict(os.environ,
                                 {"ENSP_AUDIT_HMAC_KEY": key}):
                out = approval_integrity.verify_audit_chain(db)
            self.assertTrue(out["signed"])
            self.assertEqual(
                out["hmac"],
                hmac_mod.new(key.encode("utf-8"),
                             out["chain_digest"].encode("utf-8"),
                             hashlib.sha256).hexdigest())
        finally:
            db.close()


class TestRoleSeparation(unittest.TestCase):
    def test_04_creator_equals_approver_violation(self):
        db, _ = _seed_db(creator="alice", approver="alice")
        try:
            out = approval_integrity.check_role_separation(db)
        finally:
            db.close()
        self.assertTrue(out["role_separation_violation"])
        self.assertEqual(len(out["violations"]), 1)
        self.assertEqual(out["violations"][0]["creator"], "alice")
        self.assertEqual(out["violations"][0]["approver"], "alice")

    def test_05_creator_differs_ok(self):
        db, _ = _seed_db(creator="alice", approver="bob")
        try:
            out = approval_integrity.check_role_separation(db)
        finally:
            db.close()
        self.assertFalse(out["role_separation_violation"])
        self.assertEqual(out["violations"], [])


class TestReadOnlyContract(unittest.TestCase):
    def test_08_source_no_new_db_columns(self):
        src = (ROOT / "core" / "approval_integrity.py").read_text(
            encoding="utf-8")
        for kw in ("ALTER TABLE", "INSERT INTO audit_logs",
                   "UPDATE audit_logs", "DELETE FROM audit_logs",
                   "CREATE TABLE"):
            self.assertNotIn(kw, src,
                             "approval_integrity 不得写库 / 改 schema：%s" % kw)
        # 不 import 写操作模块
        for kw in ("executor", "transport"):
            self.assertNotIn("from core import %s" % kw, src)

    def test_09_workflow_write_path_untouched(self):
        # approval_integrity 不得改 workflow.py（现有断言零改动）
        wf = (ROOT / "core" / "workflow.py").read_text(encoding="utf-8")
        self.assertIn('self._audit(actor, "create_proposal"', wf)
        self.assertIn("CREATE TABLE IF NOT EXISTS audit_logs", wf)
        # 模块不写库：运行后 audit 行数不变
        db, _ = _seed_db()
        try:
            before = db.conn.execute(
                "SELECT COUNT(*) AS n FROM audit_logs").fetchone()["n"]
            approval_integrity.verify_audit_chain(db)
            approval_integrity.check_role_separation(db)
            after = db.conn.execute(
                "SELECT COUNT(*) AS n FROM audit_logs").fetchone()["n"]
        finally:
            db.close()
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
