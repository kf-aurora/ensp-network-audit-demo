# -*- coding: utf-8 -*-
"""单用户模式开关 + 一次性执行 token 原型回归。

覆盖：
- 开关关闭（默认）：自批拒绝（creator != approver 强制）；链摘要口径不变；
- 开关开启：自批允许；每条新审计记录 payload 带 single_user_mode: true；
  链摘要重算一致（写入/重算同条件加键）；
- token 正向：审批签发 → 出示 → 注入 confirm=true → 执行通过；
- token 过期 / 复用 / 绑定不符 / 伪造 / 与 confirm 同传：一律拒绝；
- 重启即失效（内存态清空后 token 不可用，fail-closed）；
- 审计日志只记 token_id / token_hash / 元数据，禁止明文 token。
"""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import approval_integrity, exec_token, executor, single_user_mode, workflow


class SingleUserAndTokenTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="su_tok_"))
        self.db = workflow.WorkflowDB(self.tmp / "workflow.sqlite")
        self.pid = self.db.create_project("t", "/tmp/t")
        self.bid = self.db.create_baseline(self.pid, "v1")
        self.prop = self.db.create_proposal(
            self.bid, ["display bgp peer"], "r", ["display bgp peer"],
            "rb", "plan_hash_1", "config_sha256_1", actor="alice")
        self.db.transition_proposal(self.prop, "pending")

    def tearDown(self):
        self.db.close()
        exec_token.clear_store()
        super().tearDown()

    def _approve(self, approver, return_token=False):
        return self.db.create_approval(
            self.prop, "approved", approver, return_token=return_token)

    def _create_proposal_audit_hash(self):
        row = self.db.conn.execute(
            "SELECT payload_hash FROM audit_logs "
            "WHERE action='create_proposal' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row["payload_hash"]

    # ---------- 单用户模式 ----------

    def test_off_mode_rejects_self_approval(self):
        with self.assertRaises(ValueError):
            self._approve("alice")
        self.assertEqual(self.db.get_proposal(self.prop)["status"], "pending")

    def test_off_mode_allows_distinct_roles(self):
        self._approve("bob")
        self.assertEqual(self.db.get_proposal(self.prop)["status"], "approved")

    def test_off_mode_payload_without_flag_and_chain_valid(self):
        self._approve("bob")
        expected = workflow._hash_payload(
            {"baseline_id": self.bid, "commands": 1})
        self.assertEqual(self._create_proposal_audit_hash(), expected)
        chain = approval_integrity.verify_audit_chain(self.db, self.prop)
        self.assertTrue(chain["chain_valid"])

    def test_on_mode_allows_self_approval_and_marks_records(self):
        with mock.patch.dict("os.environ", {"ENSP_SINGLE_USER_MODE": "1"}):
            # 全流程在同一开关状态下完成（写入与重算同口径）
            prop2 = self.db.create_proposal(
                self.bid, ["display bgp peer"], "r", ["display bgp peer"],
                "rb", "plan_hash_1", "config_sha256_1", actor="alice")
            self.db.transition_proposal(prop2, "pending")
            self.db.create_approval(prop2, "approved", "alice")
            self.assertEqual(
                self.db.get_proposal(prop2)["status"], "approved")
            for action, target, extra in (
                    ("create_proposal", "proposal:%d" % prop2,
                     {"baseline_id": self.bid, "commands": 1}),
                    ("create_approval", None,
                     {"proposal_id": prop2, "decision": "approved"})):
                if target is not None:
                    row = self.db.conn.execute(
                        "SELECT payload_hash FROM audit_logs "
                        "WHERE action=? AND target=? "
                        "ORDER BY id DESC LIMIT 1",
                        (action, target)).fetchone()
                else:
                    row = self.db.conn.execute(
                        "SELECT payload_hash FROM audit_logs "
                        "WHERE action=? ORDER BY id DESC LIMIT 1",
                        (action,)).fetchone()
                expected = workflow._hash_payload(dict(extra, **{
                    "single_user_mode": True}))
                self.assertEqual(row["payload_hash"], expected)
            chain = approval_integrity.verify_audit_chain(self.db, prop2)
            self.assertTrue(chain["chain_valid"])

    def test_on_mode_flag_only_on_new_records(self):
        # 先以关闭模式写一条记录，再开模式写一条：历史记录哈希不变
        self._approve("bob")
        off_hash = self._create_proposal_audit_hash()
        with mock.patch.dict("os.environ", {"ENSP_SINGLE_USER_MODE": "1"}):
            self.db.create_proposal(
                self.bid, ["display bgp peer"], "r2",
                ["display bgp peer"], "rb", "plan_hash_2", "cs2",
                actor="alice")
        first = self.db.conn.execute(
            "SELECT payload_hash FROM audit_logs "
            "WHERE action='create_proposal' ORDER BY id ASC LIMIT 1"
        ).fetchone()
        self.assertEqual(first["payload_hash"], off_hash)

    # ---------- 一次性执行 token ----------

    def test_token_positive_flow(self):
        result = self._approve("bob", return_token=True)
        token = result["exec_token"]
        calls = []
        r = executor.execute(
            self.db, self.prop, "R1", False,
            exec_token_plain=token,
            transport_fn=lambda device, commands: calls.append((device, commands)))
        self.assertTrue(r["ok"])
        self.assertEqual(calls, [("R1", ["display bgp peer"])])

    def test_token_requires_token_not_bare_confirm(self):
        # 关闭态：不带 token 传 confirm=True 仍走既有门禁（原有行为不变）
        self._approve("bob")
        r = executor.execute(self.db, self.prop, "R1", True)
        self.assertTrue(r["ok"])

    def test_token_expired_rejected(self):
        with mock.patch.object(exec_token, "DEFAULT_TTL_SECONDS", 0):
            result = self._approve("bob", return_token=True)
        r = executor.execute(
            self.db, self.prop, "R1", False, exec_token_plain=result["exec_token"])
        self.assertFalse(r["ok"])
        self.assertIn("EXEC_TOKEN_TOKEN_EXPIRED", r["error"])

    def test_token_reuse_rejected(self):
        result = self._approve("bob", return_token=True)
        token = result["exec_token"]
        r1 = executor.execute(self.db, self.prop, "R1", False,
                              exec_token_plain=token)
        self.assertTrue(r1["ok"])
        # 提案已 executed：复用 token 会被门禁 0 拒绝，且 token 已消耗
        r2 = executor.execute(self.db, self.prop, "R1", False,
                              exec_token_plain=token)
        self.assertFalse(r2["ok"])

    def test_token_consumed_even_if_gate_rejects(self):
        result = self._approve("bob", return_token=True)
        token = result["exec_token"]
        # plan_hash 不一致 → 门禁拒绝；token 已消耗（fail-closed）
        r = executor.execute(self.db, self.prop, "R1", False,
                             exec_token_plain=token,
                             current_plan_hash="tampered_plan")
        self.assertFalse(r["ok"])
        with self.assertRaises(exec_token.ExecTokenError) as ctx:
            exec_token.consume(token, self.prop, "R1", "plan_hash_1",
                               "config_sha256_1")
        self.assertEqual(ctx.exception.reason, "TOKEN_CONSUMED")

    def test_token_binding_mismatch_rejected(self):
        result = self._approve("bob", return_token=True)
        token = result["exec_token"]
        # 别的提案的哈希 → 绑定不符
        with self.assertRaises(exec_token.ExecTokenError) as ctx:
            exec_token.consume(token, self.prop + 999, "R1",
                               "plan_hash_1", "config_sha256_1")
        self.assertEqual(ctx.exception.reason, "TOKEN_BINDING_MISMATCH")

    def test_forged_token_rejected(self):
        self._approve("bob")
        r = executor.execute(
            self.db, self.prop, "R1", False,
            exec_token_plain="forged-token-value")
        self.assertFalse(r["ok"])
        self.assertIn("EXEC_TOKEN_TOKEN_INVALID", r["error"])

    def test_token_and_confirm_conflict_rejected(self):
        result = self._approve("bob", return_token=True)
        r = executor.execute(self.db, self.prop, "R1", True,
                             exec_token_plain=result["exec_token"])
        self.assertFalse(r["ok"])
        self.assertIn("不得同时显式传 confirm=True", r["error"])

    def test_restart_invalidates_token(self):
        result = self._approve("bob", return_token=True)
        token = result["exec_token"]
        exec_token.clear_store()  # 模拟进程重启
        r = executor.execute(
            self.db, self.prop, "R1", False, exec_token_plain=token)
        self.assertFalse(r["ok"])
        self.assertIn("EXEC_TOKEN_TOKEN_INVALID", r["error"])

    def test_audit_never_contains_plaintext_token(self):
        result = self._approve("bob", return_token=True)
        token = result["exec_token"]
        executor.execute(self.db, self.prop, "R1", False,
                         exec_token_plain=token)
        rows = self.db.conn.execute(
            "SELECT actor, action, target, payload_hash, created_at "
            "FROM audit_logs").fetchall()
        for row in rows:
            for value in (row["actor"], row["action"], row["target"],
                          row["payload_hash"], row["created_at"]):
                self.assertNotIn(token, str(value))
        # token 事件只记 token_id / token_hash / 元数据
        issued = self.db.conn.execute(
            "SELECT payload_hash FROM audit_logs "
            "WHERE action='exec_token_issued'").fetchone()
        self.assertIsNotNone(issued)


if __name__ == "__main__":
    unittest.main()
