# -*- coding: utf-8 -*-
"""Phase 2 工作流库 + 提案 + 执行门禁测试。"""
import json
import tempfile
import unittest
from pathlib import Path

from core import workflow, proposal, executor


class TestWorkflowDB(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p2_wf_"))
        self.db = workflow.WorkflowDB(self.tmp / "workflow.sqlite")

    def tearDown(self):
        self.db.close()

    def test_project_baseline_version(self):
        pid = self.db.create_project("test", "/tmp/test")
        bid = self.db.create_baseline(pid, "v1.0")
        vid = self.db.add_version(bid, "R1", "sha123", "manual")
        self.assertGreater(vid, 0)
        versions = self.db.get_versions(bid)
        self.assertEqual(len(versions), 1)
        self.assertEqual(versions[0]["device"], "R1")

    def test_proposal_state_machine(self):
        pid = self.db.create_project("test", "/tmp/test")
        bid = self.db.create_baseline(pid, "v1.0")
        pid2 = self.db.create_proposal(
            bid, ["display ospf peer brief"], "test reason",
            ["display ospf peer brief"], "rollback", "plan_hash_1",
            "config_sha256_1")
        # draft -> pending
        self.db.transition_proposal(pid2, "pending")
        prop = self.db.get_proposal(pid2)
        self.assertEqual(prop["status"], "pending")
        # pending -> approved
        self.db.create_approval(pid2, "approved", "admin")
        prop = self.db.get_proposal(pid2)
        self.assertEqual(prop["status"], "approved")
        # approved -> executed
        self.db.transition_proposal(pid2, "executed")
        prop = self.db.get_proposal(pid2)
        self.assertEqual(prop["status"], "executed")

    def test_illegal_transition(self):
        pid = self.db.create_project("test", "/tmp/test")
        bid = self.db.create_baseline(pid, "v1.0")
        pid2 = self.db.create_proposal(
            bid, ["cmd"], "reason", ["verify"], "rb", "ph", "cs")
        with self.assertRaises(ValueError):
            self.db.transition_proposal(pid2, "executed")  # draft->executed illegal

    def test_audit_logs(self):
        pid = self.db.create_project("test", "/tmp/test")
        bid = self.db.create_baseline(pid, "v1.0")
        pid2 = self.db.create_proposal(
            bid, ["cmd"], "reason", ["verify"], "rb", "ph", "cs")
        self.db.transition_proposal(pid2, "pending")
        logs = self.db.get_audit_logs()
        self.assertGreater(len(logs), 0)
        self.assertIn("action", logs[0])

    def test_protected_blocks(self):
        self.db.add_protected_block("R1", "ospf_area0", "ospf 1", "sha123")
        blocks = self.db.get_protected_blocks("R1")
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["block_type"], "ospf_area0")


class TestProposal(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p2_prop_"))
        self.db = workflow.WorkflowDB(self.tmp / "workflow.sqlite")
        self.pid = self.db.create_project("test", "/tmp/test")
        self.bid = self.db.create_baseline(self.pid, "v1.0")

    def tearDown(self):
        self.db.close()

    def test_create_and_submit(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["display ospf peer brief"], "test reason",
            ["display ospf peer brief"], "rollback",
            "config_sha256_1", actor="tester")
        self.assertGreater(pid, 0)
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "draft")
        proposal.submit_for_approval(self.db, pid)
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "pending")

    def test_approve_and_reject(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["display ospf peer brief"], "reason",
            ["verify"], "rb", "cs")
        proposal.submit_for_approval(self.db, pid)
        proposal.approve(self.db, pid, "admin", "ok")
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "approved")

        pid2 = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["cmd"], "reason", ["verify"], "rb", "cs")
        proposal.submit_for_approval(self.db, pid2)
        proposal.reject(self.db, pid2, "admin", "no")
        prop2 = self.db.get_proposal(pid2)
        self.assertEqual(prop2["status"], "rejected")

    def test_forbidden_commands(self):
        with self.assertRaises(ValueError):
            proposal.create_proposal(
                self.db, self.bid, "R1",
                ["replace current-configuration"], "reason",
                ["verify"], "rb", "cs")
        with self.assertRaises(ValueError):
            proposal.create_proposal(
                self.db, self.bid, "R1",
                ["undo"], "reason", ["verify"], "rb", "cs")

    def test_export_markdown(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["display ospf peer brief"], "test reason",
            ["display ospf peer brief"], "rollback",
            "config_sha256_1")
        proposal.submit_for_approval(self.db, pid)
        proposal.approve(self.db, pid, "admin")
        out = self.tmp / "proposal.md"
        proposal.export_proposal_markdown(self.db, pid, out)
        text = out.read_text(encoding="utf-8")
        self.assertIn("# 变更提案", text)
        self.assertIn("display ospf peer brief", text)
        self.assertIn("approved", text)

    def test_export_json(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["cmd"], "reason", ["verify"], "rb", "cs")
        out = self.tmp / "proposal.json"
        proposal.export_proposal_json(self.db, pid, out)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "draft")
        self.assertIn("commands", data)


class TestExecutionGate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p2_exec_"))
        self.db = workflow.WorkflowDB(self.tmp / "workflow.sqlite")
        self.pid = self.db.create_project("test", "/tmp/test")
        self.bid = self.db.create_baseline(self.pid, "v1.0")
        self.db.add_version(self.bid, "R1", "config_sha256_1", "manual")

    def tearDown(self):
        self.db.close()

    def _make_approved(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["display ospf peer brief"], "test reason",
            ["display ospf peer brief"], "rollback",
            "config_sha256_1")
        proposal.submit_for_approval(self.db, pid)
        proposal.approve(self.db, pid, "admin")
        return pid

    def test_gate_missing_approval(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["cmd"], "reason", ["verify"], "rb", "cs")
        ok, error, prop = executor.check_execution_gate(
            self.db, pid, confirm=True)
        self.assertFalse(ok)
        self.assertIn("approved", error)

    def test_gate_missing_confirm(self):
        pid = self._make_approved()
        ok, error, prop = executor.check_execution_gate(
            self.db, pid, confirm=False)
        self.assertFalse(ok)
        self.assertIn("confirm", error)

    def test_gate_hash_mismatch(self):
        pid = self._make_approved()
        ok, error, prop = executor.check_execution_gate(
            self.db, pid, confirm=True,
            current_config_sha256="different_hash")
        self.assertFalse(ok)
        self.assertIn("不一致", error)

    def test_gate_forged_proposal(self):
        ok, error, prop = executor.check_execution_gate(
            self.db, 99999, confirm=True)
        self.assertFalse(ok)
        self.assertIn("不存在", error)

    def test_gate_double_execution(self):
        pid = self._make_approved()
        # First execution succeeds
        r = executor.execute(self.db, pid, "R1", True,
                             current_config_sha256="config_sha256_1")
        self.assertTrue(r["ok"])
        # Second execution rejected
        ok, error, prop = executor.check_execution_gate(
            self.db, pid, confirm=True,
            current_config_sha256="config_sha256_1")
        self.assertFalse(ok)
        self.assertIn("已执行", error)

    def test_execute_success(self):
        pid = self._make_approved()
        r = executor.execute(self.db, pid, "R1", True,
                             current_config_sha256="config_sha256_1")
        self.assertTrue(r["ok"])
        self.assertIn("execution_id", r)
        self.assertIn("new_baseline_id", r)
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "executed")

    def test_execute_protected_block_violation(self):
        pid = proposal.create_proposal(
            self.db, self.bid, "R1",
            ["display ospf peer brief"], "test",
            ["display ospf peer brief"], "rb", "config_sha256_1",
            protected_blocks=[{"device": "R1",
                               "block_type": "ospf_area0",
                               "pattern": "ospf 1"}])
        proposal.submit_for_approval(self.db, pid)
        proposal.approve(self.db, pid, "admin")
        # before has "ospf 1", after doesn't -> violated
        r = executor.execute(
            self.db, pid, "R1", True,
            current_config_sha256="config_sha256_1",
            before_snapshot="ospf 1\nother config",
            after_snapshot="other config")
        self.assertFalse(r["ok"])
        self.assertIn("保护段", r["error"])

    def test_execute_unfrozen_baseline(self):
        # Create unfrozen baseline
        bid2 = self.db.create_baseline(self.pid, "v0.9")
        self.db.conn.execute("UPDATE baselines SET frozen=0 WHERE id=?",
                             (bid2,))
        self.db.conn.commit()
        pid = proposal.create_proposal(
            self.db, bid2, "R1",
            ["display ospf peer brief"], "reason",
            ["display ospf peer brief"], "rb", "cs")
        proposal.submit_for_approval(self.db, pid)
        proposal.approve(self.db, pid, "admin")
        r = executor.execute(self.db, pid, "R1", True)
        self.assertFalse(r["ok"])
        self.assertIn("未冻结", r["error"])


class TestProtectedBlockDiff(unittest.TestCase):
    """Phase 6 澄清：保护段 diff 精确匹配（防宽松前缀误放行）。"""

    def test_ospf_protected_block_triggers_on_field_change(self):
        # OSPF 类保护条目：改对应字段 → pattern 消失 → 触发 diff
        blocks = [{"device": "AR14", "block_type": "ospf_area0",
                   "pattern": "default-route-advertise cost 200"}]
        before = ("ospf 2 router-id 14.14.14.14\n"
                  " default-route-advertise cost 200\n")
        after_changed = ("ospf 2 router-id 14.14.14.14\n"
                         " default-route-advertise cost 250\n")
        r = executor._check_protected_blocks(None, blocks, before,
                                             after_changed)
        self.assertTrue(r["violated"])
        self.assertEqual(r["checked"], 1)

    def test_unrelated_change_no_false_violation(self):
        # 无关变更（pattern 仍在）→ 不误报
        blocks = [{"device": "AR14", "block_type": "ospf_area0",
                   "pattern": "default-route-advertise cost 200"}]
        before = ("ospf 2 router-id 14.14.14.14\n"
                  " default-route-advertise cost 200\n")
        after_same = ("ospf 2 router-id 14.14.14.14\n"
                      " default-route-advertise cost 200\n"
                      " description unrelated\n")
        r = executor._check_protected_blocks(None, blocks, before,
                                             after_same)
        self.assertFalse(r["violated"])

    def test_loose_pattern_documents_semantics(self):
        # 文档化：pattern 为块级子串时，块内 cost 微调不触发
        # （保护粒度为 pattern 整串，非宽松前缀匹配）
        blocks = [{"device": "AR14", "block_type": "ospf_area0",
                   "pattern": "default-route-advertise"}]
        before = " default-route-advertise cost 200\n"
        after = " default-route-advertise cost 250\n"
        r = executor._check_protected_blocks(None, blocks, before,
                                             after)
        self.assertFalse(r["violated"])  # pattern 仍在 → 不触发


if __name__ == "__main__":
    unittest.main()
