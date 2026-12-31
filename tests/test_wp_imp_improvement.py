# -*- coding: utf-8 -*-
"""WP-IMP 改进项单测：三态判据 + source=approved_rollback provenance。

覆盖（对照审定方案 + 硬条件）：
- 负向：require_verification=True 且读回缺失/读回抛异常 → ok=False +
  verdict=unverified + EXECUTION_UNVERIFIED（**不得报有效**）；
- 正向：读回已服务 → success（before==after = 证实未变更 ≠ 未验证；
  真变更回滚 after≠before = 证实生效）；
- source：默认 template_render；回滚提案 approved_rollback 在案；
  篡改回滚命令 → TEMPLATE_COMMAND_MISMATCH（哈希防伪造不弱化）；
- 硬条件：auto_dispatch._auto_rollback 强制 require_verification=True——
  transport 不能服务读回时回滚报 unverified（缺陷现场修复）；
- forward 链默认 require_verification=False 行为不变（既有断言覆盖）。
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import auto_dispatch, executor, proposal, workflow  # noqa: E402


def _mkdb(tmp):
    db = workflow.WorkflowDB(str(Path(tmp) / "wf.sqlite"))
    proj = db.create_project("wp_imp", str(tmp))
    base = db.create_baseline(proj, version="v-base")
    db.add_version(base, "AR3", "b" * 64, "pre")
    return db, base


def _approved(db, base, commands, rollback="undo xxx",
              source="template_render", template_id="vlan_dhcp_basic_v1",
              template_hash=None, config_sha256=None):
    thash = template_hash
    if template_id and thash is None:
        thash = proposal.template_commands_hash(commands)
    pid = proposal.create_proposal(
        db, base, "AR3", commands, reason="wp-imp test",
        verify_commands=["display current-configuration"],
        rollback=rollback, config_sha256=config_sha256 or "b" * 64,
        risk="low", template_id=template_id, template_hash=thash,
        source=source)
    proposal.submit_for_approval(db, pid)
    proposal.approve(db, pid, "test")
    return pid


class TestThreeStateVerdict(unittest.TestCase):
    """executor.execute 三态判据（WP-IMP 改动一）。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db, self.base = _mkdb(self.tmp.name)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _exec(self, pid, **kw):
        return executor.execute(self.db, pid, "AR3", confirm=True,
                                current_config_sha256=kw.pop(
                                    "current_config_sha256", "b" * 64),
                                exec_token_plain=None, **kw)

    def test_unverified_when_readback_missing(self):
        """读回不可服务（readback_fn 缺失）→ unverified，不得报有效。"""
        pid = _approved(self.db, self.base, ["vlan 20"])
        res = self._exec(pid, require_verification=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("verdict"), "unverified")
        self.assertIn("EXECUTION_UNVERIFIED", res["error"])
        row = self.db.conn.execute(
            "SELECT result FROM executions ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["result"], "unverified")

    def test_unverified_when_readback_raises(self):
        pid = _approved(self.db, self.base, ["vlan 20"])

        def _bad(dev, cmd):
            raise RuntimeError("transport 不能服务 display 读回")

        res = self._exec(pid, require_verification=True,
                         readback_fn=_bad)
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("verdict"), "unverified")
        self.assertIn("EXECUTION_UNVERIFIED", res["error"])

    def test_no_op_readback_verified_success(self):
        """读回已服务 + before==after → success（no-op 证实 ≠ 未验证）。"""
        import hashlib
        text = "vlan 10\n"
        before = hashlib.sha256(
            executor._normalize_config_text(text).encode("utf-8")
        ).hexdigest()
        pid = _approved(self.db, self.base, ["vlan 20"],
                        config_sha256=before)
        res = self._exec(pid, require_verification=True,
                         readback_fn=lambda d, c: text,
                         current_config_sha256=before)
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("verdict"), "success")
        self.assertEqual(res["after_sha256"], res["before_sha256"])

    def test_real_change_rollback_verified(self):
        """真变更回滚 + 独立读回证实（after≠before）→ 有效。"""
        import hashlib
        before_text = "vlan 10\n"
        before = hashlib.sha256(
            executor._normalize_config_text(before_text).encode("utf-8")
        ).hexdigest()
        pid = _approved(self.db, self.base, ["vlan 20"],
                        config_sha256=before)
        res = self._exec(pid, require_verification=True,
                         readback_fn=lambda d, c: "vlan 10\nvlan 99\n",
                         current_config_sha256=before)
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("verdict"), "success")
        self.assertNotEqual(res["after_sha256"], res["before_sha256"])

    def test_forward_default_unchanged(self):
        """默认 require_verification=False：forward 链行为不变。"""
        pid = _approved(self.db, self.base, ["vlan 20"])
        res = self._exec(pid)
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("verdict"), "success")


class TestSourceProvenance(unittest.TestCase):
    """WP-IMP 改动二：source 专用标记 + 哈希防伪造。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db, self.base = _mkdb(self.tmp.name)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_source_defaults_to_template_render(self):
        pid = _approved(self.db, self.base, ["vlan 20"])
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["source"], "template_render")

    def test_approved_rollback_source_recorded(self):
        cmds = ["undo vlan 20"]
        pid = _approved(self.db, self.base, cmds,
                       rollback="", source="approved_rollback",
                       template_id="vlan_dhcp_basic_v1")
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["source"], "approved_rollback")
        self.assertEqual(prop["template_id"], "vlan_dhcp_basic_v1")

    def test_rollback_tamper_rejected(self):
        """篡改回滚命令（DB 层）→ TEMPLATE_COMMAND_MISMATCH（防伪造）。"""
        cmds = ["undo vlan 20"]
        pid = _approved(self.db, self.base, cmds, rollback="",
                       source="approved_rollback",
                       template_id="vlan_dhcp_basic_v1")
        self.db.conn.execute(
            "UPDATE proposals SET commands=? WHERE id=?",
            (("[\"undo vlan 99\"]"), pid))
        self.db.conn.commit()
        res = executor.execute(self.db, pid, "AR3", confirm=True,
                              current_config_sha256="b" * 64)
        self.assertFalse(res["ok"])
        self.assertIn("TEMPLATE_COMMAND_MISMATCH", res["error"])


class TestRollbackPathForcesVerification(unittest.TestCase):
    """硬条件：_auto_rollback 强制 require_verification=True。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.db, self.base = _mkdb(self.tmp.name)
        self.ctx = {"db": self.db, "root": str(self.out),
                    "report_dir": str(self.out / "reports")}

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _mismatch_chain(self, transport_fn):
        cmds = ["vlan 20"]
        thash = proposal.template_commands_hash(cmds)
        binding = {
            "device": "AR3", "commands": cmds, "rollback": "undo vlan 20",
            "before_snapshot": "vlan 10\n",
            "current_config_sha256": "b" * 64,
            "verify_commands": ["display vlan"], "baseline_id": self.base,
            "risk": "low", "template_id": "vlan_dhcp_basic_v1",
            "template_hash": thash,
        }
        self.ctx["transport_fn"] = transport_fn
        return auto_dispatch.auto_dispatch_execute(
            self.ctx, binding, risk="low",
            save_fn=lambda b: {"saved_text": "vlan 10\nvlan 20\n",
                               "save_echo": "ok"},
            readback_fn=lambda b: "vlan 10\nvlan 20\nCORRUPTED\n")

    def test_rollback_verified_when_readback_served(self):
        """transport 服务读回 → 回滚 ok=True 且 verdict=success。"""
        def _transport(dev, commands):
            if isinstance(commands, list):
                if any("display current-configuration" in str(c)
                       for c in commands):
                    return "vlan 10\n"   # undo 已生效
                return "ok"
            return "ok"
        res = self._mismatch_chain(_transport)
        self.assertEqual(res["status"], "MISMATCH_ROLLED_BACK")
        self.assertTrue(res["rollback"]["ok"], res["rollback"])
        self.assertEqual(res["rollback"].get("verdict"), "success")

    def test_rollback_unverified_when_readback_unserved(self):
        """transport 不能服务读回（缺陷现场）→ 回滚报 unverified。"""
        def _transport(dev, commands):
            if isinstance(commands, list):
                if any("display current-configuration" in str(c)
                       for c in commands):
                    raise RuntimeError("transport 不能服务 display 读回")
                return "ok"          # 配置命令可下发
            return "ok"
        res = self._mismatch_chain(_transport)
        self.assertEqual(res["status"], "MISMATCH_ROLLED_BACK")
        self.assertFalse(res["rollback"]["ok"])
        self.assertIn("EXECUTION_UNVERIFIED", res["rollback"]["detail"])
        self.assertEqual(res["rollback"].get("verdict"), "unverified")


if __name__ == "__main__":
    unittest.main()
