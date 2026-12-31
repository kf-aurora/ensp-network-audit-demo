# -*- coding: utf-8 -*-
"""WP-W3 批前实测修正回归：transport 单词目标 undo + 多行回滚拆分。

- transport.validate_patch_commands：`undo shutdown` 等单词目标 undo
  是定向 undo（带目标），放行；裸 undo 仍拒（文档意图：只拒无范围 undo）；
- auto_dispatch._auto_rollback default 分支：rollback 字段多行命令按行
  拆分进回滚提案（每行一条可执行命令）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import transport  # noqa: E402


class TestTransportScopedUndo(unittest.TestCase):
    def test_single_word_target_undo_permitted(self):
        """WP-W3 实测修正：undo shutdown（单词目标）是有范围 undo，放行。"""
        validated, errors = transport.validate_patch_commands(
            ["undo shutdown", "undo enable", "undo vlan 100"],
            allow_config=True)
        self.assertEqual(errors, [])
        self.assertEqual(validated, ["undo shutdown", "undo enable",
                                    "undo vlan 100"])

    def test_bare_undo_still_rejected(self):
        """裸 undo（无目标）仍拒——文档意图不变。"""
        validated, errors = transport.validate_patch_commands(
            ["undo"], allow_config=True)
        self.assertEqual(validated, [])
        self.assertTrue(any("无范围 undo" in e for e in errors))


class TestMultilineRollback(unittest.TestCase):
    def test_rollback_split_into_lines(self):
        """多行回滚按行拆分进回滚提案（功能断言：提案命令 = 各行）。"""
        import tempfile
        from core import auto_dispatch, workflow
        tmp = Path(tempfile.mkdtemp(prefix="wp_w3_rb_"))
        db = workflow.WorkflowDB(tmp / "w.sqlite")
        proj = db.create_project("t", str(tmp))
        bid = db.create_baseline(proj, version="v1")
        db.add_version(bid, "R1", "cs1", "manual")
        binding = {
            "device": "R1",
            "rollback": "undo ip route-static 10.0.0.0 255.0.0.0 1.1.1.1\n"
                      "interface G0/0/0\n"
                      " undo ip address 1.1.1.1 24",
            "baseline_id": bid, "current_config_sha256": "cs1",
            "risk": "low", "template_id": "",
        }
        ctx = {"db": db}
        report = {}
        auto_dispatch._auto_rollback(ctx, binding, report, reason="test")
        props = db.conn.execute(
            "SELECT id, commands FROM proposals").fetchall()
        cmds = []
        for p in props:
            import json
            cmds.extend(json.loads(p["commands"]))
        self.assertEqual(cmds, ["undo ip route-static 10.0.0.0 255.0.0.0 1.1.1.1",
                               "interface G0/0/0",
                               "undo ip address 1.1.1.1 24"])


if __name__ == "__main__":
    unittest.main()
