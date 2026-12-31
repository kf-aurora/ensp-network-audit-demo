# -*- coding: utf-8 -*-
"""cli_nl.py 回归（WP-E1）：入口语义与页面一致。

- 离线 mock 演示可端到端跑（不连设备）；
- 确认三参数缺一即拒；
- 档案校验失败显式报错（SystemExit），禁止静默回退；
- 确认路径对不存在 approval_id fail-closed。
"""
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cli_nl  # noqa: E402


class TestCliNlEntry(unittest.TestCase):

    def test_offline_diagnose_demo(self):
        """离线 mock 诊断一句话 → DONE，退出码 0。"""
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_nl.main([
                "--lab", "lab6",
                "--utterance", "PC2 访问 PC3 不通，帮我查清楚原因",
            ])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn("状态", out)
        self.assertIn("诊断", out)

    def test_offline_read_query_patched_batch(self):
        """离线巡检一句话 → run_batch 被 mock，退出码 0。"""
        import core.inspection_batch as ib
        orig = ib.run_batch
        ib.run_batch = lambda **kw: {"batch_id": "batch-cli"}
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli_nl.main([
                    "--lab", "lab6",
                    "--utterance", "帮我巡检一下今天网络，出日常记录",
                ])
        finally:
            ib.run_batch = orig
        self.assertEqual(code, 0)
        self.assertIn("日常巡检完成", buf.getvalue())

    def test_confirm_requires_triple_params(self):
        """--confirm-approval 缺 approval-id / payload-hash → SystemExit。"""
        with self.assertRaises(SystemExit) as cm:
            cli_nl.main([
                "--lab", "lab6",
                "--utterance", "确认下发",
                "--confirm-approval",
            ])
        self.assertIn("确认参数缺失", str(cm.exception))

    def test_confirm_unknown_approval_id_fail_closed(self):
        """三参数齐备但 approval_id 不存在 → success=False，退出码 1。"""
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_nl.main([
                "--lab", "lab6",
                "--utterance", "确认下发",
                "--confirm-approval",
                "--approval-id", "approval-000000000000",
                "--payload-hash", "0" * 64,
            ])
        self.assertEqual(code, 1)
        self.assertIn("不存在", buf.getvalue())

    def test_invalid_profile_rejected_explicitly(self):
        """档案不存在 → SystemExit 显式报错，禁止静默回退。"""
        with self.assertRaises(SystemExit) as cm:
            cli_nl.main([
                "--lab", "lab6",
                "--utterance", "PC2 访问 PC3 不通，帮我查清楚原因",
                "--profile", "no_such_profile.yaml",
            ])
        self.assertIn("连接档案校验失败", str(cm.exception))
        self.assertNotIn("回退", str(cm.exception).replace("未静默回退", ""))


if __name__ == "__main__":
    unittest.main()
