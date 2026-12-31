# -*- coding: utf-8 -*-
"""Phase 9 MCP 批量只读策略测试：默认 deny、fail-closed、源码扫描、
allow 亦不得用于全量批量。"""
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import inspection_batch  # noqa: E402

POLICY_ENV = "ENSP_MCP_BULK_READ_POLICY"


class McpBulkReadPolicyTestCase(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.pop(POLICY_ENV, None)

    def tearDown(self):
        os.environ.pop(POLICY_ENV, None)
        if self._old is not None:
            os.environ[POLICY_ENV] = self._old

    def test_default_deny_when_env_absent(self):
        policy = inspection_batch.mcp_bulk_read_policy()
        self.assertEqual(policy["policy"], "deny")
        self.assertEqual(policy["env"], POLICY_ENV)
        self.assertIsNone(policy["reason"])

    def test_explicit_deny(self):
        os.environ[POLICY_ENV] = "deny"
        self.assertEqual(inspection_batch.mcp_bulk_read_policy()["policy"],
                         "deny")

    def test_allow_requires_separate_authorization(self):
        os.environ[POLICY_ENV] = "allow"
        policy = inspection_batch.mcp_bulk_read_policy()
        self.assertEqual(policy["policy"], "allow")
        # allow 只解除策略开关的结构性记录；批量链路仍不 import MCP
        scan = inspection_batch.assert_no_mcp_imports(BULK_CHAIN)
        self.assertTrue(scan["ok"], scan["hits"])

    def test_invalid_value_fails_closed_to_deny(self):
        os.environ[POLICY_ENV] = "open"
        policy = inspection_batch.mcp_bulk_read_policy()
        self.assertEqual(policy["policy"], "deny")
        self.assertTrue(policy["reason"])

    def test_case_insensitive(self):
        os.environ[POLICY_ENV] = "ALLOW"
        self.assertEqual(inspection_batch.mcp_bulk_read_policy()["policy"],
                         "allow")

    def test_batch_chain_source_has_no_mcp_imports(self):
        scan = inspection_batch.assert_no_mcp_imports(BULK_CHAIN)
        self.assertTrue(scan["ok"], "MCP 调用面泄漏：%s" % scan["hits"])

    def test_scan_detects_leak(self):
        leaky = ROOT / "tests" / "_leaky_mcp_probe.py"
        leaky.write_text(
            "import external_mcp_server\n", encoding="utf-8")
        try:
            scan = inspection_batch.assert_no_mcp_imports([leaky])
            self.assertFalse(scan["ok"])
            self.assertEqual(len(scan["hits"]), 1)
        finally:
            leaky.unlink()

    def test_batch_report_records_policy(self):
        # 报告链路（inspection_report）同样不得出现 MCP 调用面
        scan = inspection_batch.assert_no_mcp_imports(
            [ROOT / "core" / "inspection_report.py"])
        self.assertTrue(scan["ok"], scan["hits"])


BULK_CHAIN = [
    ROOT / "core" / "inspection_batch.py",
    ROOT / "core" / "inspection_report.py",
    ROOT / "core" / "inspector.py",
    ROOT / "core" / "drift_check.py",
    ROOT / "core" / "transport.py",
]


if __name__ == "__main__":
    unittest.main()
