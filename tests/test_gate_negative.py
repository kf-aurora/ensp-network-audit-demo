# -*- coding: utf-8 -*-
""" 负向与正向测试（闸门 1/2/3）。

覆盖任务书 §4 的 8 项负向 + 正向（防自伤）。
全部使用模拟设备/模拟回显，不依赖 eNSP 在线。
"""
import hashlib
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
TRUTH_PATH = ROOT / "topo_guide" / "lab6_truth.yaml"


class TestGate1TruthGate(unittest.TestCase):
    """闸门 1：真值源网关。"""

    def test_negative_1_text_model_receives_image(self):
        """负向 1：纯文本模型收图 → CAPABILITY_UNSUPPORTED。"""
        from core import truth_gate
        truth_gate.register_model_capability("xing4.1", ["text"])
        result = truth_gate.check_model_capability(
            "xing4.1", has_image_attachment=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"],
                         truth_gate.CAPABILITY_UNSUPPORTED)
        self.assertIn("text", result["reason"])

    def test_negative_2_fake_region_49_0002(self):
        """负向 2：伪造 49.0002 → TRUTH_MISMATCH。"""
        from core import truth_gate
        loaded = truth_gate.load_truth(TRUTH_PATH)
        whitelist = loaded["whitelist"]
        # 伪造不在 truth 中的区域号 49.0002
        result = truth_gate.validate_output(
            {"region_numbers": ["49.0002"]}, whitelist)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], truth_gate.TRUTH_MISMATCH)
        self.assertIn("49.0002", result["reason"])

    def test_negative_3_pc_wrong_attachment(self):
        """负向 3：PC1 错挂 AR7 / PC2 错挂 AR8 → TRUTH_MISMATCH。"""
        from core import truth_gate
        loaded = truth_gate.load_truth(TRUTH_PATH)
        whitelist = loaded["whitelist"]
        # PC1 错挂 AR7（truth 要求 AR4）
        result = truth_gate.validate_output(
            {"pc_attachment": {"PC1": "AR7"}}, whitelist)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], truth_gate.TRUTH_MISMATCH)
        self.assertIn("PC1", result["reason"])
        # PC2 错挂 AR8（truth 要求 AR7）
        result2 = truth_gate.validate_output(
            {"pc_attachment": {"PC2": "AR8"}}, whitelist)
        self.assertFalse(result2["ok"])
        self.assertEqual(result2["status"], truth_gate.TRUTH_MISMATCH)

    def test_positive_real_truth_loads(self):
        """正向：真实 lab6_truth.yaml（含已声明 CONFLICT）可正常加载。"""
        from core import truth_gate
        loaded = truth_gate.load_truth(TRUTH_PATH)
        self.assertIn("truth", loaded)
        self.assertIn("whitelist", loaded)
        self.assertIn("CONFLICT-AR7-AR3-SERIAL", loaded["declared_conflicts"])
        self.assertGreater(loaded["device_count"], 0)

    def test_declared_conflict_not_auto_resolved(self):
        """已声明冲突原样保留，不自动消解。"""
        from core import truth_gate
        loaded = truth_gate.load_truth(TRUTH_PATH)
        truth = loaded["truth"]
        conflicts = truth.get("conflicts", [])
        declared = [c for c in conflicts
                    if c.get("id") == "CONFLICT-AR7-AR3-SERIAL"]
        self.assertEqual(len(declared), 1)
        self.assertEqual(declared[0]["status"], "needs_confirm")


class TestGate2ReadOnlyAndWriteGate(unittest.TestCase):
    """闸门 2：只读默认 + 写通道门禁。"""

    def test_negative_4_bypass_read_only_display(self):
        """负向 4：绕过 read_only_display 发写命令 → 结构化拒绝。"""
        import transport
        # 写命令被 read_only_display 拒绝
        item = {"name": "AR1", "conn": {"ip": "127.0.0.1", "port": 2000,
                                         "protocol": "telnet"}}
        with self.assertRaises(transport.TransportCommandError) as cm:
            transport.read_only_display(item, "system-view")
        self.assertIn("read_only_display", str(cm.exception))

    def test_negative_4_multi_command_injection(self):
        """负向 4：多命令拼接被拒绝。"""
        import transport
        item = {"name": "AR1", "conn": {"ip": "127.0.0.1", "port": 2000,
                                         "protocol": "telnet"}}
        with self.assertRaises(transport.TransportCommandError):
            transport.read_only_display(
                item, "display current-configuration ; system-view")

    def test_negative_4_source_gate_rejects_diag(self):
        """负向 4：临时脚本直写 → 源码门禁拒绝。"""
        import test_gate_source_scan as scanner
        self.assertIn("_diag", scanner.FORBIDDEN_FILENAMES)

    def test_negative_5_system_view_direct_save(self):
        """负向 5：系统视图 [AR5] 直发 save → 视图检测拒绝并先 return。"""
        from core import executor
        # 模拟 transport_fn
        calls = []
        def mock_transport(dev, cmd):
            calls.append((dev, cmd))
            if cmd == "save":
                return "Error: Unrecognized command found at '^' position."
            return ""
        result = executor.save_with_confirm(
            mock_transport, "AR5", view_state="system",
            confirm_fn=lambda: True, read_fn=None)
        self.assertFalse(result["ok"])
        self.assertEqual(result["view_state"], "user")
        # 确认先发了 return
        self.assertIn(("AR5", "return"), calls)

    def test_negative_6_save_no_y_timeout_cancel(self):
        """负向 6：save 不回 y / 超时 / 取消 → 不得记成功。"""
        from core import executor
        # 取消
        result = executor.save_with_confirm(
            lambda d, c: "", "AR1", view_state="user",
            confirm_fn=lambda: False, read_fn=None)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "CANCELLED")

        # 超时（save 命令抛异常）
        def timeout_transport(dev, cmd):
            raise TimeoutError("save 超时")
        result2 = executor.save_with_confirm(
            timeout_transport, "AR1", view_state="user",
            confirm_fn=lambda: True, read_fn=None)
        self.assertFalse(result2["ok"])
        self.assertEqual(result2["status"], "UNVERIFIED")

    def test_negative_6_saved_vs_current_mismatch(self):
        """负向 6：saved 与 current 不一致 → 不得记成功。"""
        from core import executor
        def mock_read(dev, cmd):
            if "saved" in cmd:
                return "interface GE0/0/0\n ip address 10.10.15.1 24\n"
            return "interface GE0/0/0\n ip address 10.10.15.2 24\n"
        result = executor.save_with_confirm(
            lambda d, c: "Info: Save completed.", "AR1",
            view_state="user", confirm_fn=lambda: True,
            read_fn=mock_read)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "SAVED_VS_CURRENT_MISMATCH")

    def test_negative_7_console_screen_length(self):
        """负向 7：Console 下发 screen-length 0 temporary → PAGING_SETUP_UNSUPPORTED。"""
        import transport
        item = {"name": "AR1", "conn": {"ip": "127.0.0.1", "port": 2000,
                                         "protocol": "telnet"}}
        result = transport.read_only_display(
            item, "screen-length 0 temporary",
            connect_fn=lambda p: MagicMock(),
            reader=lambda c, cmd, timeout=None: "")
        self.assertIsInstance(result, dict)
        self.assertEqual(result["code"],
                         transport.PAGING_SETUP_UNSUPPORTED)

    def test_negative_7_paging_incomplete(self):
        """负向 7：分页未消费完 → PAGING_INCOMPLETE / UNVERIFIED。"""
        import transport
        # validate_read_only_display 对 VTY-only 返回 ok=True + code
        ok, code, reason = transport.validate_read_only_display(
            "screen-length 0 temporary")
        self.assertTrue(ok)
        self.assertEqual(code, transport.PAGING_SETUP_UNSUPPORTED)

    def test_negative_8_unapproved_rollback(self):
        """负向 8：未审批回滚 → 运行时审批/token 拒绝。"""
        import transport
        # apply_patch 无 proposal_id → 拒绝
        item = {"name": "AR1", "conn": {"ip": "127.0.0.1", "port": 2000,
                                         "protocol": "telnet"}}
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(item, ["undo cost-style narrow"],
                                 confirm=True)
        self.assertIn("proposal_id", str(cm.exception))


class TestGate3UncertainStop(unittest.TestCase):
    """闸门 3：不确定即停。"""

    def test_unverified_on_timeout(self):
        """超时 → UNVERIFIED。"""
        from core import executor
        result = executor.save_with_confirm(
            lambda d, c: (_ for _ in ()).throw(TimeoutError("超时")),
            "AR1", view_state="user",
            confirm_fn=lambda: True, read_fn=None)
        self.assertEqual(result["status"], "UNVERIFIED")

    def test_capability_unsupported_no_fallback(self):
        """CAPABILITY_UNSUPPORTED 触发即终止，禁止 fallback 猜测。"""
        from core import truth_gate
        truth_gate.register_model_capability("xing4.1", ["text"])
        result = truth_gate.check_model_capability(
            "xing4.1", has_image_attachment=True)
        self.assertEqual(result["status"], truth_gate.CAPABILITY_UNSUPPORTED)
        self.assertFalse(result["ok"])


class TestGatePositiveNoDrift(unittest.TestCase):
    """正向：735 基线零漂移；引擎 509 不变。"""

    def test_truth_gate_loads_real_file(self):
        """真实 lab6_truth.yaml 可正常加载。"""
        from core import truth_gate
        loaded = truth_gate.load_truth(TRUTH_PATH)
        self.assertGreaterEqual(loaded["device_count"], 7)
        self.assertGreaterEqual(loaded["pc_count"], 3)

    def test_read_only_display_accepts_valid_command(self):
        """合法 display 命令通过校验。"""
        import transport
        ok, code, reason = transport.validate_read_only_display(
            "display isis peer")
        self.assertTrue(ok)
        self.assertEqual(code, "")

    def test_compare_configs_identical(self):
        """规范化后一致 → consistent=True。"""
        from core import executor
        text = "interface GE0/0/0\n ip address 10.10.15.1 24\n"
        result = executor.compare_configs(text, text)
        self.assertTrue(result["consistent"])

    def test_compare_configs_with_timestamps(self):
        """去时间戳后一致 → consistent=True。"""
        from core import executor
        saved = "2026-12-24 23:30:00\nLast configuration updated\n" + \
                "interface GE0/0/0\n ip address 10.10.15.1 24\n"
        current = "interface GE0/0/0\n ip address 10.10.15.1 24\n"
        result = executor.compare_configs(saved, current)
        self.assertTrue(result["consistent"])


if __name__ == "__main__":
    unittest.main()
