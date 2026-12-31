# -*- coding: utf-8 -*-
"""：ensure_core 会话注入适配层测试。

- golden 正 4 反 7 逐例回归不变（test_ensure_core.py 不动）；
- 新增 FakeSession 走真实适配层链路用例（成功放行 / 读回不符 fail-closed /
  角色错拒 / save 仍不真实下发），零活设备依赖；
- 适配层补缺用例（后端缺 enter_system_view / 缺 send）。
"""
import unittest

from core import ensure_core
from core import ensure_session_adapter


class FakeSession:
    """脚本化会话（无 IO；鸭子接口 prompt/enter_system_view/send）。"""

    def __init__(self, prompt, echoes, sv_echo="Enter system view.\r\n"):
        self.prompt = prompt
        self._echoes = dict(echoes)
        self._sv = sv_echo

    def enter_system_view(self):
        return self._sv

    def send(self, cmd):
        if cmd == ensure_core.COMPARE_CMD:
            return self._echoes.get("compare", "")
        if cmd == "save":
            return self._echoes.get("save", "")
        return self._echoes.get(cmd, "%s\r\n" % cmd)


class _BatchBackend:
    """模拟真实会话层（console_session 口径：有 collect_session、无 send）。"""

    def __init__(self, prompt, echoes):
        self.prompt = prompt
        self._echoes = dict(echoes)

    def collect_session(self, commands):
        text = "\n".join(self._echoes.get(c, "%s\r\n" % c) for c in commands)
        return text, None


class TestEnsureSessionAdapterLink(unittest.TestCase):
    """FakeSession 走真实适配层 → ensure_core.run_ensure 链路用例。"""

    def _make_req(self, role="SW1", commands=None, ir_target=None,
                  fact_type="vlanif"):
        req = {"ensure_version": "v1", "fact_type": fact_type,
               "device_role": role, "redacted": True,
               "ir_target": ir_target or {}}
        if commands is not None:
            req["commands"] = commands
        return req

    def test_success_through_adapter(self):
        """成功放行：FakeSession → adapter → run_ensure → CONVERGED。"""
        sess = FakeSession(
            "<SW1>",
            {"vlan batch 10": "vlan batch 10\r\n",
             "compare": "The current configuration is the same as the "
                        "next startup configuration file."})
        adapter = ensure_session_adapter.EnsureSessionAdapter(sess)
        req = self._make_req(
            ir_target={"vlan_batch": "10",
                       "vlanif": {"id": 10,
                                 "ip": "192.168.10.1 255.255.255.0"}})
        out = ensure_core.run_ensure(req, adapter)
        self.assertEqual(out["status"], "CONVERGED")
        self.assertTrue(out["persisted"])

    def test_readback_mismatch_fail_closed(self):
        """读回不符 fail-closed：回显缺命令文本 → FAILED。"""
        sess = FakeSession("<SW1>", {"vlan batch 10": "陈旧的 <Huawei>"})
        adapter = ensure_session_adapter.EnsureSessionAdapter(sess)
        req = self._make_req(
            ir_target={"vlan_batch": "10",
                       "vlanif": {"id": 10,
                                 "ip": "192.168.10.1 255.255.255.0"}})
        out = ensure_core.run_ensure(req, adapter)
        self.assertEqual(out["status"], "FAILED")

    def test_wrong_role_rejected(self):
        """角色错拒：提示符 <Huawei> ≠ <SW1> → BLOCKED。"""
        sess = FakeSession("<Huawei>", {})
        adapter = ensure_session_adapter.EnsureSessionAdapter(sess)
        req = self._make_req(role="SW1")
        out = ensure_core.run_ensure(req, adapter)
        self.assertEqual(out["status"], "BLOCKED")
        self.assertIn("BLOCKED", out["conflict_labels"])

    def test_save_not_intercepted(self):
        """save 仍不真实下发：adapter 不拦截 save，当普通命令透传。

        adapter 无 save_config 方法（不冒充 save 通道）；save 经
        adapter.send 透传到 FakeSession（非真实设备），回显正常。
        """
        sess = FakeSession("<SW1>", {"save": "saved successfully\r\n"})
        adapter = ensure_session_adapter.EnsureSessionAdapter(sess)
        # adapter 无 save 专用状态机
        self.assertFalse(hasattr(adapter, "save_config"))
        self.assertFalse(hasattr(adapter, "save_session"))
        # save 当普通命令透传
        echo = adapter.send("save")
        self.assertIn("saved successfully", echo)

    def test_adapter_prompt_passthrough(self):
        """adapter.prompt 直通后端 prompt 属性。"""
        sess = FakeSession("<AC1>", {})
        adapter = ensure_session_adapter.EnsureSessionAdapter(sess)
        self.assertEqual(adapter.prompt, "<AC1>")

    def test_adapter_prompt_missing_returns_none(self):
        """后端缺 prompt 属性 → adapter 返回 None（precheck fail-closed）。"""
        class _NoPrompt:
            def enter_system_view(self):
                return "Enter system view.\r\n"

            def send(self, cmd):
                return "%s\r\n" % cmd

        adapter = ensure_session_adapter.EnsureSessionAdapter(_NoPrompt())
        self.assertIsNone(adapter.prompt)


class TestAdapterShims(unittest.TestCase):
    """适配层补缺用例（后端缺 enter_system_view / 缺 send）。"""

    def test_backend_missing_enter_sv(self):
        """后端缺 enter_system_view → adapter 用 send("system-view") 补。"""
        class _NoSV:
            prompt = "<SW1>"

            def send(self, cmd):
                if cmd == "system-view":
                    return "Enter system view.\r\n"
                return "%s\r\n" % cmd

        adapter = ensure_session_adapter.EnsureSessionAdapter(_NoSV())
        echo = adapter.enter_system_view()
        self.assertIn("Enter system view", echo)

    def test_backend_missing_send_uses_collect(self):
        """后端缺 send → adapter 用 collect_session([cmd]) 批量补。"""
        backend = _BatchBackend("<SW1>", {"display vlan": "vlan 10\r\n"})
        adapter = ensure_session_adapter.EnsureSessionAdapter(backend)
        echo = adapter.send("display vlan")
        self.assertIn("vlan 10", echo)

    def test_backend_missing_both_raises(self):
        """后端既缺 send 又缺 collect_session → adapter 抛错。"""
        class _NoSend:
            prompt = "<SW1>"

            def enter_system_view(self):
                return "Enter system view.\r\n"

        adapter = ensure_session_adapter.EnsureSessionAdapter(_NoSend())
        with self.assertRaises(ensure_session_adapter.EnsureSessionAdapterError):
            adapter.send("display vlan")


if __name__ == "__main__":
    unittest.main()
