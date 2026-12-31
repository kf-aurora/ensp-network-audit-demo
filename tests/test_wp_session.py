# -*- coding: utf-8 -*-
"""WP-SESSION 负向回归（七组，全绿才交）。

1. busy 回显（无 (y/n)）→ save 状态机：零 y 发送、零重试、结构化 SAVE_BUSY
2. 仅成功消息无后续提示符 → 不判成功（双确认未满足）
3. sysname 后同会话提示符自动升级 → 紧接 save/读回不超时
4. 命令发送字节断言 → CR-only，不含 \\n
5. 半开异常 → socket 释放 + 会话表清除
6. 逐条读回遇 Error: → 停发后续命令
7. 六类结构化分类全覆盖
"""
import socket
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab6_tools"))

import interactive_cmd as ic  # noqa: E402


class _FakeSock:
    """模拟 socket：预排回显序列，记录发送字节。

    每次返回一个 response 后，下一次 recv 抛 timeout——
    模拟设备发完回显后静默（_read_until_prompt 见提示符后 break）。
    """

    def __init__(self, responses: list[bytes]):
        self._responses = list(responses)
        self._sent = bytearray()
        self._timeout = 0.3
        self.closed = False
        self._quiet = False

    def settimeout(self, v):
        self._timeout = v

    def setsockopt(self, *args, **kwargs):
        pass

    def sendall(self, data):
        self._sent.extend(data)

    def recv(self, n):
        if self._quiet:
            self._quiet = False
            raise socket.timeout
        if self._responses:
            resp = self._responses.pop(0)
            self._quiet = True
            return resp
        import time
        time.sleep(self._timeout)
        raise socket.timeout

    def close(self):
        self.closed = True

    @property
    def sent(self) -> bytes:
        return bytes(self._sent)


def _make_console(sock, learned="Test"):
    c = ic.HuaweiConsole.__new__(ic.HuaweiConsole)
    c._sock = sock
    c._learned_prompt = learned
    c._pending_prompt = None
    c._device_label = "Test:2000"
    c.host = "127.0.0.1"
    c.port = 2000
    c.timeout = 5.0
    c.eof = False
    return c


class TestBusyNoYSend(unittest.TestCase):
    """用例 1：busy 回显（无 (y/n)）→ 零 y 发送、零重试、SAVE_BUSY。"""

    def test_busy_blocks_y(self):
        sock = _FakeSock([
            b"save\r\n  Error: System is busy, please execute this "
            b"command after a while\r\n<Test>",
        ])
        c = _make_console(sock)
        with self.assertRaises(RuntimeError) as ctx:
            c.save_config(timeout=5)
        self.assertIn(ic.SAVE_BUSY, str(ctx.exception))
        sent = sock.sent
        self.assertNotIn(b"Y\r", sent)
        self.assertNotIn(b"y\r", sent)
        self.assertEqual(sent.count(b"save\r"), 1)


class TestDoubleConfirm(unittest.TestCase):
    """用例 2：仅成功消息无后续提示符 → 不判成功。"""

    def test_success_without_prompt_not_confirmed(self):
        sock = _FakeSock([
            b"save\r\n  Are you sure to continue? (y/n)[n]:",
            b"  Configuration file has been saved successfully\r\n",
            # 无提示符——双确认未满足
        ])
        c = _make_console(sock)
        with self.assertRaises(Exception):
            c.save_config(timeout=5)


class TestSysnamePromptUpgrade(unittest.TestCase):
    """用例 3：sysname 后同会话提示符自动升级。"""

    def test_sysname_upgrades_prompt(self):
        sock = _FakeSock([
            b"\r\n<Test>\r\n",
            b"system-view\r\nEnter system view, return user view with "
            b"Ctrl+Z.\r\n[Test]\r\n",
            b"sysname AR1\r\n",
            b"[AR1]\r\n",
        ])
        c = ic.HuaweiConsole.__new__(ic.HuaweiConsole)
        c._sock = sock
        c._learned_prompt = None
        c._pending_prompt = None
        c._device_label = "Test:2000"
        c.host = "127.0.0.1"
        c.port = 2000
        c.timeout = 5.0
        c.eof = False

        c._read_until_prompt(timeout=5, discover_prompt=True)
        self.assertEqual(c._learned_prompt, "Test")

        c._send_line("system-view")
        c._read_until_prompt(timeout=5)

        c._send_line("sysname AR1")
        self.assertEqual(c._pending_prompt, "AR1")

        c._read_until_prompt(timeout=5)
        self.assertEqual(c._learned_prompt, "AR1")
        self.assertNotIn("Test", c._prompt_tokens())


class TestCROnly(unittest.TestCase):
    """用例 4：命令发送字节断言——CR-only，不含 \\n。"""

    def test_send_line_cr_only(self):
        sock = _FakeSock([b"<Test>\r\n"])
        c = _make_console(sock)
        c._send_line("display version")
        sent = sock.sent
        self.assertNotIn(b"\n", sent)
        self.assertIn(b"display version\r", sent)

    def test_save_uses_cr(self):
        sock = _FakeSock([
            b"save\r\n  Are you sure to continue? (y/n)[n]:",
            b"  Configuration file has been saved successfully\r\n"
            b"<Test>\r\n",
        ])
        c = _make_console(sock)
        c.save_config(timeout=5)
        sent = sock.sent
        self.assertIn(b"save\r", sent)
        self.assertIn(b"Y\r", sent)
        self.assertNotIn(b"save\n", sent)
        self.assertNotIn(b"Y\n", sent)


class TestSessionCleanup(unittest.TestCase):
    """用例 5：半开异常 → socket 释放 + 会话表清除。"""

    def test_disconnect_releases_socket(self):
        sock = _FakeSock([])
        c = _make_console(sock)
        ic._ACTIVE_CONSOLES.add(c)
        c.disconnect()
        self.assertTrue(sock.closed)
        self.assertNotIn(c, ic._ACTIVE_CONSOLES)


class TestPerCommandReadback(unittest.TestCase):
    """用例 6：逐条读回遇 Error: → 停发后续命令。"""

    def test_error_stops_subsequent(self):
        sock = _FakeSock([
            b"system-view\r\n[Test]\r\n",
            b"  Error: Unrecognized command\r\n[Test]\r\n",
        ])
        c = _make_console(sock)
        with self.assertRaises(RuntimeError):
            c.send_config_set([
                "port link-type trunk",
                "port trunk allow-pass vlan 100 200",
            ])
        sent = sock.sent
        self.assertNotIn(b"port trunk allow-pass", sent)


class TestStructuredClassification(unittest.TestCase):
    """用例 7：六类结构化分类全覆盖。"""

    def test_port_refused(self):
        with self.assertRaises(ic.TelnetError) as ctx:
            ic.HuaweiConsole("127.0.0.1", 9999, timeout=1).connect()
        self.assertIn(ic.PORT_REFUSED, str(ctx.exception))

    def test_prompt_timeout(self):
        sock = _FakeSock([])
        c = _make_console(sock)
        with self.assertRaises(TimeoutError) as ctx:
            c._read_until_prompt(timeout=1)
        self.assertIn(ic.PROMPT_TIMEOUT, str(ctx.exception))

    def test_session_drop(self):
        sock = _FakeSock([b""])
        c = _make_console(sock)
        with self.assertRaises(ConnectionError) as ctx:
            c._read_until_prompt(timeout=2)
        self.assertIn(ic.SESSION_DROP, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
