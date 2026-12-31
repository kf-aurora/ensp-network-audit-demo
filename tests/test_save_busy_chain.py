# -*- coding: utf-8 -*-
""" B：save busy 全链路不崩（FakeDevice 完整主链负向回归）。

- busy 回显 → save_session 结构化 SAVE_BUSY，零 y、零重试；
- busy 后状态机复位：socket/会话/锁释放，可执行后续只读命令；
- executor.save_with_confirm 链路传播 SAVE_BUSY（不误标成功/不误回滚）；
- SAVE_VIA_GUI_REQUIRED 降级口径在场景包固化。
"""
import socket
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab6_tools"))

import console_session  # noqa: E402
from core import device_manager, executor  # noqa: E402


class _FakeSock:
    """模拟设备：save → busy 回显；其余命令正常回显。"""

    def __init__(self, responses):
        self._responses = list(responses)
        self._sent = bytearray()
        self.closed = False
        self._timeout = 0.3
        self._quiet = False

    def settimeout(self, v):
        self._timeout = v

    def setsockopt(self, *a, **k):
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
    def sent(self):
        return bytes(self._sent)


def _make_console(sock, learned="Test"):
    import interactive_cmd as ic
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


class TestSaveBusyMainChain(unittest.TestCase):
    """B：save busy 全链路不崩。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sb_"))

    def _conn(self):
        return {"name": "AC1", "ip": "127.0.0.1", "port": 2002,
                "protocol": "telnet"}

    def test_busy_zero_y_zero_retry(self):
        """busy 回显 → SAVE_BUSY 结构化，零 y、零重试。"""
        sock = _FakeSock([
            b"save\r\n  Error: System is busy, please execute "
            b"this command after a while\r\n<Test>",
        ])
        c = _make_console(sock)
        import interactive_cmd as ic
        with self.assertRaises(RuntimeError) as ctx:
            c.save_config(timeout=5)
        self.assertIn(ic.SAVE_BUSY, str(ctx.exception))
        sent = sock.sent
        self.assertNotIn(b"Y\r", sent)
        self.assertNotIn(b"y\r", sent)

    def test_busy_then_readonly_still_executable(self):
        """busy 后状态机复位：后续只读命令可执行（会话未崩）。"""
        sock = _FakeSock([
            b"save\r\n  Error: System is busy\r\n<Test>\r\n",
            b"display version\r\nVersion 5.130\r\n<Test>\r\n",
        ])
        c = _make_console(sock)
        with self.assertRaises(RuntimeError):
            c.save_config(timeout=5)
        # 同一会话后续只读命令照常执行
        c._send_line("display version")
        text = c._read_until_prompt(timeout=5)
        self.assertIn("Version 5.130", text)

    def test_save_session_structured_busy(self):
        """console_session.save_session：busy → SAVE_BUSY + transcript。"""
        import interactive_cmd as ic
        fake = _FakeSock([
            b"save\r\n  Error: System is busy\r\n<Test>",
        ])
        console = _make_console(fake)

        class _StubConsole:
            def __init__(self, *a, **k):
                self._inner = console

            def __enter__(self):
                return self._inner

            def __exit__(self, *exc):
                pass

            def save_config(self, timeout=30.0):
                return self._inner.save_config(timeout=timeout)

            def disconnect(self):
                pass

        stub_mod = type("M", (), {})()
        stub_mod.HuaweiConsole = _StubConsole
        orig = console_session._load_huawei_console
        console_session._load_huawei_console = lambda: stub_mod
        try:
            out = console_session.save_session(
                self._conn(), reports_root=str(self.tmp),
                timeout=5.0, lock_wait=2.0)
        finally:
            console_session._load_huawei_console = orig
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], "SAVE_BUSY")
        self.assertIn("busy", out["transcript"])
        self.assertNotIn(b"Y\r", fake.sent)

    def test_executor_propagates_save_busy(self):
        """executor.save_with_confirm：SAVE_BUSY 链路停报不误标成功。"""

        def transport_fn(device, command):
            if command == "save":
                raise RuntimeError(
                    "SAVE_BUSY: 设备 busy，save 停报")
            return "echo"

        out = executor.save_with_confirm(
            transport_fn, "AC1", view_state="user")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], "SAVE_BUSY")
        self.assertIn("busy", out["reason"])
        self.assertIsNone(out["saved_vs_current"])  # 不误标 saved

    def test_executor_busy_echo_in_text(self):
        """save 回显含 busy（未抛异常路径）→ SAVE_BUSY 停报。"""

        def transport_fn(device, command):
            if command == "save":
                return "Error: System is busy"
            return "echo"

        out = executor.save_with_confirm(
            transport_fn, "AC1", view_state="user")
        self.assertEqual(out["status"], "SAVE_BUSY")


if __name__ == "__main__":
    unittest.main()
