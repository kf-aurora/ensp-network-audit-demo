"""tools/interactive_cmd.py 回归测试。

覆盖三态：单命令成功 / 超时 / 回显异常。
另含：证据落盘格式、隔离断言（巡检核心链不 import tools/interactive_cmd）。

隔离口径（适配多布局仓库）：
- 存在 ensp_inspect/ 包时，扫描该包；
- 一律扫描 core/、plugins/、app.py、仓库根 *.py（排除 tests/、reports/、
  docs/、.temp/、archive/、tools/ 自身）——巡检链不得 import interactive_cmd。
"""
from __future__ import annotations

import json
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lab6_tools"))

import interactive_cmd as ic  # noqa: E402


# ------------------------------------------------------------------ 伪设备


class FakeDevice:
    """最小 Telnet 伪设备：模拟华为 VRP 提示符与交互确认。"""

    def __init__(self, name: str = "AR3", behavior: str = "normal") -> None:
        self.name = name
        self.behavior = behavior  # normal / timeout / error
        self._sock: socket.socket | None = None
        self._buf = b""
        self._commands: list[str] = []

    def start(self) -> tuple[str, int]:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        threading.Thread(target=self._serve, args=(srv,), daemon=True).start()
        return "127.0.0.1", port

    def _serve(self, srv: socket.socket) -> None:
        conn, _ = srv.accept()
        self._sock = conn
        conn.settimeout(0.5)
        conn.sendall(f"<{self.name}>\r\n".encode())
        buf = b""
        while True:
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\r" in buf or b"\n" in buf:
                if b"\r" in buf:
                    line, buf = buf.split(b"\r", 1)
                else:
                    line, buf = buf.split(b"\n", 1)
                cmd = line.decode("utf-8", "replace").strip()
                self._commands.append(cmd)
                self._handle(cmd, conn)
        conn.close()
        srv.close()

    def _handle(self, cmd: str, conn: socket.socket) -> None:
        if self.behavior == "timeout":
            return
        if self.behavior == "error":
            conn.sendall(
                f"Error: Unrecognized command found at '^' position.\r\n<{self.name}>".encode()
            )
            return
        if cmd == "save":
            conn.sendall(
                "  The current configuration will be written to the device.\r\n"
                "  Are you sure to continue? (y/n)[n]:\r\n".encode()
            )
            buf2 = b""
            while True:
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf2 += chunk
                if b"\r" in buf2 or b"\n" in buf2:
                    if b"\r" in buf2:
                        line, buf2 = buf2.split(b"\r", 1)
                    else:
                        line, buf2 = buf2.split(b"\n", 1)
                    reply = line.decode("utf-8", "replace").strip()
                    if reply.lower() == "y":
                        conn.sendall(
                            "  It will take several minutes to save configuration file, please wait.\r\n"
                            "  Configuration file had been saved successfully\r\n"
                            f"<{self.name}>\r\n".encode()
                        )
                    break
        else:
            conn.sendall(f"  {cmd} output\r\n<{self.name}>\r\n".encode())


# ------------------------------------------------------------------ 测试


class TestInteractiveCmd(unittest.TestCase):
    def setUp(self) -> None:
        self._devices: list[FakeDevice] = []

    def _start_device(self, behavior: str = "normal") -> tuple[str, int]:
        dev = FakeDevice(behavior=behavior)
        host, port = dev.start()
        self._devices.append(dev)
        time.sleep(0.1)
        return host, port

    def test_single_command_success(self) -> None:
        """单命令成功：save -> y -> saved successfully。"""
        host, port = self._start_device("normal")
        result = ic.execute_interactive(host, port, "save", confirm="y", step1_timeout=5, step2_timeout=10)
        self.assertTrue(result["ok"], f"应成功，error={result['error']}")
        self.assertIn("saved successfully", result["full_echo"])
        self.assertTrue(result["prompt_seen"])

    def test_timeout(self) -> None:
        """超时：伪设备不回复，客户端应超时。"""
        host, port = self._start_device("timeout")
        result = ic.execute_interactive(
            host, port, "display version", step1_timeout=2, step2_timeout=2
        )
        self.assertFalse(result["ok"])
        self.assertIn("超时", result["error"])

    def test_error_echo(self) -> None:
        """回显异常：伪设备返回 Error。"""
        host, port = self._start_device("error")
        result = ic.execute_interactive(host, port, "badcommand", step1_timeout=5, step2_timeout=5)
        self.assertFalse(result["ok"])
        self.assertIn("Error", result["error"])

    def test_evidence_write(self) -> None:
        """证据落盘：JSON 格式正确，含必要字段。"""
        host, port = self._start_device("normal")
        result = ic.execute_interactive(host, port, "save", confirm="y", step1_timeout=5, step2_timeout=10)

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = Path(tmp)
            path = ic.write_evidence("AR3", port, "save", result, evidence_dir)
            self.assertTrue(path.exists())
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["device"], "AR3")
            self.assertEqual(data["command"], "save")
            self.assertTrue(data["ok"])
            self.assertIn("echo_sha256", data)
            self.assertIn("timestamp", data)
            self.assertIn("full_echo", data)
            self.assertIn("saved successfully", data["full_echo"])

    def test_no_confirm_mode(self) -> None:
        """--no-confirm：只发命令，不等确认。"""
        host, port = self._start_device("normal")
        result = ic.execute_interactive(
            host, port, "display version", no_confirm=True, step1_timeout=5
        )
        self.assertTrue(result["ok"])
        self.assertIn("display version output", result["step1_echo"])

    def test_isolation_assertion(self) -> None:
        """隔离断言：巡检核心链不 import tools/interactive_cmd。"""
        scan_targets: list[Path] = []
        ensp_dir = ROOT / "ensp_inspect"
        if ensp_dir.is_dir():
            scan_targets.extend(ensp_dir.rglob("*.py"))
        for extra in ("core", "plugins"):
            d = ROOT / extra
            if d.is_dir():
                scan_targets.extend(d.rglob("*.py"))
        app = ROOT / "app.py"
        if app.is_file():
            scan_targets.append(app)
        scan_targets.extend(p for p in ROOT.glob("*.py") if p.is_file())
        # 排除非核心目录
        excluded = ("tests", "reports", "docs", ".temp", "archive",
                    "tools", "lab6_tools")
        scan_targets = [
            p
            for p in scan_targets
            if not any(part in excluded for part in p.parts)
        ]
        self.assertTrue(len(scan_targets) > 0, "应存在可扫描的核心源文件")
        violation = []
        for py in scan_targets:
            text = py.read_text(encoding="utf-8", errors="replace")
            if re.search(r"import\s+interactive_cmd|from\s+interactive_cmd", text):
                violation.append(str(py))
        self.assertEqual(violation, [], f"巡检核心链不应 import interactive_cmd: {violation}")


if __name__ == "__main__":
    unittest.main()
