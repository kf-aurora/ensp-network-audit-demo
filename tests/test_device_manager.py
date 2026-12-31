# -*- coding: utf-8 -*-
"""device_manager 双连接模式测试：SSH 保持原逻辑，Telnet 走 eNSP 本地 Console。"""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import device_manager


class FakeV10:
    """替身：只负责生成 SSH 备份文件，不碰真实网络。"""

    def __init__(self, backup_dir):
        self.BACKUP_DIR = str(backup_dir)
        self.items = []

    def backup_one(self, item):
        self.items.append(item)
        ip = item["conn"]["ip"]
        Path(self.BACKUP_DIR).mkdir(parents=True, exist_ok=True)
        (Path(self.BACKUP_DIR) / ("%s_config.txt" % ip)).write_text("ssh-config", encoding="utf-8")
        return True


class FakeTelnetConnection:
    """替身：按页返回输出，记录写通道内容。"""

    def __init__(self, pages):
        self.pages = list(pages)
        self.writes = []
        self.timing = []
        self.disconnected = False

    def send_command_timing(self, command, **kwargs):
        self.timing.append(command)
        return ""

    def write_channel(self, data):
        self.writes.append(data)

    def read_channel(self):
        if self.pages:
            return self.pages.pop(0)
        return ""

    def disconnect(self):
        self.disconnected = True


class DeviceManagerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "reports"
        self.backup = Path(self.tmp.name) / "backup"

    def telnet_item(self, **conn):
        item = {"name": "AR1", "conn": {
            "ip": "127.0.0.1", "port": 2001, "protocol": "telnet",
            "username": "", "password": "",
        }}
        item["conn"].update(conn)
        return item

    def test_01_ssh_default_uses_v10_and_strips_protocol(self):
        """SSH（含缺省协议）走 v10.backup_one，protocol 不传给 netmiko。"""
        v10 = FakeV10(self.backup)
        item = {"name": "R1", "conn": {
            "ip": "100.100.20.1", "username": "admin", "password": "huawei",
            "protocol": "ssh",
        }}
        with mock.patch.object(device_manager, "_connect_telnet") as factory:
            text, snapshot, error = device_manager.collect_online(
                v10, item, self.out, "20260101-000000")

        self.assertIsNone(error)
        self.assertEqual(text, "ssh-config")
        self.assertEqual(snapshot.name, "100.100.20.1_config_20260101-000000.txt")
        self.assertEqual(len(v10.items), 1)
        self.assertNotIn("protocol", v10.items[0]["conn"])
        factory.assert_not_called()

    def test_02_telnet_connect_params(self):
        """Telnet 用 huawei_telnet + host/port + 空账号密码。"""
        connection = FakeTelnetConnection([
            "display current-configuration\r\n#\nsysname AR1\n<AR1>",
        ])
        with mock.patch.object(device_manager, "_connect_telnet", return_value=connection) as factory:
            text, error = device_manager.collect_telnet(self.telnet_item())

        params = factory.call_args.args[0]
        self.assertEqual(params["device_type"], "huawei_telnet")
        self.assertEqual(params["host"], "127.0.0.1")
        self.assertEqual(params["port"], 2001)
        self.assertEqual(params["username"], "")
        self.assertEqual(params["password"], "")
        self.assertIsNone(error)
        self.assertIn("sysname AR1", text)
        self.assertTrue(connection.disconnected)

    def test_03_telnet_fetches_config_without_screen_length(self):
        """Console 不支持 screen-length：不发送该命令，直接取配置并自动翻页。"""
        connection = FakeTelnetConnection([
            "display current-configuration\r\n#\nsysname CSW1\n",
            "interface Vlanif10\n ip address 192.168.10.1 255.255.255.0\n  ---- More ----",
            "return\n<CSW1>",
        ])
        with mock.patch.object(device_manager, "_connect_telnet", return_value=connection):
            text, error = device_manager.collect_telnet(self.telnet_item())

        self.assertEqual(connection.timing, [])
        self.assertEqual(connection.writes[0], "display current-configuration\r\n")
        self.assertIn(" ", connection.writes)
        self.assertIsNone(error)
        self.assertIn("return", text)
        self.assertNotIn("---- More ----", text)

    def test_04_telnet_snapshot_uses_connection_id(self):
        """同 IP 不同端口不能互相覆盖：快照/备份名带端口。"""
        connection = FakeTelnetConnection([
            "display current-configuration\r\n#\nsysname AR1\n<AR1>",
        ])
        v10 = FakeV10(self.backup)
        with mock.patch.object(device_manager, "_connect_telnet", return_value=connection):
            text, snapshot, error = device_manager.collect_online(
                v10, self.telnet_item(), self.out, "20260101-000000")

        self.assertIsNone(error)
        self.assertIn("sysname AR1", text)
        self.assertEqual(snapshot.name, "127.0.0.1_2001_config_20260101-000000.txt")
        self.assertEqual(snapshot.read_text(encoding="utf-8"), text)
        self.assertTrue((self.backup / "127.0.0.1_2001_config.txt").exists())
        self.assertNotEqual(
            device_manager.connection_id({"ip": "127.0.0.1", "port": 2001, "protocol": "telnet"}),
            device_manager.connection_id({"ip": "127.0.0.1", "port": 2002, "protocol": "telnet"}),
        )
        self.assertEqual(device_manager.connection_id({"ip": "100.100.20.1"}), "100.100.20.1")

    def test_05_telnet_without_port_returns_error(self):
        """telnet 模式缺 port：返回结构化错误，不抛异常。"""
        item = self.telnet_item()
        item["conn"].pop("port")
        text, error = device_manager.collect_telnet(item)
        self.assertIsNone(text)
        self.assertIn("telnet", error.lower())
        self.assertIn("port", error.lower())


class RunBuildDevicesTest(unittest.TestCase):
    """run.py 唯一性校验：同 IP 不同端口允许，同 IP 同端口拒绝。"""

    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "run_under_test_device_manager", ROOT / "run.py")
        self.run_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.run_mod)

    def test_06_same_ip_different_port_allowed(self):
        """eNSP 本地 Console：同 IP 不同端口是不同设备，必须允许。"""
        topology = {"device_list": [
            {"name": "AR1", "ip": "127.0.0.1", "port": 2001, "protocol": "telnet"},
            {"name": "AR2", "ip": "127.0.0.1", "port": 2002, "protocol": "telnet"},
        ]}
        devices = self.run_mod.build_devices({}, "t1", topology)
        self.assertEqual([item["name"] for item in devices], ["AR1", "AR2"])

        duplicate = {"device_list": [
            {"name": "AR1", "ip": "127.0.0.1", "port": 2001},
            {"name": "AR2", "ip": "127.0.0.1", "port": 2001},
        ]}
        with self.assertRaises(self.run_mod.ConfigError) as ctx:
            self.run_mod.build_devices({}, "t1", duplicate)
        self.assertIn("127.0.0.1", str(ctx.exception))
        self.assertIn("2001", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
