# -*- coding: utf-8 -*-
"""devices.yaml 配置加载单元测试（不连设备，不依赖 eNSP 在线）。"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_main():
    """v1.0_main.py 文件名带点，import 语句会语法报错，只能按路径加载。"""
    spec = importlib.util.spec_from_file_location("v10_main_under_test", ROOT / "v1.0_main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DevicesYamlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (ROOT / "devices.yaml").exists():
            raise unittest.SkipTest("缺少 devices.yaml，先由 devices.example.yaml 复制一份")
        cls.mod = load_main()
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def write(self, text):
        path = Path(self.tmp.name) / "devices.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_defaults_merged_into_device(self):
        """defaults 的字段应合并进每台设备，name 不进入 conn。"""
        path = self.write(
            "backup_dir: D:/eNSP_Backup\n"
            "defaults:\n"
            "  device_type: huawei\n"
            "  username: admin\n"
            "  password: huawei\n"
            "devices:\n"
            "  - name: SW1\n"
            "    ip: 1.1.1.1\n"
        )
        data, devices = self.mod.load_config(path)
        conn = devices[0]["conn"]
        self.assertEqual(conn["username"], "admin")
        self.assertEqual(conn["device_type"], "huawei")
        self.assertEqual(conn["ip"], "1.1.1.1")
        self.assertNotIn("name", conn)
        self.assertEqual(data["backup_dir"], "D:/eNSP_Backup")

    def test_device_overrides_defaults(self):
        """设备条目里的字段应覆盖 defaults 同名值。"""
        path = self.write(
            "defaults:\n"
            "  username: admin\n"
            "  timeout: 20\n"
            "devices:\n"
            "  - name: SW2\n"
            "    ip: 2.2.2.2\n"
            "    username: test\n"
            "    timeout: 30\n"
        )
        _, devices = self.mod.load_config(path)
        conn = devices[0]["conn"]
        self.assertEqual(conn["username"], "test")
        self.assertEqual(conn["timeout"], 30)

    def test_bool_false_stays_bool(self):
        """fast_cli: false 必须是布尔 False，不能变成字符串。"""
        path = self.write(
            "devices:\n"
            "  - name: SW3\n"
            "    ip: 3.3.3.3\n"
            "    fast_cli: false\n"
        )
        _, devices = self.mod.load_config(path)
        self.assertIs(devices[0]["conn"]["fast_cli"], False)

    def test_missing_file_raises(self):
        """清单文件不存在时必须硬失败，不静默回退。"""
        missing = Path(self.tmp.name) / "not_exist.yaml"
        with self.assertRaises(SystemExit) as ctx:
            self.mod.load_config(missing)
        self.assertIn("找不到设备清单", str(ctx.exception))

    def test_empty_devices_raises(self):
        """devices 列表为空时必须报错。"""
        path = self.write("devices: []\n")
        with self.assertRaises(SystemExit) as ctx:
            self.mod.load_config(path)
        self.assertIn("devices 列表", str(ctx.exception))

    def test_missing_name_raises(self):
        """设备缺少 name 时必须报错并指明原因。"""
        path = self.write("devices:\n  - ip: 4.4.4.4\n")
        with self.assertRaises(SystemExit) as ctx:
            self.mod.load_config(path)
        self.assertIn("缺少 name", str(ctx.exception))

    def test_missing_ip_raises(self):
        """设备缺少 ip 时必须报错并带上设备名。"""
        path = self.write("devices:\n  - name: SW4\n")
        with self.assertRaises(SystemExit) as ctx:
            self.mod.load_config(path)
        message = str(ctx.exception)
        self.assertIn("SW4", message)
        self.assertIn("缺少 ip", message)

    def test_repo_devices_yaml_parses(self):
        """仓库里真实的 devices.yaml 能解析（v1.2 起为 topologies 结构）。"""
        data, devices = self.mod.load_config(ROOT / "devices.yaml")
        self.assertTrue(data.get("topologies"))
        for topology in data["topologies"].values():
            self.assertTrue(topology.get("device_list"))
            for item in topology["device_list"]:
                self.assertIn("ip", item)
        self.assertTrue(str(data.get("backup_dir") or self.mod.BACKUP_DIR).strip())
        self.assertIsInstance(self.mod.RETRY_TIMES, int)
        self.assertIsInstance(self.mod.RETRY_WAIT, float)

    def test_topologies_only_file_does_not_crash(self):
        """只有 topologies、没有 devices 时，load_config 不能抛 SystemExit。"""
        path = self.write(
            "topologies:\n"
            "  t1:\n"
            "    device_list:\n"
            "      - ip: 1.1.1.1\n"
        )
        data, devices = self.mod.load_config(path)
        self.assertEqual(devices, [])
        self.assertIn("t1", data["topologies"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
