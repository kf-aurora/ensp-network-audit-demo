# -*- coding: utf-8 -*-
"""run.py 单元测试：拓扑解析、设备合并、快照隔离、报告与汇总（不连设备）。"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CLEAN = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 100
#
interface GigabitEthernet0/0/2
 port link-type trunk
 port trunk allow-pass vlan 2 to 4094
#
return
"""

BROKEN = CLEAN.replace(" port default vlan 100\n", "")

CONFIG = """\
backup_dir: D:/eNSP_Backup
defaults:
  device_type: huawei
  username: admin
  password: huawei
  timeout: 20
topologies:
  mstp_vrrp_exp:
    description: MSTP + VRRP 实验
    device_list:
      - name: SW1
        ip: 100.100.20.12
      - name: AR1
        ip: 100.100.20.20
  same_ip_other:
    description: 复用同一批地址的对照拓扑
    device_list:
      - name: SW1
        ip: 100.100.20.12
"""


def load_run():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("run_under_test", ROOT / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TopologyLoadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_run()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write_config(self, text=CONFIG):
        path = self.dir / "devices.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    # --- 加载与合并 ---

    def test_defaults_merged_into_device(self):
        """defaults 的字段合并进每台设备，name 不进 conn。"""
        _, defaults, topologies = self.mod.load_config_file(self.write_config())
        devices = self.mod.build_devices(defaults, "mstp_vrrp_exp", topologies["mstp_vrrp_exp"])
        conn = devices[0]["conn"]
        self.assertEqual(conn["username"], "admin")
        self.assertEqual(conn["device_type"], "huawei")
        self.assertEqual(conn["ip"], "100.100.20.12")
        self.assertNotIn("name", conn)

    def test_device_overrides_defaults(self):
        """设备级字段覆盖 defaults。"""
        path = self.write_config(
            "defaults:\n  username: admin\n  password: huawei\n"
            "topologies:\n  t1:\n    device_list:\n"
            "      - name: SW2\n        ip: 2.2.2.2\n        username: test\n        password: other\n"
        )
        _, defaults, topologies = self.mod.load_config_file(path)
        conn = self.mod.build_devices(defaults, "t1", topologies["t1"])[0]["conn"]
        self.assertEqual(conn["username"], "test")
        self.assertEqual(conn["password"], "other")

    def test_name_defaults_to_ip(self):
        """device_list 项只写 ip 时，设备名回退为 ip。"""
        path = self.write_config(
            "topologies:\n  t1:\n    device_list:\n      - ip: 3.3.3.3\n"
        )
        _, defaults, topologies = self.mod.load_config_file(path)
        device = self.mod.build_devices(defaults, "t1", topologies["t1"])[0]
        self.assertEqual(device["name"], "3.3.3.3")

    def test_missing_ip_raises(self):
        """缺 ip 必须硬失败，且指明拓扑与序号。"""
        path = self.write_config("topologies:\n  t1:\n    device_list:\n      - name: SW1\n")
        _, defaults, topologies = self.mod.load_config_file(path)
        with self.assertRaises(self.mod.ConfigError) as ctx:
            self.mod.build_devices(defaults, "t1", topologies["t1"])
        self.assertIn("t1", str(ctx.exception))
        self.assertIn("缺少 ip", str(ctx.exception))

    def test_empty_device_list_raises(self):
        """device_list 为空必须报错。"""
        path = self.write_config("topologies:\n  t1:\n    device_list: []\n")
        _, defaults, topologies = self.mod.load_config_file(path)
        with self.assertRaises(self.mod.ConfigError):
            self.mod.build_devices(defaults, "t1", topologies["t1"])

    def test_duplicate_ip_in_same_topology_raises(self):
        """同一拓扑内 IP 重复会导致快照互相覆盖，必须拒绝。"""
        path = self.write_config(
            "topologies:\n  t1:\n    device_list:\n      - name: A\n        ip: 1.1.1.1\n"
            "      - name: B\n        ip: 1.1.1.1\n"
        )
        _, defaults, topologies = self.mod.load_config_file(path)
        with self.assertRaises(self.mod.ConfigError) as ctx:
            self.mod.build_devices(defaults, "t1", topologies["t1"])
        self.assertIn("IP 重复", str(ctx.exception))

    def test_legacy_devices_structure_rejected(self):
        """旧版顶层 devices: 结构必须给出明确提示，而不是 KeyError。"""
        path = self.write_config("devices:\n  - name: SW1\n    ip: 1.1.1.1\n")
        with self.assertRaises(self.mod.ConfigError) as ctx:
            self.mod.load_config_file(path)
        self.assertIn("topologies", str(ctx.exception))

    # --- 拓扑选择 ---

    def test_unknown_topology_lists_choices(self):
        """未知拓扑：异常里带可选列表，不抛 KeyError。"""
        _, _, topologies = self.mod.load_config_file(self.write_config())
        with self.assertRaises(self.mod.TopologyError) as ctx:
            self.mod.resolve_topology(topologies, "nope")
        message = str(ctx.exception)
        self.assertIn("可选拓扑", message)
        self.assertIn("mstp_vrrp_exp", message)
        self.assertIn("same_ip_other", message)

    def test_unknown_topology_mentions_unconfigured_topo_file(self):
        """目录里有 .topo 但未配置时，提示里要点出来。"""
        topo_dir = self.dir / "topologies"
        topo_dir.mkdir()
        (topo_dir / "vrrp_lab.topo").write_text("<topo/>", encoding="utf-8")
        _, _, topologies = self.mod.load_config_file(self.write_config())
        with self.assertRaises(self.mod.TopologyError) as ctx:
            self.mod.resolve_topology(topologies, "vrrp_lab", topo_dir)
        self.assertIn("vrrp_lab", str(ctx.exception))
        self.assertIn("尚未配置", str(ctx.exception))

    def test_topo_suffix_is_stripped(self):
        """.topo 后缀应被自动去掉。"""
        _, _, topologies = self.mod.load_config_file(self.write_config())
        name, _ = self.mod.resolve_topology(topologies, "mstp_vrrp_exp.topo")
        self.assertEqual(name, "mstp_vrrp_exp")

    def test_same_ip_two_topologies_isolated(self):
        """同一 IP 出现在两个拓扑：各自独立解析，互不影响。"""
        _, defaults, topologies = self.mod.load_config_file(self.write_config())
        first = self.mod.build_devices(defaults, "mstp_vrrp_exp", topologies["mstp_vrrp_exp"])
        second = self.mod.build_devices(defaults, "same_ip_other", topologies["same_ip_other"])
        self.assertEqual(first[0]["conn"]["ip"], second[0]["conn"]["ip"])
        self.assertEqual(len(first), 2)
        self.assertEqual(len(second), 1)

    # --- 快照与报告 ---

    def test_latest_snapshot_scoped_to_topology(self):
        """快照查找只在本拓扑目录内，不跨拓扑串号。"""
        reports = self.dir / "reports"
        (reports / "topo_a" / "20260101-000000").mkdir(parents=True)
        (reports / "topo_b" / "20260102-000000").mkdir(parents=True)
        mine = reports / "topo_a" / "20260101-000000" / "1.1.1.1_config_20260101-000000.txt"
        other = reports / "topo_b" / "20260102-000000" / "1.1.1.1_config_20260102-000000.txt"
        mine.write_text("A", encoding="utf-8")
        other.write_text("B", encoding="utf-8")

        self.assertEqual(self.mod.latest_snapshot(reports, "topo_a", "1.1.1.1"), mine)
        self.assertEqual(self.mod.latest_snapshot(reports, "topo_b", "1.1.1.1"), other)
        self.assertIsNone(self.mod.latest_snapshot(reports, "topo_c", "1.1.1.1"))

    def test_write_device_report_keeps_original_fields(self):
        """单设备 JSON 仍保持 7 个原字段（不新增）。"""
        out = self.dir / "reports" / "mstp_vrrp_exp" / "20261120-140000"
        source = self.dir / "1.1.1.1_config.txt"
        source.write_text(BROKEN, encoding="utf-8")
        findings = self.mod.audit_text(BROKEN)
        json_path, md_path, payload = self.mod.write_device_report(
            out, "mstp_vrrp_exp", "SW1", "1.1.1.1", source, BROKEN, findings, "20261120-140000"
        )
        self.assertEqual(
            set(payload),
            {"generated_at", "device", "ip", "source", "config_sha256", "total", "findings"},
        )
        self.assertEqual(payload["total"], 1)
        self.assertEqual(json_path.name, "mstp_vrrp_exp_SW1_1.1.1.1_20261120-140000.json")
        self.assertEqual(md_path.name, "mstp_vrrp_exp_SW1_1.1.1.1_20261120-140000.md")
        self.assertTrue(json_path.exists())
        self.assertIn("| 现象 | 定位 | 修复建议 |", md_path.read_text(encoding="utf-8"))

    def test_audit_result_has_topology_fields(self):
        """audit_result.json 必须带 topology_name 与 description。"""
        out = self.dir / "reports" / "mstp_vrrp_exp" / "20261120-140000"
        payload = {"total": 0, "device": "SW1", "ip": "1.1.1.1"}
        path = self.mod.write_audit_result(out, "mstp_vrrp_exp", "MSTP + VRRP 实验", [payload], [], 2)
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["topology_name"], "mstp_vrrp_exp")
        self.assertEqual(document["description"], "MSTP + VRRP 实验")
        self.assertEqual(document["device_count"], 2)
        self.assertEqual(document["succeeded"], 1)
        self.assertEqual(len(document["devices"]), 1)

    # --- 端到端（离线）---

    def test_offline_run_writes_nested_reports(self):
        """--offline：读本拓扑快照，报告落在 reports/{topo}/{stamp}/。"""
        config = self.write_config()
        reports = self.dir / "reports"
        snapshot_dir = reports / "mstp_vrrp_exp" / "20261119-120000"
        snapshot_dir.mkdir(parents=True)
        (snapshot_dir / "100.100.20.12_config_20261119-120000.txt").write_text(CLEAN, encoding="utf-8")
        (snapshot_dir / "100.100.20.20_config_20261119-120000.txt").write_text(BROKEN, encoding="utf-8")

        code = self.mod.main(
            ["--topo", "mstp_vrrp_exp", "--offline", "--config", str(config), "--reports-dir", str(reports)]
        )
        self.assertEqual(code, 1)  # 有一台命中
        stamps = [path for path in (reports / "mstp_vrrp_exp").iterdir() if path.is_dir()]
        latest = max(stamps, key=lambda p: p.name)
        self.assertTrue((latest / "audit_result.json").exists())
        document = json.loads((latest / "audit_result.json").read_text(encoding="utf-8"))
        self.assertEqual(document["topology_name"], "mstp_vrrp_exp")
        self.assertEqual(document["total_findings"], 1)
        device_reports = [p for p in latest.glob("*.md") if p.name != "config_diff.md"]
        self.assertEqual(len(device_reports), 2)

    def test_same_second_runs_do_not_collide(self):
        """同一秒重复运行必须分目录，不能覆盖 audit_result.json。"""
        reports = self.dir / "reports"
        first, stamp1 = self.mod.unique_run_dir(reports, "t1", "20261120-140000")
        first.mkdir(parents=True)
        second, stamp2 = self.mod.unique_run_dir(reports, "t1", "20261120-140000")
        self.assertNotEqual(stamp1, stamp2)
        self.assertTrue(stamp2.startswith("20261120-140000-"))
        self.assertFalse(second.exists())

    def test_unknown_topology_returns_exit_code_2(self):
        """未知拓扑走友好退出码 2，不抛异常堆栈。"""
        config = self.write_config()
        code = self.mod.main(
            ["--topo", "nope", "--offline", "--config", str(config), "--reports-dir", str(self.dir / "reports")]
        )
        self.assertEqual(code, 2)


class LegacyEntryTest(unittest.TestCase):
    def test_audit_pipeline_shim_still_works(self):
        """旧入口 audit_pipeline.py 仍可导入，并转发到 run.main。"""
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        spec = importlib.util.spec_from_file_location("audit_pipeline_shim", ROOT / "audit_pipeline.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(callable(module.main))


if __name__ == "__main__":
    unittest.main(verbosity=2)
