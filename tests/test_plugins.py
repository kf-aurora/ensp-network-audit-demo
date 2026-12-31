# -*- coding: utf-8 -*-
"""v1.2.2 插件化测试：继承契约、多态调度、注册表动态加载、CLI 任务选择。

全程离线：只做纯计算与 argparse 解析，不连设备、不写仓库 reports/。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins import PluginError, load_plugin, load_plugins, normalize_tasks  # noqa: E402
from plugins.base import BasePlugin  # noqa: E402
from plugins.config_diff import ConfigDiffPlugin  # noqa: E402
from plugins.ospf_audit import OspfAuditPlugin  # noqa: E402
from plugins.vlan_audit import VlanAuditPlugin  # noqa: E402

CLEAN = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 100
#
return
"""

BROKEN = CLEAN.replace(" port default vlan 100\n", "")


class PluginContractTest(unittest.TestCase):
    # --- 1 ---
    def test_01_plugins_inherit_base(self):
        """VlanAuditPlugin / ConfigDiffPlugin 必须继承 BasePlugin 并声明 name。"""
        for cls in (VlanAuditPlugin, ConfigDiffPlugin):
            self.assertTrue(issubclass(cls, BasePlugin))
        self.assertEqual(VlanAuditPlugin().name, "vlan")
        self.assertEqual(ConfigDiffPlugin().name, "diff")
        with self.assertRaises(NotImplementedError):
            BasePlugin().execute(CLEAN)

    # --- 2 ---
    def test_02_execute_is_polymorphic(self):
        """同一个 execute 接口，vlan 返回 findings，diff 返回行列表。"""
        plugins = load_plugins(("vlan", "diff"))

        findings = plugins["vlan"].execute(BROKEN)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "GigabitEthernet0/0/1")

        diff = plugins["diff"].execute("a\nb\n", "a\nc\n")
        self.assertTrue(any(line.startswith("-c") for line in diff))
        self.assertTrue(any(line.startswith("+b") for line in diff))
        self.assertEqual(plugins["diff"].execute("same", "same"), [])
        self.assertEqual(plugins["diff"].execute("same", None), [])

    # --- 3 ---
    def test_03_registry_dynamic_loading(self):
        """--tasks 短名经注册表动态加载；未知任务报错并给出可选列表。"""
        self.assertEqual(normalize_tasks("vlan, diff"), ("vlan", "diff"))
        self.assertEqual(normalize_tasks(" vlan , vlan "), ("vlan",))
        self.assertIsInstance(load_plugin("vlan"), VlanAuditPlugin)
        self.assertIsInstance(load_plugin("diff"), ConfigDiffPlugin)
        self.assertIsInstance(load_plugin("ospf"), OspfAuditPlugin)
        self.assertEqual(normalize_tasks("vlan, ospf"), ("vlan", "ospf"))
        with self.assertRaises(PluginError) as ctx:
            normalize_tasks("vlan,bgp")
        message = str(ctx.exception)
        self.assertIn("bgp", message)
        self.assertIn("ospf", message)
        with self.assertRaises(PluginError):
            normalize_tasks(",")

    # --- 4 ---
    def test_04_diff_plugin_keeps_every_line(self):
        """diff 不做任何行级过滤：只有注释行不同也必须比出来。"""
        old = "# 2026-11-24 10:00:00\nsysname SW1\nreturn\n"
        new = "# 2026-11-25 10:00:00\nsysname SW1\nreturn\n"
        diff = ConfigDiffPlugin().execute(new, old)
        self.assertTrue(any(line.startswith("-#") for line in diff))
        self.assertTrue(any(line.startswith("+#") for line in diff))
        self.assertTrue(diff[0].startswith("--- "))
        self.assertTrue(diff[1].startswith("+++ "))

    # --- 5 ---
    def test_05_cli_tasks_and_no_diff_semantics(self):
        """--tasks 默认 vlan,diff；--no-diff 语义不变。"""
        import run

        default_args = run.parse_args(["--topo", "mstp_vrrp_exp"])
        self.assertEqual(default_args.tasks, "vlan,diff")
        self.assertFalse(default_args.no_diff)
        self.assertFalse(default_args.clean)

        vlan_only = run.parse_args(["--topo", "mstp_vrrp_exp", "--tasks", "vlan", "--no-diff"])
        self.assertEqual(normalize_tasks(vlan_only.tasks), ("vlan",))
        self.assertTrue(vlan_only.no_diff)

        clean_args = run.parse_args(["--clean", "--apply", "--keep", "3"])
        self.assertTrue(clean_args.clean)
        self.assertTrue(clean_args.apply)
        self.assertEqual(clean_args.keep, 3)
        self.assertIsNone(clean_args.topo)


if __name__ == "__main__":
    unittest.main(verbosity=2)
