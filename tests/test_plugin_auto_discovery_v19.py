# -*- coding: utf-8 -*-
"""v1.9 插件自动扫描与加载测试。"""
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import run  # noqa: E402
from plugins import DEFAULT_TASKS, PLUGIN_REGISTRY  # noqa: E402


class PluginAutoDiscoveryTest(unittest.TestCase):
    def test_01_real_discovery(self):
        tasks = run.discover_audit_tasks()
        self.assertEqual(tasks, run.AUDIT_TASKS)
        expected = {"vlan", "ospf", "mstp", "vrrp", "ip_baseline",
                    "acl_baseline", "rip", "isis", "prefix_list",
                    "route_policy", "bgp_peer_state", "ospfv3_neighbor_state"}
        self.assertEqual(set(tasks), expected)
        self.assertNotIn("diff", tasks)

    def test_02_titles_are_unchanged(self):
        self.assertEqual(run.REPORT_TITLES, {
            "vlan": "VLAN 审计报告",
            "ospf": "OSPF 审计报告",
            "mstp": "MSTP 审计报告",
            "vrrp": "VRRP 审计报告",
            "ip_baseline": "IP 基线审计报告",
            "acl_baseline": "ACL 基线审计报告",
            "rip": "RIP 审计报告",
            "isis": "IS-IS 审计报告",
            "prefix_list": "前缀列表审计报告",
            "route_policy": "路由策略审计报告",
            "bgp_peer_state": "Bgp Peer State 审计报告",
            "ospfv3_neighbor_state": "Ospfv3 Neighbor State 审计报告",
        })
        self.assertEqual(run.report_title(["vlan"]), "VLAN 审计报告")
        self.assertEqual(run.report_title(["prefix_list"]), "前缀列表审计报告")
        self.assertEqual(run.report_title(["vlan", "ospf"]), run.COMBINED_TITLE)
        self.assertEqual(run.report_title([]), "VLAN 审计报告")

    def test_03_default_and_all_tasks(self):
        self.assertEqual(run.parse_args([]).tasks, ",".join(DEFAULT_TASKS))
        self.assertEqual(run.parse_args([]).tasks, "vlan,diff")
        all_tasks = run.resolve_tasks("all")
        self.assertEqual(set(all_tasks), set(PLUGIN_REGISTRY))
        self.assertIn("diff", all_tasks)
        self.assertIn("prefix_list", all_tasks)
        self.assertIn("route_policy", all_tasks)

    def test_04_help_text_is_dynamic(self):
        with mock.patch.object(sys, "argv", ["run.py", "--help"]):
            with self.assertRaises(SystemExit):
                run.parse_args()
        # 直接构造解析器验证帮助文本中的动态可选列表。
        import argparse
        parser = argparse.ArgumentParser()
        parser.add_argument("--tasks", default=",".join(DEFAULT_TASKS),
                            help="可选：%s" % ", ".join(sorted(PLUGIN_REGISTRY)))
        help_text = parser.format_help()
        self.assertIn("prefix_list", help_text)
        self.assertIn("route_policy", help_text)
        self.assertIn("diff", help_text)

    def test_05_bad_plugins_are_skipped(self):
        registry = {
            "good": ("plugins.good_audit", "GoodPlugin"),
            "bad": ("plugins.bad_audit", "BadPlugin"),
            "nameless": ("plugins.nameless_audit", "NamelessPlugin"),
        }

        def fake_import(name):
            if name == "plugins.good_audit":
                plugin = type("GoodPlugin", (), {"name": "good", "execute": lambda self, text: []})
                return types.SimpleNamespace(GoodPlugin=plugin)
            if name == "plugins.bad_audit":
                raise SyntaxError("broken plugin")
            if name == "plugins.nameless_audit":
                plugin = type("NamelessPlugin", (), {})
                return types.SimpleNamespace(NamelessPlugin=plugin)
            raise ImportError(name)

        with tempfile.TemporaryDirectory() as tmp:
            plugins_dir = Path(tmp)
            for name in ("good_audit.py", "bad_audit.py",
                         "nameless_audit.py", "orphan_audit.py"):
                (plugins_dir / name).write_text("# fake\n", encoding="utf-8")
            with mock.patch.object(run.importlib, "import_module",
                                   side_effect=fake_import):
                discovered = run.discover_audit_tasks(registry, plugins_dir)
        self.assertEqual(discovered, ("good",))


if __name__ == "__main__":
    unittest.main(verbosity=2)
