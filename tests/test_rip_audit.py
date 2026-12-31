# -*- coding: utf-8 -*-
"""RIP 插件测试：声明命令正常、空/异常兜底、开关关闭不执行状态逻辑。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.rip_audit import RipAuditPlugin  # noqa: E402

CONFIG = "\n".join([
    "#", "rip 1", " version 1", " network 10.0.0.0",
    " silent-interface GigabitEthernet0/0/2", "#", "return", "",
])

DISPLAY_RIP = "\n".join([
    "RIP process : 1",
    "RIP version : 2",
    "Network:",
    " 192.168.1.0/24",
    "Silent-interface:",
    " GigabitEthernet0/0/1",
    "",
])

ROUTE_TEXT = "192.168.1.0/24   0.0.0.0   0.0.0.0   RIP   100\n"


def find(items, code):
    return [item for item in items if code in item["missing"]]


class RipAuditTest(unittest.TestCase):
    def test_01_declared_commands(self):
        plugin = RipAuditPlugin()
        self.assertEqual(plugin.name, "rip")
        self.assertEqual(plugin.config_extra_commands, ["display rip"])
        self.assertEqual(plugin.runtime_commands, [
            "display ip routing-table protocol rip",
            "display rip neighbor",
        ])

    def test_02_display_rip_preferred(self):
        baseline = {
            "version": 2,
            "networks": ["192.168.1.0/24"],
            "silent_interfaces": ["GigabitEthernet0/0/1"],
        }
        sink = {}
        findings = RipAuditPlugin().execute(
            CONFIG, facts_sink=sink, baseline_cfg=baseline,
            runtime_facts={
                "display rip": DISPLAY_RIP,
                "display ip routing-table protocol rip": ROUTE_TEXT,
            })
        self.assertEqual(findings, [])
        self.assertEqual(sink["rip"]["version"], 2)
        self.assertEqual(sink["rip"]["networks"], ["192.168.1.0/24"])

    def test_03_empty_and_bad_display_fallback(self):
        baseline = {
            "version": 1,
            "networks": ["10.0.0.0/8"],
            "silent_interfaces": ["GigabitEthernet0/0/2"],
        }
        for display_text in ("", "Unrecognized command"):
            sink = {}
            findings = RipAuditPlugin().execute(
                CONFIG, facts_sink=sink, baseline_cfg=baseline,
                runtime_facts={"display rip": display_text})
            self.assertEqual(findings, [])
            self.assertEqual(sink["rip"]["version"], 1)
            self.assertEqual(sink["rip"]["networks"], ["10.0.0.0/8"])

    def test_04_runtime_off_skips_state(self):
        baseline = {"version": 1, "networks": ["10.0.0.0/8"]}
        findings = RipAuditPlugin().execute(
            CONFIG, baseline_cfg=baseline, runtime_facts={})
        self.assertEqual(find(findings, "RIP-STATE-01"), [])

    def test_05_display_rip_neighbor_fallback_demo(self):
        baseline = {"version": 1, "networks": ["192.168.1.0/24"]}
        findings = RipAuditPlugin().execute(
            CONFIG, baseline_cfg=baseline,
            runtime_facts={
                "display rip": "",
                "display ip routing-table protocol rip": "",
                "display rip neighbor": ROUTE_TEXT,
            })
        self.assertEqual(find(findings, "RIP-STATE-01"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
