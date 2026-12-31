# -*- coding: utf-8 -*-
"""v1.8.7 主线剩余标准采集命令测试：只验证声明与解析入口。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.mstp_audit import MstpAuditPlugin  # noqa: E402
from plugins.ospf_audit import (  # noqa: E402
    OspfAuditPlugin, _parse_interface_brief, _parse_ospf_error,
)
from plugins.vlan_audit import VlanAuditPlugin, _parse_display_vlan  # noqa: E402
from plugins.vrrp_audit import VrrpAuditPlugin, _parse_vrrp_state  # noqa: E402
from plugins.rip_audit import RipAuditPlugin, _parse_rip_statistics  # noqa: E402


class ConfigExtraV187Test(unittest.TestCase):
    def test_01_mstp_declaration(self):
        self.assertIn("display stp brief", MstpAuditPlugin.config_extra_commands)
        self.assertIn("display stp region-configuration",
                      MstpAuditPlugin.config_extra_commands)

    def test_02_ospf_declaration_and_parsers(self):
        self.assertIn("display ospf brief", OspfAuditPlugin.config_extra_commands)
        for command in ("display ospf peer", "display ospf interface",
                        "display ospf error"):
            self.assertIn(command, OspfAuditPlugin.runtime_commands)

        errors = _parse_ospf_error(
            "Bad hello packet: 2\nBad version: 0\n")
        self.assertEqual(errors["Bad hello packet"], 2)
        self.assertEqual(_parse_ospf_error(""), {})

        brief_text = "Area: 0\nGigabitEthernet0/0/0 1.1.1.1 0\n"
        entries = _parse_interface_brief(brief_text)
        self.assertTrue(entries)
        self.assertEqual(entries[0]["interface"], "GigabitEthernet0/0/0")

    def test_03_vlan_declaration(self):
        self.assertIn("display vlan", VlanAuditPlugin.config_extra_commands)
        self.assertIn("display port vlan", VlanAuditPlugin.runtime_commands)
        parsed = _parse_display_vlan(
            "GigabitEthernet0/0/1 access 10 --\n")
        self.assertEqual(parsed["GigabitEthernet0/0/1"], {10})

    def test_04_vrrp_brief_moved_to_config_extra(self):
        self.assertIn("display vrrp brief", VrrpAuditPlugin.config_extra_commands)
        self.assertIn("display vrrp", VrrpAuditPlugin.runtime_commands)
        states = _parse_vrrp_state(
            "Vlanif10 1 Master 10.0.0.254\n")
        self.assertEqual(states[("Vlanif10", 1)], "Master")

    def test_05_rip_statistics_declaration_and_parser(self):
        self.assertIn("display rip statistics", RipAuditPlugin.runtime_commands)
        counters = _parse_rip_statistics(
            "Updates sent: 12\nUpdates received: 8\n")
        self.assertEqual(counters["Updates sent"], 12)
        self.assertEqual(_parse_rip_statistics(None), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
