# -*- coding: utf-8 -*-
"""v1.8.6 配套采集命令测试：只验证解析入口，不新增审计规则。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.mstp_audit import (  # noqa: E402
    MstpAuditPlugin, _parse_stp_region_config,
)
from plugins.ospf_audit import OspfAuditPlugin, _parse_ospf_interfaces  # noqa: E402
from plugins.vlan_audit import VlanAuditPlugin, _parse_display_vlan  # noqa: E402
from plugins.vrrp_audit import VrrpAuditPlugin, _parse_vrrp_state  # noqa: E402


class ConfigExtraV186Test(unittest.TestCase):
    def test_01_declared_commands(self):
        self.assertIn("display stp region-configuration",
                      MstpAuditPlugin.config_extra_commands)
        self.assertIn("display ospf interface", OspfAuditPlugin.runtime_commands)
        self.assertIn("display port vlan", VlanAuditPlugin.runtime_commands)
        self.assertIn("display vrrp brief", VrrpAuditPlugin.runtime_commands)

    def test_02_mstp_region_parser(self):
        text = "\n".join([
            "Region name : RG1",
            "Revision level : 1",
            "Instance  VLAN Mapping",
            " 0       1-9,11-20",
            " 1       10",
            "Active region-configuration : Yes",
            "",
        ])
        parsed = _parse_stp_region_config(text)
        self.assertEqual(parsed["region_name"], "RG1")
        self.assertEqual(parsed["revision_level"], 1)
        self.assertTrue(parsed["active"])
        self.assertIn(10, parsed["instances"]["1"])
        self.assertEqual(_parse_stp_region_config("noise"), {
            "region_name": None, "revision_level": None,
            "instances": {}, "active": None})

    def test_03_ospf_interface_parser(self):
        text = "\n".join([
            "Interface: 1.1.1.1 (GigabitEthernet0/0/0)",
            "Timers: Hello 10, Dead 40",
            "State: Full",
            "",
        ])
        entries = _parse_ospf_interfaces(
            text, {"1.1.1.1": "GigabitEthernet0/0/0"})
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["hello"], 10)
        self.assertEqual(entries[0]["dead"], 40)

    def test_04_vlan_port_parser(self):
        text = "\n".join([
            "Port                 Type     PVID  VLAN List",
            "GigabitEthernet0/0/1 access   10    10",
            "GigabitEthernet0/0/2 trunk    1     1 10 20",
            "",
        ])
        parsed = _parse_display_vlan(text)
        self.assertEqual(parsed["GigabitEthernet0/0/1"], {10})
        self.assertEqual(parsed["GigabitEthernet0/0/2"], {1, 10, 20})

    def test_05_vrrp_brief_parser(self):
        text = "\n".join([
            "Interface          VRID  State       Virtual IP",
            "Vlanif10           1     Master      10.0.0.254",
            "Vlanif20           2     Backup      10.0.20.254",
            "",
        ])
        parsed = _parse_vrrp_state(text)
        self.assertEqual(parsed[("Vlanif10", 1)], "Master")
        self.assertEqual(parsed[("Vlanif20", 2)], "Backup")


if __name__ == "__main__":
    unittest.main(verbosity=2)
