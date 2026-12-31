# -*- coding: utf-8 -*-
"""MSTP 审计插件单元测试（单机配置 mock，不连设备）。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.base import BasePlugin  # noqa: E402
from plugins.mstp_audit import MstpAuditPlugin, audit_mstp, parse_mstp_config  # noqa: E402


def build_config(mode=True, bpdu=True, pathcost=True, root=True,
                 region=True, region_name=True, revision=True,
                 instances=("instance 1 vlan 10 20",), active=True,
                 edged=True, vlanif_access=False):
    lines = ["#", "sysname SW1", "#"]
    if mode:
        lines.append("stp mode mstp")
    if bpdu:
        lines.append("stp bpdu-protection")
    if pathcost:
        lines.append("stp pathcost-standard dot1t")
    if root:
        lines.append("stp root primary")
    lines.append("#")
    if region:
        lines.append("stp region-configuration")
        if region_name:
            lines.append(" region-name RG1")
        if revision:
            lines.append(" revision-level 1")
        for item in instances:
            lines.append(" " + item)
        if active:
            lines.append(" active region-configuration")
        lines.append("#")
    lines.append("interface GigabitEthernet0/0/1")
    lines.append(" port link-type access")
    lines.append(" port default vlan 10")
    if edged:
        lines.append(" stp edged-port enable")
    lines.append("#")
    if vlanif_access:
        lines.append("interface Vlanif10")
        lines.append(" port link-type access")
        lines.append("#")
    lines.append("return")
    lines.append("")
    return "\n".join(lines)


class MstpAuditTest(unittest.TestCase):
    def findings(self, text):
        return audit_mstp(text)

    def codes(self, text):
        return [item["missing"] for item in audit_mstp(text)]

    def find(self, text, code):
        return [item for item in audit_mstp(text) if code in item["missing"]]

    def test_01_clean_config_has_no_findings(self):
        self.assertEqual(audit_mstp(build_config()), [])

    def test_02_missing_stp_mode_hits_mstp_01(self):
        items = self.find(build_config(mode=False), "[MSTP-01]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("stp mode mstp", items[0]["missing"])

    def test_03_region_missing_name_and_revision_hits_mstp_01(self):
        items = self.find(build_config(region_name=False, revision=False), "[MSTP-01]")
        self.assertEqual(len(items), 1)
        self.assertIn("region-name", items[0]["missing"])
        self.assertIn("revision-level", items[0]["missing"])

    def test_04_vlan_mapped_to_two_instances_hits_mstp_02(self):
        text = build_config(instances=("instance 1 vlan 10 20", "instance 2 vlan 20"))
        items = self.find(text, "[MSTP-02]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertEqual(items[0]["interface"], "vlan 20")
        self.assertIn("instance 1", items[0]["missing"])
        self.assertIn("instance 2", items[0]["missing"])

    def test_05_access_without_edged_hits_mstp_03(self):
        items = self.find(build_config(edged=False), "[MSTP-03]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertEqual(items[0]["interface"], "GigabitEthernet0/0/1")

    def test_06_vlanif_access_is_skipped_by_mstp_03(self):
        items = self.find(build_config(edged=False, vlanif_access=True), "[MSTP-03]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["interface"], "GigabitEthernet0/0/1")

    def test_07_missing_root_hits_mstp_04(self):
        items = self.find(build_config(root=False), "[MSTP-04]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "info")

    def test_08_edge_without_bpdu_protection_hits_mstp_05(self):
        items = self.find(build_config(bpdu=False), "[MSTP-05]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("bpdu-protection", items[0]["missing"])

    def test_09_missing_pathcost_standard_hits_mstp_06(self):
        items = self.find(build_config(pathcost=False), "[MSTP-06]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")

    def test_10_region_without_active_hits_mstp_07(self):
        items = self.find(build_config(active=False), "[MSTP-07]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertEqual(items[0]["interface"], "stp region-configuration")

    def test_11_empty_instance_hits_mstp_08(self):
        text = build_config(instances=("instance 1 vlan 10 20", "instance 3 vlan"))
        items = self.find(text, "[MSTP-08]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "info")
        self.assertEqual(items[0]["interface"], "instance 3")

    def test_12_vlan_range_conflict_is_detected(self):
        text = build_config(instances=("instance 1 vlan 10 to 12", "instance 2 vlan 12"))
        items = self.find(text, "[MSTP-02]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["interface"], "vlan 12")

    def test_13_contract_and_plugin(self):
        text = build_config(mode=False, edged=False, bpdu=False, pathcost=False, root=False)
        findings = audit_mstp(text)
        self.assertTrue(findings)
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
            self.assertIn(item["type"], {"error", "warning", "info"})
        plugin = MstpAuditPlugin()
        self.assertIsInstance(plugin, BasePlugin)
        self.assertEqual(plugin.name, "mstp")
        self.assertEqual(plugin.execute(text), findings)

    def test_14_parse_facts(self):
        parsed = parse_mstp_config(build_config())
        self.assertEqual(parsed["stp_mode"], "mstp")
        self.assertTrue(parsed["region"]["active"])
        self.assertEqual(parsed["region"]["instances"]["1"], {10, 20})
        self.assertTrue(parsed["interfaces"]["GigabitEthernet0/0/1"]["edged"])

    def test_15_pure_l3_device_has_no_mstp_findings(self):
        """纯三层设备无任何 stp 配置：跳过全部 MSTP 审计。"""
        text = "\n".join([
            "#", "sysname AR1", "#",
            "interface GigabitEthernet0/0/0",
            " ip address 10.0.0.1 255.255.255.0",
            "#", "return", "",
        ])
        self.assertEqual(audit_mstp(text), [])

    def test_16_mode_mstp_without_region_still_reports_mstp_01(self):
        """交换机启用 mstp 但无 region 块：不跳过，正常输出 MSTP-01。"""
        text = "\n".join([
            "#", "sysname SW1", "#",
            "stp mode mstp", "#",
            "interface GigabitEthernet0/0/1",
            " port link-type access",
            " port default vlan 10",
            "#", "return", "",
        ])
        items = self.find(text, "[MSTP-01]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("region-configuration", items[0]["missing"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
