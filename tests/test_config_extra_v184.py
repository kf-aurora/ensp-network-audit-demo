# -*- coding: utf-8 -*-
"""v1.8.4 数据源分级测试：IP 标准兜底 + VLAN 配置权威/运行交叉校验。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.ip_baseline_audit import IpBaselineAuditPlugin  # noqa: E402
from plugins.vlan_audit import VlanAuditPlugin, ACCESS_MISSING  # noqa: E402

IP_CONFIG = "\n".join([
    "#", "interface GigabitEthernet0/0/0",
    " ip address 10.0.0.1 255.255.255.0", "#", "return", "",
])
IP_BRIEF = "\n".join([
    "Interface                         IP Address/Mask      Physical   Protocol",
    "GigabitEthernet0/0/0              10.0.9.1/24          up         up",
    "",
])
BASELINE = {"permitted_cidr": ["0.0.0.0/0"]}


def vlan_config(default_vlan=True):
    lines = ["#", "interface GigabitEthernet0/0/1", " port link-type access"]
    if default_vlan:
        lines.append(" port default vlan 10")
    lines.extend(["#", "return", ""])
    return "\n".join(lines)


VLAN_DISPLAY = "\n".join([
    "Port                 Type            Untagged      Tagged",
    "GigabitEthernet0/0/1 access          20            --",
    "",
])


def find(items, code):
    return [item for item in items if code in item["missing"]]


class DataSourcePriorityTest(unittest.TestCase):
    def test_01_declared_commands(self):
        self.assertEqual(IpBaselineAuditPlugin.config_extra_commands,
                         ["display ip interface brief"])
        self.assertEqual(VlanAuditPlugin.config_extra_commands, ["display vlan"])

    def test_02_ip_brief_preferred(self):
        sink = {}
        IpBaselineAuditPlugin().execute(
            IP_CONFIG, facts_sink=sink, baseline_cfg=BASELINE,
            runtime_facts={"display ip interface brief": IP_BRIEF})
        fact = sink["ip_baseline"][0]
        self.assertEqual(fact["ip"], "10.0.9.1")
        self.assertEqual(fact["prefix"], 24)
        self.assertEqual(fact["status"], "up")

    def test_03_ip_empty_brief_falls_back(self):
        sink = {}
        IpBaselineAuditPlugin().execute(
            IP_CONFIG, facts_sink=sink, baseline_cfg=BASELINE,
            runtime_facts={"display ip interface brief": ""})
        self.assertEqual(sink["ip_baseline"][0]["ip"], "10.0.0.1")

    def test_04_ip_bad_brief_falls_back(self):
        sink = {}
        IpBaselineAuditPlugin().execute(
            IP_CONFIG, facts_sink=sink, baseline_cfg=BASELINE,
            runtime_facts={"display ip interface brief": "garbage no columns"})
        self.assertEqual(sink["ip_baseline"][0]["ip"], "10.0.0.1")

    def test_05_vlan_config_authoritative_and_runtime_cross_check(self):
        findings = VlanAuditPlugin().execute(
            vlan_config(), runtime_facts={"display vlan": VLAN_DISPLAY})
        self.assertEqual(find(findings, ACCESS_MISSING), [])
        drift = find(findings, "VLAN-STATE-01")
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0]["type"], "warning")

    def test_06_vlan_no_runtime_keeps_static_findings(self):
        findings = VlanAuditPlugin().execute(vlan_config(default_vlan=False))
        self.assertEqual(len(find(findings, ACCESS_MISSING)), 1)
        self.assertEqual(find(findings, "VLAN-STATE-01"), [])

    def test_07_vlan_empty_runtime_is_ignored(self):
        findings = VlanAuditPlugin().execute(
            vlan_config(default_vlan=False),
            runtime_facts={"display vlan": ""})
        self.assertEqual(len(find(findings, ACCESS_MISSING)), 1)
        self.assertEqual(find(findings, "VLAN-STATE-01"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
