# -*- coding: utf-8 -*-
"""声明式补充配置采集测试：display acl all / display stp brief 优先解析与兜底。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.acl_baseline_audit import AclBaselineAuditPlugin  # noqa: E402
from plugins.mstp_audit import MstpAuditPlugin  # noqa: E402


def acl_config():
    return "\n".join([
        "#", "acl number 3000",
        " rule 5 permit ip source 10.0.0.0 0.0.0.255",
        "#", "interface GigabitEthernet0/0/1",
        " traffic-filter inbound acl 3000", "#", "return", "",
    ])


def acl_all_text():
    return "\n".join([
        "Advanced ACL 3000, 2 rules",
        " rule 5 deny ip source 10.0.0.0 0.0.0.255 "
        "destination 192.168.1.0 0.0.0.255",
        " rule 20 deny ip any any",
        "",
    ])


def mstp_config():
    return "\n".join([
        "#", "stp mode mstp", "stp region-configuration",
        " region-name RG1", " revision-level 1", " instance 1 vlan 10",
        " active region-configuration", "#",
        "interface GigabitEthernet0/0/1",
        " port link-type access", " port default vlan 10",
        " stp edged-port enable", "#", "return", "",
    ])


def stp_brief_text():
    return "\n".join([
        "MSTID  Port                       Role  STP State     Protection",
        " 0     GigabitEthernet0/0/1       DESI  FORWARDING    BPDU",
        "",
    ])


def find(items, code):
    return [item for item in items if code in item["missing"]]


class ConfigExtraCommandsTest(unittest.TestCase):
    def test_01_declared_commands(self):
        self.assertEqual(AclBaselineAuditPlugin.config_extra_commands,
                         ["display acl all"])
        self.assertEqual(MstpAuditPlugin.config_extra_commands,
                         ["display stp brief"])

    def test_02_acl_all_is_preferred(self):
        baseline = {"acls": [{
            "acl_id": 3000,
            "rules": [
                {"rule_id": 5, "action": "deny", "protocol": "ip",
                 "source": "10.0.0.0/24", "destination": "192.168.1.0/24"},
                {"rule_id": 20, "action": "deny", "protocol": "ip",
                 "source": "any", "destination": "any"},
            ],
        }]}
        findings = AclBaselineAuditPlugin().execute(
            acl_config(), baseline_cfg=baseline,
            runtime_facts={"display acl all": acl_all_text()})
        self.assertEqual(find(findings, "ACL-BASE-03"), [])
        self.assertEqual(find(findings, "ACL-BASE-01"), [])
        self.assertEqual(find(findings, "ACL-01"), [])

    def test_03_acl_empty_command_falls_back(self):
        findings = AclBaselineAuditPlugin().execute(
            acl_config(), runtime_facts={"display acl all": "   "})
        self.assertEqual(len(find(findings, "ACL-01")), 1)

    def test_04_stp_brief_is_preferred(self):
        without_runtime = MstpAuditPlugin().execute(mstp_config())
        self.assertEqual(len(find(without_runtime, "MSTP-05")), 1)

        with_runtime = MstpAuditPlugin().execute(
            mstp_config(),
            runtime_facts={"display stp brief": stp_brief_text()})
        self.assertEqual(find(with_runtime, "MSTP-05"), [])

    def test_05_stp_brief_empty_falls_back(self):
        findings = MstpAuditPlugin().execute(
            mstp_config(), runtime_facts={"display stp brief": ""})
        self.assertEqual(len(find(findings, "MSTP-05")), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
