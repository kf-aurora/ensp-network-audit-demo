# -*- coding: utf-8 -*-
"""v1.8.8 前缀列表 / 路由策略插件测试。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.prefix_list_audit import (  # noqa: E402
    PrefixListAuditPlugin, parse_prefix_list,
)
from plugins.route_policy_audit import (  # noqa: E402
    RoutePolicyAuditPlugin, parse_route_policy,
)

PREFIX_CONFIG = "\n".join([
    "#",
    "ip ip-prefix PL1 index 10 permit 10.0.0.0 8 ge 16 le 24",
    "ip ip-prefix PL1 index 20 deny 192.168.0.0 16",
    "#", "return", "",
])

PREFIX_DISPLAY = "\n".join([
    "ip-prefix PL1 index 10 permit 10.0.0.0 8 ge 16 le 24",
    "ip-prefix PL1 index 20 deny 192.168.0.0 16",
    "",
])

PREFIX_BASELINE = {
    "expected": [
        {"name": "PL1", "seq": 10, "action": "permit",
         "prefix": "10.0.0.0/8", "ge": 16, "le": 24},
    ],
}

RP_CONFIG = "\n".join([
    "#",
    "route-policy RP1 permit node 10",
    " if-match ip-prefix PL1",
    " if-match metric 100",
    " apply cost 200",
    "#", "return", "",
])

RP_DISPLAY = RP_CONFIG.replace("route-policy", "Route-policy")

RP_BASELINE = {
    "expected": [
        {"name": "RP1", "node": 10, "action": "permit",
         "if_match_ip_prefix": "PL1", "if_match_metric": 100,
         "apply_cost": 200},
    ],
}


def find(items, code):
    return [item for item in items if code in item["missing"]]


class PrefixListAuditTest(unittest.TestCase):
    def test_01_declaration(self):
        plugin = PrefixListAuditPlugin()
        self.assertEqual(plugin.name, "prefix_list")
        self.assertEqual(plugin.config_extra_commands, ["display ip ip-prefix"])
        self.assertEqual(plugin.runtime_commands, [])

    def test_02_parse(self):
        entries = parse_prefix_list(PREFIX_DISPLAY)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["name"], "PL1")
        self.assertEqual(entries[0]["seq"], 10)
        self.assertEqual(entries[0]["prefix"], "10.0.0.0/8")
        self.assertEqual(entries[0]["ge"], 16)
        self.assertEqual(entries[0]["le"], 24)
        self.assertEqual(entries[0]["action"], "permit")

    def test_03_special_command_preferred(self):
        findings = PrefixListAuditPlugin().execute(
            PREFIX_CONFIG, baseline_cfg=PREFIX_BASELINE,
            runtime_facts={"display ip ip-prefix": PREFIX_DISPLAY})
        self.assertEqual(findings, [])

    def test_04_empty_and_bad_fallback(self):
        plugin = PrefixListAuditPlugin()
        for display in ("", "Unrecognized command"):
            findings = plugin.execute(
                PREFIX_CONFIG, baseline_cfg=PREFIX_BASELINE,
                runtime_facts={"display ip ip-prefix": display})
            self.assertEqual(findings, [])

    def test_05_baseline_missing(self):
        baseline = {"expected": [
            {"name": "PL1", "seq": 30, "action": "permit",
             "prefix": "172.16.0.0/16"},
        ]}
        findings = PrefixListAuditPlugin().execute(PREFIX_CONFIG, baseline_cfg=baseline)
        self.assertEqual(len(find(findings, "PL-01")), 1)


class RoutePolicyAuditTest(unittest.TestCase):
    def test_06_declaration(self):
        plugin = RoutePolicyAuditPlugin()
        self.assertEqual(plugin.name, "route_policy")
        self.assertEqual(plugin.config_extra_commands, ["display route-policy"])
        self.assertEqual(plugin.runtime_commands, [])

    def test_07_parse(self):
        nodes = parse_route_policy(RP_DISPLAY)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["name"], "RP1")
        self.assertEqual(nodes[0]["node"], 10)
        self.assertEqual(nodes[0]["action"], "permit")
        self.assertIn("PL1", nodes[0]["if_match_ip_prefix"])
        self.assertIn(100, nodes[0]["if_match_metric"])
        self.assertIn("200", nodes[0]["applies"]["cost"])

    def test_08_special_command_preferred(self):
        findings = RoutePolicyAuditPlugin().execute(
            RP_CONFIG, baseline_cfg=RP_BASELINE,
            runtime_facts={"display route-policy": RP_DISPLAY})
        self.assertEqual(findings, [])

    def test_09_empty_and_bad_fallback(self):
        plugin = RoutePolicyAuditPlugin()
        for display in ("", "Unrecognized command"):
            findings = plugin.execute(
                RP_CONFIG, baseline_cfg=RP_BASELINE,
                runtime_facts={"display route-policy": display})
            self.assertEqual(findings, [])

    def test_10_baseline_missing(self):
        baseline = {"expected": [{"name": "RP9", "node": 10}]}
        findings = RoutePolicyAuditPlugin().execute(RP_CONFIG, baseline_cfg=baseline)
        self.assertEqual(len(find(findings, "RP-01")), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
