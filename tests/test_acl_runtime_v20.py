# -*- coding: utf-8 -*-
"""v2.0 ACL 运行态动态审计测试。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.acl_baseline_audit import (  # noqa: E402
    AclBaselineAuditPlugin, _parse_acl_hit_stats,
)

CONFIG = "\n".join([
    "#",
    "acl number 3000",
    " rule 5 permit ip source 10.0.0.0 0.0.0.255",
    " rule 10 deny ip any any",
    "#",
    "interface GigabitEthernet0/0/1",
    " traffic-filter inbound acl 3000",
    "#", "return", "",
])

HITS = "\n".join([
    "ACL 3000, 2 rules",
    " rule 5 permit ip source 10.0.0.0 0.0.0.255 (0 matches)",
    " rule 10 deny ip any any (20000 matches)",
    "",
])


def find(items, code):
    return [item for item in items if code in item["missing"]]


class AclRuntimeTest(unittest.TestCase):
    def test_01_runtime_command_declared(self):
        plugin = AclBaselineAuditPlugin()
        self.assertEqual(plugin.config_extra_commands, ["display acl all"])
        self.assertIn("display acl running-packet-matches",
                      plugin.runtime_commands)

    def test_02_hit_stats_parser(self):
        stats = _parse_acl_hit_stats(HITS)
        self.assertEqual(stats, {3000: {5: 0, 10: 20000}})
        self.assertEqual(_parse_acl_hit_stats("Unrecognized command"), {})

    def test_03_dead_rule_and_high_hit(self):
        findings = AclBaselineAuditPlugin().execute(
            CONFIG,
            runtime_facts={"display acl running-packet-matches": HITS})
        dead = find(findings, "ACL-STATE-01")
        high = find(findings, "ACL-STATE-02")
        self.assertEqual(len(dead), 1)
        self.assertEqual(len(high), 1)
        self.assertTrue(all(item["type"] == "warning" for item in dead + high))
        self.assertIn("rule 5", dead[0]["interface"])
        self.assertIn("rule 10", high[0]["interface"])
        self.assertTrue(all(set(item) == {"type", "interface", "missing", "suggestion"}
                            for item in findings))

    def test_04_empty_runtime_keeps_baseline(self):
        baseline = {"acls": [{
            "acl_id": 3000,
            "rules": [
                {"rule_id": 99, "action": "permit", "protocol": "ip",
                 "source": "any", "destination": "any"},
            ],
        }]}
        findings = AclBaselineAuditPlugin().execute(
            CONFIG, baseline_cfg=baseline,
            runtime_facts={"display acl running-packet-matches": ""})
        self.assertEqual(len(find(findings, "ACL-BASE-01")), 1)
        self.assertEqual(find(findings, "ACL-STATE-01"), [])
        self.assertEqual(find(findings, "ACL-STATE-02"), [])

    def test_05_unsupported_runtime_falls_back(self):
        baseline = {"acls": [{
            "acl_id": 3000,
            "rules": [
                {"rule_id": 99, "action": "permit", "protocol": "ip",
                 "source": "any", "destination": "any"},
            ],
        }]}
        findings = AclBaselineAuditPlugin().execute(
            CONFIG, baseline_cfg=baseline,
            runtime_facts={
                "display acl running-packet-matches": "Error: Unrecognized command"})
        self.assertEqual(len(find(findings, "ACL-BASE-01")), 1)
        self.assertEqual(find(findings, "ACL-STATE-01"), [])
        self.assertEqual(find(findings, "ACL-STATE-02"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
