# -*- coding: utf-8 -*-
"""ACL 基线审计单元测试：单机 ACL-01~05 + 基线 ACL-BASE-01~03。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.acl_baseline_audit import (  # noqa: E402
    AclBaselineAuditPlugin,
    _parse_acl_rules,
    audit_acl_baseline,
)


def build_config(acls, bindings=()):
    """acls: [(acl_id, [rule_line, ...])]；空列表表示空 ACL。"""
    lines = ["#", "sysname AR3", "#"]
    for acl_id, rules in acls:
        lines.append("acl number %s" % acl_id)
        for rule in rules:
            lines.append(" %s" % rule)
        lines.append("#")
    for acl_id in bindings:
        lines.append("interface GigabitEthernet0/0/1")
        lines.append(" traffic-filter inbound acl %s" % acl_id)
        lines.append("#")
    lines.extend(["return", ""])
    return "\n".join(lines)


def find(items, code):
    return [item for item in items if code in item["missing"]]


class AclBaselineSingleTest(unittest.TestCase):
    def test_01_basic_acl_and_wildcard_24(self):
        text = build_config(
            [(2000, ["rule 5 permit source 10.0.0.0 0.0.0.255"])],
            bindings=[2000],
        )
        acls = _parse_acl_rules(text)
        self.assertIn(2000, acls)
        rule = acls[2000][0]
        self.assertEqual(rule["protocol"], "ip")
        self.assertEqual(str(rule["source"]), "10.0.0.0/24")
        self.assertEqual(str(rule["destination"]), "0.0.0.0/0")
        self.assertEqual(find(audit_acl_baseline(text), "ACL-01"), [])

    def test_02_wildcard_16_and_24(self):
        text = build_config([(3000, [
            "rule 5 permit ip source 172.16.0.0 0.0.255.255 "
            "destination 10.0.0.0 0.0.0.255",
            "rule 10 deny ip any any",
        ])])
        rules = _parse_acl_rules(text)[3000]
        self.assertEqual(str(rules[0]["source"]), "172.16.0.0/16")
        self.assertEqual(str(rules[0]["destination"]), "10.0.0.0/24")

    def test_03_empty_acl_is_recorded_and_idle(self):
        text = build_config([(3002, [])])
        acls = _parse_acl_rules(text)
        self.assertIn(3002, acls)
        self.assertEqual(acls[3002], [])
        findings = audit_acl_baseline(text)
        self.assertEqual(len(find(items=findings, code="ACL-04")), 1)

    def test_04_acl01_advanced_only(self):
        advanced = build_config([(3000, ["rule 5 permit ip source 10.0.0.0 0.0.0.255"])])
        basic = build_config([(2000, ["rule 5 permit source 10.0.0.0 0.0.0.255"])])
        self.assertEqual(len(find(audit_acl_baseline(advanced), "ACL-01")), 1)
        self.assertEqual(find(audit_acl_baseline(basic), "ACL-01"), [])

    def test_05_acl02_duplicate_rule_id(self):
        text = build_config([(3000, [
            "rule 5 permit ip source 10.0.0.0 0.0.0.255",
            "rule 5 deny ip source 10.0.0.0 0.0.0.255",
            "rule 20 deny ip any any",
        ])])
        items = find(audit_acl_baseline(text), "ACL-02")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")

    def test_06_acl03_action_conflict(self):
        text = build_config([(3000, [
            "rule 5 permit tcp source 10.0.0.0 0.0.0.255 "
            "destination 192.168.1.0 0.0.0.255 destination-port eq 80",
            "rule 10 deny tcp source 10.0.0.0 0.0.0.255 "
            "destination 192.168.1.0 0.0.0.255 destination-port eq 80",
        ])])
        items = find(audit_acl_baseline(text), "ACL-03")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")

    def test_07_acl03_protocol_and_port_exclusion(self):
        text = build_config([(3000, [
            "rule 5 permit tcp source 10.0.0.0 0.0.0.255 "
            "destination 192.168.1.0 0.0.0.255 destination-port eq 80",
            "rule 10 deny udp source 10.0.0.0 0.0.0.255 "
            "destination 192.168.1.0 0.0.0.255 destination-port eq 53",
            "rule 20 deny tcp source 10.0.0.0 0.0.0.255 "
            "destination 192.168.1.0 0.0.0.255 destination-port eq 90",
        ])])
        self.assertEqual(find(audit_acl_baseline(text), "ACL-03"), [])

    def test_08_acl04_bound_and_unbound(self):
        text = build_config([
            (3000, ["rule 5 permit ip source 10.0.0.0 0.0.0.255",
                    "rule 10 deny ip any any"]),
            (3001, ["rule 5 permit ip source 10.0.1.0 0.0.0.255",
                    "rule 10 deny ip any any"]),
        ], bindings=[3000])
        items = find(audit_acl_baseline(text), "ACL-04")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["interface"], "ACL 3001")

    def test_09_acl05_ranges(self):
        text = build_config([
            (1999, ["rule 5 deny ip any any"]),
            (4000, []),
            (5000, []),
            (6000, []),
        ])
        acls = _parse_acl_rules(text)
        self.assertIn(4000, acls)
        self.assertIn(5000, acls)
        items = find(audit_acl_baseline(text), "ACL-05")
        self.assertEqual(len(items), 2)
        self.assertEqual({item["interface"] for item in items},
                         {"ACL 1999", "ACL 6000"})


class AclBaselineCompareTest(unittest.TestCase):
    def test_10_baseline_missing_redundant_inconsistent(self):
        text = build_config([
            (3000, [
                "rule 5 permit tcp source 10.0.0.0 0.0.0.255 "
                "destination 192.168.2.0 0.0.0.255 destination-port eq 80",
                "rule 15 permit ip source 10.0.0.15 0 destination 192.168.2.10 0",
                "rule 20 deny ip any any",
            ]),
        ], bindings=[3000])
        baseline = {
            "acls": [{
                "acl_id": 3000,
                "rules": [
                    {"rule_id": 5, "action": "permit", "protocol": "tcp",
                     "source": "10.0.0.0/24",
                     "destination": "192.168.1.0/24",
                     "destination_port": 80},
                    {"rule_id": 10, "action": "deny", "protocol": "ip",
                     "source": "any", "destination": "any"},
                    {"rule_id": 20, "action": "deny", "protocol": "ip",
                     "source": "any", "destination": "any"},
                ],
            }]
        }
        findings = audit_acl_baseline(text, baseline_cfg=baseline)
        self.assertEqual(len(find(findings, "ACL-BASE-01")), 1)
        self.assertEqual(len(find(findings, "ACL-BASE-02")), 1)
        self.assertEqual(len(find(findings, "ACL-BASE-03")), 1)
        self.assertIn("rule 10", find(findings, "ACL-BASE-01")[0]["missing"])
        self.assertIn("rule 15", find(findings, "ACL-BASE-02")[0]["missing"])
        self.assertIn("rule 5", find(findings, "ACL-BASE-03")[0]["missing"])

    def test_11_baseline_dict_acl_key_format(self):
        text = build_config([
            (3000, ["rule 5 permit ip source 10.0.0.0 0.0.0.255",
                    "rule 10 deny ip any any"]),
        ], bindings=[3000])
        baseline = {
            "3000": [
                {"rule_id": 5, "action": "permit", "protocol": "ip",
                 "source_ip": "10.0.0.0", "source_wildcard": "0.0.0.255",
                 "destination": "any"},
                {"rule_id": 10, "action": "deny", "protocol": "ip",
                 "source": "any", "destination": "any"},
            ]
        }
        self.assertEqual(audit_acl_baseline(text, baseline_cfg=baseline), [])

    def test_12_execute_contract_and_facts(self):
        text = build_config([
            (3000, ["rule 5 permit tcp source 10.0.0.0 0.0.0.255",
                    "rule 10 deny ip any any"]),
        ], bindings=[3000])
        sink = {}
        plugin = AclBaselineAuditPlugin()
        self.assertEqual(plugin.name, "acl_baseline")
        findings = plugin.execute(text, facts_sink=sink)
        self.assertTrue(all(set(item) == {"type", "interface", "missing", "suggestion"}
                            for item in findings))
        facts = sink["acl_baseline"]
        self.assertEqual(facts[0]["acl_id"], 3000)
        self.assertTrue(facts[0]["bound"])
        self.assertEqual(facts[0]["rules"][0]["source"], "10.0.0.0/24")

    def test_13_baseline_port_and_action_mismatch(self):
        text = build_config([
            (3000, [
                "rule 5 permit tcp source 10.0.0.0 0.0.0.255 "
                "destination 192.168.1.0 0.0.0.255 destination-port eq 80",
                "rule 10 deny ip any any",
            ]),
        ], bindings=[3000])
        baseline = {
            "acls": [{
                "acl_id": 3000,
                "rules": [
                    {"rule_id": 5, "action": "permit", "protocol": "tcp",
                     "source": "10.0.0.0/24",
                     "destination": "192.168.1.0/24",
                     "destination_port": 8080},
                    {"rule_id": 10, "action": "permit", "protocol": "ip",
                     "source": "any", "destination": "any"},
                ],
            }]
        }
        items = find(audit_acl_baseline(text, baseline_cfg=baseline), "ACL-BASE-03")
        self.assertEqual(len(items), 2)
        self.assertTrue(all(item["type"] == "error" for item in items))

    def test_14_route_policy_reference_is_not_idle(self):
        text = build_config([
            (2000, ["rule 10 permit source 192.168.1.0 0.0.0.255"]),
        ]).replace(
            "\nreturn\n",
            "\nroute-policy acl-import permit node 10\n"
            " if-match acl 2000\n#\nreturn\n",
        )
        sink = {}
        findings = audit_acl_baseline(text, facts_sink=sink)
        self.assertEqual(find(findings, "ACL-04"), [])
        fact = sink["acl_baseline"][0]
        self.assertEqual(fact["acl_id"], 2000)
        self.assertFalse(fact["bound"])
        self.assertTrue(fact["referenced"])
        self.assertEqual(fact["references"], ["route-policy"])

    def test_15_baseline_list_of_acl_groups(self):
        text = build_config([
            (3000, [
                "rule 10 permit ip source 10.0.0.0 0.0.0.255",
                "rule 20 deny ip any any",
            ]),
        ], bindings=[3000])
        baseline_cfg = [{
            "acl_id": 3000,
            "rules": [
                {"rule_id": 10, "action": "permit", "protocol": "ip",
                 "source": "10.0.0.0/24", "destination": "any"},
                {"rule_id": 30, "action": "deny", "protocol": "ip",
                 "source": "any", "destination": "any"},
            ],
        }]
        items = find(audit_acl_baseline(text, baseline_cfg=baseline_cfg),
                     "ACL-BASE-01")
        self.assertEqual(len(items), 1)
        self.assertIn("rule 30", items[0]["missing"])

    def test_16_baseline_action_mismatch_is_error(self):
        text = build_config([
            (3000, [
                "rule 10 deny ip source 10.0.0.0 0.0.0.255 "
                "destination 192.168.1.0 0.0.0.255",
                "rule 20 deny ip any any",
            ]),
        ], bindings=[3000])
        baseline = {
            "acls": [{
                "acl_id": 3000,
                "rules": [
                    {"rule_id": 10, "action": "permit", "protocol": "ip",
                     "source": "10.0.0.0/24",
                     "destination": "192.168.1.0/24"},
                    {"rule_id": 20, "action": "deny", "protocol": "ip",
                     "source": "any", "destination": "any"},
                ],
            }]
        }
        items = find(audit_acl_baseline(text, baseline_cfg=baseline), "ACL-BASE-03")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("动作", items[0]["missing"])
        self.assertIn("基线=permit", items[0]["missing"])
        self.assertIn("设备=deny", items[0]["missing"])

    def test_17_baseline_source_mismatch_is_error(self):
        text = build_config([
            (3000, [
                "rule 10 permit ip source 172.16.0.0 0.0.0.255 "
                "destination 192.168.1.0 0.0.0.255",
                "rule 20 deny ip any any",
            ]),
        ], bindings=[3000])
        baseline = {
            "acls": [{
                "acl_id": 3000,
                "rules": [
                    {"rule_id": 10, "action": "permit", "protocol": "ip",
                     "source": "10.0.0.0 0.0.0.255",
                     "destination": "192.168.1.0 0.0.0.255"},
                    {"rule_id": 20, "action": "deny", "protocol": "ip",
                     "source": "any", "destination": "any"},
                ],
            }]
        }
        items = find(audit_acl_baseline(text, baseline_cfg=baseline), "ACL-BASE-03")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("源网段", items[0]["missing"])
        self.assertIn("10.0.0.0/24", items[0]["missing"])
        self.assertIn("172.16.0.0/24", items[0]["missing"])

    def test_18_baseline_source_notation_does_not_false_positive(self):
        text = build_config([
            (3000, [
                "rule 10 permit ip source 10.0.0.0 0.0.0.255 "
                "destination 192.168.1.0 0.0.0.255",
                "rule 20 deny ip any any",
            ]),
        ], bindings=[3000])
        baseline = {
            "acls": [{
                "acl_id": 3000,
                "rules": [
                    {"rule_id": 10, "action": "permit", "protocol": "ip",
                     "source": "10.0.0.0/24",
                     "destination": "192.168.1.0 0.0.0.255"},
                    {"rule_id": 20, "action": "deny", "protocol": "ip",
                     "source": "any", "destination": "any"},
                ],
            }]
        }
        self.assertEqual(audit_acl_baseline(text, baseline_cfg=baseline), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
