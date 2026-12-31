# -*- coding: utf-8 -*-
"""声明式运行态审计测试：runtime_facts 为空、OSPF Full / 非 Full。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.ospf_audit import OspfAuditPlugin, audit_ospf  # noqa: E402
from plugins.vrrp_audit import VrrpAuditPlugin  # noqa: E402

CONFIG = "sysname R1\n"


def peer_text(state):
    return "\n".join([
        "interface 1.1.1.1 (GigabitEthernet0/0/0)",
        "Router ID: 2.2.2.2        Address: 1.1.1.2",
        "State: %s   Mode: NBR is Slave" % state,
        "",
    ])


class RuntimeAuditTest(unittest.TestCase):
    def find(self, items, code):
        return [item for item in items if code in item["missing"]]

    def test_01_runtime_facts_empty_skips_state(self):
        plugin = OspfAuditPlugin()
        findings = plugin.execute(CONFIG, runtime_facts={})
        self.assertEqual(findings, audit_ospf(CONFIG))
        self.assertEqual(self.find(findings, "OSPF-STATE-01"), [])

    def test_02_ospf_peer_full_is_clean(self):
        plugin = OspfAuditPlugin()
        findings = plugin.execute(
            CONFIG,
            runtime_facts={"display ospf peer": peer_text("Full")})
        self.assertEqual(self.find(findings, "OSPF-STATE-01"), [])

    def test_03_ospf_peer_non_full_is_error(self):
        plugin = OspfAuditPlugin()
        findings = plugin.execute(
            CONFIG,
            runtime_facts={"display ospf peer": peer_text("Init")})
        items = self.find(findings, "OSPF-STATE-01")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertEqual(set(items[0]),
                         {"type", "interface", "missing", "suggestion"})
        self.assertIn("Init", items[0]["missing"])

    def test_04_runtime_commands_declared(self):
        self.assertIn("display ospf peer", OspfAuditPlugin.runtime_commands)
        self.assertIn("display vrrp", VrrpAuditPlugin.runtime_commands)

    def test_05_vrrp_state_mismatch_is_error(self):
        state_text = "\n".join([
            "Vlanif10 | Virtual IP Address : 10.0.0.254",
            "  VRID : 1",
            "  State : Backup",
            "",
        ])
        plugin = VrrpAuditPlugin()
        findings = plugin.execute(
            "interface Vlanif10\n vrrp vrid 1 virtual-ip 10.0.0.254\n",
            runtime_facts={"display vrrp": state_text},
            baseline_cfg={"Vlanif10|1": "Master"})
        items = self.find(findings, "VRRP-STATE-01")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("Vlanif10", items[0]["interface"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
