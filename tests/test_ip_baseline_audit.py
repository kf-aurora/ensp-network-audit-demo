# -*- coding: utf-8 -*-
"""IP 规划基线审计单元测试：单机 IP-01~05 + 跨设备 IP-CROSS-01~02。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.ip_baseline_audit import (  # noqa: E402
    IpBaselineAuditPlugin, audit_ip_baseline, cross_ip_baseline_check,
)

BASELINE = {
    "allowed_prefix": [24, 30],
    "permitted_cidr": ["10.0.0.0/8", "192.168.0.0/16"],
}


def build_config(interfaces=None, routes=()):
    """interfaces: [(name, ip, mask, vips, shutdown, vlan)]。"""
    lines = ["#", "sysname R1", "#"]
    for name, ip, mask, vips, shutdown, vlan in (interfaces or []):
        lines.append("interface %s" % name)
        if ip:
            lines.append(" ip address %s %s" % (ip, mask))
        if shutdown:
            lines.append(" shutdown")
        if vlan is not None:
            lines.append(" port default vlan %s" % vlan)
        for vrid, vip in (vips or []):
            lines.append(" vrrp vrid %s virtual-ip %s" % (vrid, vip))
        lines.append("#")
    for dest, mask, nexthop in routes:
        lines.append("ip route-static %s %s %s" % (dest, mask, nexthop))
    lines.extend(["return", ""])
    return "\n".join(lines)


def device_facts(text, baseline=None):
    sink = {}
    audit_ip_baseline(text, facts_sink=sink, baseline_cfg=baseline or BASELINE)
    return sink.get("ip_baseline") or []


class IpBaselineSingleTest(unittest.TestCase):
    def run_audit(self, text, baseline=None):
        return audit_ip_baseline(text, baseline_cfg=baseline if baseline is not None else BASELINE)

    def find(self, items, code):
        return [item for item in items if code in item["missing"]]

    def test_01_no_baseline_returns_empty(self):
        text = build_config(interfaces=[("GigabitEthernet0/0/0", "10.0.0.1", "255.255.255.0",
                                         [], False, None)])
        self.assertEqual(audit_ip_baseline(text, baseline_cfg=None), [])
        self.assertEqual(audit_ip_baseline(text, baseline_cfg={}), [])

    def test_02_ip_01_same_subnet_conflict(self):
        text = build_config(interfaces=[
            ("GigabitEthernet0/0/1", "10.0.0.1", "255.255.255.0", [], False, None),
            ("Vlanif10", "10.0.0.2", "255.255.255.0", [], False, None),
        ])
        items = self.find(self.run_audit(text), "[IP-01]")
        self.assertEqual(len(items), 2)
        self.assertTrue(all(item["type"] == "error" for item in items))
        self.assertIn("10.0.0.0/24", items[0]["missing"])

    def test_03_ip_02_prefix_not_allowed(self):
        text = build_config(interfaces=[("GigabitEthernet0/0/1", "10.0.0.1",
                                         "255.255.255.128", [], False, None)])
        items = self.find(self.run_audit(text), "[IP-02]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("/25", items[0]["missing"])

    def test_04_ip_03_vlanif_vrrp_without_ip(self):
        text = build_config(interfaces=[("Vlanif20", None, None,
                                         [(1, "10.0.20.254")], False, None)])
        items = self.find(self.run_audit(text), "[IP-03]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertEqual(items[0]["interface"], "Vlanif20")

    def test_05_ip_04_static_route_nexthop_outside_direct(self):
        text = build_config(
            interfaces=[("GigabitEthernet0/0/0", "10.0.0.1", "255.255.255.0", [], False, None)],
            routes=[
                ("192.168.2.0", "255.255.255.0", "172.16.0.1"),
                ("192.168.3.0", "255.255.255.0", "10.0.0.254"),
                ("0.0.0.0", "0.0.0.0", "10.0.0.254"),
                ("192.168.4.0", "255.255.255.0", "NULL0"),
            ],
        )
        items = self.find(self.run_audit(text), "[IP-04]")
        self.assertEqual(len(items), 1)
        self.assertIn("172.16.0.1", items[0]["missing"])

    def test_06_ip_05_outside_permitted_cidr(self):
        text = build_config(interfaces=[("GigabitEthernet0/0/0", "172.16.0.1",
                                         "255.255.255.0", [], False, None)])
        items = self.find(self.run_audit(text), "[IP-05]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("172.16.0.1", items[0]["missing"])

    def test_07_facts_sink_separates_vip_and_interface_ip(self):
        text = build_config(interfaces=[
            ("Vlanif10", "10.0.10.1", "255.255.255.0", [(1, "10.0.10.254")], False, None),
            ("GigabitEthernet0/0/1", None, None, [], True, 20),
        ])
        facts = device_facts(text)
        vlanif = [row for row in facts if row["interface"] == "Vlanif10"][0]
        physical = [row for row in facts if row["interface"] == "GigabitEthernet0/0/1"][0]
        self.assertEqual(vlanif["ip"], "10.0.10.1")
        self.assertEqual(vlanif["prefix"], 24)
        self.assertEqual(vlanif["vlan"], 10)
        self.assertTrue(vlanif["has_vrrp"])
        self.assertEqual(vlanif["virtual_ips"], ["10.0.10.254"])
        self.assertIsNone(physical["ip"])
        self.assertEqual(physical["status"], "down")
        self.assertEqual(physical["vlan"], 20)

    def test_08_plugin_contract(self):
        text = build_config(interfaces=[("GigabitEthernet0/0/0", "10.0.0.1",
                                         "255.255.255.128", [], False, None)])
        items = self.run_audit(text)
        self.assertTrue(items)
        for item in items:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
        plugin = IpBaselineAuditPlugin()
        self.assertEqual(plugin.name, "ip_baseline")
        self.assertEqual(plugin.execute(text, baseline_cfg=BASELINE), items)


class IpBaselineCrossTest(unittest.TestCase):
    def cross(self, all_facts):
        return cross_ip_baseline_check(all_facts)

    def find(self, items, code):
        return [item for item in items if code in item["missing"]]

    def test_09_cross_01_duplicate_interface_ip(self):
        config = build_config(interfaces=[("Vlanif10", "10.0.10.1", "255.255.255.0",
                                           [], False, None)])
        all_facts = {"R1": device_facts(config), "R2": device_facts(config)}
        result = self.cross(all_facts)
        self.assertEqual(set(result), {"R1", "R2"})
        for device in ("R1", "R2"):
            items = self.find(result[device], "[IP-CROSS-01]")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["type"], "error")
            self.assertIn("接口IP", items[0]["missing"])

    def test_10_cross_01_vip_vs_interface_ip(self):
        a = device_facts(build_config(interfaces=[
            ("Vlanif10", "10.0.10.1", "255.255.255.0", [(1, "10.0.99.1")], False, None)]))
        b = device_facts(build_config(interfaces=[
            ("GigabitEthernet0/0/1", "10.0.99.1", "255.255.255.0", [], False, None)]))
        result = self.cross({"R1": a, "R2": b})
        self.assertEqual(set(result), {"R1", "R2"})
        self.assertIn("VRRP VIP", result["R1"][0]["missing"])
        self.assertIn("接口IP", result["R2"][0]["missing"])

    def test_11_cross_02_vip_mismatch(self):
        a = device_facts(build_config(interfaces=[
            ("Vlanif10", "10.0.10.1", "255.255.255.0", [(1, "10.0.10.254")], False, None)]))
        b = device_facts(build_config(interfaces=[
            ("Vlanif10", "10.0.10.2", "255.255.255.0", [(1, "10.0.10.253")], False, None)]))
        result = self.cross({"R1": a, "R2": b})
        self.assertEqual(set(result), {"R1", "R2"})
        for device in ("R1", "R2"):
            items = self.find(result[device], "[IP-CROSS-02]")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["type"], "error")
            self.assertIn("10.0.10.254", items[0]["missing"])
            self.assertIn("10.0.10.253", items[0]["missing"])

    def test_12_cross_02_same_vip_is_clean(self):
        config = build_config(interfaces=[("Vlanif10", "10.0.10.1", "255.255.255.0",
                                           [(1, "10.0.10.254")], False, None)])
        own = device_facts(config)
        other = device_facts(build_config(interfaces=[
            ("Vlanif10", "10.0.10.2", "255.255.255.0", [(1, "10.0.10.254")], False, None)]))
        result = self.cross({"R1": own, "R2": other})
        self.assertEqual(self.find(result.get("R1", []), "[IP-CROSS-02]"), [])
        self.assertEqual(self.find(result.get("R2", []), "[IP-CROSS-02]"), [])

    def test_13_cross_single_device_is_clean(self):
        facts = device_facts(build_config(interfaces=[
            ("Vlanif10", "10.0.10.1", "255.255.255.0", [(1, "10.0.10.254")], False, None)]))
        self.assertEqual(self.cross({"R1": facts}), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
