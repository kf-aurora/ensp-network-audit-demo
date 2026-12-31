# -*- coding: utf-8 -*-
"""3 拓扑角色识别测试（离线、合成拓扑、不依赖 eNSP）。

覆盖：dual-exit 正反样例、dual-core 正反样例、MSTP 域分组、
OSPF 区域角色（backbone/ABR/normal）、证据不足留空不猜测、
输入非法 fail-closed。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import topology_roles  # noqa: E402


def _model():
    return {
        "network_meta": {"version": "v2", "name": "t", "description": ""},
        "devices": [
            {"name": "R1", "role": ["router"], "vendor": "huawei-ensp",
             "router_id": ""},
            {"name": "R2", "role": ["router"], "vendor": "huawei-ensp",
             "router_id": ""},
            {"name": "SW1", "role": ["access-switch"],
             "vendor": "huawei-ensp", "router_id": ""},
            {"name": "SW2", "role": ["access-switch"],
             "vendor": "huawei-ensp", "router_id": ""},
        ],
        "links": [
            {"name": "l1", "link_type": "p2p",
             "endpoint_a": {"device": "R1", "interface": "Ethernet0/0/0"},
             "endpoint_b": {"device": "SW1", "interface": "Ethernet0/0/1"},
             "ip_a": "203.0.113.1/30", "ip_b": "203.0.113.2/30"},
            {"name": "l2", "link_type": "p2p",
             "endpoint_a": {"device": "R2", "interface": "Ethernet0/0/0"},
             "endpoint_b": {"device": "SW1", "interface": "Ethernet0/0/2"},
             "ip_a": "203.0.113.5/30", "ip_b": "203.0.113.6/30"},
            {"name": "l3", "link_type": "p2p",
             "endpoint_a": {"device": "R2", "interface": "Ethernet0/0/1"},
             "endpoint_b": {"device": "SW2", "interface": "Ethernet0/0/1"},
             "ip_a": "203.0.113.9/30", "ip_b": "203.0.113.10/30"},
            {"name": "l4", "link_type": "p2p",
             "endpoint_a": {"device": "R1", "interface": "Ethernet0/0/1"},
             "endpoint_b": {"device": "R2", "interface": "Ethernet0/0/0"},
             "ip_a": "203.0.113.13/30", "ip_b": "203.0.113.14/30"},
        ],
        "vlans": [
            {"vlan_id": 100, "name": "SW1-SW2-100"},
            {"vlan_id": 101, "name": "SW1-only-101"},
        ],
        "ospf": [
            {"instance_id": 1, "device": "R1", "router_id": "",
             "areas": [{"area_id": 0,
                        "networks": ["203.0.113.0/30"]}]},
            {"instance_id": 1, "device": "R2", "router_id": "",
             "areas": [{"area_id": 0, "networks": ["203.0.113.4/30"]},
                       {"area_id": 1, "networks": ["192.0.2.0/24"]}]},
        ],
        "isis": [], "bgp": [], "vrrp": [], "bfd_sessions": [],
        "nat_static": [], "static_routes": [],
        "policy_objects": {"ip_prefix": [], "acl": [], "route_policy": []},
    }


class DualExitTestCase(unittest.TestCase):
    def test_positive(self):
        r = topology_roles.recognize_roles(_model())
        self.assertEqual(r["roles"]["SW1"]["dual_exit"]["verdict"],
                         "dual_exit")
        self.assertEqual(r["roles"]["SW1"]["dual_exit"]["exit_link_count"],
                         2)

    def test_negative_single_exit(self):
        r = topology_roles.recognize_roles(_model())
        self.assertEqual(r["roles"]["SW2"]["dual_exit"]["verdict"],
                         "single_exit")


class DualCoreTestCase(unittest.TestCase):
    def test_positive(self):
        r = topology_roles.recognize_roles(_model())
        self.assertEqual(r["roles"]["__dual_core__"]["verdict"],
                         "dual_core")
        self.assertEqual(r["roles"]["__dual_core__"]["core_device_count"],
                         2)
        self.assertIn("R2", r["roles"]["R1"]["dual_core"]["interconnects"])

    def test_negative_single_core(self):
        m = _model()
        m["devices"] = [d for d in m["devices"] if d["name"] != "R2"]
        m["links"] = [l for l in m["links"]
                      if "R2" not in (l["endpoint_a"]["device"],
                                     l["endpoint_b"]["device"])]
        r = topology_roles.recognize_roles(m)
        self.assertEqual(r["roles"]["__dual_core__"]["verdict"],
                         "single_core")


class MstpDomainTestCase(unittest.TestCase):
    def test_positive_domain(self):
        r = topology_roles.recognize_roles(_model())
        sw1 = r["roles"]["SW1"].get("mstp_domain")
        self.assertIsNotNone(sw1)
        self.assertIn("SW2", sw1["domain_id"])
        self.assertEqual(sw1["root_candidate"], "SW1")

    def test_negative_no_vlan_evidence(self):
        m = _model()
        m["vlans"] = []
        r = topology_roles.recognize_roles(m)
        self.assertNotIn("mstp_domain", r["roles"]["SW1"])
        self.assertTrue(any("mstp_domain 留空" in w for w in r["warnings"]))


class OspfAreaRoleTestCase(unittest.TestCase):
    def test_backbone_and_abr(self):
        r = topology_roles.recognize_roles(_model())
        self.assertEqual(r["roles"]["R1"]["ospf_area_role"]["verdict"],
                         "backbone")
        self.assertEqual(r["roles"]["R2"]["ospf_area_role"]["verdict"],
                         "abr")
        self.assertIn("1", r["roles"]["R2"]["ospf_area_role"]["area_ids"])

    def test_normal_area(self):
        m = _model()
        m["ospf"] = [{
            "instance_id": 1, "device": "R2", "router_id": "",
            "areas": [{"area_id": 2, "networks": ["192.0.2.0/24"]}],
        }]
        r = topology_roles.recognize_roles(m)
        self.assertEqual(r["roles"]["R2"]["ospf_area_role"]["verdict"],
                         "normal")

    def test_no_evidence_not_guessed(self):
        r = topology_roles.recognize_roles(_model())
        self.assertNotIn("ospf_area_role", r["roles"]["SW1"])
        self.assertTrue(any("SW1 无 OSPF 区域证据" in w
                            for w in r["warnings"]))


class InsufficientEvidenceTestCase(unittest.TestCase):
    def test_empty_model_no_guess(self):
        r = topology_roles.recognize_roles({
            "network_meta": {"version": "v2", "name": "empty"},
            "devices": [], "links": [], "vlans": [], "ospf": [],
            "isis": [], "bgp": [], "vrrp": [], "bfd_sessions": [],
            "nat_static": [], "static_routes": [],
            "policy_objects": {"ip_prefix": [], "acl": [], "route_policy": []},
        })
        self.assertEqual(r["roles"]["__dual_core__"]["verdict"],
                         "no_core_evidence")
        self.assertTrue(any("dual_core 留空" in w for w in r["warnings"]))
        self.assertTrue(any("mstp_domain 留空" in w for w in r["warnings"]))

    def test_invalid_model_rejected(self):
        with self.assertRaises(topology_roles.RoleError):
            topology_roles.recognize_roles("not-a-dict")


if __name__ == "__main__":
    unittest.main()
