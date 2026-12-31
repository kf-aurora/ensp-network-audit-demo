# -*- coding: utf-8 -*-
"""WP11-1 分级判据单测（审定口径 docs/wp11_1_risk_policy.md）。

- 映射表：14 模板全覆盖（低 5 / 中 3 / 高 6）；
- 未映射默认高（审定修正 a）；
- undo 前缀判高（审定修正 c）；
- vrrp：增量建组低、priority 变更中（审定修正 d）；
- isis_route_leak_v1 显式高（审定修正 b）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import risk_policy  # noqa: E402


class TestRiskClassification(unittest.TestCase):

    def test_low_templates(self):
        for tid in ("vlan_dhcp_basic_v1", "bfd_basic_v1", "nat_static_v1"):
            self.assertEqual(risk_policy.classify_risk(tid), "low", tid)

    def test_static_add_low(self):
        self.assertEqual(
            risk_policy.classify_risk("static_route_v1",
                                      ["ip route-static 10.0.0.0 24 10.10.1.1"]),
            "low")

    def test_static_undo_high(self):
        """审定修正 c：undo 删除/覆盖判高。"""
        self.assertEqual(
            risk_policy.classify_risk("static_route_v1",
                                      ["undo ip route-static 10.0.0.0 24"]),
            "high")

    def test_vrrp_group_creation_low(self):
        self.assertEqual(
            risk_policy.classify_risk("vrrp_basic_v1",
                                      ["vrrp vrid 10 virtual-ip 10.0.0.1"]),
            "low")

    def test_vrrp_priority_medium(self):
        """审定修正 d：priority 类变更归中。"""
        self.assertEqual(
            risk_policy.classify_risk("vrrp_basic_v1",
                                      ["vrrp vrid 10 priority 120"]),
            "medium")

    def test_medium_templates(self):
        for tid in ("ospf_basic_v1", "bgp_basic_v1", "isis_basic_v1"):
            self.assertEqual(risk_policy.classify_risk(tid), "medium", tid)

    def test_high_templates(self):
        for tid in ("gre_basic_v1", "ipsec_basic_v1", "acl_basic_v1",
                    "isis_route_leak_v1", "route_policy_v1",
                    "isis_filter_policy_v1", "ssh_local_user_v1"):
            self.assertEqual(risk_policy.classify_risk(tid), "high", tid)

    def test_unmapped_defaults_high(self):
        """审定修正 a：未映射模板默认高风险。"""
        self.assertEqual(risk_policy.classify_risk("some_new_template_v1"),
                         "high")
        self.assertEqual(risk_policy.classify_risk(""), "high")
        self.assertEqual(risk_policy.classify_risk(None), "high")

    def test_undo_overrides_low_template(self):
        """undo 规则凌驾映射表：低模板的 undo 也判高。"""
        self.assertEqual(
            risk_policy.classify_risk("vlan_dhcp_basic_v1",
                                      ["undo vlan 10"]), "high")

    def test_mapping_covers_all_registry(self):
        """映射表覆盖注册表全部模板（14 个，审定版）。"""
        from core.template_registry import TEMPLATE_META
        for tid in TEMPLATE_META:
            self.assertIn(tid, risk_policy.RISK_MAP,
                         "模板 %s 不在审定映射表（未映射默认高）" % tid)

    def test_risk_label(self):
        self.assertIn("自动", risk_policy.risk_label("low"))
        self.assertIn("一键", risk_policy.risk_label("medium"))
        self.assertIn("dry-run", risk_policy.risk_label("high"))


if __name__ == "__main__":
    unittest.main()
