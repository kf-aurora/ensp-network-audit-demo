# -*- coding: utf-8 -*-
""" D：路由非环确定性校验（回放"误删 AC1→PC 网段路由"）。"""
import unittest

from core import route_guard


class TestRouteNonloop(unittest.TestCase):
    """D：确定性非环校验 + 删除高风险评估。"""

    def test_nonloop_next_hop_in_peer_direct(self):
        """非环：下一跳在对端直连网段内（AR2 直连 192.168.1.0/24）。"""
        out = route_guard.check_route_nonloop(
            {"dest": "192.168.1.0/24", "next_hop": "192.168.100.1"},
            ["192.168.100.0/24", "192.168.1.0/24"])
        self.assertTrue(out["nonloop"])

    def test_loop_suspected_when_not_in_direct(self):
        """疑似环：下一跳不在任何对端直连网段。"""
        out = route_guard.check_route_nonloop(
            {"dest": "10.10.0.0/16", "next_hop": "172.16.0.1"},
            ["192.168.100.0/24", "192.168.1.0/24"])
        self.assertFalse(out["nonloop"])

    def test_mask_form_supported(self):
        """掩码形态（非前缀长度）同样支持。"""
        out = route_guard.check_route_nonloop(
            {"dest": "192.168.1.0 255.255.255.0",
             "next_hop": "192.168.1.1"},
            ["192.168.1.0 255.255.255.0"])
        self.assertTrue(out["nonloop"])

    def test_misdelete_protected_rejected(self):
        """事故回放：删 AC1→192.168.1.0/24（PC 回包路径）→ 高风险须批准。"""
        out = route_guard.assess_route_deletion(
            {"dest": "192.168.1.0/24", "next_hop": "192.168.100.1"},
            ["192.168.100.0/24"],
            protected_destinations=["192.168.1.0/24",
                                    "192.168.3.0/24"])
        self.assertEqual(out["risk"], route_guard.RISK_HIGH)
        self.assertTrue(out["approval_required"])
        self.assertIn("须批准", out["reason"])

    def test_non_protected_deletion_low_risk(self):
        """非保护网段删除 → 低风险。"""
        out = route_guard.assess_route_deletion(
            {"dest": "10.0.0.0/8", "next_hop": "192.168.100.1"},
            ["192.168.100.0/24"],
            protected_destinations=["192.168.1.0/24"])
        self.assertEqual(out["risk"], route_guard.RISK_LOW)
        self.assertFalse(out["approval_required"])


if __name__ == "__main__":
    unittest.main()
