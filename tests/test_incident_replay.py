# -*- coding: utf-8 -*-
""" G：事故迭代闭环——六类事故回放（零人工救场）。

每类事故输入 → 对应守卫自主拦住或结构化停报：
1. AC1 错口 → A 端口真值守卫拒；
2. 互联错口 → A 派生+核对；
3. PC 网关错口 → A 派生；
4. 误删路由 → D 高风险评估拒；
5. 重复写文件 → C 幂等跳过；
6. save busy → B 结构化停报；
7. DHCP 缺项 → E 渲染守卫拦。
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import (command_forms, route_guard, template_registry,  # noqa: E402
                  topo_link_truth as tlt, write_guard)

TOPO = Path(r"D:\wlan\wlan.topo")


class TestIncidentReplay(unittest.TestCase):
    """G：回放今天每起事故，守卫自主拦住。"""

    def setUp(self):
        self.table = tlt.TopoTruthTable.from_ensp_file(TOPO)
        self.tmp = Path(tempfile.mkdtemp(prefix="ir_"))

    def test_incident_1_ac1_wrong_port_blocked(self):
        """事故 1：AC1 trunk 配空口 GE0/0/2 → 拒（零下发）。"""
        verdict = tlt.check_rendered_ports(
            self.table, "AC1",
            ["interface GigabitEthernet0/0/2",
             " port link-type trunk"])
        self.assertFalse(verdict["allow"])

    def test_incident_2_interconnect_derived(self):
        """事故 2：AR1 互联口真值派生 GE0/0/1（非假设 GE0/0/0）。"""
        params = tlt.bind_template_ports(
            "wlan_ar1_route_v1",
            {"device": "AR1", "dest_network": "192.168.100.0",
             "dest_network_200": "192.168.200.0", "next_hop": "192.168.12.2"},
            self.table)
        self.assertEqual(params["interconnect_port"],
                         "GigabitEthernet0/0/1")

    def test_incident_3_pc_gateway_derived(self):
        """事故 3：PC 网关口真值派生（AR2 GE0/0/0、AR1 GE0/0/2）。"""
        self.assertEqual(
            tlt.derive_ports_from_truth(self.table, "AR2", "PC"),
            ["GigabitEthernet0/0/0"])
        self.assertEqual(
            tlt.derive_ports_from_truth(self.table, "AR1", "PC"),
            ["GigabitEthernet0/0/2"])

    def test_incident_4_misdelete_route_blocked(self):
        """事故 4：删 AC1→PC 网段路由 → 高风险须批准（结构化停报）。"""
        out = route_guard.assess_route_deletion(
            {"dest": "192.168.1.0/24", "next_hop": "192.168.100.1"},
            ["192.168.100.0/24"],
            protected_destinations=["192.168.1.0/24", "192.168.3.0/24"])
        self.assertEqual(out["risk"], route_guard.RISK_HIGH)
        self.assertTrue(out["approval_required"])

    def test_incident_5_rewrite_loop_skipped(self):
        """事故 5：重复写同一文件 → 幂等跳过（治死循环）。"""
        path = self.tmp / "loop.txt"
        first = write_guard.write_if_changed(path, "content")
        second = write_guard.write_if_changed(path, "content")
        self.assertTrue(first["written"])
        self.assertTrue(second["skipped"])

    def test_incident_6_dhcp_missing_select_blocked(self):
        """事故 6：DHCP 池配了但缺 select → 渲染守卫拦。"""
        orig = template_registry._build_commands
        template_registry._build_commands = lambda tid, p: [
            "dhcp enable",
            "interface G0/0/2.100",
            " ip address 192.168.100.1 255.255.255.0",
            "ip pool ap-pool",
            " network 192.168.100.0 mask 255.255.255.0",
            " gateway-list 192.168.100.1",
        ]
        try:
            with self.assertRaises(
                    template_registry.UnsupportedTemplateError) as ctx:
                template_registry.render_template(
                    "wlan_ar2_subif_dhcp_v1", {"device": "AR2"})
            self.assertIn("dhcp select", str(ctx.exception))
        finally:
            template_registry._build_commands = orig

    def test_incident_7_form_mismatch_suggests(self):
        """事故 7：命令形态错 → 出建议（历史成功形态）而非盲判不支持。"""
        out = command_forms.match_known_forms(
            ["radio-2g-profile name x", "security wpa2 psk TestPsk123"])
        self.assertEqual(len(out["unmatched"]), 2)
        self.assertIn("radio 0", out["suggestions"])
        self.assertIn("security wpa2 psk pass-phrase *** aes",
                      out["suggestions"])


if __name__ == "__main__":
    unittest.main()
