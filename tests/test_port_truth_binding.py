# -*- coding: utf-8 -*-
""" A：端口真值强制绑定（回放三起端口事故）。

- AC1 trunk 配 GE0/0/2（空口）→ 真值表核对拒；
- AR2/AR1 互联口错配 → 派生端口唯一 + 渲染核对；
- PC 网关错口（PC1 在 AR2 GE0/0/0、PC2 在 AR1 GE0/0/2）→ 派生+核对；
- 派生不出 → PORT_TRUTH_MISSING fail-closed，禁硬编码回退。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import template_registry, topo_link_truth as tlt  # noqa: E402

TOPO = Path(r"D:\wlan\wlan.topo")


def _table():
    return tlt.TopoTruthTable.from_ensp_file(TOPO)


class TestPortTruthBinding(unittest.TestCase):
    """A：端口真值强制绑定。"""

    def test_real_topo_parses(self):
        table = _table()
        # 批 5 实测端口真值（防真值表解析回归）
        self.assertTrue(table.has_link("AR2", "GigabitEthernet0/0/0"))   # PC1
        self.assertTrue(table.has_link("AR2", "GigabitEthernet0/0/1"))   # AR1
        self.assertTrue(table.has_link("AR2", "GigabitEthernet0/0/2"))   # LSW1
        self.assertTrue(table.has_link("AR1", "GigabitEthernet0/0/1"))   # AR2
        self.assertTrue(table.has_link("AR1", "GigabitEthernet0/0/2"))   # PC2
        self.assertTrue(table.has_link("AC1", "GigabitEthernet0/0/1"))   # LSW1

    def test_ac1_wrong_port_rejected(self):
        """事故回放 1：AC1 trunk 配 GE0/0/2（空口）→ 核对拒。"""
        table = _table()
        verdict = tlt.check_rendered_ports(
            table, "AC1",
            ["interface GigabitEthernet0/0/2",
             " port link-type trunk"])
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["signals"][0]["signal"],
                         tlt.SIGNAL_PORT_MAPPING_SUSPECT)

    def test_ac1_correct_port_allowed(self):
        """对照：AC1 trunk 配 GE0/0/1（真值口）→ 放行。"""
        table = _table()
        verdict = tlt.check_rendered_ports(
            table, "AC1",
            ["interface GigabitEthernet0/0/1",
             " port link-type trunk"])
        self.assertTrue(verdict["allow"])

    def test_ar2_subif_renders_against_truth(self):
        """AR2 子接口模板：渲染命令接口全部核对真值表通过。"""
        table = _table()
        params = tlt.bind_template_ports(
            "wlan_ar2_subif_dhcp_v1", {"device": "AR2"}, table)
        self.assertEqual(params["interconnect_port"],
                         "GigabitEthernet0/0/1")
        self.assertEqual(params["subif_parent"],
                         "GigabitEthernet0/0/2")
        rendered = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", params)
        verdict = tlt.check_rendered_ports(
            table, "AR2", rendered["commands"])
        self.assertTrue(verdict["allow"],
                        "渲染接口应全部在真值表：%s" % verdict["signals"])

    def test_ar1_interconnect_derived(self):
        """AR1 互联口从真值派生（事故回放 2：曾配错 GE0/0/0）。"""
        table = _table()
        params = tlt.bind_template_ports(
            "wlan_ar1_route_v1",
            {"device": "AR1", "dest_network": "192.168.100.0",
             "dest_network_200": "192.168.200.0", "next_hop": "192.168.12.2"},
            table)
        self.assertEqual(params["interconnect_port"],
                         "GigabitEthernet0/0/1")

    def test_missing_truth_fail_closed(self):
        """派生不出 → PORT_TRUTH_MISSING（禁硬编码回退）。"""
        table = _table()
        with self.assertRaises(tlt.PortTruthMissing) as ctx:
            tlt.bind_template_ports(
                "wlan_ar2_subif_dhcp_v1", {"device": "AR9"}, table)
        self.assertEqual(ctx.exception.signal,
                         tlt.SIGNAL_PORT_TRUTH_MISSING)

    def test_lsw_ports_derived(self):
        """LSW1 trunk 端口整体派生（事故回放 3：PC 网关错口同源）。"""
        table = _table()
        params = tlt.bind_template_ports(
            "wlan_lsw_trunk_v1",
            {"device": "LSW1"}, table)
        self.assertEqual(params["up_ports"], ["GigabitEthernet0/0/1"])
        self.assertEqual(params["ac_ports"], ["GigabitEthernet0/0/2"])
        self.assertEqual(len(params["ap_ports"]), 3)

    def test_pc_gateway_ports_derived(self):
        """PC 网关口派生：AR2→PC1 在 GE0/0/0、AR1→PC2 在 GE0/0/2。"""
        table = _table()
        ar2_pc = tlt.derive_ports_from_truth(table, "AR2", "PC")
        ar1_pc = tlt.derive_ports_from_truth(table, "AR1", "PC")
        self.assertEqual(ar2_pc, ["GigabitEthernet0/0/0"])
        self.assertEqual(ar1_pc, ["GigabitEthernet0/0/2"])

    def test_dispatch_guarded_zero_calls(self):
        """错口下发 → executor/transport 零调用（需求方条件②）。"""
        table = _table()
        calls = []
        out = tlt.dispatch_guarded(
            table, "AC1", "GigabitEthernet0/0/2",
            executor=lambda d, p: calls.append((d, p)),
            transport=lambda d, p: calls.append((d, p)))
        self.assertFalse(out["dispatched"])
        self.assertEqual(calls, [])
        self.assertEqual(out["guard"]["signals"][0]["signal"],
                         tlt.SIGNAL_PORT_MAPPING_SUSPECT)


if __name__ == "__main__":
    unittest.main()
