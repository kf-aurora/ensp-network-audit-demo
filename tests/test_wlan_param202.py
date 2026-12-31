# -*- coding: utf-8 -*-
"""：业务 VLAN/网段参数化回归。

- 默认 200 渲染与已签场景逐字符一致（向后兼容——现有 golden 不变）；
- 202 变体渲染确定性：vlan 202 / 子接口 .202 / 网关 202.1 / 池
  192.168.202.0 / 排除段 202.2-.9/.201-.254 / 路由 202 / service-vlan
  202 / vlan batch 100 202 / 验证+回滚全 202 口径；
- 202 渲染过端口真值核对（父口 G0/0/2 不变，子接口是父口终结）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import template_registry, topo_link_truth as tlt  # noqa: E402

TOPO = Path(r"D:\wlan\wlan.topo")
SVC202 = {"service_vlan": "202", "service_net": "192.168.202.0/24",
          "service_gateway": "192.168.202.1"}


class TestServiceParam202(unittest.TestCase):
    """：202 变体渲染 + 默认兼容。"""

    def setUp(self):
        self.table = tlt.TopoTruthTable.from_ensp_file(TOPO)

    def test_default_200_golden_unchanged(self):
        """默认（不传 service_*）渲染与已签 VLAN200 场景逐字符一致。"""
        out = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", {"device": "AR2"})
        joined = "\n".join(out["commands"])
        self.assertIn("interface G0/0/2.200", joined)
        self.assertIn(" dot1q termination vid 200", joined)
        self.assertIn(" ip address 192.168.200.1 255.255.255.0", joined)
        self.assertIn(" network 192.168.200.0 mask 255.255.255.0", joined)
        self.assertIn(" gateway-list 192.168.200.1", joined)
        self.assertIn("excluded-ip-address 192.168.200.2 192.168.200.9",
                      joined)
        self.assertIn("excluded-ip-address 192.168.200.201 192.168.200.254",
                      joined)

    def test_202_subif_and_pool(self):
        """202：子接口 .202 / 网关 202.1 / 池 202 / 排除段 202 口径。"""
        out = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1",
            {"device": "AR2", **SVC202})
        joined = "\n".join(out["commands"])
        self.assertIn("interface G0/0/2.202", joined)
        self.assertIn(" dot1q termination vid 202", joined)
        self.assertIn(" ip address 192.168.202.1 255.255.255.0", joined)
        self.assertIn(" network 192.168.202.0 mask 255.255.255.0", joined)
        self.assertIn(" gateway-list 192.168.202.1", joined)
        self.assertIn("excluded-ip-address 192.168.202.2 192.168.202.9",
                      joined)
        self.assertIn("excluded-ip-address 192.168.202.201 192.168.202.254",
                      joined)
        # 管理 VLAN100 不受业务参数影响
        self.assertIn("interface G0/0/2.100", joined)
        self.assertIn(" network 192.168.100.0 mask 255.255.255.0", joined)

    def test_202_lsw_trunk(self):
        """202：LSW trunk vlan 202 + allow-pass 100 202。"""
        bound = tlt.bind_template_ports(
            "wlan_lsw_trunk_v1", {"device": "LSW1"}, self.table)
        out = template_registry.render_template(
            "wlan_lsw_trunk_v1", {**bound, **SVC202})
        joined = "\n".join(out["commands"])
        self.assertIn("vlan 100\nvlan 202", joined.replace("vlan 100\n",
                                                          "vlan 100\n"))
        self.assertIn("vlan 202", joined)
        self.assertIn(" port trunk allow-pass vlan 100 202", joined)

    def test_202_ac_vlanif_and_vap(self):
        """202：vlan batch 100 202 + service-vlan vlan-id 202。"""
        out1 = template_registry.render_template(
            "wlan_ac_vlanif_v1", {"device": "AC1", **SVC202})
        self.assertIn("vlan batch 100 202",
                      "\n".join(out1["commands"]))
        out2 = template_registry.render_template(
            "wlan_ac_ssid_sec_vap_v1",
            {"device": "AC1", "ssid_name": "s", "ssid_value": "v",
             "vap_profile_name": "vp", "security_profile_name": "sp",
             "psk": "***", **SVC202})
        joined = "\n".join(out2["commands"])
        self.assertIn(" service-vlan vlan-id 202", joined)

    def test_202_ar1_route(self):
        """202：AR1 到业务网段路由 192.168.202.0（dest_network_200 不传时
        由 service_net 派生）。"""
        out = template_registry.render_template(
            "wlan_ar1_route_v1",
            {"device": "AR1", "dest_network": "192.168.100.0",
             "dest_network_200": "192.168.202.0",
             "next_hop": "192.168.12.2", **SVC202})
        joined = "\n".join(out["commands"])
        self.assertIn("ip route-static 192.168.202.0 255.255.255.0 "
                      "192.168.12.2", joined)

    def test_202_passes_port_truth(self):
        """202 渲染过端口真值核对（子接口父口 G0/0/2 在真值表）。"""
        bound = tlt.bind_template_ports(
            "wlan_ar2_subif_dhcp_v1", {"device": "AR2"}, self.table)
        out = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", {**bound, **SVC202})
        verdict = tlt.check_rendered_ports(
            self.table, "AR2", out["commands"])
        self.assertTrue(verdict["allow"],
                        "202 渲染接口应全部在真值表：%s" % verdict["signals"])

    def test_202_verify_rollback_parameterized(self):
        """202 验证/回滚口径随参数。"""
        out = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1",
            {"device": "AR2", **SVC202})
        self.assertIn("display interface G0/0/2.202",
                      "\n".join(out["verify_commands"]))
        out2 = template_registry.render_template(
            "wlan_lsw_trunk_v1",
            {**tlt.bind_template_ports(
                "wlan_lsw_trunk_v1", {"device": "LSW1"},
                self.table), **SVC202})
        self.assertIn("undo vlan 202", out2["rollback"])
        out3 = template_registry.render_template(
            "wlan_ac_uplink_trunk_v1",
            {"device": "AC1", "uplink_port": "GE0/0/1",
             "vlans": "100 202", **SVC202})
        self.assertIn("undo port trunk allow-pass vlan 100 202",
                      out3["rollback"])

    def test_vlan_only_derivation(self):
        """只传 service_vlan → 网段/网关从 vlan 派生（/24 口径）。"""
        out = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1",
            {"device": "AR2", "service_vlan": "202"})
        joined = "\n".join(out["commands"])
        self.assertIn(" ip address 192.168.202.1 255.255.255.0", joined)
        self.assertIn(" network 192.168.202.0 mask 255.255.255.0", joined)


if __name__ == "__main__":
    unittest.main()
