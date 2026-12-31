# -*- coding: utf-8 -*-
""" 双 SSID 混合转发模板回归。

- 六新模板渲染确定性（forward-mode 参数化 / 双 vap / SW1 L3+双池 /
  Router VLAN200 互联 / AC DHCP / radio 双 vap 绑定）；
- 渲染过端口真值核对（①表口径真值表）；
- PSK 占位保留（进程内注入口径，测试不落真实秘密）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import template_registry as tr  # noqa: E402
from core import topo_link_truth as tlt  # noqa: E402

CORRECTED_LINKS = [
    ("Router", 0, "SW1", 2), ("AC1", 0, "SW1", 1),
    ("SW1", 0, "SW2", 2), ("SW2", 0, "AP1", 0), ("SW2", 1, "AP2", 0),
]


def _table():
    stale = tlt.TopoTruthTable.from_ensp_file(
        Path(r"D:\双业务wlan\双业务wlan.topo"))
    return tlt.TopoTruthTable(stale.layouts, CORRECTED_LINKS)


SSID_PROFS = [
    {"ssid_name": "work", "ssid_value": "work",
     "security_profile_name": "work-sec", "vap_profile_name": "vap-work",
     "psk": "${WLAN_PSK_WORK}", "forward_mode": "tunnel",
     "service_vlan": "101"},
    {"ssid_name": "guest", "ssid_value": "guest",
     "security_profile_name": "guest-sec", "vap_profile_name": "vap-guest",
     "psk": "${WLAN_PSK_GUEST}", "forward_mode": "direct-forward",
     "service_vlan": "102"},
]


class TestMixedTemplates(unittest.TestCase):
    """：混合转发模板渲染 + 真值守卫。"""

    def setUp(self):
        self.table = _table()

    def _render(self, tid, params):
        out = tr.render_template(tid, params)
        verdict = tlt.check_rendered_ports(self.table, params["device"],
                                          out["commands"])
        self.assertTrue(verdict["allow"],
                        "%s 端口真值核对失败：%s" % (tid, verdict["signals"]))
        return out

    def test_sw2_trunk_ports_and_pvid(self):
        """SW2 trunk：上联 GE0/0/3 + AP 口 pvid 100。"""
        out = self._render("wlan_mixed_sw2_trunk_v1",
                           {"device": "SW2", "uplink_port": "GE0/0/3",
                            "ap_ports": ["GE0/0/1", "GE0/0/2"],
                            "vlans": "100 101 102"})
        joined = "\n".join(out["commands"])
        self.assertIn("interface GigabitEthernet0/0/3", joined)
        self.assertIn("interface GigabitEthernet0/0/1", joined)
        self.assertIn("port trunk pvid vlan 100", joined)
        self.assertIn("port trunk allow-pass vlan 100 101 102", joined)

    def test_sw1_l3_and_dual_pools(self):
        """SW1：Vlanif101/102 网关 .254 + 双池 + Vlanif200 .1/30。

        实测记档（2026-12-30）：模拟器要求视图跳转显式 quit（GE 接口
        视图 → 系统视图 → Vlanif 视图），模板缺 quit 时 interface
        Vlanif101 报 Wrong parameter——断言补 quit 链。
        """
        out = self._render("wlan_mixed_sw1_l3_dhcp_v1",
                           {"device": "SW1", "sw2_port": "GE0/0/1",
                            "ac_port": "GE0/0/2", "router_port": "GE0/0/3"})
        joined = "\n".join(out["commands"])
        self.assertIn("dhcp enable", joined)          # 全局前置在 select 前
        self.assertIn("ip address 192.168.101.254 255.255.255.0", joined)
        self.assertIn("ip address 192.168.102.254 255.255.255.0", joined)
        self.assertIn("ip address 192.168.200.1 255.255.255.252", joined)
        self.assertIn("ip pool work-pool", joined)
        self.assertIn("ip pool guest-pool", joined)
        self.assertIn("port default vlan 200", joined)  # access 互联口
        # 视图卫生：每个 GE 接口块后 quit，Vlanif 块后 quit（进池前）
        self.assertIn("interface GigabitEthernet0/0/1", joined)
        self.assertRegex(joined,
                         r"interface GigabitEthernet0/0/1[\s\S]*?quit[\s\S]*?"
                         r"interface Vlanif101")

    def test_router_vlan200_interconnect(self):
        """Router：L3 直连 GE0/0/0 .2/30（需求方确认不配 port vlan）。"""
        out = self._render("wlan_mixed_router_vlan200_v1",
                           {"device": "Router", "uplink_port": "GE0/0/0"})
        joined = "\n".join(out["commands"])
        self.assertIn("interface GigabitEthernet0/0/0", joined)
        self.assertIn("ip address 192.168.200.2 255.255.255.252", joined)
        self.assertNotIn("port link-type access", joined)
        self.assertNotIn("port default vlan 200", joined)

    def test_ac_dhcp_three_piece(self):
        """AC DHCP 三件套：enable + network/gateway-list + select global。

        实测记档（2026-12-30）：eNSP AC6605 option 43 只支持 hex
        （ascii 报 'only supports hex type'）——断言同步改 hex。
        """
        out = self._render("wlan_mixed_ac_dhcp_v1", {"device": "AC1"})
        joined = "\n".join(out["commands"])
        self.assertIn("dhcp enable", joined)
        self.assertIn("network 192.168.100.0 mask 255.255.255.0", joined)
        self.assertIn("gateway-list 192.168.100.254", joined)
        self.assertIn("dhcp select global", joined)
        self.assertIn("option 43 hex C0A864FE", joined)
        self.assertNotIn("option 43 ascii", joined)

    def test_dual_ssid_forward_modes(self):
        """双 SSID：work tunnel VLAN101 / guest direct-forward VLAN102。"""
        out = self._render("wlan_mixed_ac_dual_ssid_vap_v1",
                           {"device": "AC1", "ssid_profiles": SSID_PROFS})
        joined = "\n".join(out["commands"])
        self.assertIn("forward-mode tunnel", joined)
        self.assertIn("service-vlan vlan-id 101", joined)
        self.assertIn("forward-mode direct-forward", joined)
        self.assertIn("service-vlan vlan-id 102", joined)
        self.assertIn("ssid-profile name work", joined)
        self.assertIn("ssid-profile name guest", joined)
        # PSK 占位保留（进程内注入口径——测试不落真实秘密）
        self.assertIn("${WLAN_PSK_WORK}", joined)
        self.assertIn("${WLAN_PSK_GUEST}", joined)

    def test_radio_ap_dual_vap_binding(self):
        """radio 双 vap 绑定（双 WLAN ID + 分频段——work 2.4G / guest 5G）。"""
        out = self._render("wlan_mixed_ac_radio_ap_v1",
                           {"device": "AC1", "ap_macs": ["00e0-fcee-6830",
                                                        "00e0-fc95-24f0"],
                            "radio_binds": [["vap-work", 1, 0, 1],
                                            ["vap-guest", 2, 1, 36]]})
        joined = "\n".join(out["commands"])
        self.assertIn("ap auth-mode mac-auth", joined)
        self.assertIn("ap-id 1 type-id 56 ap-mac 00e0-fcee-6830", joined)
        self.assertIn("ap-id 2 type-id 56 ap-mac 00e0-fc95-24f0", joined)
        self.assertIn("radio 0", joined)
        self.assertIn("vap-profile vap-work wlan 1", joined)
        self.assertIn("channel 20mhz 1", joined)
        self.assertIn("radio 1", joined)
        self.assertIn("vap-profile vap-guest wlan 2", joined)
        self.assertIn("channel 20mhz 36", joined)

    def test_radio_ap_per_ap_channel_offset(self):
        """per_ap_radio_binds：逐 AP 独立下发绑定与信道（能力保留）。

        实测记档（2026-12-30）：AP1/AP2 同 ch1/ch36 时 AP2 的 5G guest
        VAP 显示 ON 但 STA=0；错开到 ch6/ch40 后 AP2 guest 仍无法关联，
        改 guest 独占 2.4G 则 AP2 进入 fault——属 eNSP 模拟器第二台 AP
        限制，故场景包回到黄金 ch1/ch36，本能力保留供未来真机使用。
        """
        out = self._render("wlan_mixed_ac_radio_ap_v1",
                           {"device": "AC1", "ap_macs": ["00e0-fcee-6830",
                                                         "00e0-fc95-24f0"],
                            "radio_binds": [["vap-work", 1, 0, 1],
                                            ["vap-guest", 2, 1, 36]],
                            "per_ap_radio_binds": [
                                [["vap-work", 1, 0, 1],
                                 ["vap-guest", 2, 1, 36]],
                                [["vap-work", 1, 0, 6],
                                 ["vap-guest", 2, 1, 40]]]})
        cmds = out["commands"]
        ap1 = cmds[cmds.index("ap-id 1 type-id 56 ap-mac 00e0-fcee-6830"):
                   cmds.index("ap-id 2 type-id 56 ap-mac 00e0-fc95-24f0")]
        ap2 = cmds[cmds.index("ap-id 2 type-id 56 ap-mac 00e0-fc95-24f0"):]
        self.assertIn("channel 20mhz 36", "\n".join(ap1))
        self.assertNotIn("channel 20mhz 40", "\n".join(ap1))
        self.assertIn("channel 20mhz 6", "\n".join(ap2))
        self.assertIn("channel 20mhz 40", "\n".join(ap2))
        self.assertIn("vap-profile vap-guest wlan 2", "\n".join(ap2))

    def test_verify_rollback_expected_entries(self):
        """verify/rollback/expected 分支齐。"""
        cases = {
            "wlan_mixed_sw2_trunk_v1":
                {"device": "SW2", "uplink_port": "GE0/0/3",
                 "ap_ports": ["GE0/0/1", "GE0/0/2"], "vlans": "100 101 102"},
            "wlan_mixed_sw1_l3_dhcp_v1":
                {"device": "SW1", "sw2_port": "GE0/0/1", "ac_port": "GE0/0/2",
                 "router_port": "GE0/0/3"},
            "wlan_mixed_router_vlan200_v1":
                {"device": "Router", "uplink_port": "GE0/0/0"},
            "wlan_mixed_ac_dhcp_v1": {"device": "AC1"},
            "wlan_mixed_ac_dual_ssid_vap_v1":
                {"device": "AC1", "ssid_profiles": SSID_PROFS},
            "wlan_mixed_ac_radio_ap_v1":
                {"device": "AC1", "ap_macs": ["00e0-fcee-6830",
                                              "00e0-fc95-24f0"],
                 "radio_binds": [["vap-work", 1, 0, 1],
                                 ["vap-guest", 2, 1, 36]]},
        }
        for tid, params in cases.items():
            out = tr.render_template(tid, params)
            self.assertTrue(out["verify_commands"], tid)
            self.assertTrue(out["rollback"], tid)
            self.assertTrue(out["expected_results"], tid)


if __name__ == "__main__":
    unittest.main()
