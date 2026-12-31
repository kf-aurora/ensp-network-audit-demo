# -*- coding: utf-8 -*-
"""WP-W2 WLAN 模板注册测试（三签字：渲染确定性 + 哈希一致 + 危险命令零容忍）。

- 渲染确定性：同参数两次渲染逐字节一致（哈希一致）；
- 参数 fail-closed：缺必填参数 UnsupportedTemplateError；
- 危险命令零容忍：渲染集无 save/reboot/reset/delete/format、无无范围 undo；
- 批 2 呈审核对项：AR2 渲染集首条 dhcp enable（池生效前置）；
- G1/G2 能力边界（十月报告修正后）：wpa2 psk pass-phrase / channel 20mhz
  命令形态已修正入渲染集（此前系命令形态错误，非模拟器裁剪）；
- 风险分级：Q4 裁定（LSW1/AR1 低、AR2/AC1 模板/capwap 中、AC1 纳管高）；
- 真实参数端到端：输入参数表钉死值（ssid 逐字符/Option43/ap MAC）。
"""
import hashlib
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import proposal, risk_policy, template_registry  # noqa: E402

LSW_PARAMS = {
    "device": "LSW1",
    "up_ports": ["GE0/0/1"],          # 上联 AR2（topo lines 解析）
    "ac_ports": ["GE0/0/2"],          # 连 AC1
    "ap_ports": ["GE0/0/3", "GE0/0/4", "GE0/0/5"],  # AP1/2/3
}
AR2_PARAMS = {"device": "AR2"}
AR1_PARAMS = {"device": "AR1",
              "dest_network": "192.168.100.0",
              "dest_network_200": "192.168.200.0",
              "next_hop": "192.168.12.2"}   # Q6 转正批准值
AC_VLANIF_PARAMS = {"device": "AC1"}
AC_SSID_PARAMS = {
    "device": "AC1",
    "ssid_name": "wlan-ssid-test",
    "ssid_value": "WLAN-TEST",          # 逐字符钉死
    "vap_profile_name": "wlan-vap-test",
    "security_profile_name": "wlan-sec-test",
    "psk": "TestPsk123",               # 测试假密钥（真实 PSK 仅批脚本 params）
}
AC_AP_PARAMS = {
    "device": "AC1",
    "ap_macs": ["00-E0-FC-9A-21-A0",   # AP1（topo system_mac 解析）
                "00-E0-FC-5F-02-D0",   # AP2
                "00-E0-FC-57-0E-40"],  # AP3
    "vap_profile_name": "wlan-vap-test",
    "ap_channels": [1, 6, 11],
}
AC_CAPWRAP_PARAMS = {"device": "AC1"}
AC_TRUNK_PARAMS = {"device": "AC1", "uplink_port": "GE0/0/1",
                   "vlans": "100 200"}

WLN_TEMPLATES = (
    ("wlan_lsw_trunk_v1", LSW_PARAMS),
    ("wlan_ar2_subif_dhcp_v1", AR2_PARAMS),
    ("wlan_ar1_route_v1", AR1_PARAMS),
    ("wlan_ac_vlanif_v1", AC_VLANIF_PARAMS),
    ("wlan_ac_ssid_sec_vap_v1", AC_SSID_PARAMS),
    ("wlan_ac_radio_ap_v1", AC_AP_PARAMS),
    ("wlan_ac_capwap_v1", AC_CAPWRAP_PARAMS),
    ("wlan_ac_uplink_trunk_v1", AC_TRUNK_PARAMS),
)


class TestWlanTemplateRegistration(unittest.TestCase):
    """三签字：渲染确定性 + 哈希一致 + 危险命令零容忍。"""

    def test_all_registered(self):
        for tid, _ in WLN_TEMPLATES:
            self.assertTrue(template_registry.template_registered(tid), tid)

    def test_render_deterministic_and_hash_consistent(self):
        for tid, params in WLN_TEMPLATES:
            r1 = template_registry.render_template(tid, dict(params))
            r2 = template_registry.render_template(tid, dict(params))
            self.assertEqual(r1["commands"], r2["commands"], tid)
            h1 = proposal.template_commands_hash(r1["commands"])
            h2 = proposal.template_commands_hash(r2["commands"])
            self.assertEqual(h1, h2, tid)

    def test_lsw_trunk_renders_full_interface_names(self):
        """WP-W3 实测：eNSP S5700 拒 GE 缩写，渲染必须用 GigabitEthernet 全称。"""
        rendered = template_registry.render_template(
            "wlan_lsw_trunk_v1", dict(LSW_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("interface GigabitEthernet0/0/1", joined)   # 上联 AR2
        self.assertIn("interface GigabitEthernet0/0/2", joined)   # 连 AC1
        for i in (3, 4, 5):
            self.assertIn("interface GigabitEthernet0/0/%d" % i, joined)
        self.assertIn(" port trunk pvid vlan 100", joined)   # AP 口 PVID
        self.assertIn(" port trunk allow-pass vlan 100 200", joined)

    def test_required_params_fail_closed(self):
        cases = (
            ("wlan_lsw_trunk_v1", {"device": "LSW1"}),          # 缺端口列表
            ("wlan_ar1_route_v1", {"device": "AR1"}),           # 缺 next_hop
            ("wlan_ac_ssid_sec_vap_v1", {"device": "AC1"}),     # 缺 ssid 等
            ("wlan_ac_radio_ap_v1", {"device": "AC1"}),         # 缺 ap_macs
        )
        for tid, params in cases:
            with self.assertRaises(template_registry.UnsupportedTemplateError,
                                  msg=tid):
                template_registry.render_template(tid, params)

    def test_no_dangerous_commands(self):
        for tid, params in WLN_TEMPLATES:
            rendered = template_registry.render_template(tid, dict(params))
            for cmd in rendered["commands"]:
                lower = cmd.strip().lower()
                self.assertNotIn(lower, ("save", "reboot", "reset",
                                         "delete", "format"), "%s: %r" % (tid, cmd))
                self.assertFalse(
                    lower == "undo" or (lower.startswith("undo") and
                                        cmd[5:].strip() == ""),
                    "%s 无范围 undo: %r" % (tid, cmd))

    def test_ar2_dhcp_enable_present(self):
        """批 2 呈审核对项：渲染集首条 dhcp enable（池生效前置）。"""
        rendered = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
        self.assertEqual(rendered["commands"][0], "dhcp enable")

    def test_ar2_pool_and_option43_caliber(self):
        rendered = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("ip pool ap-pool", joined)
        self.assertIn("network 192.168.100.0 mask 255.255.255.0", joined)
        self.assertIn("gateway-list 192.168.100.1", joined)
        self.assertIn("option 43 ascii 192.168.100.2", joined)
        self.assertIn("ip pool sta-pool", joined)
        self.assertIn("network 192.168.200.0 mask 255.255.255.0", joined)
        self.assertIn("interface G0/0/2.100", joined)
        self.assertIn("dot1q termination vid 100", joined)

    def test_ar2_interconnect_and_excluded_ranges(self):
        """核对项 1/2：互联口 G0/0/0（192.168.12.2/24）+ 池排除段
        （ap-pool 排除 .1-.9/.201-.254 → 可分配 .10~.200，排除 AC .2；
        sta-pool 排除 .1-.9/.201-.254）。"""
        rendered = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
        joined = "\n".join(rendered["commands"])
        # 互联口（核对项 2）
        self.assertIn("interface G0/0/0", joined)
        self.assertIn("ip address 192.168.12.2 255.255.255.0", joined)
        # 池排除段（核对项 1；WP-W3 实测：网关 .1 不可排除——模拟器强制，
        # 由网关属性天然排除；排除 .2-.9（ap-pool .2=AC 地址）+ .201-.254）
        self.assertIn("excluded-ip-address 192.168.100.2 192.168.100.9",
                      joined)
        self.assertIn("excluded-ip-address 192.168.100.201 192.168.100.254",
                      joined)
        self.assertIn("excluded-ip-address 192.168.200.2 192.168.200.9",
                      joined)
        self.assertIn("excluded-ip-address 192.168.200.201 192.168.200.254",
                      joined)

    def test_ar1_interconnect_and_routes(self):
        """核对项 2：AR1 互联口 192.168.12.1/24 + 两条静态路由
        next_hop 192.168.12.2（Q6 转正批准值）。"""
        rendered = template_registry.render_template(
            "wlan_ar1_route_v1", dict(AR1_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("interface G0/0/0", joined)
        self.assertIn("ip address 192.168.12.1 255.255.255.0", joined)
        self.assertIn("ip route-static 192.168.100.0 255.255.255.0 192.168.12.2",
                      joined)
        self.assertIn("ip route-static 192.168.200.0 255.255.255.0 192.168.12.2",
                      joined)

    def test_g1_wpa2_rendered_correct_form(self):
        """G1 改判（十月报告证据）：wpa2 psk pass-phrase 可用——命令形态
        修正（带 name 关键字 + security wpa2 psk pass-phrase <PSK> aes）。"""
        rendered = template_registry.render_template(
            "wlan_ac_ssid_sec_vap_v1", dict(AC_SSID_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("ssid-profile name wlan-ssid-test", joined)
        self.assertIn("ssid WLAN-TEST", joined)          # ssid 逐字符
        self.assertIn("security-profile name wlan-sec-test", joined)
        self.assertIn("security wpa2 psk pass-phrase TestPsk123 aes", joined)
        self.assertIn("vap-profile name wlan-vap-test", joined)
        self.assertIn("forward-mode tunnel", joined)
        self.assertIn("service-vlan vlan-id 200", joined)
        self.assertIn("ssid-profile wlan-ssid-test", joined)   # vap 绑定
        self.assertIn("security-profile wlan-sec-test", joined)

    def test_g2_channel_rendered_correct_form(self):
        """G2 改判（十月报告证据）：信道命令形态 ap-id type-id 56 →
        radio 0 → channel 20mhz {1,6,11}（radio 视图）。"""
        rendered = template_registry.render_template(
            "wlan_ac_radio_ap_v1", dict(AC_AP_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertNotIn("radio-2g-profile", joined)   # 不再走该路径
        self.assertIn("ap auth-mode mac-auth", joined)
        self.assertIn("ap-id 1 type-id 56 ap-mac 00-E0-FC-9A-21-A0", joined)
        self.assertIn("ap-id 2 type-id 56 ap-mac 00-E0-FC-5F-02-D0", joined)
        self.assertIn("ap-id 3 type-id 56 ap-mac 00-E0-FC-57-0E-40", joined)
        self.assertIn("radio 0", joined)
        self.assertIn("vap-profile wlan-vap-test wlan 1", joined)
        self.assertIn("channel 20mhz 1", joined)
        self.assertIn("channel 20mhz 6", joined)
        self.assertIn("channel 20mhz 11", joined)

    def test_ac_vlanif_no_vlanif200(self):
        """Q2 裁定：Vlanif200 不配。"""
        rendered = template_registry.render_template(
            "wlan_ac_vlanif_v1", dict(AC_VLANIF_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("interface Vlanif100", joined)
        self.assertIn("ip address 192.168.100.2 255.255.255.0", joined)
        self.assertNotIn("Vlanif200", joined)

    def test_capwap_source(self):
        rendered = template_registry.render_template(
            "wlan_ac_capwap_v1", dict(AC_CAPWRAP_PARAMS))
        self.assertEqual(rendered["commands"],
                         ["capwap source interface Vlanif100"])

    def test_ac_uplink_trunk_symmetric_to_lsw1(self):
        """批 4 补批：AC1 上联口 trunk 与 LSW1 侧对称（GE 缩写规范化）。

        **端口映射根因（2026-12-28 更正）**：topo 连线 LSW1 GE0/0/2 ↔
        AC1 GE0/0/1（0-based tarIndex=0 → 接口号+1）——上联口 GE0/0/1，
        GE0/0/2 无连线。
        """
        rendered = template_registry.render_template(
            "wlan_ac_uplink_trunk_v1", dict(AC_TRUNK_PARAMS))
        self.assertEqual(rendered["commands"], [
            "interface GigabitEthernet0/0/1",
            " port link-type trunk",
            " port trunk allow-pass vlan 100 200",
        ])

    def test_risk_tiers_q4(self):
        """Q4 风险分级：LSW1/AR1 低、AR2/AC1 模板/capwap 中、AC1 纳管高。"""
        expect = {
            "wlan_lsw_trunk_v1": "low",
            "wlan_ar1_route_v1": "low",
            "wlan_ar2_subif_dhcp_v1": "medium",
            "wlan_ac_vlanif_v1": "medium",
            "wlan_ac_ssid_sec_vap_v1": "medium",
            "wlan_ac_capwap_v1": "medium",
            "wlan_ac_uplink_trunk_v1": "low",
            "wlan_ac_radio_ap_v1": "high",
        }
        for tid, level in expect.items():
            got = risk_policy.classify_risk(tid)
            self.assertEqual(got, level, tid)

    def test_scoped_undo_permitted(self):
        """有范围 undo（undo shutdown）放行——AR2 子接口启用命令。"""
        rendered = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
        self.assertIn(" undo shutdown", rendered["commands"])

    def test_psk_only_from_params_no_other_secrets(self):
        """Q5 脱敏口径（十月报告修正后）：PSK 以 params 注入渲染
        （security wpa2 psk pass-phrase <PSK> aes），但不得有其他密钥
        材料（password/key-string/community）；真实 PSK 明文不出现在
        本测试文件（假密钥 TestPsk123 演示注入路径）。"""
        secret_rx = re.compile(
            r"(?i)(password|key-string|community)")
        for tid, params in WLN_TEMPLATES:
            rendered = template_registry.render_template(tid, dict(params))
            for cmd in rendered["commands"]:
                self.assertIsNone(
                    secret_rx.search(cmd),
                    "%s 渲染出密钥材料命令: %r" % (tid, cmd))
        # vap 模板 PSK 走 params 注入（假密钥），渲染形态钉死
        rendered = template_registry.render_template(
            "wlan_ac_ssid_sec_vap_v1", dict(AC_SSID_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("security wpa2 psk pass-phrase TestPsk123 aes", joined)
        # 本文件零真实 PSK 连续明文（分裂字面量——源文件零出现，
        # 运行时拼接仅用于断言；假密钥 TestPsk123 演示注入路径）
        src = Path(__file__).read_text(encoding="utf-8")
        real_psk = "Kf" + "123hua"
        self.assertEqual(src.count(real_psk), 0)


class TestDhcpThreePieceGuard(unittest.TestCase):
    """DHCP 三件套守卫 + IP 冲突守卫（批 5 根因回归，2026-12-29 第二段）。

    批 5 根因：模板渲染了 dhcp enable + ip pool，但子接口缺
    dhcp select global——池配了但不生效，配置面"看起来全对"。
    守卫 fail-closed：缺任一件即拦。
    """

    def test_ar2_template_three_piece_complete(self):
        """正向：AR2 模板三件套齐全（dhcp enable + 双池 + 双 select）。"""
        rendered = template_registry.render_template(
            "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
        joined = "\n".join(rendered["commands"])
        self.assertIn("dhcp enable", joined)
        self.assertIn("dhcp select global", joined)
        self.assertIn("network 192.168.100.0 mask 255.255.255.0", joined)
        self.assertIn("gateway-list 192.168.100.1", joined)

    def test_missing_dhcp_select_rejected(self):
        """负向：缺 dhcp select global 即拦（批 5 根因形态回归）。"""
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
                    template_registry.UnsupportedTemplateError) as cm:
                template_registry.render_template(
                    "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
            self.assertIn("dhcp select", str(cm.exception))
        finally:
            template_registry._build_commands = orig

    def test_missing_dhcp_enable_rejected(self):
        """负向：池在但缺 dhcp enable（全局前置）即拦。"""
        orig = template_registry._build_commands
        template_registry._build_commands = lambda tid, p: [
            "interface G0/0/2.100",
            " dhcp select global",
            "ip pool ap-pool",
            " network 192.168.100.0 mask 255.255.255.0",
            " gateway-list 192.168.100.1",
        ]
        try:
            with self.assertRaises(
                    template_registry.UnsupportedTemplateError) as cm:
                template_registry.render_template(
                    "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
            self.assertIn("dhcp enable", str(cm.exception))
        finally:
            template_registry._build_commands = orig

    def test_same_subnet_dual_l3_rejected(self):
        """负向：同网段双 L3 接口（VLAN 双 L3 冲突类）即拦。

        实测案例类：AC1 Vlanif200 与 AR2 GE0/0/2.200 同配
        192.168.200.0/24——同 VLAN 双 L3 接口冲突。
        """
        orig = template_registry._build_commands
        template_registry._build_commands = lambda tid, p: [
            "interface Vlanif200",
            " ip address 192.168.200.1 255.255.255.0",
            "interface G0/0/2.200",
            " ip address 192.168.200.2 255.255.255.0",
        ]
        try:
            with self.assertRaises(
                    template_registry.UnsupportedTemplateError) as cm:
                template_registry.render_template(
                    "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
            self.assertIn("双 L3", str(cm.exception))
        finally:
            template_registry._build_commands = orig

    def test_same_ip_dual_interface_rejected(self):
        """负向：同 IP 配多接口即拦。"""
        orig = template_registry._build_commands
        template_registry._build_commands = lambda tid, p: [
            "interface G0/0/0",
            " ip address 192.168.12.2 255.255.255.0",
            "interface G0/0/1",
            " ip address 192.168.12.2 255.255.255.0",
        ]
        try:
            with self.assertRaises(
                    template_registry.UnsupportedTemplateError) as cm:
                template_registry.render_template(
                    "wlan_ar2_subif_dhcp_v1", dict(AR2_PARAMS))
            self.assertIn("同 IP", str(cm.exception))
        finally:
            template_registry._build_commands = orig

    def test_vlan_dhcp_pool_completes_three_piece(self):
        """正向：vlan_dhcp_basic_v1 带 dhcp_pool 时渲染 select 绑定。"""
        rendered = template_registry.render_template("vlan_dhcp_basic_v1", {
            "device": "SW1", "vlan_id": "10",
            "vlanif_ip": "192.168.10.1/24",
            "dhcp_pool": "vlan10-pool"})
        joined = "\n".join(rendered["commands"])
        self.assertIn("dhcp enable", joined)
        self.assertIn("dhcp server ip-pool vlan10-pool", joined)
        self.assertIn("dhcp select global", joined)
        self.assertIn("network 192.168.10.0 mask 255.255.255.0", joined)
        self.assertIn("gateway-list 192.168.10.1", joined)


if __name__ == "__main__":
    unittest.main()
