# -*- coding: utf-8 -*-
""" F：形态穷举 + 成功案例库（G1/G2 教训回归）。"""
import unittest

from core import command_forms


class TestKnownForms(unittest.TestCase):
    """F：出方案前先匹配历史成功形态。"""

    def test_g1_security_form_matched(self):
        """G1 教训：security wpa2 psk pass-phrase <PSK> aes 是成功形态。"""
        out = command_forms.match_known_forms(
            ["security wpa2 psk pass-phrase TestPsk123 aes"])
        self.assertEqual(len(out["matched"]), 1)
        self.assertEqual(out["matched"][0][1], "security")
        self.assertEqual(out["unmatched"], [])

    def test_g2_channel_form_matched(self):
        """G2 教训：radio 视图 channel 20mhz 1 是成功形态。"""
        out = command_forms.match_known_forms(
            ["radio 0", "channel 20mhz 6"])
        self.assertEqual(len(out["matched"]), 2)
        self.assertEqual(out["unmatched"], [])

    def test_wrong_form_not_matched(self):
        """错误形态（radio-2g-profile）不匹配 → unmatched 出建议。"""
        out = command_forms.match_known_forms(
            ["radio-2g-profile name x", "channel 6"])
        self.assertIn("radio-2g-profile name x", out["unmatched"])
        self.assertIn("channel 20mhz 6", out["suggestions"])

    def test_secret_form_wildcard(self):
        """*** 占位按前缀通配（秘密不入库）。"""
        out = command_forms.match_known_forms(
            ["security wpa2 psk pass-phrase Kf123hua aes"])
        self.assertEqual(len(out["matched"]), 1)

    def test_help_table_blocks_single_form_verdict(self):
        """帮助表有 channel 家族 → 禁单形态判不支持（True）。"""
        self.assertTrue(
            command_forms.check_help_table_not_single_form(
                " channel 20mhz 1\n channel 20mhz 6", "channel"))

    def test_help_table_absent_allows(self):
        """帮助表无该家族 → False（可判不支持）。"""
        self.assertFalse(
            command_forms.check_help_table_not_single_form(
                "display version", "channel"))

    def test_mixed_forward_success_forms_matched(self):
        """ 实测成功形态：direct-forward / hex option43 /
        5G ch36 / 双网段回程静态路由。"""
        cmds = ["forward-mode direct-forward",
                "service-vlan vlan-id 102",
                "option 43 hex C0A864FE",
                "radio 1", "channel 20mhz 36", "channel 20mhz 40",
                "ip route-static 192.168.101.0 255.255.255.0 192.168.200.1",
                "ip route-static 192.168.102.0 255.255.255.0 192.168.200.1"]
        out = command_forms.match_known_forms(cmds)
        self.assertEqual(out["unmatched"], [])
        self.assertEqual(len(out["matched"]), len(cmds))

    def test_option43_ascii_is_failure_form(self):
        """ 失败形态：option 43 ascii 被 AC6605 拒 → unmatched
        并给出 hex 成功形态建议。"""
        out = command_forms.match_known_forms(
            ["option 43 ascii 192.168.100.254"], context="dhcp_select")
        self.assertEqual(out["unmatched"],
                         ["option 43 ascii 192.168.100.254"])
        self.assertIn("option 43 hex C0A864FE", out["suggestions"])

    def test_sysname_role_forms_matched(self):
        """包 B golden：全量重放按拓扑角色下发 sysname（Router/SW1/SW2/AC1）。"""
        out = command_forms.match_known_forms(
            ["sysname Router", "sysname SW1", "sysname SW2", "sysname AC1"])
        self.assertEqual(out["unmatched"], [])
        self.assertEqual(len(out["matched"]), 4)
        self.assertTrue(all(k == "sysname" for _, k in out["matched"]))

    def test_default_sysname_not_golden(self):
        """默认名 sysname Huawei 不是黄金形态（unmatched 出建议）。"""
        out = command_forms.match_known_forms(["sysname Huawei"])
        self.assertEqual(out["unmatched"], ["sysname Huawei"])
        self.assertIn("sysname Router", out["suggestions"])

    def test_radio_bind_forms_matched(self):
        """包 B golden：per_ap_radio_binds 逐 AP 绑定黄金形态。"""
        out = command_forms.match_known_forms(
            ["vap-profile vap-work wlan 1", "vap-profile vap-guest wlan 2"])
        self.assertEqual(out["unmatched"], [])
        self.assertEqual(len(out["matched"]), 2)
        self.assertTrue(all(k == "radio_bind" for _, k in out["matched"]))

    def test_failure_hint_hits(self):
        """失败样例命中：option43 ascii / quit 前导空格 / save 尾换行 /
        compare busy 回显，均给出黄金回退建议。"""
        cases = [
            ("option 43 ascii 192.168.100.254",
             "option 43 hex C0A864FE"),
            (" quit", "quit"),
            ("save\r\n", "save 纯 \\r 终结"),
            ("compare configuration 回显 System is busy",
             "The current configuration is the same"),
        ]
        for cmd, golden_frag in cases:
            hint = command_forms.failure_hint(cmd)
            self.assertIsNotNone(hint, cmd)
            self.assertIn(golden_frag, hint["golden"], cmd)

    def test_failure_hint_misses_golden_forms(self):
        """黄金形态不误报失败（save 纯 CR、quit 无空格、hex option43）。"""
        self.assertIsNone(command_forms.failure_hint("save\r"))
        self.assertIsNone(command_forms.failure_hint("quit"))
        self.assertIsNone(command_forms.failure_hint("option 43 hex C0A864FE"))

    def test_ap2_guest_limit_documented(self):
        """包 B：AP2 guest 信道回退限制作为文档条目留库（golden ch1/ch36）。"""
        item = command_forms.FAILURE_FORMS["ap2_guest_channel_fallback_invalid"]
        self.assertIn("ch1/ch36", item["golden"])
        self.assertEqual(item["match"], "none")


if __name__ == "__main__":
    unittest.main()
