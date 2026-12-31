# -*- coding: utf-8 -*-
"""VRRP 单机审计插件单元测试（TC-VRRP-00 ~ TC-VRRP-10，mock 配置，不连设备）。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.base import BasePlugin  # noqa: E402
from plugins.vrrp_audit import VrrpAuditPlugin, audit_vrrp, parse_vrrp_config  # noqa: E402


def build_config(vrid=1, virtual_ip="10.0.0.254", priority=120, auth=True,
                 track=True, preempt_delay=20, timer=2,
                 interface_ip="10.0.0.1", mask="255.255.255.0",
                 interface="Vlanif10", extra=(), global_extra=()):
    lines = ["#", "sysname SW1", "#"]
    lines.extend(global_extra)
    lines.append("interface " + interface)
    if interface_ip is not None:
        lines.append(" ip address %s %s" % (interface_ip, mask))

    if virtual_ip is not None:
        values = virtual_ip if isinstance(virtual_ip, (list, tuple)) else [virtual_ip]
        for item in values:
            lines.append(" vrrp vrid %d virtual-ip %s" % (vrid, item))

    if priority is not None:
        lines.append(" vrrp vrid %d priority %s" % (vrid, priority))
    if auth:
        mode = auth if isinstance(auth, str) else "md5"
        lines.append(" vrrp vrid %d authentication-mode %s cipher abc" % (vrid, mode))
    if track:
        lines.append(" vrrp vrid %d track interface GigabitEthernet0/0/1 reduced 30" % vrid)
    if preempt_delay == "disable":
        lines.append(" vrrp vrid %d preempt-mode disable" % vrid)
    elif preempt_delay is not None:
        lines.append(" vrrp vrid %d preempt-mode timer delay %s" % (vrid, preempt_delay))
    if timer is not None:
        lines.append(" vrrp vrid %d timer advertise %s" % (vrid, timer))

    lines.extend(extra)
    lines.extend(["#", "return", ""])
    return "\n".join(lines)


class VrrpAuditTest(unittest.TestCase):
    def find(self, text, code):
        return [item for item in audit_vrrp(text) if code in item["missing"]]

    def test_00_clean_config_has_no_findings(self):
        """TC-VRRP-00：单机 VRRP 配置完整时零命中。"""
        self.assertEqual(audit_vrrp(build_config()), [])

    def test_01_missing_virtual_ip_hits_vrrp_01(self):
        """TC-VRRP-01：备份组已定义但缺少 virtual-ip → error。"""
        items = self.find(build_config(virtual_ip=None), "[VRRP-01]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertEqual(items[0]["interface"], "Vlanif10 vrid 1")
        self.assertIn("缺少 virtual-ip", items[0]["missing"])

    def test_02_missing_priority_hits_vrrp_02(self):
        """TC-VRRP-02：未显式配置 priority → warning。"""
        items = self.find(build_config(priority=None), "[VRRP-02]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("priority", items[0]["missing"])

    def test_03_missing_authentication_hits_vrrp_03(self):
        """TC-VRRP-03：未配置 authentication-mode → warning。"""
        items = self.find(build_config(auth=False), "[VRRP-03]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("authentication-mode", items[0]["missing"])

    def test_03b_simple_authentication_is_accepted(self):
        self.assertEqual(self.find(build_config(auth="simple"), "[VRRP-03]"), [])

    def test_04_missing_track_hits_vrrp_04(self):
        """TC-VRRP-04：未配置 track 联动 → warning。"""
        items = self.find(build_config(track=False), "[VRRP-04]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("track", items[0]["missing"])

    def test_04b_track_vrrp_syntax_is_accepted(self):
        """兼容 track vrrp / vrrp vrid track 两种写法。"""
        inside = build_config(
            track=False, extra=(" track vrrp vrid 1 interface GigabitEthernet0/0/1",))
        self.assertEqual(self.find(inside, "[VRRP-04]"), [])

        outside = build_config(
            track=False,
            global_extra=("track vrrp vrid 1 interface GigabitEthernet0/0/1",))
        self.assertEqual(self.find(outside, "[VRRP-04]"), [])

    def test_05_virtual_ip_equals_interface_ip(self):
        """TC-VRRP-05：virtual-ip 与接口实际 IP 相同 → error。"""
        items = self.find(build_config(virtual_ip="10.0.0.1"), "[VRRP-05]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("相同", items[0]["missing"])

    def test_05b_virtual_ip_outside_interface_subnet(self):
        """TC-VRRP-05：virtual-ip 与接口网段不一致 → error。"""
        items = self.find(build_config(virtual_ip="10.0.1.254"), "[VRRP-05]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("不一致", items[0]["missing"])

    def test_05c_prefix_mask_is_supported_by_ipaddress(self):
        """掩码支持前缀长度写法（ipaddress 网段判断）。"""
        self.assertEqual(self.find(build_config(mask="24"), "[VRRP-05]"), [])
        items = self.find(build_config(mask="24", virtual_ip="10.0.1.254"), "[VRRP-05]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")

    def test_06_vrid_out_of_range(self):
        """TC-VRRP-06：vrid 超出 1~255 → error。"""
        for vrid in (0, 256):
            with self.subTest(vrid=vrid):
                items = self.find(build_config(vrid=vrid), "[VRRP-06]")
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["type"], "error")
                self.assertIn(str(vrid), items[0]["missing"])

    def test_07_duplicate_vrid_definition(self):
        """TC-VRRP-07：同一接口同一 vrid 重复定义 → error。"""
        text = build_config(extra=(" vrrp vrid 1 virtual-ip 10.0.0.253",))
        items = self.find(text, "[VRRP-07]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("重复定义", items[0]["missing"])

    def test_08_missing_preempt_delay_hits_vrrp_08(self):
        """TC-VRRP-08：未配置 preempt-delay → info。"""
        items = self.find(build_config(preempt_delay=None), "[VRRP-08]")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "info")
        self.assertIn("preempt-delay", items[0]["missing"])

    def test_08b_preempt_disable_suppresses_vrrp_08(self):
        self.assertEqual(self.find(build_config(preempt_delay="disable"), "[VRRP-08]"), [])

    def test_09_timer_abnormal_hits_vrrp_09(self):
        """TC-VRRP-09：心跳间隔 <1s 或 >3s → info。"""
        for timer in (0, 4):
            with self.subTest(timer=timer):
                items = self.find(build_config(timer=timer), "[VRRP-09]")
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["type"], "info")
                self.assertIn("timer advertise", items[0]["missing"])

    def test_09b_timer_within_range_has_no_finding(self):
        for timer in (1, 2, 3):
            with self.subTest(timer=timer):
                self.assertEqual(self.find(build_config(timer=timer), "[VRRP-09]"), [])

    def test_10_multi_interface_scope_is_isolated(self):
        """TC-VRRP-10：多接口/多备份组时，finding 只归属故障接口。"""
        text = build_config().replace("#\nreturn\n", "")
        text += "\n".join([
            "interface Vlanif20",
            " ip address 10.0.20.1 255.255.255.0",
            " vrrp vrid 2 priority 120",
            " vrrp vrid 2 authentication-mode md5 cipher abc",
            " vrrp vrid 2 track interface GigabitEthernet0/0/2 reduced 30",
            " vrrp vrid 2 preempt-mode timer delay 20",
            "#",
            "return",
            "",
        ])
        findings = audit_vrrp(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "Vlanif20 vrid 2")
        self.assertIn("[VRRP-01]", findings[0]["missing"])

    def test_11_contract_and_plugin(self):
        text = build_config(virtual_ip=None, priority=None, auth=False,
                            track=False, preempt_delay=None, timer=4)
        findings = audit_vrrp(text)
        self.assertTrue(findings)
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
            self.assertIn(item["type"], {"error", "warning", "info"})
        plugin = VrrpAuditPlugin()
        self.assertIsInstance(plugin, BasePlugin)
        self.assertEqual(plugin.name, "vrrp")
        self.assertEqual(plugin.execute(text), findings)

    def test_12_vrp5_banner_and_interface_name_with_space(self):
        """兼容 VRP5 版本横幅、全局前导空格与 `interface Vlanif 10` 写法。"""
        text = "[V200R003C00]\n" + "\n".join(
            " " + line for line in build_config(interface="Vlanif 10").splitlines())
        parsed = parse_vrrp_config(text)
        self.assertIn("Vlanif10", parsed["interfaces"])
        self.assertEqual(parsed["interfaces"]["Vlanif10"]["ip"], "10.0.0.1")
        self.assertEqual(audit_vrrp(text), [])

    def test_13_run_registration_and_title(self):
        """插件注册、--tasks vrrp 与报告标题同步。"""
        import run
        from plugins import load_plugin, normalize_tasks

        self.assertIsInstance(load_plugin("vrrp"), VrrpAuditPlugin)
        self.assertEqual(normalize_tasks("vrrp"), ("vrrp",))
        self.assertIn("vrrp", run.AUDIT_TASKS)
        self.assertEqual(run.report_title(["vrrp"]), "VRRP 审计报告")


if __name__ == "__main__":
    unittest.main(verbosity=2)
