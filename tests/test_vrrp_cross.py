# -*- coding: utf-8 -*-
"""VRRP 跨设备审计单元测试（TC-CROSS-VRRP-00 ~ TC-CROSS-VRRP-07，mock facts）。"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.vrrp_audit import audit_vrrp, cross_vrrp_check  # noqa: E402


def device_config(vip="10.0.0.254", priority=120, auth=True, auth_mode="md5",
                  password="abc", track=True, preempt=True, version=2,
                  heartbeat=2, vrid=1, interface="Vlanif10",
                  ip="10.0.0.1", mask="255.255.255.0"):
    lines = ["#", "sysname SW", "#", "interface " + interface]
    if ip is not None:
        lines.append(" ip address %s %s" % (ip, mask))
    if vip is not None:
        values = vip if isinstance(vip, (list, tuple)) else [vip]
        for item in values:
            lines.append(" vrrp vrid %d virtual-ip %s" % (vrid, item))
    if priority is not None:
        lines.append(" vrrp vrid %d priority %s" % (vrid, priority))
    if auth:
        lines.append(" vrrp vrid %d authentication-mode %s cipher %s"
                     % (vrid, auth_mode, password))
    if track:
        lines.append(" vrrp vrid %d track interface GigabitEthernet0/0/1 reduced 30" % vrid)
    if preempt:
        lines.append(" vrrp vrid %d preempt-mode timer delay 20" % vrid)
    else:
        lines.append(" vrrp vrid %d preempt-mode disable" % vrid)
    if version is not None:
        lines.append(" vrrp vrid %d version %s" % (vrid, version))
    if heartbeat is not None:
        lines.append(" vrrp vrid %d timer advertise %s" % (vrid, heartbeat))
    lines.extend(["#", "return", ""])
    return "\n".join(lines)


def facts_of(text):
    sink = {}
    audit_vrrp(text, facts_sink=sink)
    return sink["vrrp"]


class VrrpCrossCheckTest(unittest.TestCase):
    def cross(self, devices):
        return cross_vrrp_check({name: facts_of(text) for name, text in devices.items()})

    def codes(self, items):
        return [item["missing"] for item in items]

    def test_00_consistent_devices_have_no_cross_findings(self):
        """TC-CROSS-VRRP-00：同一备份组配置一致时零告警。"""
        result = self.cross({
            "A": device_config(priority=120),
            "B": device_config(priority=100),
        })
        self.assertEqual(result, {})

    def test_01_priority_tie_only_flags_abnormal_device(self):
        """TC-CROSS-VRRP-01：相同最高 priority 且均抢占，只归属非基准设备。"""
        result = self.cross({
            "A": device_config(),
            "B": device_config(),
        })
        self.assertEqual(set(result), {"B"})
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("VRRP-CROSS-01", items[0]["missing"])
        self.assertIn("A、B", items[0]["missing"])
        self.assertEqual(items[0]["interface"], "Vlanif10 vrid 1")

    def test_01b_preempt_disabled_suppresses_cross_01(self):
        result = self.cross({
            "A": device_config(preempt=True),
            "B": device_config(preempt=False),
        })
        self.assertEqual(result, {})

    def test_02_virtual_ip_mismatch_only_flags_abnormal_device(self):
        """TC-CROSS-VRRP-02：virtual-ip 不完全一致。"""
        result = self.cross({
            "A": device_config(vip=("10.0.0.254", "10.0.0.253"), priority=120),
            "B": device_config(priority=100),
        })
        self.assertEqual(set(result), {"B"})
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("VRRP-CROSS-02", items[0]["missing"])
        self.assertIn("不完全一致", items[0]["missing"])

    def test_03_authentication_mismatch_only_flags_abnormal_device(self):
        """TC-CROSS-VRRP-03：认证模式或密码不一致。"""
        result = self.cross({
            "A": device_config(auth_mode="md5", password="abc", priority=120),
            "B": device_config(auth_mode="simple", password="abc", priority=100),
        })
        self.assertEqual(set(result), {"B"})
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("VRRP-CROSS-03", items[0]["missing"])
        self.assertIn("authentication-mode 不一致", items[0]["missing"])

    def test_03b_password_mismatch_only_flags_abnormal_device(self):
        result = self.cross({
            "A": device_config(password="abc", priority=120),
            "B": device_config(password="xyz", priority=100),
        })
        self.assertEqual(set(result), {"B"})
        self.assertIn("密码不一致", result["B"][0]["missing"])

    def test_04_version_mismatch_only_flags_abnormal_device(self):
        """TC-CROSS-VRRP-04：v2/v3 版本不一致。"""
        result = self.cross({
            "A": device_config(version=2, priority=120),
            "B": device_config(version=3, priority=100),
        })
        self.assertEqual(set(result), {"B"})
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("VRRP-CROSS-04", items[0]["missing"])
        self.assertIn("A=v2 / B=v3", items[0]["missing"])

    def test_05_track_mismatch_only_flags_abnormal_device(self):
        """TC-CROSS-VRRP-05：一侧有 track、一侧无。"""
        result = self.cross({
            "A": device_config(track=True, priority=120),
            "B": device_config(track=False, priority=100),
        })
        self.assertEqual(set(result), {"B"})
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("VRRP-CROSS-05", items[0]["missing"])
        self.assertIn("A=有 track / B=无 track", items[0]["missing"])

    def test_06_disjoint_vip_only_triggers_cross_02(self):
        """TC-CROSS-VRRP-06：vrid 相同但 virtual-ip 完全不同，只报 CROSS-02。"""
        result = self.cross({
            "A": device_config(vip="10.0.0.254", priority=120,
                               auth_mode="md5", password="abc", track=True, version=2),
            "B": device_config(vip="10.0.1.254", priority=120,
                               auth_mode="simple", password="xyz", track=False, version=3),
        })
        self.assertEqual(set(result), {"B"})
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("VRRP-CROSS-02", items[0]["missing"])
        self.assertIn("完全不同", items[0]["missing"])
        for code in ("VRRP-CROSS-01", "VRRP-CROSS-03", "VRRP-CROSS-04", "VRRP-CROSS-05"):
            self.assertNotIn(code, items[0]["missing"])

    def test_07_filters_and_baseline_attribution(self):
        """TC-CROSS-VRRP-07：单边组、默认 priority、解析失败均不误报。"""
        self.assertEqual(self.cross({"A": device_config()}), {})

        no_vip = self.cross({
            "A": device_config(),
            "B": device_config(vip=None),
        })
        self.assertEqual(no_vip, {})

        mixed_vip = self.cross({
            "A": device_config(),
            "B": device_config(vip=("10.0.0.254", "300.1.1.1")),
        })
        self.assertEqual(mixed_vip, {})

        with_default = self.cross({
            "A": device_config(priority=120),
            "B": device_config(priority=120),
            "C": device_config(priority=None),
        })
        self.assertEqual(set(with_default), {"B"})
        self.assertEqual(len(with_default["B"]), 1)
        self.assertIn("未显式配置 priority", with_default["B"][0]["missing"])
        self.assertIn("C", with_default["B"][0]["missing"])

        # 传入顺序不影响基准：排序第一台 A 始终作为基准。
        reverse = self.cross({
            "B": device_config(priority=120),
            "A": device_config(priority=120),
        })
        self.assertEqual(set(reverse), {"B"})
        self.assertEqual(len(reverse["B"]), 1)

    def test_08_three_device_tie_has_one_finding_per_abnormal_device(self):
        result = self.cross({
            "A": device_config(),
            "B": device_config(),
            "C": device_config(),
        })
        self.assertEqual(set(result), {"B", "C"})
        self.assertEqual(len(result["B"]), 1)
        self.assertEqual(len(result["C"]), 1)
        self.assertIn("A、B、C", result["B"][0]["missing"])

    def test_09_facts_fields_and_no_plaintext_password(self):
        facts = facts_of(device_config(password="Secret123"))
        self.assertEqual(len(facts), 1)
        fact = facts[("Vlanif10", 1)]
        self.assertEqual(fact["vrid"], 1)
        self.assertEqual(fact["virtual_ips"], ["10.0.0.254"])
        self.assertEqual(fact["virtual_ip"], ["10.0.0.254"])
        self.assertFalse(fact["vip_parse_failed"])
        self.assertTrue(fact["priority_set"])
        self.assertTrue(fact["preempt"])
        self.assertEqual(fact["authentication_mode"], "md5")
        self.assertEqual(fact["password_length"], len("Secret123"))
        self.assertEqual(len(fact["password_hash"]), 64)
        self.assertEqual(fact["version"], 2)
        self.assertTrue(fact["track_objects"])
        self.assertEqual(fact["heartbeat"], 2)
        self.assertNotIn("Secret123", json.dumps(fact, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main(verbosity=2)
