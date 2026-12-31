# -*- coding: utf-8 -*-
"""OSPF 审计插件 golden 测试（v1.3.0 M1：OSPF-01 / 02 / 03）。

全部离线：只读 tests/golden/ospf/*.cfg，不连设备、不启动 eNSP。
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = Path(__file__).resolve().parent / "golden" / "ospf"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.base import BasePlugin  # noqa: E402
from plugins.ospf_audit import (  # noqa: E402
    OspfAuditPlugin, audit_cross_device, audit_ospf, audit_vlink_cross_device,
    collect_ospf_facts, parse_ospf_config,
)
from plugins.vlan_audit import VlanAuditPlugin, to_findings  # noqa: E402


def load(name):
    return (GOLDEN / name).read_text(encoding="utf-8")


AUTH_V2_MARKERS = (
    "OSPF接口使用simple认证",
    "OSPF接口使用MD5认证算法",
    "OSPF接口使用hmac-sha1认证算法",
    "OSPF接口已配置hmac-sha256",
    "该接口同时配置接口OSPF认证和区域OSPF认证",
)


def _is_auth_v2_finding(item):
    return any(marker in item["missing"] for marker in AUTH_V2_MARKERS)


class OspfAuditTest(unittest.TestCase):
    def audit(self, name):
        # v2 认证算法/冲突告警由新增用例单独覆盖；旧 golden 大量使用
        # md5 cipher，过滤 v2 认证类 finding，保持原有规则断言不变。
        return [item for item in audit_ospf(load(name))
                if not _is_auth_v2_finding(item)]

    def audit_text(self, text):
        return [item for item in audit_ospf(text)
                if not _is_auth_v2_finding(item)]

    def locators(self, findings):
        return [item["interface"] for item in findings]

    # --- 1 ---
    def test_01_clean_single_area_has_no_findings(self):
        """单区域、network 精确匹配、无静默：0 命中。"""
        self.assertEqual(self.audit("clean_single_area.cfg"), [])

    # --- 2 ---
    def test_02_ar_banner_and_leading_indent_parsed(self):
        """AR 回显的 [V200R003C00] 横幅 + 全局一个前导空格：仍能正确解析。"""
        parsed = parse_ospf_config(load("ar_banner_indent.cfg"))
        self.assertEqual(len(parsed["processes"]), 1)
        process = parsed["processes"][0]
        self.assertEqual(process["pid"], "1")
        self.assertEqual(process["router_id"], "2.2.2.2")
        self.assertEqual([area["id"] for area in process["areas"]], ["0.0.0.0"])
        self.assertEqual(process["areas"][0]["networks"][0]["ip"], "192.168.100.0")
        self.assertEqual(self.audit("ar_banner_indent.cfg"), [])

    # --- 3 ---
    def test_03_interface_name_with_space(self):
        """`interface Vlanif 99`（带空格）与 `Vlanif99` 必须等价。"""
        parsed = parse_ospf_config(load("interface_name_with_space.cfg"))
        self.assertIn("Vlanif99", parsed["interfaces"])
        self.assertEqual(parsed["interfaces"]["Vlanif99"]["ip"], "10.0.0.1")
        self.assertEqual(self.audit("interface_name_with_space.cfg"), [])

    # --- 4 ---
    def test_04_no_ospf_is_clean(self):
        """没有 ospf 配置的设备：0 命中，不误报。"""
        parsed = parse_ospf_config(load("no_ospf.cfg"))
        self.assertEqual(parsed["processes"], [])
        self.assertEqual(self.audit("no_ospf.cfg"), [])

    # --- 5 ---
    def test_05_empty_process_hits_ospf_01(self):
        """空进程（无 network / import-route / default-route-advertise）：OSPF-01。"""
        findings = self.audit("empty_process.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "ospf 1")
        self.assertIn("network", item["missing"])

    # --- 6 ---
    def test_06_network_unmatched_hits_ospf_02(self):
        """network 覆盖不到任何接口地址：OSPF-02。"""
        findings = self.audit("network_unmatched.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "network 192.168.1.0 0.0.0.255")
        self.assertIn("覆盖不到", item["missing"])

    # --- 7 ---
    def test_07_network_partial_only_reports_bad_one(self):
        """/24 命中、10.0.2.0/29 不存在：只报失配那一条，不连带误报。"""
        findings = self.audit("network_partial.cfg")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "network 10.0.2.0 0.0.0.7")

    # --- 8 ---
    def test_08_area_all_silent_hits_ospf_03(self):
        """真机案例 LSW2 原始配置：area 0 被宣告的接口全部 silent：OSPF-03。"""
        findings = self.audit("silent_all_real_lsw2.cfg")
        silent = [row for row in findings if "silent-interface" in row["missing"]]
        self.assertEqual(len(silent), 1)
        item = silent[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "area 0.0.0.0")
        self.assertIn("silent-interface", item["missing"])

    # --- 9 ---
    def test_09_silent_partial_is_clean(self):
        """只静默发布网段接口、承载链路接口不静默：0 命中（防误报）。"""
        self.assertEqual(self.audit("silent_partial_ok.cfg"), [])

    # --- 10 ---
    def test_10_contract_fields_and_vlan_unaffected(self):
        """四字段契约、to_findings 映射、VLAN 插件结果不受影响。"""
        text = load("silent_all_real_lsw2.cfg")
        findings = audit_ospf(text)
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})

        rows = to_findings(findings)
        silent_rows = [row for row in rows if "silent-interface" in row["现象"]]
        self.assertEqual(len(silent_rows), 1)
        self.assertEqual(set(silent_rows[0]), {"现象", "定位", "修复建议"})
        self.assertIn("silent-interface", silent_rows[0]["现象"])

        plugin = OspfAuditPlugin()
        self.assertIsInstance(plugin, BasePlugin)
        self.assertEqual(plugin.name, "ospf")
        self.assertEqual(plugin.execute(text), findings)

        vlan_plugin = VlanAuditPlugin()
        self.assertEqual(vlan_plugin.execute(text), vlan_plugin.execute(text))


    # --- 11 ---
    def test_11_stub_with_import_route_hits_ospf_04(self):
        """stub 区 + import-route：ASBR 不合法，OSPF-04 命中。"""
        findings = self.audit("stub_with_import_route.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "area 0.0.0.1")
        self.assertIn("stub", item["missing"])

    # --- 12 ---
    def test_12_nssa_with_import_route_is_clean(self):
        """nssa 区 + import-route：合法设计，不得误报 OSPF-04。"""
        self.assertEqual(self.audit("nssa_with_import_route.cfg"), [])

    # --- 13 ---
    def test_13_duplicate_network_across_areas_hits_ospf_05(self):
        """同一 network 出现在 area 0 与 area 1：OSPF-05 命中一次。"""
        findings = self.audit("network_duplicate_across_areas.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["interface"], "network 10.4.0.0 0.0.0.255")
        self.assertIn("area 0.0.0.0", item["missing"])
        self.assertIn("area 0.0.0.1", item["missing"])

    # --- 14 ---
    def test_14_network_containment_is_clean(self):
        """area 0 宣告 /16、area 1 宣告其内部 /24：包含关系属合法设计，0 命中。"""
        self.assertEqual(self.audit("network_containment_ok.cfg"), [])

    # --- 15 ---
    def test_15_default_route_advertise_without_source_hits_ospf_06(self):
        """default-route-advertise 且无静态默认：warning；有静态默认且 always：0 命中。"""
        findings = self.audit("default_route_advertise_no_source.cfg")
        legacy = [row for row in findings if "发现该设备在发布" not in row["missing"]]
        self.assertEqual(len(legacy), 1)
        item = legacy[0]
        self.assertEqual(item["type"], "warning")
        self.assertEqual(item["interface"], "ospf 1")
        self.assertIn("默认路由", item["missing"])

        policy = [row for row in findings if "发现该设备在发布" in row["missing"]]
        self.assertEqual(len(policy), 1)
        self.assertEqual(policy[0]["suggestion"], "请确认是否为预期设计")

        with_static = self.audit("default_route_advertise_with_static.cfg")
        self.assertEqual(len(with_static), 1)
        self.assertIn("发现该设备在发布 OSPF 默认路由：R6", with_static[0]["missing"])

    # --- 16 ---
    def test_16_multi_area_without_backbone_hits_ospf_07(self):
        """area 1 + area 2 且无 area 0：OSPF-07；单个非 0 区属内部路由器，不报。"""
        findings = self.audit("multi_area_no_backbone.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "ospf 1")
        self.assertIn("area 0.0.0.0", item["missing"])

        single_area = """#
sysname R9
#
interface GigabitEthernet0/0/0
 ip address 10.9.0.1 255.255.255.0
 ospf authentication-mode md5 1 cipher %^%#fixture-only%^%#
#
ospf 1 router-id 9.9.9.9
 area 1
  network 10.9.0.0 0.0.0.255
#
return
"""
        self.assertEqual(self.audit_text(single_area), [])

    # --- 16b ---
    def test_16b_multi_area_with_vlink_is_not_ospf_07(self):
        """多区域无 area 0 但 vlink 接入骨干：不报 OSPF-07（M4 真机 R7 场景）。"""
        self.assertEqual(self.audit("multi_area_vlink_backbone.cfg"), [])

    # --- 17 ---
    def test_17_mtu_ignore_hits_ospf_08(self):
        """接口存在 ospf mtu-ignore：warning，提示 MTU 不一致风险。"""
        findings = self.audit("interface_mtu_ignore.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertEqual(item["interface"], "GigabitEthernet0/0/0")
        self.assertIn("mtu-ignore", item["missing"])

    # --- 18 ---
    def test_18_nondefault_network_type_hits_ospf_09(self):
        """非默认 network-type p2p：OSPF-09；显式写默认值 broadcast 不报。"""
        findings = self.audit("interface_network_type_p2p.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("p2p", item["missing"])

        explicit_default = load("interface_network_type_p2p.cfg").replace(
            "ospf network-type p2p", "ospf network-type broadcast")
        self.assertEqual(self.audit_text(explicit_default), [])

    # --- 19 ---
    def test_19_silent_interface_skips_ospf_09_and_10(self):
        """silent 接口不建邻接：p2p + 改定时器 + 无认证都不得报。"""
        self.assertEqual(self.audit("interface_silent_excluded.cfg"), [])

    # --- 20 ---
    def test_20_missing_auth_hits_ospf_10(self):
        """接口与区域都没有认证：OSPF-10；区域级认证存在时视为已覆盖。"""
        findings = self.audit("interface_no_auth.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("认证", item["missing"])

        self.assertEqual(self.audit("interface_area_auth_ok.cfg"), [])

    # --- 21 ---
    def test_21_nondefault_timers_hit_ospf_10(self):
        """hello/dead 改为 5/20：OSPF-10 一条；写回默认 10/40 不报。"""
        findings = self.audit("interface_timer_nondefault.cfg")
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("hello 5", item["missing"])
        self.assertIn("dead 20", item["missing"])

        default_timers = load("interface_timer_nondefault.cfg") \
            .replace("ospf timer hello 5", "ospf timer hello 10") \
            .replace("ospf timer dead 20", "ospf timer dead 40")
        self.assertEqual(self.audit_text(default_timers), [])

    # --- 22 ---
    def test_22_interface_attrs_and_ospf_enable(self):
        """接口级属性解析正确；ospf enable 的接口也纳入 OSPF-10，且不算空进程。"""
        info = parse_ospf_config(load("interface_no_auth.cfg"))["interfaces"]["GigabitEthernet0/0/0"]
        self.assertEqual(info["ospf"], {
            "mtu_ignore": False, "network_type": None, "auth": None,
            "hello": None, "dead": None, "enabled": [],
        })

        parsed = parse_ospf_config(load("interface_ospf_enable.cfg"))
        enabled = parsed["interfaces"]["GigabitEthernet0/0/0"]["ospf"]["enabled"]
        self.assertEqual(enabled, [{"pid": "1", "area": "0.0.0.0"}])

        findings = audit_ospf(load("interface_ospf_enable.cfg"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "warning")
        self.assertIn("认证", findings[0]["missing"])
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})


    # --- 23 ---
    def auth_config(self, interface_auth=None, area_auth=None):
        """构造最小 OSPF 配置；认证命令可分别放在接口/区域。"""
        lines = [
            "#",
            "interface GigabitEthernet0/0/0",
            " ip address 10.0.0.1 255.255.255.0",
        ]
        if interface_auth:
            lines.append(" " + interface_auth)
        lines.extend([
            "#",
            "ospf 1 router-id 1.1.1.1",
            " area 0",
        ])
        if area_auth:
            lines.append("  " + area_auth)
        lines.extend([
            "  network 10.0.0.0 0.0.0.255",
            "#",
            "return",
            "",
        ])
        return "\n".join(lines)

    def test_23_auth_no_auth_keeps_ospf_10(self):
        """接口/区域都没有认证：原有 OSPF-10 告警保留。"""
        findings = audit_ospf(self.auth_config())
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("未配置认证", item["missing"])

    def test_24_auth_simple_plain_is_error(self):
        """simple plain：error，提示弱安全，并带对端校验边界。"""
        findings = audit_ospf(self.auth_config(
            "ospf authentication-mode simple plain Admin@123"))
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "GigabitEthernet0/0/0")
        self.assertIn("simple", item["missing"])
        self.assertIn("弱安全", item["missing"])
        self.assertIn("display ospf error", item["suggestion"])
        self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})

    def test_25_auth_simple_cipher_is_still_error(self):
        """simple cipher 也算弱安全，不能因为 cipher 降级。"""
        findings = audit_ospf(self.auth_config(
            "ospf authentication-mode simple cipher %^%#fixture-only%^%#"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "error")
        self.assertIn("simple", findings[0]["missing"])

    def test_26_auth_md5_cipher_is_warning(self):
        """md5 cipher：warning，提示算法过时；不做密文比对。"""
        findings = audit_ospf(self.auth_config(
            "ospf authentication-mode md5 1 cipher %^%#fixture-only%^%#"))
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("MD5", item["missing"])
        self.assertIn("过时", item["missing"])
        self.assertIn("display ospf error", item["suggestion"])

    def test_27_auth_hmac_sha256_cipher_is_info(self):
        """hmac-sha256 cipher：info，明确密文能力边界。"""
        findings = audit_ospf(self.auth_config(
            "ospf authentication-mode hmac-sha256 1 cipher %^%#fixture-only%^%#"))
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "info")
        self.assertIn("cipher", item["missing"])
        self.assertIn("hmac-sha256", item["missing"])
        self.assertIn("无法解密密文", item["suggestion"])

    def test_28_auth_hmac_sha1_cipher_is_warning(self):
        """hmac-sha1 cipher：过时算法，warning，不做密文比对。"""
        findings = audit_ospf(self.auth_config(
            "ospf authentication-mode hmac-sha1 1 cipher %^%#fixture-only%^%#"))
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("hmac-sha1", item["missing"])
        self.assertIn("过时", item["missing"])
        self.assertIn("display ospf error", item["suggestion"])

    def test_29_auth_interface_and_area_conflict_is_warning(self):
        """接口认证 + 区域认证：额外输出冲突 warning，并保留算法告警。"""
        findings = audit_ospf(self.auth_config(
            "ospf authentication-mode md5 1 cipher %^%#fixture-only%^%#",
            "authentication-mode md5 1 cipher %^%#fixture-only%^%#"))
        self.assertEqual(len(findings), 2)
        conflicts = [item for item in findings if "同时配置" in item["missing"]]
        self.assertEqual(len(conflicts), 1)
        conflict = conflicts[0]
        self.assertEqual(conflict["type"], "warning")
        self.assertEqual(conflict["interface"], "GigabitEthernet0/0/0")
        self.assertIn("接口", conflict["missing"])
        self.assertIn("区域", conflict["missing"])
        self.assertIn("优先使用接口认证", conflict["suggestion"])
        self.assertIn("静态审计", conflict["suggestion"])
        self.assertTrue(any("MD5" in item["missing"] for item in findings))

    # --- 30 ---
    def test_30_area_auth_only_does_not_trigger_conflict(self):
        """接口仅归属带区域认证的 area、自身无认证：不报冲突、不报未认证。"""
        findings = audit_ospf(self.auth_config(
            None, "authentication-mode md5 1 cipher %^%#fixture-only%^%#"))
        self.assertEqual(findings, [])

    # --- 31 ---
    def test_31_no_duplicate_alarms_when_interface_in_multiple_areas(self):
        """同一接口被多个区域覆盖：同接口同类问题各只输出一条。"""
        text = "\n".join([
            "#",
            "interface GigabitEthernet0/0/0",
            " ip address 10.0.0.1 255.255.255.0",
            " ospf authentication-mode md5 1 cipher %^%#fixture-only%^%#",
            "#",
            "ospf 1 router-id 1.1.1.1",
            " area 0",
            "  authentication-mode md5 1 cipher %^%#fixture-only%^%#",
            "  network 10.0.0.0 0.0.0.255",
            " area 1",
            "  authentication-mode simple cipher %^%#fixture-only%^%#",
            "  network 10.0.0.0 0.0.0.255",
            "#",
            "return",
            "",
        ])
        findings = audit_ospf(text)
        keys = [(item["type"], item["interface"], item["missing"]) for item in findings]
        self.assertEqual(len(keys), len(set(keys)))
        conflicts = [item for item in findings if "同时配置" in item["missing"]]
        algorithms = [item for item in findings if "MD5" in item["missing"]]
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(len(algorithms), 1)

    # --- 32 ---
    def test_32_bgp_isis_auth_is_not_treated_as_ospf_auth(self):
        """BGP/ISIS 的认证命令不得被当作 OSPF 认证（上下文边界）。"""
        text = "\n".join([
            "#",
            "interface GigabitEthernet0/0/0",
            " ip address 10.0.0.1 255.255.255.0",
            " isis authentication-mode md5 cipher %^%#fixture-only%^%#",
            "#",
            "isis 1",
            " is-level level-2",
            " area-authentication-mode md5 cipher %^%#fixture-only%^%#",
            " domain-authentication-mode md5 cipher %^%#fixture-only%^%#",
            "#",
            "bgp 65001",
            " peer 10.0.0.2 as-number 65002",
            " peer 10.0.0.2 password cipher %^%#fixture-only%^%#",
            "#",
            "ospf 1 router-id 1.1.1.1",
            " area 0",
            "  network 10.0.0.0 0.0.0.255",
            "#",
            "return",
            "",
        ])
        findings = audit_ospf(text)
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["type"], "warning")
        self.assertIn("未配置认证", item["missing"])
        self.assertIn("静态审计", item["suggestion"])
        self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})

    # --- 33 ---
    def test_33_four_auth_types_contract_and_boundary(self):
        """四类认证结论都只有四字段，且都带能力边界说明。"""
        cases = (
            ("ospf authentication-mode simple cipher %^%#fixture-only%^%#", "error"),
            ("ospf authentication-mode md5 1 cipher %^%#fixture-only%^%#", "warning"),
            ("ospf authentication-mode hmac-sha1 1 cipher %^%#fixture-only%^%#", "warning"),
            ("ospf authentication-mode hmac-sha256 1 cipher %^%#fixture-only%^%#", "info"),
        )
        for command, expected_type in cases:
            findings = audit_ospf(self.auth_config(command))
            self.assertEqual(len(findings), 1, command)
            item = findings[0]
            self.assertEqual(item["type"], expected_type, command)
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
            self.assertIn("静态审计", item["suggestion"], command)
            self.assertIn("密钥", item["suggestion"], command)


# ---------------------------------------------------------------- v3 运行态（mock 回显）

PEER_AR_FULL = """\
OSPF Process 1 with Router ID 10.0.0.1
 Neighbors

 Area 0.0.0.0 interface 10.0.0.1(GigabitEthernet0/0/0)'s neighbors
 Router ID: 10.0.0.2          Address: 10.0.0.2
   State: Full  Mode:Nbr is  Slave  Priority: 1
   DR: 10.0.0.1  BDR: 10.0.0.2  MTU: 0
   Dead timer due in 33  sec
   Retrans timer interval: 5
   Neighbor is up for 00:10:23
   Authentication Sequence: [ 0 ]

 Total neighbor count: 1
"""

PEER_S_EXSTART = """\
OSPF Process 1 with Router ID 10.0.0.1

 Area 0.0.0.0 interface 10.0.0.1 (GE0/0/0)'s neighbors
 Router ID: 10.0.0.2          Address: 10.0.0.2
   State: ExStart  Mode:Nbr is  Master  Priority: 1
   DR: 10.0.0.1  BDR: 10.0.0.2  MTU: 0
   Dead timer due in 35  sec
   Retrans timer interval: 5
   Neighbor is up for 00:00:05
   Authentication Sequence: [ 0 ]
"""

INTF_AR = """\
OSPF Process 1 with Router ID 10.0.0.1
 Interfaces

 Area: 0.0.0.0          (MPLS TE not enabled)
 Interface: 10.0.0.1 (GigabitEthernet0/0/0)
 Cost: 1       State: DR        Type: Broadcast    MTU: 1500
 Priority: 1
 Designated Router: 10.0.0.1
 Backup Designated Router: 10.0.0.2
 Timers: Hello 10 , Dead 40 , Poll  120 , Retransmit 5 , Transmit Delay 1
"""

INTF_S_SILENT = """\
OSPF Process 1 with Router ID 10.0.0.1
 Interfaces

 Area: 0.0.0.0
 Interface: 10.0.0.2 (GE0/0/1)
 Cost: 1       State: Down      Type: Broadcast    MTU: 1500
 Priority: 1
 Silent interface: Yes
 Timers: Hello 10 , Dead 40 , Poll  120 , Retransmit 5 , Transmit Delay 1
"""


def runtime_config(auth="ospf authentication-mode hmac-sha256 1 cipher %^%#fixture-only%^%#",
                   silent=None):
    lines = [
        "#",
        "interface GigabitEthernet0/0/0",
        " ip address 10.0.0.1 255.255.255.0",
    ]
    if auth:
        lines.append(" " + auth)
    lines.append("#")
    lines.append("ospf 1 router-id 10.0.0.1")
    if silent:
        lines.append(" silent-interface " + silent)
    lines.extend([
        " area 0",
        "  network 10.0.0.0 0.0.0.255",
        "#",
        "return",
        "",
    ])
    return "\n".join(lines)


def peer_with_state(state):
    return """\
OSPF Process 1 with Router ID 10.0.0.1
 Neighbors

 Area 0.0.0.0 interface 10.0.0.1(GigabitEthernet0/0/0)'s neighbors
 Router ID: 10.0.0.2          Address: 10.0.0.2
   State: %s  Mode:Nbr is  Slave  Priority: 1
   Dead timer due in 33  sec

 Total neighbor count: 1
""" % state


class OspfRuntimeAuditTest(unittest.TestCase):
    """v3 动态运行态：只吃 mock 文本，不连任何设备。"""

    # --- 1 ---
    def test_34_only_config_equals_v2(self):
        """只传入 config_text：结果与 v2 完全一致。"""
        text = runtime_config()
        self.assertEqual(audit_ospf({"config_text": text}), audit_ospf(text))
        self.assertEqual(
            audit_ospf({"config_text": text, "ospf_peer_text": "", "ospf_intf_text": ""}),
            audit_ospf(text))
        self.assertEqual(OspfAuditPlugin().execute({"config_text": text}), audit_ospf(text))

    # --- 2 ---
    def test_35_neighbor_full_has_no_warning(self):
        """邻居 Full：不输出邻居状态告警。"""
        findings = audit_ospf({"config_text": runtime_config(),
                               "ospf_peer_text": PEER_AR_FULL,
                               "ospf_intf_text": ""})
        self.assertEqual([item for item in findings if "邻居" in item["missing"]], [])

    # --- 3-7 ---
    def test_36_non_full_states_warn_individually(self):
        """Init / 2-Way / ExStart / Exchange / Loading 逐条 warning。"""
        for state in ("Init", "2-Way", "ExStart", "Exchange", "Loading"):
            with self.subTest(state=state):
                findings = audit_ospf({"config_text": runtime_config(),
                                       "ospf_peer_text": peer_with_state(state),
                                       "ospf_intf_text": ""})
                warnings = [item for item in findings
                            if "邻居处于非Full状态" in item["missing"]]
                self.assertEqual(len(warnings), 1)
                item = warnings[0]
                self.assertEqual(item["type"], "warning")
                self.assertIn(state, item["missing"])
                self.assertIn("10.0.0.2", item["missing"])
                self.assertEqual(item["interface"], "GigabitEthernet0/0/0")
                self.assertIn("静态审计无法自动校验对端配置", item["suggestion"])
                self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})

    # --- 8 ---
    def test_37_multiple_neighbors_partial_bad(self):
        """同一接口多个邻居：Full 不报，异常邻居逐条独立告警。"""
        text = """\
OSPF Process 1 with Router ID 10.0.0.1
 Area 0.0.0.0 interface 10.0.0.1 (GigabitEthernet0/0/0)'s neighbors
 Router ID: 10.0.0.2          Address: 10.0.0.2
   State: Full
 Router ID: 10.0.0.3          Address: 10.0.0.3
   State: Exchange
 Router ID: 10.0.0.4          Address: 10.0.0.4
   State: Init
"""
        findings = audit_ospf({"config_text": runtime_config(),
                               "ospf_peer_text": text,
                               "ospf_intf_text": ""})
        warnings = [item for item in findings if "邻居处于非Full状态" in item["missing"]]
        self.assertEqual(len(warnings), 2)
        self.assertEqual({item["interface"] for item in warnings}, {"GigabitEthernet0/0/0"})
        joined = " ".join(item["missing"] for item in warnings)
        self.assertIn("10.0.0.3", joined)
        self.assertIn("10.0.0.4", joined)
        self.assertNotIn("10.0.0.2", joined)

    # --- 9 ---
    def test_38_ar_and_s_formats_abbreviated_interface(self):
        """AR / S 两种排版都能解析；GE0/0/0 映射为 GigabitEthernet0/0/0。"""
        ar_findings = audit_ospf({"config_text": runtime_config(),
                                  "ospf_peer_text": peer_with_state("Init"),
                                  "ospf_intf_text": ""})
        s_findings = audit_ospf({"config_text": runtime_config(),
                                 "ospf_peer_text": PEER_S_EXSTART,
                                 "ospf_intf_text": ""})
        ar_warnings = [item for item in ar_findings if "邻居处于非Full状态" in item["missing"]]
        s_warnings = [item for item in s_findings if "邻居处于非Full状态" in item["missing"]]
        self.assertEqual(len(ar_warnings), 1)
        self.assertEqual(len(s_warnings), 1)
        self.assertEqual(ar_warnings[0]["interface"], "GigabitEthernet0/0/0")
        self.assertEqual(s_warnings[0]["interface"], "GigabitEthernet0/0/0")
        self.assertIn("ExStart", s_warnings[0]["missing"])

    # --- 10 ---
    def test_39_silent_interface_info(self):
        """回显标记 Silent interface：Yes → info。"""
        findings = audit_ospf({"config_text": runtime_config(),
                               "ospf_peer_text": "",
                               "ospf_intf_text": INTF_S_SILENT})
        silent = [item for item in findings if "配置为silent-interface静默接口" in item["missing"]]
        self.assertEqual(len(silent), 1)
        self.assertEqual(silent[0]["type"], "info")
        self.assertEqual(silent[0]["interface"], "GigabitEthernet0/0/1")
        self.assertIn("静默接口", silent[0]["suggestion"])

    # --- 11 ---
    def test_40_normal_interface_has_no_silent_info(self):
        """普通非静默接口：不输出 silent info，但输出运行 hello/dead。"""
        findings = audit_ospf({"config_text": runtime_config(),
                               "ospf_peer_text": "",
                               "ospf_intf_text": INTF_AR})
        self.assertEqual([item for item in findings if "配置为silent-interface静默接口" in item["missing"]], [])
        timers = [item for item in findings if "hello定时器" in item["missing"]]
        self.assertEqual(len(timers), 1)
        self.assertEqual(timers[0]["type"], "info")
        self.assertEqual(timers[0]["interface"], "GigabitEthernet0/0/0")
        self.assertIn("hello定时器10s", timers[0]["missing"])
        self.assertIn("dead定时器40s", timers[0]["missing"])

    # --- 12 ---
    def test_41_empty_peer_text_skips_dynamic_only(self):
        """peer/intf 为空：动态规则跳过，静态认证告警照常输出。"""
        text = runtime_config(auth=None)
        findings = audit_ospf({"config_text": text, "ospf_peer_text": "", "ospf_intf_text": ""})
        self.assertEqual(findings, audit_ospf(text))
        self.assertTrue(any("未配置认证" in item["missing"] for item in findings))

    # --- 13 ---
    def test_42_parse_error_does_not_break_static(self):
        """动态解析异常：只丢动态结论，静态审计不受影响、整体不崩溃。"""
        text = runtime_config(auth=None)
        with mock.patch("plugins.ospf_audit._parse_ospf_peer", side_effect=ValueError("boom")):
            findings = audit_ospf({"config_text": text,
                                   "ospf_peer_text": peer_with_state("Init"),
                                   "ospf_intf_text": ""})
        self.assertTrue(any("未配置认证" in item["missing"] for item in findings))
        self.assertFalse(any("邻居处于非Full状态" in item["missing"] for item in findings))

    # --- 补充：回显未标 Silent 时用静态 silent-interface 兜底 ---
    def test_43_config_silent_interface_info(self):
        findings = audit_ospf({"config_text": runtime_config(silent="GigabitEthernet0/0/0"),
                               "ospf_peer_text": "",
                               "ospf_intf_text": INTF_AR})
        silent = [item for item in findings if "配置为silent-interface静默接口" in item["missing"]]
        self.assertEqual(len(silent), 1)
        self.assertEqual(silent[0]["interface"], "GigabitEthernet0/0/0")

    # --- 14 ---
    def test_44_multi_area_on_one_interface_hits_area_02(self):
        """同一接口被多个配置 Area 覆盖 → OSPF-AREA-02（配置自相矛盾）。"""
        config_text = "\n".join([
            "#",
            "interface GigabitEthernet0/0/0",
            " ip address 10.0.0.1 255.255.255.0",
            "#",
            "ospf 1 router-id 10.0.0.1",
            " area 0.0.0.1",
            "  network 10.0.0.0 0.0.0.255",
            " area 0.0.0.2",
            "  network 10.0.0.0 0.0.0.255",
            "#",
            "return",
            "",
        ])
        # 运行态命中其中一个 area，确保不会退化成 AREA-01
        brief_text = """\
OSPF Process 1 with Router ID 10.0.0.1
 Interface              IP Address      Area
 GigabitEthernet0/0/0   10.0.0.1        0.0.0.1
"""
        findings = audit_ospf({"config_text": config_text,
                               "ospf_brief_text": brief_text})
        area_02 = [item for item in findings if "OSPF-AREA-02" in item["missing"]]
        area_01 = [item for item in findings if "OSPF-AREA-01" in item["missing"]]
        self.assertEqual(len(area_02), 1)
        item = area_02[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "GigabitEthernet0/0/0")
        self.assertIn("同一接口对应多个配置Area", item["missing"])
        self.assertIn("0.0.0.1/0.0.0.2", item["missing"])
        self.assertIn("只应属于一个区域", item["suggestion"])
        self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
        self.assertEqual(area_01, [])

    # --- 15 ---
    def test_45_dotted_decimal_area_binding(self):
        """点分十进制 Area 回显：一致不报，不一致报 OSPF-AREA-01。"""
        config_text = runtime_config()
        matched = """\
OSPF Process 1 with Router ID 10.0.0.1
 Interface              IP Address      Area
 GigabitEthernet0/0/0   10.0.0.1        0.0.0.0
"""
        mismatched = """\
OSPF Process 1 with Router ID 10.0.0.1
 Interface              IP Address      Area
 GigabitEthernet0/0/0   10.0.0.1        0.0.0.3
"""
        ok = audit_ospf({"config_text": config_text, "ospf_brief_text": matched})
        self.assertEqual([item for item in ok
                          if "OSPF-AREA-01" in item["missing"]
                          or "OSPF-AREA-02" in item["missing"]], [])

        findings = audit_ospf({"config_text": config_text,
                               "ospf_brief_text": mismatched})
        area_01 = [item for item in findings if "OSPF-AREA-01" in item["missing"]]
        self.assertEqual(len(area_01), 1)
        item = area_01[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "GigabitEthernet0/0/0")
        self.assertIn("接口区域归属不一致", item["missing"])
        self.assertIn("离线配置为 area 0.0.0.0", item["missing"])
        self.assertIn("运行态为 area 0.0.0.3", item["missing"])
        self.assertIn("核对 network 宣告", item["suggestion"])
        self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})


class FakeDeviceConnection:
    """模拟 Netmiko 连接：按命令返回预置回显，不涉及任何真实网络。"""

    base_prompt = "<Huawei>"

    def __init__(self, responses, fail=()):
        self.responses = dict(responses)
        self.fail = set(fail)
        self.commands = []
        self.pending = ""
        self.disconnected = False

    def write_channel(self, data):
        command = data.strip()
        if not command:
            return
        self.commands.append(command)
        if command in self.fail:
            raise TimeoutError("simulated timeout")
        self.pending = self.responses[command]

    def read_channel(self):
        chunk = self.pending
        self.pending = ""
        return chunk

    def disconnect(self):
        self.disconnected = True


class OspfRuntimeRunTest(unittest.TestCase):
    """run.py 侧：--ospf-runtime 调度与 info 不计入退出码。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def load_run(self):
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        spec = importlib.util.spec_from_file_location("run_ospf_runtime_under_test", ROOT / "run.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def write_config(self):
        path = self.dir / "devices.yaml"
        path.write_text(
            "defaults:\n  device_type: huawei\n  username: admin\n  password: huawei\n"
            "  timeout: 20\ntopologies:\n  ospf_runtime_case:\n"
            "    description: OSPF 运行态用例\n    device_list:\n"
            "      - name: R1\n        ip: 10.9.9.9\n",
            encoding="utf-8")
        return path

    def latest_run_dir(self, reports, topology):
        dirs = [path for path in (reports / topology).iterdir()
                if path.is_dir() and (path / "audit_result.json").exists()]
        return max(dirs, key=lambda path: path.name)

    def test_44_parse_args_supports_ospf_runtime(self):
        mod = self.load_run()
        self.assertFalse(mod.parse_args(["--topo", "t"]).ospf_runtime)
        self.assertTrue(mod.parse_args(["--topo", "t", "--ospf-runtime"]).ospf_runtime)

    def test_45_offline_info_only_does_not_change_exit_code(self):
        """只有 hmac-sha256 的 info 时，退出码保持 0。"""
        mod = self.load_run()
        reports = self.dir / "reports"
        snapshot_dir = reports / "ospf_runtime_case" / "20260101-000000"
        snapshot_dir.mkdir(parents=True)
        (snapshot_dir / "10.9.9.9_config_20260101-000000.txt").write_text(
            runtime_config(), encoding="utf-8")
        code = mod.main([
            "--topo", "ospf_runtime_case", "--offline", "--tasks", "ospf", "--no-diff",
            "--config", str(self.write_config()), "--reports-dir", str(reports),
        ])
        self.assertEqual(code, 0)
        document = json.loads(
            (self.latest_run_dir(reports, "ospf_runtime_case") / "audit_result.json")
            .read_text(encoding="utf-8"))
        types = [item["type"] for item in document["devices"][0]["findings"]]
        self.assertEqual(types, ["info"])

    def test_46_online_runtime_collects_three_texts_and_audits(self):
        """在线 + --ospf-runtime：三段文本一起送插件，动态告警进入报告。"""
        mod = self.load_run()
        reports = self.dir / "reports"
        payload = {
            "config_text": runtime_config(),
            "ospf_peer_text": peer_with_state("ExStart"),
            "ospf_intf_text": INTF_AR,
        }
        calls = {}

        def fake_collect(v10, item, out_dir, stamp):
            calls["called"] = True
            snapshot = Path(out_dir) / "fake_snapshot.txt"
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            snapshot.write_text(payload["config_text"], encoding="utf-8")
            return dict(payload), snapshot, None

        with mock.patch.object(mod, "collect_ospf_runtime", fake_collect), \
                mock.patch.object(mod.device_manager, "load_v10", return_value=object()), \
                mock.patch.object(mod.device_manager, "configure_v10", lambda v10, data: v10):
            code = mod.main([
                "--topo", "ospf_runtime_case", "--tasks", "ospf", "--ospf-runtime",
                "--no-diff", "--config", str(self.write_config()),
                "--reports-dir", str(reports),
            ])

        self.assertTrue(calls.get("called"))
        self.assertEqual(code, 1)
        document = json.loads(
            (self.latest_run_dir(reports, "ospf_runtime_case") / "audit_result.json")
            .read_text(encoding="utf-8"))
        findings = document["devices"][0]["findings"]
        self.assertTrue(any("邻居处于非Full状态" in item["missing"] for item in findings))
        self.assertTrue(any(item["type"] == "info" and "hello定时器" in item["missing"]
                            for item in findings))

    def test_47_collect_runtime_uses_one_session_for_four_commands(self):
        """同一会话依次执行 4 条 VRP5 兼容命令，全部拿到后立即 disconnect。"""
        mod = self.load_run()
        responses = {
            "display current-configuration":
                "display current-configuration\r\n#\nsysname R1\n#\nreturn\n<Huawei>",
            "display ospf peer": "display ospf peer\r\n" + PEER_AR_FULL + "<Huawei>",
            "display ospf interface": "display ospf interface\r\n" + INTF_AR + "<Huawei>",
            "display ospf brief":
                "display ospf brief\r\n\t OSPF Process 1 with Router ID 10.0.0.1\r\n"
                " Area: 0.0.0.0\r\n Interface: 10.0.0.1 (GigabitEthernet0/0/0)\r\n<Huawei>",
        }
        connection = FakeDeviceConnection(responses)
        v10 = type("V10", (), {"BACKUP_DIR": str(self.dir / "backup")})()
        with mock.patch.object(mod, "_open_runtime_connection", lambda conn: connection):
            payload, snapshot, error = mod.collect_ospf_runtime(
                v10, {"name": "R1", "conn": {"ip": "10.9.9.9", "protocol": "ssh"}},
                self.dir / "out", "20260101-000000")

        self.assertIsNone(error)
        self.assertEqual(connection.commands, [
            "display current-configuration", "display ospf peer",
            "display ospf interface", "display ospf brief"])
        self.assertTrue(connection.disconnected)
        self.assertIn("sysname R1", payload["config_text"])
        self.assertIn("10.0.0.2", payload["ospf_peer_text"])
        self.assertIn("Timers", payload["ospf_intf_text"])
        self.assertIn("OSPF Process 1", payload["ospf_brief_text"])
        self.assertTrue(snapshot.exists())

    def test_48_runtime_command_failure_degrades_to_empty(self):
        """单条运行态命令超时：降级为空串，配置仍采集成功、连接仍关闭。"""
        mod = self.load_run()
        responses = {
            "display current-configuration":
                "display current-configuration\r\n#\nsysname R1\n#\nreturn\n<Huawei>",
            "display ospf peer": "display ospf peer\r\n" + PEER_AR_FULL + "<Huawei>",
            "display ospf interface": "display ospf interface\r\n" + INTF_AR + "<Huawei>",
            "display ospf brief":
                "display ospf brief\r\n\t OSPF Process 1 with Router ID 10.0.0.1\r\n<Huawei>",
        }
        connection = FakeDeviceConnection(responses, fail={"display ospf peer"})
        v10 = type("V10", (), {"BACKUP_DIR": str(self.dir / "backup")})()
        with mock.patch.object(mod, "_open_runtime_connection", lambda conn: connection):
            payload, snapshot, error = mod.collect_ospf_runtime(
                v10, {"name": "R1", "conn": {"ip": "10.9.9.9", "protocol": "ssh"}},
                self.dir / "out", "20260101-000000")

        self.assertIsNone(error)
        self.assertEqual(payload["ospf_peer_text"], "")
        self.assertIn("sysname R1", payload["config_text"])
        self.assertTrue(connection.disconnected)



# ---------------------------------------------------------------- v1.6 vlink 跨设备


def vlink_device(router_id, ip, area="0", vlinks=(), ospf=True):
    """构造单设备配置：接口 IP + 可选 OSPF 进程/区域/vlink-peer。"""
    network = ip.rsplit(".", 1)[0] + ".0"
    lines = [
        "#",
        "interface GigabitEthernet0/0/0",
        " ip address %s 255.255.255.0" % ip,
        "#",
    ]
    if ospf:
        lines.extend([
            "ospf 1 router-id %s" % router_id,
            " area %s" % area,
            "  network %s 0.0.0.255" % network,
        ])
        for peer in vlinks:
            lines.append("  vlink-peer %s" % peer)
        lines.append("#")
    elif vlinks:
        raise ValueError("vlinks 需要 ospf=True")
    lines.extend(["return", ""])
    return "\n".join(lines)


class OspfVlinkCrossDeviceTest(unittest.TestCase):
    """v1.6 跨设备 vlink area0 校验：全部离线，配置落 tempfile。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def topology(self, configs):
        topology = {}
        for name, text in configs.items():
            path = self.dir / ("%s_config.txt" % name)
            path.write_text(text, encoding="utf-8")
            topology[name] = collect_ospf_facts(path.read_text(encoding="utf-8"))
        return topology

    def audit(self, configs):
        return audit_vlink_cross_device(self.topology(configs))

    def test_49_peer_in_area0_is_clean(self):
        """Case1：A 的 vlink 对端 IP 属于 B 且 B 在 area0 → 无告警。"""
        findings = self.audit({
            "A": vlink_device("1.1.1.1", "10.0.0.1", "0", ["10.0.0.2"]),
            "B": vlink_device("2.2.2.2", "10.0.0.2", "0"),
        })
        self.assertEqual(findings, {"A": []})

    def test_50_peer_in_area1_is_error(self):
        """Case2：对端设备找到但只在 area1 → error。"""
        findings = self.audit({
            "A": vlink_device("1.1.1.1", "10.0.0.1", "0", ["10.0.0.2"]),
            "B": vlink_device("2.2.2.2", "10.0.0.2", "1"),
        })
        items = findings["A"]
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["type"], "error")
        self.assertEqual(item["interface"], "vlink-peer 10.0.0.2")
        self.assertIn("10.0.0.2", item["missing"])
        self.assertIn("area 0", item["missing"])
        self.assertIn("B", item["missing"])
        self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})

    def test_51_peer_not_found_is_warning(self):
        """Case3：拓扑内找不到对端 IP → warning【无法核验】。"""
        findings = self.audit({
            "A": vlink_device("1.1.1.1", "10.0.0.1", "0", ["10.0.0.99"]),
        })
        items = findings["A"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("无法核验", items[0]["missing"])
        self.assertIn("10.0.0.99", items[0]["missing"])

    def test_52_peer_without_ospf_is_warning(self):
        """Case4：对端有该 IP 但未启用 OSPF → warning【无法核验】。"""
        findings = self.audit({
            "A": vlink_device("1.1.1.1", "10.0.0.1", "0", ["10.0.0.2"]),
            "B": vlink_device("2.2.2.2", "10.0.0.2", ospf=False),
        })
        items = findings["A"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("未启用 OSPF", items[0]["missing"])
        self.assertIn("无法核验", items[0]["missing"])

    def test_53_multiple_vlinks_are_independent(self):
        """Case5：多条 vlink 混合合法/非法/Router-ID 兜底，互不干扰。"""
        findings = self.audit({
            "A": vlink_device("1.1.1.1", "10.0.0.1", "0",
                              ["10.0.0.2", "10.0.0.3", "10.0.0.9", "7.7.7.7"]),
            "B": vlink_device("2.2.2.2", "10.0.0.2", "0"),
            "C": vlink_device("3.3.3.3", "10.0.0.3", "1"),
            "D": vlink_device("7.7.7.7", "10.0.0.4", "0"),
        })
        items = findings["A"]
        self.assertEqual(len(items), 2)
        errors = [row for row in items if row["type"] == "error"]
        warnings_ = [row for row in items if row["type"] == "warning"]
        self.assertEqual(len(errors), 1)
        self.assertIn("10.0.0.3", errors[0]["missing"])
        self.assertEqual(len(warnings_), 1)
        self.assertIn("10.0.0.9", warnings_[0]["missing"])
        joined = " ".join(row["missing"] for row in items)
        self.assertNotIn("10.0.0.2", joined)   # 合法 peer 不产生告警
        self.assertNotIn("7.7.7.7", joined)    # Router-ID 兜底命中，合法



class OspfP0FixTest(unittest.TestCase):
    """P0 回归：brief 块格式、RID 数据源、vlink 运行态骨干判定。"""

    def test_54_router_id_from_brief(self):
        """RID 数据源切到 display ospf brief：配置值 vs 运行值不一致应报 RID-01。"""
        config = """\
#
interface GigabitEthernet0/0/0
 ip address 10.10.12.1 255.255.255.0
#
ospf 100 router-id 10.10.10.99
 area 0.0.0.0
  network 10.10.12.0 0.0.0.255
#
return
"""
        brief = """\
\t OSPF Process 100 with Router ID 10.10.10.10
\t\t OSPF Protocol Information
 RouterID: 10.10.10.10      Border Router:  AREA  AS
 Area: 0.0.0.0          (MPLS TE not enabled)
 Interface: 10.10.12.1 (GigabitEthernet0/0/0)
"""
        findings = audit_ospf({"config_text": config, "ospf_brief_text": brief})
        rid = [item for item in findings if "OSPF-RID-01" in item["missing"]]
        self.assertEqual(len(rid), 1)
        self.assertIn("10.10.10.99", rid[0]["missing"])
        self.assertIn("10.10.10.10", rid[0]["missing"])

    def test_55_block_brief_area_mismatch(self):
        """老 VRP 块格式（Area: + Interface:）也能命中 AREA-01。"""
        config = """\
#
interface GigabitEthernet0/0/1
 ip address 10.10.134.1 255.255.255.0
#
ospf 100 router-id 10.10.10.10
 area 0.0.0.1
  network 10.10.134.0 0.0.0.255
#
return
"""
        brief = """\
\t OSPF Process 100 with Router ID 10.10.10.10
 Area: 0.0.0.0          (MPLS TE not enabled)
 Interface: 10.10.12.1 (GigabitEthernet0/0/0)
 Area: 0.0.0.2          (MPLS TE not enabled)
 Interface: 10.10.134.1 (GigabitEthernet0/0/1)
"""
        findings = audit_ospf({"config_text": config, "ospf_brief_text": brief})
        area_01 = [item for item in findings if "OSPF-AREA-01" in item["missing"]]
        self.assertEqual(len(area_01), 1)
        self.assertIn("离线配置为 area 0.0.0.1", area_01[0]["missing"])
        self.assertIn("运行态为 area 0.0.0.2", area_01[0]["missing"])

    def test_56_vlink_peer_backbone_from_runtime_brief(self):
        """对端配置无 area 0、但 brief 运行态出现 area 0 → 不再误报。"""
        r7_config = """\
#
interface GigabitEthernet0/0/0
 ip address 10.10.57.7 255.255.255.0
#
ospf 100 router-id 7.7.7.7
 area 0.0.0.2
  network 10.10.57.0 0.0.0.255
  vlink-peer 2.2.2.2
#
return
"""
        r7_brief = """\
\t OSPF Process 100 with Router ID 7.7.7.7
 Area: 0.0.0.0          (MPLS TE not enabled)
 Interface: 0.0.0.0 (Vlink0)
"""
        r2_config = """\
#
interface GigabitEthernet0/0/1
 ip address 10.10.25.2 255.255.255.0
#
ospf 100 router-id 2.2.2.2
 area 0.0.0.2
  network 10.10.25.0 0.0.0.255
  vlink-peer 7.7.7.7
#
return
"""
        r2_brief = """\
\t OSPF Process 100 with Router ID 2.2.2.2
 Area: 0.0.0.0          (MPLS TE not enabled)
 Interface: 0.0.0.0 (Vlink1)
"""
        r7_facts, r2_facts = {}, {}
        audit_ospf({"config_text": r7_config, "ospf_brief_text": r7_brief},
                   facts_sink=r7_facts)
        audit_ospf({"config_text": r2_config, "ospf_brief_text": r2_brief},
                   facts_sink=r2_facts)
        topology = {"R7": r7_facts, "R2": r2_facts}
        findings = audit_vlink_cross_device(topology)
        self.assertFalse(any("未包含 area 0" in item["missing"]
                             for item in findings.get("R2", [])))
        self.assertFalse(any("未包含 area 0" in item["missing"]
                             for item in findings.get("R7", [])))

        no_backbone = dict(topology)
        no_backbone["R7"] = dict(r7_facts, runtime_areas=set())
        findings = audit_vlink_cross_device(no_backbone)
        self.assertTrue(any("未包含 area 0" in item["missing"]
                            for item in findings.get("R2", [])))



class OspfV150ChecksTest(unittest.TestCase):
    """v1.5.0：RID 冲突、互联接口网络类型、默认路由发布管控。"""

    @staticmethod
    def device(router_id, ip, net_type=None, default_advertise=False,
               sysname=None):
        network = ip.rsplit(".", 1)[0] + ".0"
        lines = ["#"]
        if sysname:
            lines.extend(["sysname %s" % sysname, "#"])
        lines.extend([
            "interface GigabitEthernet0/0/0",
            " ip address %s 255.255.255.0" % ip,
        ])
        if net_type:
            lines.append(" ospf network-type %s" % net_type)
        lines.extend([
            "#",
            "ospf 1 router-id %s" % router_id,
            " area 0.0.0.0",
            "  network %s 0.0.0.255" % network,
        ])
        if default_advertise:
            lines.append(" default-route-advertise")
        lines.extend(["#", "return", ""])
        return "\n".join(lines)

    def topology(self, configs):
        return {name: collect_ospf_facts(text) for name, text in configs.items()}

    def test_57_router_id_conflict_is_error(self):
        """跨设备 RID 相同：两端均命中 OSPF-RID-02。"""
        findings = audit_cross_device(self.topology({
            "A": self.device("1.1.1.1", "10.0.0.1"),
            "B": self.device("1.1.1.1", "10.0.1.1"),
        }))
        for device in ("A", "B"):
            rows = [row for row in findings.get(device, [])
                    if "OSPF-RID-02" in row["missing"]]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["type"], "error")
            self.assertIn("冲突设备：A、B", rows[0]["missing"])
            self.assertEqual(set(rows[0]),
                             {"type", "interface", "missing", "suggestion"})

    def test_58_unique_router_id_is_clean(self):
        """RID 各不相同：不产生 OSPF-RID-02。"""
        findings = audit_cross_device(self.topology({
            "A": self.device("1.1.1.1", "10.0.0.1"),
            "B": self.device("2.2.2.2", "10.0.1.1"),
        }))
        joined = " ".join(row["missing"]
                          for rows in findings.values() for row in rows)
        self.assertNotIn("OSPF-RID-02", joined)

    def test_59_network_type_mismatch_is_error(self):
        """同网段 broadcast vs p2p：两端均命中 OSPF-TYPE-01。"""
        findings = audit_cross_device(self.topology({
            "A": self.device("1.1.1.1", "10.0.0.1", "broadcast"),
            "B": self.device("2.2.2.2", "10.0.0.2", "p2p"),
        }))
        for device in ("A", "B"):
            rows = [row for row in findings.get(device, [])
                    if "OSPF-TYPE-01" in row["missing"]]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["type"], "error")
            self.assertIn("A GigabitEthernet0/0/0=broadcast", rows[0]["missing"])
            self.assertIn("B GigabitEthernet0/0/0=p2p", rows[0]["missing"])
            self.assertIn("A:GigabitEthernet0/0/0", rows[0]["interface"])

    def test_60_same_network_type_is_clean(self):
        """同网段两端都是 p2p：不产生 OSPF-TYPE-01。"""
        findings = audit_cross_device(self.topology({
            "A": self.device("1.1.1.1", "10.0.0.1", "p2p"),
            "B": self.device("2.2.2.2", "10.0.0.2", "p2p"),
        }))
        joined = " ".join(row["missing"]
                          for rows in findings.values() for row in rows)
        self.assertNotIn("OSPF-TYPE-01", joined)

    def test_61_different_subnet_is_not_compared(self):
        """不在同一网段：即使类型不同也不比对。"""
        findings = audit_cross_device(self.topology({
            "A": self.device("1.1.1.1", "10.0.0.1", "p2p"),
            "B": self.device("2.2.2.2", "10.0.1.2", "broadcast"),
        }))
        joined = " ".join(row["missing"]
                          for rows in findings.values() for row in rows)
        self.assertNotIn("OSPF-TYPE-01", joined)

    def test_62_default_route_advertise_is_warning(self):
        """发布默认路由：warning，missing 带设备名，suggestion 固定。"""
        findings = audit_ospf(self.device(
            "1.1.1.1", "10.0.0.1", default_advertise=True, sysname="R9"))
        rows = [row for row in findings
                if "发现该设备在发布 OSPF 默认路由" in row["missing"]]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["type"], "warning")
        self.assertEqual(rows[0]["missing"], "发现该设备在发布 OSPF 默认路由：R9")
        self.assertEqual(rows[0]["suggestion"], "请确认是否为预期设计")

    def test_63_no_default_route_advertise_is_clean(self):
        """未发布默认路由：不产生该 warning。"""
        findings = audit_ospf(self.device("1.1.1.1", "10.0.0.1", sysname="R9"))
        self.assertFalse(any("发现该设备在发布 OSPF 默认路由" in row["missing"]
                             for row in findings))


if __name__ == "__main__":
    unittest.main(verbosity=2)
