# -*- coding: utf-8 -*-
"""VLAN 审计插件回归测试：固化 11 项原始手工用例 + 2 项 hybrid 边界用例。

测试全程只调用 plugins/vlan_audit.py 的公开接口，不依赖 eNSP 在线。
"""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_plugin():
    """按路径加载插件，避免依赖 cwd 与 sys.path 配置。"""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("vlan_audit_under_test", ROOT / "plugins" / "vlan_audit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------- 测试样本 ----------
ACCESS_OK = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 100
#
return
"""

ACCESS_MISSING = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
#
return
"""

TRUNK_OK = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type trunk
 port trunk allow-pass vlan 2 to 4094
#
return
"""

TRUNK_MISSING_ALLOW = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type trunk
#
return
"""

TRUNK_PVID_NOT_ALLOWED = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type trunk
 port trunk pvid vlan 5000
 port trunk allow-pass vlan 2 to 4094
#
return
"""

TRUNK_PVID_ALLOWED = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type trunk
 port trunk pvid vlan 99
 port trunk allow-pass vlan 2 to 4094
#
return
"""

# 真机 CSW2 案例：4 个二三层口，只有 0/0/3 漏配
MIXED_REAL_CASE = """#
sysname CSW2
#
interface GigabitEthernet0/0/1
 port link-type trunk
 port trunk allow-pass vlan 2 to 4094
#
interface GigabitEthernet0/0/2
 port link-type trunk
 port trunk allow-pass vlan 2 to 4094
#
interface GigabitEthernet0/0/3
 port link-type access
#
interface GigabitEthernet0/0/4
 port link-type access
 port default vlan 99
#
return
"""

HYBRID_ONLY = """#
sysname SW1
#
interface GigabitEthernet0/0/5
 port link-type hybrid
 port hybrid pvid vlan 10
 port hybrid vlan 10 untagged
 port hybrid vlan 20 tagged
#
return
"""

HYBRID_MIXED = """#
sysname SW1
#
interface GigabitEthernet0/0/5
 port link-type hybrid
 port hybrid pvid vlan 10
 port hybrid vlan 10 untagged
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 100
#
interface GigabitEthernet0/0/2
 port link-type access
#
return
"""


class VlanAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plugin = load_plugin()

    def audit_all(self, text):
        return self.plugin.audit_access_vlan(text) + self.plugin.audit_trunk_vlan(text)

    # --- 1 ---
    def test_01_access_missing_default_vlan(self):
        """Access 口缺 port default vlan：命中 1 项且定位准确。"""
        findings = self.plugin.audit_access_vlan(ACCESS_MISSING)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "GigabitEthernet0/0/1")
        self.assertEqual(findings[0]["type"], "error")
        self.assertEqual(findings[0]["missing"], "port default vlan")

    # --- 2 ---
    def test_02_access_complete(self):
        """Access 口配置完整：0 命中。"""
        self.assertEqual(self.plugin.audit_access_vlan(ACCESS_OK), [])

    # --- 3 ---
    def test_03_trunk_missing_allow_pass(self):
        """Trunk 口缺 port trunk allow-pass vlan：命中 1 项。"""
        findings = self.plugin.audit_trunk_vlan(TRUNK_MISSING_ALLOW)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "GigabitEthernet0/0/1")
        self.assertEqual(findings[0]["type"], "warning")
        self.assertEqual(findings[0]["missing"], "port trunk allow-pass vlan")

    # --- 4 ---
    def test_04_trunk_complete(self):
        """Trunk 口配置完整：0 命中。"""
        self.assertEqual(self.plugin.audit_trunk_interface(TRUNK_OK), [])

    # --- 5 ---
    def test_05_trunk_pvid_not_in_allow_pass(self):
        """Trunk 显式配了 pvid 但不在 allow-pass 内：命中 native VLAN 检查。"""
        findings = self.plugin.audit_trunk_interface(TRUNK_PVID_NOT_ALLOWED)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["missing"], "port trunk pvid vlan")
        self.assertIn("5000", findings[0]["suggestion"])

    # --- 6 ---
    def test_06_trunk_without_pvid_is_clean(self):
        """Trunk 未配 pvid（默认 VLAN 1）：0 命中，防误报。"""
        self.assertEqual(self.plugin.audit_trunk_interface(TRUNK_OK), [])

    # --- 7 ---
    def test_07_trunk_pvid_in_allow_pass(self):
        """Trunk 的 pvid 已包含在 allow-pass 中：0 命中。"""
        self.assertEqual(self.plugin.audit_trunk_interface(TRUNK_PVID_ALLOWED), [])

    # --- 8 ---
    def test_08_return_contract_four_fields(self):
        """返回字典严格四字段：type / interface / missing / suggestion。"""
        findings = self.audit_all(ACCESS_MISSING + TRUNK_MISSING_ALLOW)
        self.assertEqual(len(findings), 2)
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
            for key in ("type", "interface", "missing", "suggestion"):
                self.assertIsInstance(item[key], str)
            self.assertIn(item["type"], {"error", "warning"})

    # --- 9 ---
    def test_09_alias_functions_consistent(self):
        """别名与文档契约函数行为完全一致。"""
        for text in (ACCESS_MISSING, ACCESS_OK, TRUNK_MISSING_ALLOW):
            self.assertEqual(self.plugin.audit_access_interface(text), self.plugin.audit_access_vlan(text))
            self.assertEqual(self.plugin.audit_trunk_interface(text), self.plugin.audit_trunk_vlan(text))

    # --- 10 ---
    def test_10_mixed_only_broken_interface_hits(self):
        """多接口混合场景（真机 CSW2 案例）：只有 GE0/0/3 命中。"""
        findings = self.audit_all(MIXED_REAL_CASE)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "GigabitEthernet0/0/3")
        self.assertEqual(findings[0]["missing"], "port default vlan")

    # --- 11 ---
    def test_11_to_findings_mapping(self):
        """to_findings 映射：现象/定位/建议三字段完整，信息不丢失。"""
        findings = self.audit_all(ACCESS_MISSING + TRUNK_MISSING_ALLOW)
        rows = self.plugin.to_findings(findings)
        self.assertEqual(len(rows), len(findings))
        for row, item in zip(rows, findings):
            self.assertEqual(set(row), {"现象", "定位", "修复建议"})
            self.assertEqual(row["定位"], item["interface"])
            self.assertEqual(row["修复建议"], item["suggestion"])
            self.assertIn(item["type"], row["现象"])
            self.assertIn(item["missing"], row["现象"])

    # --- 12 ---
    def test_12_hybrid_out_of_scope(self):
        """hybrid 口不在 v1.1 审计范围：access / trunk 审计都不报。"""
        self.assertEqual(self.plugin.audit_access_vlan(HYBRID_ONLY), [])
        self.assertEqual(self.plugin.audit_trunk_interface(HYBRID_ONLY), [])

    # --- 13 ---
    def test_13_hybrid_does_not_disturb_access(self):
        """混合配置下 hybrid 不干扰正常 access 口审计结果。"""
        findings = self.audit_all(HYBRID_MIXED)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["interface"], "GigabitEthernet0/0/2")
        self.assertNotIn("0/0/5", [item["interface"] for item in findings])


if __name__ == "__main__":
    unittest.main(verbosity=2)
