# -*- coding: utf-8 -*-
"""MSTP 跨设备一致性校验单元测试（mock facts，不连设备）。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.mstp_audit import audit_mstp, cross_mstp_check  # noqa: E402


def device_config(mode=True, region_name="RG1", revision="1",
                  instances=("instance 1 vlan 10 20",),
                  roots=(), secondary=(), pathcost="dot1t"):
    lines = ["#", "sysname SW", "#"]
    if mode:
        lines.append("stp mode mstp")
    lines.append("stp bpdu-protection")
    if pathcost:
        lines.append("stp pathcost-standard %s" % pathcost)
    for instance_id in roots:
        if str(instance_id) == "0":
            lines.append("stp root primary")
        else:
            lines.append("stp instance %s root primary" % instance_id)
    for instance_id in secondary:
        lines.append("stp instance %s root secondary" % instance_id)
    lines.append("#")
    lines.append("stp region-configuration")
    if region_name:
        lines.append(" region-name %s" % region_name)
    if revision:
        lines.append(" revision-level %s" % revision)
    for item in instances:
        lines.append(" " + item)
    lines.append(" active region-configuration")
    lines.append("#")
    lines.append("interface GigabitEthernet0/0/1")
    lines.append(" port link-type access")
    lines.append(" stp edged-port enable")
    lines.append("#")
    lines.append("return")
    lines.append("")
    return "\n".join(lines)


def facts_of(text):
    sink = {}
    audit_mstp(text, facts_sink=sink)
    return sink["mstp"]


class MstpCrossCheckTest(unittest.TestCase):
    def cross(self, **devices):
        return cross_mstp_check({name: facts_of(text) for name, text in devices.items()})

    def test_01_consistent_devices_have_no_cross_findings(self):
        result = self.cross(
            A=device_config(roots=("1",)),
            B=device_config(),
        )
        self.assertEqual(result, {})

    def test_02_region_name_mismatch_hits_cross_01(self):
        result = self.cross(
            A=device_config(region_name="RG1", roots=("1",)),
            B=device_config(region_name="RG2"),
        )
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("MSTP-CROSS-01", items[0]["missing"])
        self.assertIn("RG1", items[0]["missing"])
        self.assertIn("RG2", items[0]["missing"])

    def test_03_revision_mismatch_hits_cross_01(self):
        result = self.cross(
            A=device_config(revision="1", roots=("1",)),
            B=device_config(revision="2"),
        )
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertIn("MSTP-CROSS-01", items[0]["missing"])
        self.assertIn("revision-level", items[0]["missing"])

    def test_04_common_instance_vlan_mismatch_hits_cross_02(self):
        result = self.cross(
            A=device_config(instances=("instance 1 vlan 10 20",), roots=("1",)),
            B=device_config(instances=("instance 1 vlan 10 30",)),
        )
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertEqual(items[0]["interface"], "instance 1")
        self.assertIn("MSTP-CROSS-02", items[0]["missing"])

    def test_05_single_sided_instance_is_not_compared(self):
        result = self.cross(
            A=device_config(instances=("instance 1 vlan 10", "instance 2 vlan 40"),
                            roots=("1",)),
            B=device_config(instances=("instance 1 vlan 10",)),
        )
        self.assertEqual(result, {})

    def test_06_double_root_primary_hits_cross_03(self):
        result = self.cross(
            A=device_config(roots=("1",)),
            B=device_config(roots=("1",)),
        )
        self.assertIn("A", result)
        self.assertIn("B", result)
        for name in ("A", "B"):
            items = [item for item in result[name] if "MSTP-CROSS-03" in item["missing"]]
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["type"], "error")
            self.assertEqual(items[0]["interface"], "instance 1")

    def test_07_root_secondary_does_not_conflict(self):
        result = self.cross(
            A=device_config(roots=("1",)),
            B=device_config(secondary=("1",)),
        )
        self.assertEqual(result, {})

    def test_08_cist_double_root_hits_cross_03(self):
        result = self.cross(
            A=device_config(roots=("0",)),
            B=device_config(roots=("0",)),
        )
        self.assertIn("MSTP-CROSS-03", result["A"][0]["missing"])
        self.assertEqual(result["A"][0]["interface"], "instance 0")

    def test_09_pathcost_mismatch_hits_cross_04(self):
        result = self.cross(
            A=device_config(pathcost="dot1t", roots=("1",)),
            B=device_config(pathcost="legacy"),
        )
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "warning")
        self.assertIn("MSTP-CROSS-04", items[0]["missing"])

    def test_10_pathcost_missing_compared_as_unset(self):
        result = self.cross(
            A=device_config(pathcost="dot1t", roots=("1",)),
            B=device_config(pathcost=None),
        )
        items = result["B"]
        self.assertEqual(len(items), 1)
        self.assertIn("未配置", items[0]["missing"])

    def test_11_device_without_mstp_mode_is_excluded(self):
        result = self.cross(
            A=device_config(region_name="RG1", roots=("1",)),
            B=device_config(mode=False, region_name="RG2"),
        )
        self.assertEqual(result, {})

    def test_12_incomplete_domain_device_is_excluded(self):
        result = self.cross(
            A=device_config(region_name="RG1", revision="1", roots=("1",)),
            B=device_config(region_name=None, revision="2"),
        )
        self.assertEqual(result, {})

    def test_13_facts_sink_contains_required_fields(self):
        facts = facts_of(device_config(roots=("1",)))
        self.assertTrue(facts["mode_mstp"])
        self.assertEqual(facts["region_name"], "RG1")
        self.assertEqual(facts["revision_level"], "1")
        self.assertEqual(facts["instance_vlan_mapping"], {"1": [10, 20]})
        self.assertEqual(facts["root_primary_instances"], ["1"])
        self.assertEqual(facts["pathcost_standard"], "dot1t")
        self.assertTrue(facts["domain_complete"])

    def test_14_single_device_findings_unchanged_by_facts_sink(self):
        text = device_config(mode=False, pathcost=None)
        self.assertEqual(audit_mstp(text), audit_mstp(text, facts_sink={}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
