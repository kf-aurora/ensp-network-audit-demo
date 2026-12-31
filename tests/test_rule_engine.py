# -*- coding: utf-8 -*-
"""Phase 3 rule engine adapter + finding adapter + two new rules tests."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import finding_adapter, rules_ospf_area, rules_default_route


class TestFindingAdapter(unittest.TestCase):
    def test_audit_finding_mapping(self):
        raw = {"type": "error", "interface": "GE0/0/1",
               "missing": "interface missing vlan",
               "suggestion": "check trunk", "device": "SW1"}
        entry = finding_adapter.adapt_audit_finding(raw)
        self.assertEqual(entry["source"], "audit_framework")
        self.assertEqual(entry["level"], "error")
        self.assertEqual(entry["code"], "AUDIT_ERROR")
        self.assertEqual(entry["device"], "SW1")
        self.assertEqual(entry["field"], "GE0/0/1")

    def test_rule_issue_mapping(self):
        raw = {"code": "LINK_ENDPOINT_MISMATCH", "level": "error",
               "message": "IP mismatch", "device": "R1",
               "field": "links.L1", "expected": "same subnet",
               "actual": "diff subnet", "suggestion": "fix IP"}
        entry = finding_adapter.adapt_rule_issue(raw)
        self.assertEqual(entry["source"], "rule_engine")
        self.assertEqual(entry["level"], "error")
        self.assertEqual(entry["code"], "LINK_ENDPOINT_MISMATCH")

    def test_level_normalization(self):
        self.assertEqual(finding_adapter._normalize_level("error"), "error")
        self.assertEqual(finding_adapter._normalize_level("warning"), "warning")
        self.assertEqual(finding_adapter._normalize_level("fail"), "error")
        self.assertEqual(finding_adapter._normalize_level(None), "warning")

    def test_dedup_keeps_error_over_warning(self):
        raw_warning = {"type": "warning", "interface": "GE0/0/1",
                        "missing": "test", "suggestion": "s", "device": "R1"}
        raw_error = {"type": "error", "interface": "GE0/0/1",
                     "missing": "test", "suggestion": "s", "device": "R1"}
        result = finding_adapter.unify_findings([raw_warning, raw_error])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["level"], "error")

    def test_different_source_not_deduped(self):
        audit_raw = {"type": "error", "interface": "GE0/0/1",
                      "missing": "test", "suggestion": "s", "device": "R1"}
        rule_raw = {"code": "LINK_ENDPOINT_MISMATCH", "level": "error",
                     "message": "test", "device": "R1", "field": "GE0/0/1",
                     "expected": "", "actual": "", "suggestion": ""}
        result = finding_adapter.unify_findings([audit_raw], [rule_raw])
        self.assertEqual(len(result), 2)

    def test_summarize(self):
        findings = [
            {"source": "audit_framework", "level": "error",
             "code": "AUDIT_ERROR", "device": "R1", "field": "x",
             "message": "m", "expected": "", "actual": "",
             "suggestion": "s", "dedup_key": "k1"},
            {"source": "rule_engine", "level": "warning",
             "code": "CODE", "device": "R2", "field": "y",
             "message": "m2", "expected": "", "actual": "",
             "suggestion": "s", "dedup_key": "k2"},
        ]
        s = finding_adapter.summarize(findings)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["errors"], 1)
        self.assertEqual(s["warnings"], 1)


class TestOspfAreaRule(unittest.TestCase):
    def test_shared_area(self):
        # Phase 4 修正：area 0 多设备使用不报（骨干区域天然共享）
        configs = [
            {"device": "R1", "ospf": [{"process": "1",
                "areas": [{"area_id": "0"}]}]},
            {"device": "R2", "ospf": [{"process": "1",
                "areas": [{"area_id": "0"}]}]},
        ]
        self.assertEqual(
            rules_ospf_area.check_ospf_area_conflict(configs), [])

    def test_cross_site_area_conflict(self):
        # 跨站点非 0 area 重复使用 → 1 条 warning
        configs = [
            {"device": "R1", "site": "HQ", "ospf": [{"process": "1",
                "areas": [{"area_id": "1"}]}]},
            {"device": "R2", "site": "BR", "ospf": [{"process": "1",
                "areas": [{"area_id": "1"}]}]},
        ]
        findings = rules_ospf_area.check_ospf_area_conflict(configs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code"], "OSPF_AREA_ID_CONFLICT")

    def test_same_site_shared_leaf_not_reported(self):
        # 同站点多 ABR 共享叶子区域 → 不报
        configs = [
            {"device": "R1", "site": "HQ", "ospf": [{"process": "1",
                "areas": [{"area_id": "1"}]}]},
            {"device": "R2", "site": "HQ", "ospf": [{"process": "1",
                "areas": [{"area_id": "1"}]}]},
        ]
        self.assertEqual(
            rules_ospf_area.check_ospf_area_conflict(configs), [])

    def test_no_conflict_different_process(self):
        configs = [
            {"device": "R1", "ospf": [{"process": "1",
                "areas": [{"area_id": "0"}]}]},
            {"device": "R2", "ospf": [{"process": "2",
                "areas": [{"area_id": "0"}]}]},
        ]
        findings = rules_ospf_area.check_ospf_area_conflict(configs)
        self.assertEqual(len(findings), 0)

    def test_empty(self):
        self.assertEqual(rules_ospf_area.check_ospf_area_conflict([]), [])


class TestDefaultRouteRule(unittest.TestCase):
    def _make_config(self, enabled, cost, always):
        return [{"device": "R1",
                 "ospf": [{"process": "1",
                           "default_route_advertise":
                           {"enabled": enabled, "cost": cost,
                            "always": always}}]}]

    def test_unreachable_exit(self):
        configs = self._make_config(True, 100, False)
        reach = {"R1": {"reachable": False}}
        findings = rules_default_route.check_default_route_advertise(
            configs, reach)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code"], "DEFAULT_ROUTE_UNREACHABLE")

    def test_cost_conflict(self):
        # Phase 4 收窄：无主备意图时 cost=0 仅 info 说明，不误报
        configs = self._make_config(True, 0, False)
        findings = rules_default_route.check_default_route_advertise(
            configs, None)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code"], "DEFAULT_ROUTE_COST_INFO")

    def test_cost_conflict_with_backup_intent(self):
        # 存在主备/浮动路由意图时 cost=0 → CONFLICT warning
        configs = self._make_config(True, 0, False)
        intent = {"R1": {"has_backup_route": True}}
        findings = rules_default_route.check_default_route_advertise(
            configs, None, route_intent=intent)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code"], "DEFAULT_ROUTE_COST_CONFLICT")

    def test_ok_cost_positive(self):
        configs = self._make_config(True, 100, False)
        findings = rules_default_route.check_default_route_advertise(
            configs, None)
        self.assertEqual(len(findings), 0)

    def test_ok_always_true(self):
        configs = self._make_config(True, 0, True)
        findings = rules_default_route.check_default_route_advertise(
            configs, None)
        self.assertEqual(len(findings), 0)

    def test_disabled_skipped(self):
        configs = self._make_config(False, 0, False)
        findings = rules_default_route.check_default_route_advertise(
            configs, None)
        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()