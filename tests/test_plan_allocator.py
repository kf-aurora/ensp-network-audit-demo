# -*- coding: utf-8 -*-
"""1 约束驱动规划预分配测试（离线、合成约束池、不依赖 eNSP）。

覆盖：贪心切 /30//31、CONSTRAINT_MISSING 禁止自由生成、冲突五类 +
池耗尽、地址占用表、引擎预检降级（monkeypatch ImportError）、确定性、
IPv6 合成文档段闸门、promote 人工闸门（confirmed / 侧车缺失 / 冲突阻断）、
无 CLI 提升入口（源码扫描）。
"""
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import plan_allocator  # noqa: E402

CLI_FORBIDDEN = ("system-view", "save", "reboot", "reset", "undo",
                 "interface ", "ip route-static")


def _base_constraints():
    return {
        "name": "draft-lab",
        "address_pools": [{"cidr": "192.0.2.0/24", "purpose": "user_lan"}],
        "link_prefixes": ["203.0.113.0/24"],
        "vlan_range": "100-200",
        "ospf_area_rules": [{"role": "router", "area_id": 0}],
        "exclusions": ["203.0.113.1"],
    }


def _skeleton():
    return {
        "devices": [
            {"name": "R1", "role": ["router"], "vendor": "huawei-ensp"},
            {"name": "SW1", "role": ["access-switch"],
             "vendor": "huawei-ensp"},
        ],
        "links": [
            {"name": "link-1", "link_type": "p2p",
             "endpoint_a": {"device": "R1", "interface": "Ethernet0/0/0"},
             "endpoint_b": {"device": "SW1",
                            "interface": "Ethernet0/0/1"}},
            {"name": "link-2", "link_type": "p2p",
             "endpoint_a": {"device": "R1", "interface": "Ethernet0/0/1"},
             "endpoint_b": {"device": "SW1",
                            "interface": "Ethernet0/0/2"}},
        ],
        "vlans": [{"name": "vlan100"}, {"name": "vlan101"}],
        "business_subnet_count": 1,
    }


class GreedyCarveTestCase(unittest.TestCase):
    def test_default_30_carving(self):
        r = plan_allocator.allocate(_base_constraints(), _skeleton())
        self.assertTrue(r["ok"], r["conflict_report"])
        links = r["draft"]["links"]
        self.assertEqual(len(links), 2)
        # 排除 .1：首段网关/端点顺延到 .2/.3
        # 排除 .1：.0/30 仅剩 1 个可用端点 → 跳过，.4/30 起分配
        self.assertEqual(links[0]["ip_a"], "203.0.113.5/30")
        self.assertEqual(links[0]["ip_b"], "203.0.113.6/30")
        self.assertEqual(links[1]["ip_a"], "203.0.113.9/30")
        self.assertEqual(links[1]["ip_b"], "203.0.113.10/30")

    def test_exclusion_shifts_gateway(self):
        r = plan_allocator.allocate(_base_constraints(), _skeleton())
        self.assertTrue(r["ok"], r["conflict_report"])
        occ = [o for o in r["occupancy"] if o["purpose"] == "link"]
        self.assertEqual(occ[0]["subnet"], "203.0.113.4/30")
        self.assertEqual(occ[0]["gateway"], "203.0.113.5")

    def test_prefer_31(self):
        c = _base_constraints()
        c["link_prefixes"] = [{"cidr": "203.0.113.0/24", "prefer_31": True}]
        c["exclusions"] = []
        r = plan_allocator.allocate(c, _skeleton())
        self.assertTrue(r["ok"], r["conflict_report"])
        self.assertEqual(r["draft"]["links"][0]["ip_a"], "203.0.113.0/31")
        self.assertEqual(r["draft"]["links"][0]["ip_b"], "203.0.113.1/31")

    def test_pool_exhausted(self):
        c = _base_constraints()
        c["link_prefixes"] = ["203.0.113.0/30"]  # 仅 1 段，需求 2
        r = plan_allocator.allocate(c, _skeleton())
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_POOL_EXHAUSTED, codes)

    def test_business_subnet_and_vlan(self):
        r = plan_allocator.allocate(_base_constraints(), _skeleton())
        self.assertTrue(r["ok"], r["conflict_report"])
        self.assertEqual(len(r["draft"]["vlans"]), 2)
        self.assertEqual([v["vlan_id"] for v in r["draft"]["vlans"]],
                         [100, 101])
        self.assertEqual(r["draft"]["ospf"][0]["areas"][0]["area_id"], 0)


class ConstraintMissingTestCase(unittest.TestCase):
    def test_missing_address_pools(self):
        c = _base_constraints()
        del c["address_pools"]
        r = plan_allocator.allocate(c, _skeleton())
        self.assertFalse(r["ok"])
        self.assertEqual(r["constraint_status"],
                         plan_allocator.CODE_MISSING)
        self.assertTrue(any("address_pools" in m for m in r["missing"]))
        # 禁止自由生成：占用表与草稿链路为空
        self.assertEqual(r["occupancy"], [])
        self.assertEqual(r["draft"]["links"], [])

    def test_missing_link_prefixes(self):
        c = _base_constraints()
        del c["link_prefixes"]
        r = plan_allocator.allocate(c, _skeleton())
        self.assertEqual(r["constraint_status"],
                         plan_allocator.CODE_MISSING)
        self.assertEqual(r["occupancy"], [])

    def test_invalid_vlan_range(self):
        c = _base_constraints()
        c["vlan_range"] = "9000-9100"
        r = plan_allocator.allocate(c, _skeleton())
        self.assertEqual(r["constraint_status"],
                         plan_allocator.CODE_MISSING)
        self.assertTrue(any("vlan_range" in m for m in r["missing"]))


class ConflictTestCase(unittest.TestCase):
    def test_subnet_overlap(self):
        # 业务池与互联网段相交
        c = _base_constraints()
        c["address_pools"] = [{"cidr": "203.0.113.0/24",
                               "purpose": "overlap"}]
        r = plan_allocator.allocate(c, _skeleton())
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_SUBNET_OVERLAP, codes)
        self.assertFalse(r["ok"])

    def test_gateway_conflict(self):
        # 业务池 192.0.2.0/24 全部主机被排除 → 业务网关不可用
        c = _base_constraints()
        c["exclusions"] = ["192.0.2.0/24"]
        r = plan_allocator.allocate(c, _skeleton())
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_GATEWAY_CONFLICT, codes)

    def test_ip_duplicate(self):
        # business_subnet_count=2 → 两个重复池都被分配，第二池网关撞址
        skel = _skeleton()
        skel["business_subnet_count"] = 2
        c = _base_constraints()
        c["address_pools"] = [
            {"cidr": "192.0.2.0/24", "purpose": "lan_a"},
            {"cidr": "192.0.2.0/24", "purpose": "lan_b"},
        ]
        r = plan_allocator.allocate(c, skel)
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_IP_DUPLICATE, codes)

    def test_area_boundary(self):
        # 同一互联网段被两条不同 role 规则划入不同区域
        c = _base_constraints()
        c["ospf_area_rules"] = [
            {"role": "router", "area_id": 0},
            {"role": "access-switch", "area_id": 1},
        ]
        r = plan_allocator.allocate(c, _skeleton())
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_AREA_BOUNDARY, codes)

    def test_vlan_pool_exhausted(self):
        c = _base_constraints()
        c["vlan_range"] = "100"
        r = plan_allocator.allocate(c, _skeleton())
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_POOL_EXHAUSTED, codes)
        # 区间去重后不产生 VLAN_DUPLICATE
        self.assertNotIn(plan_allocator.CODE_VLAN_DUPLICATE, codes)


class OccupancyTestCase(unittest.TestCase):
    def test_occupancy_table(self):
        r = plan_allocator.allocate(_base_constraints(), _skeleton())
        self.assertTrue(r["ok"], r["conflict_report"])
        # 排除 .1：.0/30 仅剩 1 个可用端点（/30 hosts 不含广播 .3）
        # → 跳过，.4/30 起分配
        subnets = {o["subnet"] for o in r["occupancy"]}
        self.assertIn("203.0.113.4/30", subnets)
        self.assertIn("203.0.113.8/30", subnets)
        self.assertIn("192.0.2.0/24", subnets)
        for o in r["occupancy"]:
            for key in ("subnet", "gateway", "addresses", "purpose",
                        "owner"):
                self.assertIn(key, o)


class PrecheckDegradeTestCase(unittest.TestCase):
    def test_engine_unavailable_degrades(self):
        import core.rule_engine_adapter as adapter
        orig = adapter.validate_plan

        def _boom(model):
            raise ImportError("simulated")

        adapter.validate_plan = _boom
        try:
            r = plan_allocator.allocate(_base_constraints(), _skeleton())
        finally:
            adapter.validate_plan = orig
        self.assertTrue(any("RULE_ENGINE_UNAVAILABLE" in n
                            for n in r["notes"]))


class Ipv6SyntheticTestCase(unittest.TestCase):
    def test_doc_prefix_ok(self):
        c = _base_constraints()
        c["ipv6"] = {"enabled": True,
                     "business_prefix": "2001:db8:1::/48",
                     "link_prefix": "2001:db8:ffff::/64"}
        r = plan_allocator.allocate(c, _skeleton())
        v6 = [o for o in r["occupancy"] if o["purpose"].endswith("_v6")]
        self.assertTrue(v6)
        self.assertTrue(all("2001:db8:" in o["subnet"] for o in v6))

    def test_real_prefix_rejected(self):
        c = _base_constraints()
        c["ipv6"] = {"enabled": True,
                     "business_prefix": "2a0f:1234::/48",
                     "link_prefix": "2001:db8:ffff::/64"}
        r = plan_allocator.allocate(c, _skeleton())
        codes = [x["code"] for x in r["conflict_report"]]
        self.assertIn(plan_allocator.CODE_INVALID, codes)


class DeterminismTestCase(unittest.TestCase):
    def test_same_input_same_output(self):
        a = plan_allocator.allocate(_base_constraints(), _skeleton())
        b = plan_allocator.allocate(_base_constraints(), _skeleton())
        self.assertEqual(a["draft"], b["draft"])
        self.assertEqual(a["occupancy"], b["occupancy"])


class PromoteGateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.plans_root = self.tmp / "plans"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _save(self, result=None, name="draft-lab"):
        if result is None:
            result = plan_allocator.allocate(_base_constraints(),
                                            _skeleton())
        return plan_allocator.save_draft(result, name, self.plans_root)

    def test_promote_requires_confirmed(self):
        self._save()
        with self.assertRaises(plan_allocator.AllocatorError):
            plan_allocator.promote("draft-lab", self.plans_root)

    def test_promote_requires_sidecar(self):
        # 直接用 requirement_parser 落盘（无侧车）→ 拒绝提升
        from core import requirement_parser
        requirement_parser.save_draft(
            plan_allocator.allocate(_base_constraints(),
                                    _skeleton())["draft"],
            "draft-lab", self.plans_root)
        with self.assertRaises(plan_allocator.AllocatorError) as cm:
            plan_allocator.promote("draft-lab", self.plans_root,
                                   confirmed=True)
        self.assertIn("ALLOC_STATE_MISSING", str(cm.exception))

    def test_promote_blocked_by_conflict(self):
        c = _base_constraints()
        c["address_pools"] = [{"cidr": "203.0.113.0/24",
                               "purpose": "overlap"}]
        result = plan_allocator.allocate(c, _skeleton())
        self._save(result)
        with self.assertRaises(plan_allocator.AllocatorError) as cm:
            plan_allocator.promote("draft-lab", self.plans_root,
                                   confirmed=True)
        self.assertIn("ALLOC_BLOCKED", str(cm.exception))
        self.assertFalse((self.plans_root / "plans/v2"
                          / "draft-lab.yaml").exists())

    def test_promote_ok_after_confirmed(self):
        self._save()
        dst = plan_allocator.promote("draft-lab", self.plans_root,
                                     confirmed=True)
        self.assertTrue(dst.exists())
        self.assertEqual(dst.parent.name, "v2")

    def test_draft_only_in_drafts_dir(self):
        self._save()
        self.assertTrue((self.plans_root / "plans/v2/drafts"
                         / "draft-lab.yaml").is_file())
        self.assertFalse((self.plans_root / "plans/v2"
                          / "draft-lab.yaml").exists())


class NoFreeGenerationScanTestCase(unittest.TestCase):
    def test_no_cli_commands_in_module(self):
        src = (ROOT / "core" / "plan_allocator.py").read_text(
            encoding="utf-8")
        for token in CLI_FORBIDDEN:
            self.assertIsNone(
                re.search(r"\b%s\b" % re.escape(token.strip()), src),
                "发现 CLI 命令 %s" % token)

    def test_no_llm_import(self):
        src = (ROOT / "core" / "plan_allocator.py").read_text(
            encoding="utf-8")
        self.assertNotIn("llm_provider", src)
        self.assertNotIn("openai", src)


if __name__ == "__main__":
    unittest.main()
