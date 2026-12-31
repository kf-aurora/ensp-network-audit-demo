# -*- coding: utf-8 -*-
"""2 拓扑回填测试（离线、合成骨架与规划、不依赖 eNSP）。

覆盖：精确匹配正反样例、别名不改写（GE/GigabitEthernet 拒绝猜测）、
骨架哈希前后不变、plan_hash 校验（期望哈希不一致拒绝）、路径安全
（plans/v2 外拒绝）、衍生副本 pipeline_eligible=false、纯主动触发
（源码扫描）、unassigned 结构化警告。
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import topo_backfill  # noqa: E402

import yaml  # noqa: E402


def _skeleton_model():
    return {
        "network_meta": {
            "version": "v2",
            "name": "ensp_import_test",
            "description": "",
            "topo_import_meta": {
                "source_file": "test.topo",
                "source_format": "ensp-topo",
                "import_timestamp": "2026-12-24T00:00:00Z",
                "skipped_links": [],
            },
        },
        "devices": [
            {"name": "R1", "role": ["router"], "vendor": "huawei-ensp",
             "router_id": ""},
            {"name": "SW1", "role": ["access-switch"],
             "vendor": "huawei-ensp", "router_id": ""},
        ],
        "links": [
            {"name": "link-1", "link_type": "p2p",
             "endpoint_a": {"device": "R1",
                            "interface": "Ethernet0/0/0"},
             "endpoint_b": {"device": "SW1",
                            "interface": "Ethernet0/0/1"},
             "ip_a": "", "ip_b": ""},
            {"name": "link-2", "link_type": "p2p",
             "endpoint_a": {"device": "R1",
                            "interface": "Ethernet0/0/1"},
             "endpoint_b": {"device": "SW1",
                            "interface": "Ethernet0/0/2"},
             "ip_a": "", "ip_b": ""},
        ],
        "vlans": [], "ospf": [], "isis": [], "bgp": [], "vrrp": [],
        "bfd_sessions": [], "nat_static": [], "static_routes": [],
        "policy_objects": {"ip_prefix": [], "acl": [], "route_policy": []},
    }


def _plan_model():
    m = _skeleton_model()
    m["network_meta"]["name"] = "plan_test"
    m["links"][0]["ip_a"] = "203.0.113.2/30"
    m["links"][0]["ip_b"] = "203.0.113.3/30"
    m["links"][1]["ip_a"] = "203.0.113.6/30"
    m["links"][1]["ip_b"] = "203.0.113.7/30"
    m["vlans"] = [{"vlan_id": 100, "name": "vlan100"}]
    # 引擎口径：OSPF area network 须覆盖该设备全部接口 IP；
    # 且引擎按 link_if 每个 key 重复遍历链路端点，故单聚合网段
    # （覆盖 .2 与 .6）才不触发 OSPF_NETWORK_MISMATCH
    m["ospf"] = [{
        "instance_id": 1, "device": "R1", "router_id": "",
        "areas": [{"area_id": 0,
                   "networks": ["203.0.113.0/29"]}],
    }]
    return m


class RenderFromPlanTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp
        gen_dir = self.root / "plans" / "v2" / "generated"
        gen_dir.mkdir(parents=True)
        self.skeleton_path = gen_dir / "ensp_import_test.yaml"
        self.skeleton_path.write_text(
            yaml.safe_dump(_skeleton_model(), allow_unicode=True,
                          sort_keys=True), encoding="utf-8")
        self.skeleton_bytes = self.skeleton_path.read_bytes()
        plan_dir = self.root / "plans" / "v2"
        self.plan_path = plan_dir / "plan_test.yaml"
        self.plan_path.write_text(
            yaml.safe_dump(_plan_model(), allow_unicode=True,
                          sort_keys=True), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_exact_match_backfill(self):
        r = topo_backfill.render_from_plan(self.skeleton_path,
                                          self.plan_path)
        self.assertEqual(r["matched"], 2)
        self.assertEqual(r["unassigned"], [])
        rendered = yaml.safe_load(
            Path(r["output_path"]).read_text(encoding="utf-8"))
        self.assertEqual(rendered["links"][0]["ip_a"],
                         "203.0.113.2/30")
        self.assertEqual(rendered["links"][0]["ip_b"],
                         "203.0.113.3/30")
        self.assertEqual(rendered["links"][1]["ip_a"],
                         "203.0.113.6/30")
        self.assertEqual(rendered["vlans"],
                         [{"vlan_id": 100, "name": "vlan100"}])
        self.assertEqual(rendered["ospf"][0]["areas"][0]["area_id"], 0)
        meta = rendered["topo_render_meta"]
        self.assertFalse(meta["pipeline_eligible"])
        self.assertEqual(meta["skeleton_sha256"],
                         r["hashes"]["skeleton_sha256_before"])
        self.assertEqual(meta["plan_hash"], r["hashes"]["plan_hash"])

    def test_skeleton_unchanged(self):
        before = self.skeleton_path.read_bytes()
        topo_backfill.render_from_plan(self.skeleton_path,
                                       self.plan_path)
        after = self.skeleton_path.read_bytes()
        self.assertEqual(before, after)

    def test_alias_not_rewritten(self):
        # 规划接口名写成 GE0/0/0 → 字面不匹配 → unassigned + warning
        plan = _plan_model()
        plan["links"][0]["endpoint_a"]["interface"] = "GE0/0/0"
        bad = self.root / "plans" / "v2" / "plan_alias.yaml"
        bad.write_text(yaml.safe_dump(plan, allow_unicode=True,
                                      sort_keys=True), encoding="utf-8")
        r = topo_backfill.render_from_plan(self.skeleton_path, bad)
        self.assertEqual(r["matched"], 1)
        self.assertEqual(len(r["unassigned"]), 1)
        self.assertEqual(r["unassigned"][0]["reason"],
                         "INTERFACE_NAME_MISMATCH")
        codes = [w["code"] for w in r["warnings"]]
        self.assertIn("INTERFACE_NAME_MISMATCH", codes)

    def test_plan_hash_mismatch_rejected(self):
        with self.assertRaises(topo_backfill.BackfillError) as cm:
            topo_backfill.render_from_plan(
                self.skeleton_path, self.plan_path,
                expected_plan_hash="sha256:" + "0" * 64)
        self.assertIn("PLAN_HASH_MISMATCH", str(cm.exception))

    def test_plan_path_outside_plans_v2_rejected(self):
        outside = self.root / "other" / "plan.yaml"
        outside.parent.mkdir(parents=True)
        outside.write_text(yaml.safe_dump(_plan_model(),
                                          allow_unicode=True,
                                          sort_keys=True),
                           encoding="utf-8")
        with self.assertRaises(topo_backfill.BackfillError) as cm:
            topo_backfill.render_from_plan(self.skeleton_path, outside)
        self.assertIn("PLAN_PATH_INVALID", str(cm.exception))

    def test_missing_skeleton_rejected(self):
        with self.assertRaises(topo_backfill.BackfillError) as cm:
            topo_backfill.render_from_plan(
                self.skeleton_path.with_suffix(".absent.yaml"),
                self.plan_path)
        self.assertIn("SKELETON_NOT_FOUND", str(cm.exception))

    def test_output_dir_override(self):
        custom = self.root / "rendered_custom"
        r = topo_backfill.render_from_plan(self.skeleton_path,
                                          self.plan_path,
                                          output_dir=str(custom))
        self.assertTrue(Path(r["output_path"]).is_file())
        self.assertEqual(Path(r["output_path"]).parent, custom)
        # output_path 为绝对路径（自定义目录场景），前缀断言作用于文件名
        self.assertTrue(Path(r["output_path"]).name.startswith(
            "topo_rendered_"))


class NoAutoHookScanTestCase(unittest.TestCase):
    def test_no_subprocess_or_auto_trigger(self):
        src = (ROOT / "core" / "topo_backfill.py").read_text(
            encoding="utf-8")
        for token in ("subprocess", "threading", "schedule",
                      "Timer", "after(", "hook"):
            self.assertNotIn(token, src)

    def test_no_cli_commands(self):
        src = (ROOT / "core" / "topo_backfill.py").read_text(
            encoding="utf-8")
        for token in ("system-view", "save", "reboot", "reset",
                      "ip route-static"):
            self.assertNotIn(token, src)


if __name__ == "__main__":
    unittest.main()
