# -*- coding: utf-8 -*-
"""WP-UI 单测：结果页沉淀按钮接线 + WP6 物理真值联动（零设备写）。

WP-UI-1 覆盖：
- build_promote_draft 纯函数：候选策略带入 / 签名派生（标量）/ fault_id
  不派生 / 正样例=当前证据 / 负样例须人工 / 无策略 fail-closed；
- 反伪造：app.py 沉淀执行调用点唯一（confirmed=True 唯一出现）——
  按钮路径不得绕过人工确认闸门；
- app 模块可导入（`python -c "import app"` 门禁）。

WP-UI-2 覆盖：
- 真实 lab6_truth.yaml（schema 2.0）加载 + physical_links 在案；
- physical_links 结构非法 → TruthGateError（fail-closed）；
- 拓扑子图物理端口关联（真值派生）；
- 报告影响面渲染物理路径（无端口字段时零影响，向后兼容）。
"""
import copy
import importlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import fault_report, request_orchestrator, truth_gate  # noqa: E402

TRUTH_PATH = ROOT / "topo_guide" / "lab6_truth.yaml"


def _match_result(strategies):
    return {
        "matched": True,
        "matches": [{
            "fault_id": "F033",
            "title": "OSPF 邻居 Down（区域冲突）",
            "severity": "high",
            "diagnosis_commands": ["display ospf peer brief"],
            "candidate_strategies": strategies,
        }],
    }


class TestBuildPromoteDraft(unittest.TestCase):
    """WP-UI-1：草稿生成纯函数（不执行沉淀）。"""

    def _draft(self, evidence=None, match=None):
        import app
        return app.build_promote_draft(evidence or {}, match)

    def test_carries_candidate_strategies(self):
        strategies = [{
            "strategy_id": "S-OSPF-01", "name": "核对区域配置",
            "template_tags": ["ospf_area"], "applicability": "区域冲突",
            "risk": "medium",
        }]
        d = self._draft({}, _match_result(strategies))
        got = d["entry"]["candidate_strategies"]
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["strategy_id"], "S-OSPF-01")
        self.assertEqual(got[0]["template_tags"], ["ospf_area"])

    def test_strategy_dedup_by_id(self):
        s = [{"strategy_id": "S-1", "name": "a"},
             {"strategy_id": "S-1", "name": "a2"}]
        d = self._draft({}, _match_result(s))
        self.assertEqual(len(d["entry"]["candidate_strategies"]), 1)

    def test_signature_from_scalar_facts_only(self):
        evidence = {"facts": {"neighbor_down": 2, "label": "down",
                              "nat_exit_points": 0,
                              "zones": {"a": 1}, "tags": ["x"]}}
        d = self._draft(evidence, None)
        fields = [a["field"] for a in
                  d["entry"]["symptom_signature"]["assertions"]]
        self.assertIn("facts.neighbor_down", fields)
        self.assertIn("facts.label", fields)
        self.assertNotIn("facts.zones", fields)   # 嵌套不猜
        self.assertNotIn("facts.tags", fields)    # 列表不猜
        self.assertTrue(any("zones" in w for w in d["warnings"]))

    def test_fault_id_not_derived(self):
        d = self._draft({}, _match_result([]))
        self.assertEqual(d["entry"]["fault_id"], "")
        self.assertTrue(any("fault_id" in m for m in d["missing"]))

    def test_positive_sample_is_current_evidence(self):
        evidence = {"facts": {"neighbor_down": 2}}
        d = self._draft(evidence, None)
        self.assertEqual(d["samples"]["positive"],
                         [{"facts": {"neighbor_down": 2}}])
        self.assertTrue(any("samples.negative" in m
                            for m in d["missing"]))

    def test_fail_closed_without_strategies(self):
        d = self._draft({}, None)
        self.assertEqual(d["entry"]["candidate_strategies"], [])
        self.assertTrue(any("candidate_strategies" in m
                            for m in d["missing"]))

    def test_diagnosis_commands_fallback_to_findings(self):
        evidence = {"findings": [{
            "device": "R1", "severity": "high", "title": "t",
            "evidence_commands": ["display vlan"]}]}
        d = self._draft(evidence, None)
        self.assertEqual(d["entry"]["diagnosis_commands"], ["display vlan"])

    def test_severity_from_findings(self):
        evidence = {"findings": [
            {"severity": "low"}, {"severity": "error"}]}
        d = self._draft(evidence, None)
        self.assertEqual(d["entry"]["severity"], "error")


class TestPromoteCallSiteUnique(unittest.TestCase):
    """反伪造：沉淀执行调用点唯一，人工确认闸门不被按钮绕过。"""

    def test_single_promote_rule_callsite(self):
        src = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertEqual(src.count("knowledge_promotion.promote_rule("), 1,
                         "promote_rule 调用点必须唯一（人工确认按钮）")
        # confirmed=True 只允许在沉淀确认区块出现一次实际传参
        # （按钮文案里的「confirmed=True 闸门」不算调用）
        block = src[src.index("知识沉淀确认"):src.index("if __name__")]
        self.assertEqual(block.count("confirmed=True,"), 1)
        self.assertEqual(block.count("promote_rule("), 1)
        # 草稿函数不触碰沉淀机制（无 promote_rule / knowledge_promotion）
        import app
        fn_src = src[src.index("def build_promote_draft"):]
        fn_src = fn_src[:fn_src.index("\ndef main")]
        self.assertNotIn("promote_rule", fn_src)
        self.assertNotIn("knowledge_promotion", fn_src)

    def test_app_importable(self):
        import app  # noqa: F401
        self.assertTrue(hasattr(app, "build_promote_draft"))


class TestPhysicalTruthLinkage(unittest.TestCase):
    """WP-UI-2：physical_links 真值联动。"""

    def test_real_truth_loads_with_physical_links(self):
        loaded = truth_gate.load_truth(str(TRUTH_PATH))
        ar4 = loaded["truth"]["devices"]["AR4"]["physical_links"]
        self.assertTrue(ar4)
        for pl in ar4:
            self.assertIn("needs_confirm", str(pl.get("patch_panel")))
        self.assertEqual(loaded["truth"]["meta"]["schema_version"], "2.0")

    def test_physical_links_invalid_rejected(self):
        loaded = truth_gate.load_truth(str(TRUTH_PATH))
        truth = copy.deepcopy(loaded["truth"])
        truth["devices"]["AR4"]["physical_links"] = "not-a-list"
        with self.assertRaises(truth_gate.TruthGateError):
            truth_gate.load_truth(  # 结构校验走同一入口（dict 直检）
                _dict_truth(truth))

    def test_physical_links_missing_local_port_rejected(self):
        loaded = truth_gate.load_truth(str(TRUTH_PATH))
        truth = copy.deepcopy(loaded["truth"])
        truth["devices"]["AR4"]["physical_links"] = [
            {"local_port": "", "peer_device": "AR2"}]
        with self.assertRaises(truth_gate.TruthGateError):
            truth_gate.load_truth(_dict_truth(truth))

    def test_topo_links_carry_physical_ports(self):
        loaded = truth_gate.load_truth(str(TRUTH_PATH))
        truth = loaded
        cfg2 = ("sysname AR2\nisis 1\n network-entity "
                "48.0000.0000.0002.00\ninterface GE0/0/1\n")
        cfg4 = ("sysname AR4\nisis 1\n network-entity "
                "48.0000.0000.0004.00\ninterface GE0/0/0\n")
        collected = {
            "AR2": {"commands": {"display current-configuration": cfg2}},
            "AR4": {"commands": {"display current-configuration": cfg4}},
        }
        analysis = request_orchestrator._analyze_collected(collected, truth)
        topo = analysis["topology_subgraph"]
        self.assertTrue(topo["links"])
        enriched = [lk for lk in topo["links"]
                    if lk.get("a_port") and lk.get("b_port")]
        self.assertTrue(enriched, "链路应带物理端口（真值派生）")
        pair = {(lk["a"], lk["b"]) for lk in enriched}
        self.assertIn(("AR4", "AR8"), pair)
        ar48 = [lk for lk in enriched if lk["a"] == "AR4" and
                lk["b"] == "AR8"][0]
        self.assertEqual(ar48["a_port"], "GE0/0/1")  # AR4 本端
        self.assertEqual(ar48["b_port"], "GE0/0/0")  # AR8 本端

    def test_report_impact_renders_physical_path(self):
        evidence = {
            "findings": [], "diff_summary": "",
            "topology_subgraph": {
                "devices": [{"name": "AR2"}, {"name": "AR4"}],
                "links": [{"a": "AR2", "b": "AR4",
                           "a_port": "GE0/0/1", "b_port": "GE0/0/0"}],
            },
        }
        out = fault_report.build_full(evidence)
        self.assertIn("物理路径：AR2 GE0/0/1 ↔ AR4 GE0/0/0",
                      out["markdown"])

    def test_report_impact_without_ports_unchanged(self):
        evidence = {
            "findings": [], "diff_summary": "",
            "topology_subgraph": {
                "devices": [{"name": "AR2"}, {"name": "AR4"}],
                "links": [{"a": "AR2", "b": "AR4"}],
            },
        }
        out = fault_report.build_full(evidence)
        self.assertNotIn("物理路径", out["markdown"])
        self.assertIn("关联设备 2 台 / 链路 1 条", out["markdown"])


def _dict_truth(truth):
    """把 truth dict 包成 load_truth 可校验的临时文件。"""
    import tempfile
    import yaml
    tmp = tempfile.NamedTemporaryFile(
        "w", suffix=".yaml", delete=False, encoding="utf-8")
    tmp.write(yaml.safe_dump(truth, allow_unicode=True))
    tmp.close()
    return Path(tmp.name)


if __name__ == "__main__":
    unittest.main()
