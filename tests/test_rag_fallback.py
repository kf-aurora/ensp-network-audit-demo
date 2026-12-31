# -*- coding: utf-8 -*-
""" 受控 RAG 兜底测试（离线、模拟证据、不依赖 eNSP / 外网 / LLM）。

覆盖：触发门控、摘要脱敏、top-5 与 token 上限、5s 超时（mock 慢后端）、
空召回、向量后端缺失降级、结果标注、模板校验衔接（UNSUPPORTED 仅参考思路）、
无网络 / LLM / CLI / workflow 写入扫描断言。
"""
import ast
import io
import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import rag_fallback  # noqa: E402


def _summary(**facts):
    return rag_fallback.build_summary(
        {"facts": facts},
        roles={"roles": {"R1": {"dual_exit": {"verdict": "dual_exit"},
                                "mstp_domain": {"verdict": "mstp_domain"}}}},
        model_version={"device_model": "AR2220",
                       "vrp_version": "V200R003+"})


class TriggerGateTestCase(unittest.TestCase):
    def test_no_signature_match_triggers(self):
        self.assertTrue(rag_fallback.should_trigger(
            {"matched": False, "reason": "NO_SIGNATURE_MATCH"}))

    def test_rule_hit_never_triggers(self):
        self.assertFalse(rag_fallback.should_trigger(
            {"matched": True, "matches": [{"fault_id": "F026"}]}))

    def test_other_reason_never_triggers(self):
        self.assertFalse(rag_fallback.should_trigger(
            {"matched": False, "reason": "OTHER"}))
        self.assertFalse(rag_fallback.should_trigger("not-a-dict"))
        self.assertFalse(rag_fallback.should_trigger(None))

    def test_retrieve_gated_by_match_result(self):
        res = rag_fallback.retrieve(_summary(),
                                    match_result={
                                        "matched": True, "matches": []})
        self.assertFalse(res["triggered"])
        self.assertEqual(res["hits"], [])
        self.assertEqual(res["elapsed_ms"], 0)


class SummaryTestCase(unittest.TestCase):
    def test_desensitized_no_secrets(self):
        summary = rag_fallback.build_summary(
            {"facts": {"neighbor_down": 2,
                       "password": "supersecret123",
                       "community": "r0-community",
                       "md5": "d41d8cd98f00b204e9800998ecf8427e"},
             "config_text": "interface GE0/0/0\n ip address 192.0.2.7/24"})
        blob = json.dumps(summary, ensure_ascii=False)
        for secret in ("supersecret123", "r0-community", "d41d8cd98f00",
                      "config_text", "interface GE0/0/0"):
            self.assertNotIn(secret, blob)
        self.assertNotIn("password", blob)
        self.assertNotIn("community", blob)
        self.assertNotIn("md5", blob)

    def test_whitelist_metrics_only(self):
        summary = rag_fallback.build_summary(
            {"facts": {"neighbor_down": 2, "unknown_key": "x"}})
        self.assertEqual(list(summary["anomaly_metrics"]),
                         ["neighbor_down"])

    def test_topology_types_from_roles(self):
        summary = _summary()
        self.assertIn("dual_exit", summary["topology_type"])
        self.assertIn("mstp_domain", summary["topology_type"])

    def test_evidence_hash_stable_and_stale(self):
        s1 = rag_fallback.build_summary({"facts": {"neighbor_down": 2}})
        s2 = rag_fallback.build_summary({"facts": {"neighbor_down": 2}})
        self.assertEqual(s1["evidence_hashes"]["sha256"],
                         s2["evidence_hashes"]["sha256"])
        s3 = rag_fallback.build_summary({"facts": {"neighbor_down": 3}})
        self.assertNotEqual(s1["evidence_hashes"]["sha256"],
                            s3["evidence_hashes"]["sha256"])
        s_stale = rag_fallback.build_summary(
            {"facts": {"neighbor_down": 2}}, stale=True)
        self.assertTrue(s_stale["stale"])


class RetrieveGuardsTestCase(unittest.TestCase):
    def test_top_k_limit(self):
        res = rag_fallback.retrieve(_summary(), limits={"top_k": 2})
        self.assertTrue(res["triggered"])
        self.assertLessEqual(len(res["hits"]), 2)
        self.assertTrue(res["hits"])  # 中文别名命中非空召回

    def test_token_cap_truncates(self):
        res = rag_fallback.retrieve(_summary(), limits={"token_cap": 1})
        self.assertEqual(res["hits"], [])
        self.assertIn("token 上限截断", res["degraded_reason"])
        self.assertTrue(res["fallback_text"])

    def test_empty_recall_degrades(self):
        # 无任何指标/拓扑/型号 → 空召回降级，不抛异常
        summary = rag_fallback.build_summary({"facts": {}})
        res = rag_fallback.retrieve(summary)
        self.assertTrue(res["triggered"])
        self.assertEqual(res["hits"], [])
        self.assertIn("EMPTY_RECALL", res["degraded_reason"])
        self.assertIn("请人工按以下维度排查", res["fallback_text"])

    def test_label_on_every_result(self):
        res = rag_fallback.retrieve(_summary())
        self.assertEqual(res["label"], "RAG 推断，非内置确定结论")

    def test_vector_timeout_degrades_and_falls_back(self):
        orig = rag_fallback._vector_retrieve

        def _slow(summary, limits):
            time.sleep(1.0)
            return [], None

        rag_fallback._vector_retrieve = _slow
        try:
            started = time.perf_counter()
            res = rag_fallback.retrieve(
                _summary(), limits={"timeout_s": 0.2}, backend="chroma")
            elapsed = time.perf_counter() - started
        finally:
            rag_fallback._vector_retrieve = orig
        self.assertIn("VECTOR_TIMEOUT", res["degraded_reason"])
        self.assertIn("已降级到关键词主路径", res["degraded_reason"])
        self.assertLess(elapsed, 0.9)  # 5s 硬截断实际生效（0.2s 预算）
        self.assertTrue(res["hits"])    # 主路径兜底仍有命中

    def test_vector_missing_degrades(self):
        orig = rag_fallback._vector_retrieve
        rag_fallback._vector_retrieve = lambda s, l: (
            None, "VECTOR_BACKEND_MISSING：no chromadb")
        try:
            res = rag_fallback.retrieve(_summary(), backend="chroma")
        finally:
            rag_fallback._vector_retrieve = orig
        self.assertIn("VECTOR_BACKEND_MISSING", res["degraded_reason"])
        self.assertIn("已降级到关键词主路径", res["degraded_reason"])
        self.assertTrue(res["hits"])

    def test_default_backend_is_keyword(self):
        res = rag_fallback.retrieve(_summary())
        self.assertTrue(any(h["source"] == "local_case" or
                           h["source"] == "local_vrp_doc"
                           for h in res["hits"]))


class TemplateLinkageTestCase(unittest.TestCase):
    def test_bound_strategy_gets_validation(self):
        hits = [{
            "source": "local_case", "ref": "F-x", "title": "t",
            "snippet": "s", "score": 3,
            "candidate_strategies": [{
                "strategy_id": "S-OSPF-01", "name": "ospf",
                "template_tags": ["ospf_area"],
            }],
        }]
        out = rag_fallback.enrich_with_templates(
            hits, {"device": "R1", "process_id": 1, "area_id": "0.0.0.0",
                   "network": "203.0.113.0/30"})
        v = out[0]["template_validation"][0]
        self.assertEqual(v["status"], "BOUND")
        self.assertEqual(v["template_id"], "ospf_basic_v1")
        self.assertEqual(out[0]["label"], "RAG 推断，非内置确定结论")

    def test_unsupported_strategy_is_reference_only(self):
        hits = [{
            "source": "local_case", "ref": "F-y", "title": "t",
            "snippet": "s", "score": 3,
            "candidate_strategies": [{
                "strategy_id": "S-GRE-01", "name": "gre",
                "template_tags": ["gre_tunnel"],
            }],
        }]
        out = rag_fallback.enrich_with_templates(
            hits, {"device": "R1"})  # 缺 tunnel_id 等参数
        v = out[0]["template_validation"][0]
        self.assertEqual(v["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("PARAM_MISSING", v["unsupported_reason"])
        # 仅参考思路：不产出任何提案/执行字段
        for banned in ("proposal", "execute", "commands", "estimated_commands"):
            self.assertNotIn(banned, out[0])


class StaticScanTestCase(unittest.TestCase):
    """源码扫描：无网络请求 / LLM 导入 / CLI 生成 / workflow 写入。"""

    def _imports(self):
        tree = ast.parse(
            (ROOT / "core" / "rag_fallback.py").read_text(encoding="utf-8"))
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    mods.add(node.module.split(".")[0])
        return mods

    def test_no_network_or_llm_or_execution_imports(self):
        banned = {"urllib", "requests", "socket", "http", "openai",
                  "langchain", "llama_index", "workflow", "executor",
                  "transport", "telnetlib", "subprocess"}
        mods = self._imports()
        self.assertFalse(mods & banned, "非法导入：%s" % (mods & banned))

    def test_no_cli_generation_tokens(self):
        src = (ROOT / "core" / "rag_fallback.py").read_text(encoding="utf-8")
        # 只看代码行（剥掉 docstring 与注释）
        tree = ast.parse(src)
        code_lines = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef,
                                ast.Assign, ast.Call)):
                code_lines.append(ast.get_source_segment(src, node) or "")
        code = "\n".join(code_lines)
        for banned in ("system-view", "save", "reboot", "ip route-static",
                       "create_proposal", "execute"):
            self.assertNotIn(banned, code)


if __name__ == "__main__":
    unittest.main()
