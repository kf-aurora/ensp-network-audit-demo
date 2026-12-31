# -*- coding: utf-8 -*-
""" 故障排查报告测试（离线、模拟 provider、不联网）。"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import fault_report  # noqa: E402
from core import evidence_compactor  # noqa: E402
from core.llm_provider import LLMProviderError  # noqa: E402


SECTION_KEYS = ("overview", "anomalies", "drift_baseline", "impact",
                "possible_causes", "suggested_actions",
                "verification_steps", "audit_refs")


def _evidence(extra=None):
    ev = {
        "findings": [{
            "device": "R1",
            "severity": "high",
            "evidence_commands": ["display ospf peer brief"],
            "evidence_snippet": "邻居 Down ×2",
            "evidence_sha256": "b" * 64,
        }],
        "diff_summary": "保护段 diff：无",
        "topology_subgraph": {
            "devices": [{"name": "R1", "role": ["router"]}],
            "links": [],
        },
        "stale": False,
    }
    if isinstance(extra, dict):
        ev.update(extra)
    return ev


class OfflineReportTestCase(unittest.TestCase):
    def test_default_offline_eight_sections(self):
        out = fault_report.build_full(_evidence(), device="R1",
                                      batch_id="batch-1")
        self.assertEqual(set(out["report"]["sections"].keys()),
                         set(SECTION_KEYS))
        ov = out["report"]["sections"]["overview"]
        self.assertEqual(ov["device"], "R1")
        self.assertIn("T", ov["generated_at"])  # ISO 8601 带时区
        self.assertEqual(ov["batch_id"], "batch-1")
        self.assertFalse(ov["stale"])
        # 异常清单带证据哈希
        self.assertEqual(out["report"]["sections"]["anomalies"][0]
                         ["evidence_sha256"], "b" * 64)
        # 无降级原因（离线默认纯规则）
        self.assertEqual(out["degraded_reasons"], [])
        self.assertTrue(out["markdown"].startswith("# 故障排查报告"))

    def test_evidence_isolated_from_full_config(self):
        out = fault_report.build_full(
            _evidence({"config_text": "interface GE0/0/0",
                       "password": "supersecret123"}),
            device="R1")
        blob = out["markdown"] + json.dumps(out["context"],
                                            ensure_ascii=False)
        self.assertNotIn("supersecret123", blob)
        self.assertNotIn("interface GE0/0/0", blob)


class DegradeMatrixTestCase(unittest.TestCase):
    def _provider(self, exc=None, payload=None):
        class _Stub:
            def complete(self, system_prompt, user_text):
                if exc:
                    raise exc
                return payload
        return _Stub()

    def test_network_error_degrades(self):
        out = fault_report.build_full(
            _evidence(), device="R1",
            provider=self._provider(
                exc=LLMProviderError("network down")))
        self.assertTrue(any("PROVIDER_DEGRADED" in r
                            for r in out["degraded_reasons"]))
        # 降级不阻塞：报告仍 8 节完整
        self.assertEqual(set(out["report"]["sections"].keys()),
                         set(SECTION_KEYS))

    def test_bad_response_degrades(self):
        out = fault_report.build_full(
            _evidence(), device="R1",
            provider=self._provider(payload="not-json"))
        self.assertTrue(any("PROVIDER_DEGRADED" in r
                            for r in out["degraded_reasons"]))

    def test_budget_exceeded_degrades(self):
        compactor = evidence_compactor.EvidenceCompactor(token_cap=5)
        out = fault_report.build_full(
            _evidence(), device="R1", compactor=compactor)
        self.assertTrue(any("BUDGET_EXCEEDED" in r
                            for r in out["degraded_reasons"]))
        self.assertEqual(set(out["report"]["sections"].keys()),
                         set(SECTION_KEYS))

    def test_provider_ordering_with_inference_label(self):
        payload = json.dumps({
            "causes": [{"rank": 1, "cause": "区域冲突",
                        "evidence_refs": ["facts.neighbor_down"]}],
            "verify_hints": ["display ospf peer brief"]})
        out = fault_report.build_full(
            _evidence(), device="R1",
            provider=self._provider(payload=payload))
        causes = out["report"]["sections"]["possible_causes"]
        self.assertTrue(any(c["label"] == fault_report.INFERENCE_LABEL
                           for c in causes))


class LabelTestCase(unittest.TestCase):
    def test_rag_label_on_rag_hits(self):
        rag = {"hits": [{
            "source": "local_case", "ref": "F003", "title": "OSPF area 冲突",
            "snippet": "核对区域", "score": 3,
            "template_validation": [{"strategy_id": "S-OSPF-01",
                                     "status": "BOUND",
                                     "template_id": "ospf_basic_v1"}],
        }]}
        out = fault_report.build_full(_evidence(), device="R1",
                                       rag_result=rag)
        causes = out["report"]["sections"]["possible_causes"]
        self.assertTrue(any(c["label"] == fault_report.RAG_LABEL
                           for c in causes))
        # 规则命中标注为确定结论
        match = {"matched": True,
                 "matches": [{
                     "fault_id": "F026", "title": "NAT 不对称",
                     "evidence_refs": [], "candidate_strategies": [],
                     "diagnosis_commands": []}]}
        out2 = fault_report.build_full(_evidence(), device="R1",
                                        match_result=match)
        causes2 = out2["report"]["sections"]["possible_causes"]
        self.assertTrue(any(c["label"] == "规则命中（确定）"
                           for c in causes2))

    def test_no_free_cli_in_actions(self):
        match = {"matched": True,
                 "matches": [{
                     "fault_id": "F026", "title": "NAT 不对称",
                     "evidence_refs": [],
                     "candidate_strategies": [{
                         "strategy_id": "S-NAT-ASYM-01", "name": "对称映射",
                         "template_tags": [], "applicability": "双出口",
                         "risk": "低"}],
                     "diagnosis_commands": ["display nat session all"]}]}
        rag = {"hits": [{
            "source": "local_case", "ref": "F026", "title": "t",
            "snippet": "s", "score": 3,
            "template_validation": [{"strategy_id": "S-X",
                                     "status": "UNSUPPORTED_TEMPLATE",
                                     "unsupported_reason": "参数缺失"}],
        }]}
        out = fault_report.build_full(_evidence(), device="R1",
                                      match_result=match, rag_result=rag)
        blob = json.dumps(out["report"]["sections"]
                          ["suggested_actions"], ensure_ascii=False)
        for banned in ("system-view", "save", "reboot",
                       "ip route-static", "interface GE0/0/0"):
            self.assertNotIn(banned, blob)
        # 验证步骤仅诊断/读回命令
        vblob = json.dumps(out["report"]["sections"]
                           ["verification_steps"], ensure_ascii=False)
        self.assertNotIn("system-view", vblob)


if __name__ == "__main__":
    unittest.main()
