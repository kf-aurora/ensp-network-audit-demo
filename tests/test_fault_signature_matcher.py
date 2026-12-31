# -*- coding: utf-8 -*-
""" 故障特征签名匹配器测试（离线、合成证据、不依赖 eNSP）。

覆盖：首批 8 条 fault_id 正反样例、旧 25 条兼容、schema v1.1 校验、
非法 op / eval 注入拒绝、毫秒级性能、NO_SIGNATURE_MATCH、
无 RAG/LLM/网络调用、候选策略不含 CLI。
"""
import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import fault_signature_matcher  # noqa: E402

KB_PATH = ROOT / "data" / "fault_kb_v11.yaml"
GOLDEN = Path(__file__).resolve().parent / "golden" / "fault_signatures" \
    / "samples.json"

CLI_FORBIDDEN = ("system-view", "save", "reboot", "reset", "undo",
                 "interface ", "ip route-static")


class LoadKbTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries, cls.meta = fault_signature_matcher.load_kb(KB_PATH)

    def test_kb_version_and_counts(self):
        self.assertEqual(self.meta["kb_version"], "1.1")
        self.assertEqual(self.meta["total_entries"], 33)
        self.assertEqual(self.meta["signature_entries"], 8)
        self.assertEqual(len(self.meta["legacy_entries"]), 25)

    def test_legacy_entries_normalized(self):
        ids = {e["fault_id"] for e in self.entries}
        for i in range(1, 26):
            self.assertIn("F%03d" % i, ids)
        for e in self.entries:
            self.assertIn("fault_id", e)

    def test_fault_ids_unique_and_from_f026(self):
        ids = [e["fault_id"] for e in self.entries]
        self.assertEqual(len(ids), len(set(ids)))
        new = [i for i in ids if int(i[1:]) >= 26]
        self.assertEqual(len(new), 8)
        for fid in new:
            entry = next(e for e in self.entries
                        if e["fault_id"] == fid)
            self.assertIn("symptom_signature", entry)
            self.assertIn("candidate_strategies", entry)
            self.assertIn("diagnosis_commands", entry)

    def test_invalid_kb_version_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.yaml"
            p.write_text("kb_version: \"1.0\"\nentries: []\n",
                         encoding="utf-8")
            with self.assertRaises(
                    fault_signature_matcher.FaultSignatureError):
                fault_signature_matcher.load_kb(p)

    def test_illegal_op_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.yaml"
            p.write_text(
                'kb_version: "1.1"\n'
                "entries:\n"
                "  - fault_id: F900\n"
                "    title: t\n    category: routing\n    severity: high\n"
                "    symptom_signature:\n"
                "      assertions:\n"
                "        - field: facts.x\n          op: regex\n"
                "          value: '.*'\n", encoding="utf-8")
            with self.assertRaises(
                    fault_signature_matcher.FaultSignatureError):
                fault_signature_matcher.load_kb(p)

    def test_eval_injection_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.yaml"
            p.write_text(
                'kb_version: "1.1"\n'
                "entries:\n"
                "  - fault_id: F901\n"
                "    title: t\n    category: routing\n    severity: high\n"
                "    symptom_signature:\n"
                "      assertions:\n"
                "        - field: facts.__import__\n"
                "          op: eq\n          value: x\n", encoding="utf-8")
            with self.assertRaises(
                    fault_signature_matcher.FaultSignatureError):
                fault_signature_matcher.load_kb(p)


class MatchTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries, _ = fault_signature_matcher.load_kb(KB_PATH)
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))

    def _match(self, evidence):
        return fault_signature_matcher.match(evidence, entries=self.entries)

    def test_each_fault_hit_and_miss(self):
        for fid in ("F026", "F027", "F028", "F029", "F030", "F031",
                    "F032", "F033"):
            with self.subTest(fid=fid):
                hit = self._match(self.golden[fid]["hit"])
                self.assertTrue(hit["matched"], fid)
                self.assertIn(fid, hit["fault_ids"])
                m = next(x for x in hit["matches"] if x["fault_id"] == fid)
                self.assertTrue(m["matched_assertions"])
                self.assertTrue(m["evidence_refs"])
                self.assertTrue(m["candidate_strategies"])
                self.assertTrue(m["diagnosis_commands"])
                miss = self._match(self.golden[fid]["miss"])
                self.assertFalse(miss["matched"], fid)
                self.assertEqual(miss["reason"],
                                 fault_signature_matcher.NO_SIGNATURE_MATCH)

    def test_multi_hit_returns_all_sorted(self):
        res = self._match(self.golden["multi_hit"]["hit"])
        self.assertTrue(res["matched"])
        self.assertEqual(res["fault_ids"], ["F026", "F027"])
        # severity 排序：high 在前
        sevs = [m["severity"] for m in res["matches"]]
        self.assertEqual(sevs, ["high", "high"])

    def test_no_signature_match(self):
        res = self._match(self.golden["no_match"]["hit"])
        self.assertFalse(res["matched"])
        self.assertEqual(res["reason"],
                         fault_signature_matcher.NO_SIGNATURE_MATCH)
        self.assertNotIn("matches", res)

    def test_missing_field_no_crash(self):
        # 字段缺失判不命中而非异常
        res = self._match({"facts": {}})
        self.assertFalse(res["matched"])
        res2 = self._match({})
        self.assertFalse(res2["matched"])

    def test_invalid_evidence_rejected(self):
        with self.assertRaises(
                fault_signature_matcher.FaultSignatureError):
            fault_signature_matcher.match("not-a-dict", entries=self.entries)

    def test_performance_under_50ms(self):
        evidence = self.golden["F026"]["hit"]
        # 热身调用：吸收首次调用的惰性初始化（导入/缓存冷启动），
        # 不计入测量——冷启动计入 worst 是本用例历史 flake 根因
        fault_signature_matcher.match(evidence, entries=self.entries)
        worst = 0.0
        for _ in range(50):
            started = time.perf_counter()
            fault_signature_matcher.match(evidence, entries=self.entries)
            worst = max(worst, (time.perf_counter() - started) * 1000)
        self.assertLess(worst, 50, "worst match %.2fms >= 50ms" % worst)

    def test_performance_gate_load_stable(self):
        """回归固化：热身后三次独立测量 worst 均 < 50ms（负载稳定性）。

        防复发：若热身被移除或测量口径回退，冷启动尖峰会把单次
        worst 顶过 50ms——本用例以三次重复测量固化"稳态口径"。
        """
        evidence = self.golden["F026"]["hit"]
        fault_signature_matcher.match(evidence, entries=self.entries)
        for _ in range(3):
            worst = 0.0
            for _ in range(50):
                started = time.perf_counter()
                fault_signature_matcher.match(
                    evidence, entries=self.entries)
                worst = max(worst, (time.perf_counter() - started) * 1000)
            self.assertLess(worst, 50,
                           "负载稳定性测量 worst %.2fms >= 50ms" % worst)

    def test_candidate_strategies_have_no_cli(self):
        for entry in self.entries:
            for s in entry.get("candidate_strategies") or []:
                blob = "%s %s %s %s" % (
                    s.get("strategy_id", ""), s.get("name", ""),
                    s.get("applicability", ""), s.get("risk", ""))
                for bad in CLI_FORBIDDEN:
                    self.assertNotIn(bad, blob.lower(),
                                     "策略 %s 含 CLI 字样" % s.get("strategy_id"))

    def test_diagnosis_commands_no_full_config(self):
        for entry in self.entries:
            if not entry.get("diagnosis_commands"):
                continue
            for cmd in entry["diagnosis_commands"]:
                self.assertNotIn("current-configuration", cmd,
                                 "%s 诊断命令禁整机 dis cu" % entry["fault_id"])

    def test_no_rag_llm_or_network_imports(self):
        src = (ROOT / "core" / "fault_signature_matcher.py").read_text(
            encoding="utf-8")
        import_lines = [ln for ln in src.splitlines()
                        if ln.startswith(("import ", "from "))]
        for bad in ("requests", "urllib", "httpx", "chromadb", "openai",
                    "llm", "rag"):
            for ln in import_lines:
                self.assertNotIn(bad, ln.lower(),
                                 "匹配器 import 含 %s：%s" % (bad, ln))


class KbFileIntegrityTestCase(unittest.TestCase):
    def test_no_real_secrets_in_kb(self):
        # 只扫条目内容（跳过 # 注释行——引擎原文注释含脱敏说明字样）
        lines = [ln for ln in KB_PATH.read_text(encoding="utf-8")
                 .splitlines() if not ln.lstrip().startswith("#")]
        text = "\n".join(lines)
        for bad in ("password simple", "password cipher", "community ",
                    "key-string", "md5 ", "simple "):
            self.assertNotIn(bad, text.lower())

    def test_legacy_titles_retained(self):
        # 旧 25 条标题必须保留在工作台副本（只读复制口径）
        text = KB_PATH.read_text(encoding="utf-8")
        for title in ("IS-IS 单方认证失败导致邻居无法建立",
                     "NAT 双向不通——入站方向缺少映射",
                     "广播风暴与 MAC 漂移"):
            self.assertIn(title, text)


if __name__ == "__main__":
    unittest.main()
