# -*- coding: utf-8 -*-
""" 知识沉淀测试（离线；KB 副本操作，不改真实 fault_kb_v11.yaml）。"""
import ast
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import knowledge_promotion as kp  # noqa: E402
from core import fault_signature_matcher  # noqa: E402

REAL_KB = ROOT / "data" / "fault_kb_v11.yaml"


def _tmp_kb():
    tmp = Path(tempfile.mkdtemp()) / "fault_kb_v11.yaml"
    shutil.copy(REAL_KB, tmp)
    return tmp


def _valid_entry(**over):
    entry = {
        "fault_id": "F034",
        "title": "OSPF 邻居 Down（区域冲突）沉淀样例",
        "category": "routing",
        "severity": "high",
        "symptom_signature": {
            "assertions": [{
                "field": "facts.neighbor_down",
                "op": "gte",
                "value": 2,
            }],
        },
        "candidate_strategies": [{
            "strategy_id": "S-OSPF-01",
            "name": "统一 OSPF 区域",
            "template_tags": ["ospf_area"],
            "applicability": "区域冲突",
            "risk": "中",
        }],
        "diagnosis_commands": ["display ospf peer brief"],
    }
    entry.update(over)
    return entry


def _samples():
    return {
        "positive": [{"facts": {"neighbor_down": 2}}],
        "negative": [{"facts": {"neighbor_down": 0}}],
    }


class GateTestCase(unittest.TestCase):
    def test_not_confirmed_rejected(self):
        r = kp.promote_rule(_valid_entry(), _samples(),
                            confirmed=False, kb_path=_tmp_kb())
        self.assertFalse(r["ok"])
        self.assertIn("NOT_CONFIRMED", r["reason"])

    def test_confirmed_missing_rejected(self):
        r = kp.promote_rule(_valid_entry(), _samples())
        self.assertFalse(r["ok"])
        self.assertIn("NOT_CONFIRMED", r["reason"])


class ValidationTestCase(unittest.TestCase):
    def setUp(self):
        self.kb = _tmp_kb()

    def test_backfill_old_number_rejected(self):
        r = kp.promote_rule(_valid_entry(fault_id="F001"),
                            _samples(), confirmed=True, kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("从 F034 起", r["reason"])

    def test_duplicate_after_promote_rejected(self):
        r1 = kp.promote_rule(_valid_entry(), _samples(), confirmed=True,
                             kb_path=self.kb)
        self.assertTrue(r1["ok"])
        r2 = kp.promote_rule(_valid_entry(), _samples(), confirmed=True,
                             kb_path=self.kb)
        self.assertFalse(r2["ok"])
        self.assertIn("fault_id 重复", r2["reason"])

    def test_backfill_old_number_rejected(self):
        r = kp.promote_rule(_valid_entry(fault_id="F010"),
                            _samples(), confirmed=True, kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("从 F034 起", r["reason"])

    def test_illegal_op_rejected(self):
        entry = _valid_entry()
        entry["symptom_signature"]["assertions"][0]["op"] = "eval"
        r = kp.promote_rule(entry, _samples(), confirmed=True,
                            kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("SCHEMA_INVALID", r["reason"])

    def test_eval_injection_rejected(self):
        entry = _valid_entry()
        entry["symptom_signature"]["assertions"][0]["field"] = \
            "facts.__import__('os')"
        r = kp.promote_rule(entry, _samples(), confirmed=True,
                            kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("SCHEMA_INVALID", r["reason"])

    def test_missing_signature_rejected(self):
        entry = _valid_entry()
        del entry["symptom_signature"]
        r = kp.promote_rule(entry, _samples(), confirmed=True,
                            kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("SCHEMA_INVALID", r["reason"])

    def test_full_dis_cu_rejected(self):
        entry = _valid_entry(
            diagnosis_commands=["display current-configuration"])
        r = kp.promote_rule(entry, _samples(), confirmed=True,
                            kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("整机 dis cu", r["reason"])

    def test_positive_sample_must_hit(self):
        r = kp.promote_rule(_valid_entry(), _samples(),
                            confirmed=True, kb_path=self.kb)
        # 正常通过（基线样例）
        self.assertTrue(r["ok"])

    def test_negative_sample_hits_new_entry_rejected(self):
        bad_samples = {
            "positive": [{"facts": {"neighbor_down": 2}}],
            "negative": [{"facts": {"neighbor_down": 3}}],  # 也会命中
        }
        r = kp.promote_rule(_valid_entry(), bad_samples,
                            confirmed=True, kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("SAMPLE_NEGATIVE_FAIL", r["reason"])

    def test_missing_samples_rejected(self):
        r = kp.promote_rule(_valid_entry(), {}, confirmed=True,
                            kb_path=self.kb)
        self.assertFalse(r["ok"])
        self.assertIn("SAMPLES_MISSING", r["reason"])


class PromotionTestCase(unittest.TestCase):
    def test_promote_appends_and_zero_regression(self):
        kb = _tmp_kb()
        entries_before, meta_before = fault_signature_matcher.load_kb(
            str(kb))
        self.assertEqual(meta_before["total_entries"], 33)
        r = kp.promote_rule(_valid_entry(), _samples(), confirmed=True,
                            approved_by="KF-aurora", kb_path=kb)
        self.assertTrue(r["ok"], r.get("reason"))
        self.assertEqual(r["fault_id"], "F034")
        entries_after, meta_after = fault_signature_matcher.load_kb(str(kb))
        self.assertEqual(meta_after["total_entries"], 34)
        # 既有 33 条零回归：前 33 条序列化不变
        self.assertEqual(
            [json.dumps(e, sort_keys=True, ensure_ascii=False)
             for e in entries_before],
            [json.dumps(e, sort_keys=True, ensure_ascii=False)
             for e in entries_after[:33]])
        # F034 已可毫秒级规则匹配
        res = fault_signature_matcher.match(
            {"facts": {"neighbor_down": 2}}, kb_path=str(kb))
        self.assertTrue(res["matched"])
        self.assertIn("F034", res["fault_ids"])
        # 反样例不命中
        res2 = fault_signature_matcher.match(
            {"facts": {"neighbor_down": 0}}, kb_path=str(kb))
        self.assertNotIn("F034", res2.get("fault_ids", []))
        # 审计记录
        audit = json.loads(Path(r["audit_path"]).read_text(
            encoding="utf-8"))
        self.assertTrue(audit["confirmed"])
        self.assertEqual(audit["approved_by"], "KF-aurora")
        self.assertIn("T", audit["promoted_at"])
        self.assertTrue(audit["evidence_hash"].startswith("sha256:"))
        self.assertEqual(audit["regression_check"], "PASS")

    def test_audit_has_no_secrets(self):
        kb = _tmp_kb()
        r = kp.promote_rule(_valid_entry(), _samples(), confirmed=True,
                            approved_by="KF-aurora", kb_path=kb)
        audit = Path(r["audit_path"]).read_text(encoding="utf-8")
        for banned in ("password", "community", "key-string", "md5"):
            self.assertNotIn(banned, audit)

    def test_real_kb_untouched(self):
        # 全程副本操作：真实 KB 条目数不变
        _, meta = fault_signature_matcher.load_kb(str(REAL_KB))
        self.assertEqual(meta["total_entries"], 33)


class StaticScanTestCase(unittest.TestCase):
    def test_no_banned_imports(self):
        banned = {"urllib", "requests", "socket", "http", "openai",
                  "langchain", "llama_index", "workflow", "executor",
                  "transport", "telnetlib", "subprocess"}
        for mod in ("evidence_compactor", "fault_report",
                    "knowledge_promotion"):
            src = (ROOT / "core" / (mod + ".py")).read_text(
                encoding="utf-8")
            tree = ast.parse(src)
            mods = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        mods.add(node.module.split(".")[0])
            self.assertFalse(mods & banned,
                             "%s 非法导入：%s" % (mod, mods & banned))


if __name__ == "__main__":
    unittest.main()
