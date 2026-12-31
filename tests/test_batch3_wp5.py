# -*- coding: utf-8 -*-
"""Batch 3 WP5 单测：INSPECT_DAILY 一句话巡检 + PROMOTE_RULE 人工确认沉淀。

- 意图分类：巡检 → INSPECT_DAILY；出报告 → READ_QUERY；沉淀 → PROMOTE_RULE；
  否定句/诊断/变更优先级不变（回归保护）；
- INSPECT_DAILY 链：mock 批次 → 报告落 reports/inspection/<batch>/，
  异常 finding 带证据哈希，未采集台数如实计入 uncollected（禁止静默 PASS）；
- PROMOTE_RULE 链：无候选 → 澄清；confirmed=False → NOT_CONFIRMED 拒绝；
  confirmed=True → 追加知识库 + promote_log 审计留痕（临时库，不碰真库）。
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import request_orchestrator as ro  # noqa: E402
from core import truth_gate  # noqa: E402
from core import workflow  # noqa: E402

truth_gate.register_model_capability("test_offline", ["text"])

MANIFEST = {
    "frozen": True,
    "devices": [
        {"name": "AR1", "sha256": "a" * 64},
        {"name": "AR2", "sha256": "b" * 64},
        {"name": "AR3", "sha256": "c" * 64},
    ],
}
MATRIX = {
    "items": [
        {"id": "ACC-001", "device": "AR1",
         "command": "display current-configuration",
         "expected": "absent-marker", "implemented": True},
        {"id": "ACC-002", "device": "AR2", "command": "display vlan",
         "expected": "never-matches", "implemented": True},
        {"id": "ACC-003", "device": "AR3", "command": "display vlan",
         "expected": "never-matches", "implemented": False},
    ]
}
PROTECTED = {"items": [{"block_type": "aaa", "sha256": "c" * 64}]}


def _write_json(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2),
                          encoding="utf-8")


class Wp5TestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.manifest = self.root / "manifest.json"
        _write_json(self.manifest, MANIFEST)
        self.matrix = self.root / "matrix.yaml"
        self.matrix.write_text(
            "items:\n" + "".join(
                "- id: %s\n  device: %s\n  command: %s\n  expected: %s\n"
                "  implemented: %s\n" % (
                    it["id"], it["device"], it["command"], it["expected"],
                    it["implemented"])
                for it in MATRIX["items"]), encoding="utf-8")
        self.protected = self.root / "protected.yaml"
        _write_json(self.protected, PROTECTED)
        self.db = self.root / "workflow.sqlite"
        with workflow.WorkflowDB(self.db) as db:
            db.create_project("p", str(self.root))
        self.report_root = self.root / "reports" / "inspection"
        self.baseline = self.root / "baseline"
        self.current = self.root / "current"
        self.baseline.mkdir()
        self.current.mkdir()
        (self.baseline / "AR1.txt").write_text(
            "ospf peer Full neighbor 10.0.0.1\npassword simple secret123\n",
            encoding="utf-8")
        (self.baseline / "AR2.txt").write_text("vlan 10\n", encoding="utf-8")
        (self.current / "AR1.txt").write_text(
            "ospf peer Full neighbor 10.0.0.1\npassword simple secret123\n"
            "sysname changed-line\n", encoding="utf-8")
        (self.current / "AR2.txt").write_text("vlan 10\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _profile(self):
        return {
            "manifest_path": self.manifest,
            "matrix_path": self.matrix,
            "protected_blocks_path": self.protected,
            "db_path": self.db,
        }

    # ------------------------------------------------------------- 意图分类

    def test_intent_inspect_daily(self):
        self.assertEqual(ro.classify_intent("巡检一下今天网络"),
                         ro.INSPECT_DAILY)
        self.assertEqual(ro.classify_intent("日常巡检"), ro.INSPECT_DAILY)

    def test_intent_read_query_kept(self):
        self.assertEqual(ro.classify_intent("出报告"), ro.READ_QUERY)
        self.assertEqual(ro.classify_intent("记录一下"), ro.READ_QUERY)

    def test_intent_promote_rule(self):
        self.assertEqual(ro.classify_intent("沉淀为规则"), ro.PROMOTE_RULE)
        self.assertEqual(ro.classify_intent("把这条沉淀"), ro.PROMOTE_RULE)

    def test_intent_priority_regression(self):
        # 否定句优先：先别改+查原因 → DIAGNOSE（不受新意图影响）
        self.assertEqual(
            ro.classify_intent("先别改，查一下为什么不通"), ro.DIAGNOSE)
        # 变更词 → CHANGE_PLAN
        self.assertEqual(ro.classify_intent("修好它"), ro.CHANGE_PLAN)
        # 回滚 → UNSUPPORTED
        self.assertEqual(ro.classify_intent("回滚刚才的配置"),
                         ro.UNSUPPORTED)

    # ------------------------------------------------------------- INSPECT_DAILY 链

    def _ctx(self, **kw):
        ctx = {"model_name": "test_offline",
               "profile": self._profile(),
               "inspection_report_root": str(self.report_root),
               "snapshot_dir": str(self.baseline),
               "baseline_dir": str(self.baseline),
               "current_dir": str(self.current)}
        ctx.update(kw)
        return ctx

    def test_inspect_daily_lands_report(self):
        res = ro._chain_inspect_daily(self._ctx(), None)
        self.assertTrue(res["success"], res["message"])
        self.assertTrue(res["batch_id"].startswith("batch-"))
        # 报告落 reports/inspection/<batch>/（prompt 口径）
        report_md = Path(res["report_path"])
        self.assertIn("inspection", report_md.parts)
        self.assertIn(res["batch_id"], report_md.parts)
        self.assertTrue(report_md.is_file())
        report_json = report_md.with_name("report.json")
        doc = json.loads(report_json.read_text(encoding="utf-8"))
        self.assertEqual(doc["batch_id"], res["batch_id"])
        self.assertEqual(doc["schema"], "inspection_report_v1")
        # 异常 finding 逐条带证据片段 + 哈希（ACC-002 FAIL + 漂移）
        self.assertTrue(res["findings_count"] >= 1)
        for f in doc["findings"]:
            self.assertTrue(f["evidence_sha256"])
            self.assertTrue(f["captured_at"])
            self.assertIn("display", " ".join(f["evidence_commands"])
                          or "display current-configuration")
        # 未采集台数如实：全 mock 无连接失败 → 0
        self.assertEqual(res["uncollected"], 0)

    def test_inspect_daily_uncollected_honest(self):
        """连接失败台数计入 uncollected，success 如实=False（禁止静默 PASS）。"""
        def _boom(device):
            raise OSError("conn refused")

        res = ro._chain_inspect_daily(
            self._ctx(connect_fn=_boom), None)
        self.assertFalse(res["success"])
        self.assertEqual(res["uncollected"], 3)
        self.assertEqual(res["connect_failures"], 3)
        self.assertIn("未采集/连接失败 3 台次", res["message"])

    def test_inspect_daily_via_handle(self):
        """一句话总入口：巡检一下今天网络 → INSPECT_DAILY → 批次。"""
        self.assertEqual(ro.classify_intent("巡检一下今天网络"),
                         ro.INSPECT_DAILY)
        res = ro.handle("巡检一下今天网络",
                        context=self._ctx())
        self.assertTrue(res["success"])
        self.assertTrue(res["batch_id"].startswith("batch-"))

    # ------------------------------------------------------------- PROMOTE_RULE 链

    def _kb_ctx(self, confirmed, entry=None, samples=None):
        kb = self.root / "kb.yaml"
        entries = [{"id": "F%03d" % i, "title": "legacy %d" % i,
                    "severity": "low"} for i in range(1, 34)]
        kb.write_text(json.dumps({"entries": entries}), encoding="utf-8")
        ctx = {"promotion_candidate": entry or {
                    "fault_id": "F034",
                    "title": "demo 沉淀",
                    "category": "routing",
                    "severity": "medium",
                    "symptom_signature": {
                        "assertions": [
                            {"field": "isis.auth.mode",
                             "op": "eq", "value": "mismatch"}]},
                    "candidate_strategies": [{
                        "strategy_id": "demo_strategy",
                        "name": "demo 策略",
                        "template_tags": [],
                        "applicability": "demo",
                        "risk": "low"}],
                    "diagnosis_commands": ["display isis peer"]},
                   "promotion_samples": samples or {
                        "positive": [{"isis": {"auth": {"mode": "mismatch"}}}],
                        "negative": [{"isis": {"auth": {"mode": "ok"}}}]},
                   "promotion_confirmed": confirmed,
                   "kb_path": str(kb),
                   "log_dir": str(self.root / "promote_log")}
        return ctx

    def _run_promote(self, ctx):
        from core import knowledge_promotion
        return ro._chain_promote_rule(ctx)

    def test_promote_requires_candidate(self):
        res = self._run_promote({"promotion_confirmed": True})
        self.assertEqual(res["status"], ro.CLARIFY_ONE_QUESTION)
        self.assertIn("candidate_entry", res["question"])

    def test_promote_rejected_without_confirm(self):
        """自动沉淀 = 违规：confirmed=False 一律 NOT_CONFIRMED。"""
        ctx = self._kb_ctx(confirmed=False)
        # 绕过 ctx 直调 promote_rule 双保险
        from core import knowledge_promotion
        direct = knowledge_promotion.promote_rule(
            ctx["promotion_candidate"], samples=ctx["promotion_samples"],
            confirmed=False, kb_path=ctx["kb_path"],
            log_dir=ctx["log_dir"])
        self.assertFalse(direct["ok"])
        self.assertIn("NOT_CONFIRMED", direct["reason"])
        res = self._run_promote(ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["code"], "NOT_CONFIRMED")

    def test_promote_confirmed_appends_and_audits(self):
        ctx = self._kb_ctx(confirmed=True)
        res = self._run_promote(ctx)
        self.assertTrue(res["success"], res["message"])
        self.assertEqual(res["fault_id"], "F034")
        # 知识库追加 33 -> 34
        import yaml
        kb = yaml.safe_load(Path(ctx["kb_path"]).read_text(encoding="utf-8"))
        self.assertEqual(len(kb["entries"]), 34)
        self.assertEqual(kb["entries"][-1]["approved_by"], "human")
        # 审计留痕
        audit = Path(res["audit_path"])
        self.assertTrue(audit.is_file())
        doc = json.loads(audit.read_text(encoding="utf-8"))
        self.assertTrue(doc["confirmed"])
        self.assertEqual(doc["fault_id"], "F034")
        self.assertEqual(doc["meta_after"]["total"], 34)
        self.assertTrue(doc["evidence_hash"].startswith("sha256:"))


if __name__ == "__main__":
    unittest.main()
