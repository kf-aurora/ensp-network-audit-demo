# -*- coding: utf-8 -*-
"""Phase 9 日常巡检报告测试：字段覆盖、脱敏、证据哈希、stale、HTML。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import inspection_report  # noqa: E402

BATCH_META = {
    "batch_id": "batch-20260101T000000Z-s",
    "triggered_by": "manual",
    "started_at": "2026-01-01T00:00:00Z",
    "ended_at": "2026-01-01T00:00:05Z",
    "device_set": ["AR1", "AR2"],
    "command_set": ["display ospf peer brief",
                    "display current-configuration"],
    "verdict_counts": {"PASS": 1, "FAIL": 1, "UNIMPLEMENTED": 1,
                       "BLOCKED": 0, "ERROR": 0, "UNFROZEN": 0},
    "drift_verdict": "DRIFT",
    "config_hashes": {"AR1": "a" * 64},
    "stale": 0,
    "mcp_bulk_read_policy": {"policy": "deny", "env": "ENSP_MCP_BULK_READ_POLICY",
                             "reason": None},
}

FINDINGS = [{
    "device": "AR1",
    "matrix_item": "ACC-002",
    "verdict": "FAIL",
    "severity": "error",
    "missing": "矩阵条目 ACC-002 判定 FAIL；password simple secret123 泄漏测试",
    "suggestion": "人工核对；不自动生成 CLI",
    "command": "display ip interface brief",
    "evidence": {
        "evidence_commands": ["display ip interface brief"],
        "evidence_snippet": "Interface status: down\n"
                            "password simple secret123\n",
        "evidence_sha256": "x",
        "captured_at": "2026-01-01T00:00:01Z",
        "stale": 0,
    },
}, {
    "device": "AR1",
    "matrix_item": "drift:config_line_added",
    "verdict": "FAIL",
    "severity": "warning",
    "missing": "配置行 config_line_added：None -> sysname changed",
    "suggestion": "人工评估是否需要新建提案",
    "command": "display current-configuration",
    "evidence": {
        "evidence_commands": ["display current-configuration"],
        "evidence_snippet": "sysname changed",
        "evidence_sha256": "y",
        "captured_at": "2026-01-01T00:00:02Z",
        "stale": 1,
    },
}]


class ReportTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_document_fields_cover_contract(self):
        doc = inspection_report.build_report_document(BATCH_META, FINDINGS)
        for key in ("batch_id", "triggered_by", "started_at", "ended_at",
                    "device_set", "command_set", "verdict_counts",
                    "drift_verdict", "config_hashes", "stale",
                    "mcp_bulk_read_policy", "findings", "config_hash_note"):
            self.assertIn(key, doc)
        self.assertEqual(doc["schema"], "inspection_report_v1")
        # 六态齐全
        self.assertEqual(set(doc["verdict_counts"]),
                         {"PASS", "FAIL", "UNIMPLEMENTED", "BLOCKED",
                          "ERROR", "UNFROZEN"})
        self.assertIn("不保证语义等价", doc["config_hash_note"])
        # 每条 finding 带证据四要素
        for f in doc["findings"]:
            for key in ("evidence_commands", "evidence_snippet",
                        "evidence_sha256", "captured_at", "stale"):
                self.assertIn(key, f)
            self.assertTrue(f["evidence_sha256"])
            self.assertNotIn("secret123", f["evidence_snippet"])
            self.assertNotIn("secret123", f["missing"])
            self.assertNotIn("secret123", f["suggestion"])

    def test_default_policy_deny_when_absent(self):
        meta = dict(BATCH_META)
        meta.pop("mcp_bulk_read_policy")
        doc = inspection_report.build_report_document(meta, [])
        self.assertEqual(doc["mcp_bulk_read_policy"]["policy"], "deny")

    def test_write_report_files(self):
        out = inspection_report.write_report(
            BATCH_META, FINDINGS, str(self.root / "batch-x"))
        for key in ("json", "markdown", "html", "evidence"):
            self.assertTrue(Path(out[key]).is_file())
        md = Path(out["markdown"]).read_text(encoding="utf-8")
        self.assertIn("batch-20260101T000000Z-s", md)
        self.assertIn("verdict 统计", md)
        self.assertIn("不保证语义等价", md)
        evidence = json.loads(Path(out["evidence"]).read_text(
            encoding="utf-8"))
        self.assertEqual(len(evidence["items"]), 2)
        self.assertNotIn("secret123",
                         Path(out["evidence"]).read_text(encoding="utf-8"))

    def test_render_html_no_secret(self):
        doc = inspection_report.build_report_document(BATCH_META, FINDINGS)
        html = inspection_report.render_html(doc)
        self.assertIn("日常巡检报告", html)
        self.assertNotIn("secret123", html)
        self.assertIn("deny", html)

    def test_stale_propagates(self):
        doc = inspection_report.build_report_document(BATCH_META, FINDINGS)
        self.assertEqual(doc["findings"][1]["stale"], 1)
        self.assertEqual(doc["findings"][0]["stale"], 0)

    # ---- 报告增强（2026-12-29）：topo_ref 分组 / unknown 横幅 / 白名单 / 降噪 ----

    def test_topo_ref_missing_marks_unknown_banner(self):
        """旧批次（topo_ref 缺失）可读：标 unknown 横幅，不拒绝启动。"""
        meta = dict(BATCH_META)  # 无 topo_ref 字段（历史批次口径）
        doc = inspection_report.build_report_document(meta, FINDINGS)
        self.assertEqual(doc["topo_ref"], "unknown")
        md = inspection_report._markdown(doc)
        self.assertIn("拓扑引用 unknown", md)
        html = inspection_report.render_html(doc)
        self.assertIn("拓扑引用 unknown", html)
        # 报告仍完整生成（write_report 不拒绝）
        out = inspection_report.write_report(
            meta, FINDINGS, str(self.root / "old-batch"))
        self.assertTrue(Path(out["markdown"]).is_file())
        old_report = json.loads(Path(out["json"]).read_text(
            encoding="utf-8"))
        self.assertEqual(old_report["topo_ref"], "unknown")

    def test_topo_ref_grouping_two_levels(self):
        """topo_ref→设备两级分组；每拓扑独立小节。"""
        fs = [dict(FINDINGS[0], topo_ref="topo-a"),
              dict(FINDINGS[1], topo_ref="topo-b")]
        doc = inspection_report.build_report_document(BATCH_META, fs)
        md = inspection_report._markdown(doc)
        self.assertIn("### 拓扑：topo-a", md)
        self.assertIn("### 拓扑：topo-b", md)
        self.assertIn("#### 设备：AR1", md)
        html = inspection_report.render_html(doc)
        self.assertIn("topo-a", html)
        self.assertIn("topo-b", html)

    def test_whitelist_exempts_render_keeps_evidence(self):
        """白名单命中 → 渲染豁免；证据包留原始漂移。"""
        fs = [dict(FINDINGS[1],
                   missing="配置行 drift:known_line：None -> x")]
        wl = self.root / "drift_whitelist.yaml"
        wl.write_text("patterns:\n  - 'drift:known_line'\n",
                      encoding="utf-8")
        pats, invalid = inspection_report.load_drift_whitelist(str(wl))
        self.assertEqual(invalid, [])
        doc = inspection_report.build_report_document(BATCH_META, fs)
        md = inspection_report._markdown(doc, whitelist=pats)
        self.assertNotIn("drift:known_line", md)
        html = inspection_report.render_html(doc, whitelist=pats)
        self.assertNotIn("drift:known_line", html)
        # 证据包全量留档（渲染层豁免不影响证据）
        out = inspection_report.write_report(BATCH_META, fs,
                                             str(self.root / "b-wl"))
        evidence = json.loads(Path(out["evidence"]).read_text(
            encoding="utf-8"))
        self.assertEqual(len(evidence["items"]), 1)
        self.assertIn("drift:known_line", evidence["items"][0]["missing"])

    def test_whitelist_missing_file_fail_open(self):
        """白名单文件缺失 → 全量展示（渲染层 fail-open，证据不受影响）。"""
        pats, invalid = inspection_report.load_drift_whitelist(
            str(self.root / "no-such.yaml"))
        self.assertEqual(pats, [])
        self.assertEqual(invalid, [])
        doc = inspection_report.build_report_document(BATCH_META, FINDINGS)
        md = inspection_report._markdown(doc, whitelist=pats)
        self.assertIn("drift:config_line_added", md)

    def test_show_warnings_false_hides_warning_keeps_error(self):
        """降噪开关（仅展示层）：warning 隐藏、error 保留置顶。"""
        doc = inspection_report.build_report_document(BATCH_META, FINDINGS)
        md_full = inspection_report._markdown(doc)
        md_quiet = inspection_report._markdown(doc, show_warnings=False)
        self.assertIn("ACC-002", md_full)
        self.assertIn("drift:config_line_added", md_full)
        self.assertIn("ACC-002", md_quiet)              # error 保留
        self.assertNotIn("drift:config_line_added", md_quiet)
        html_quiet = inspection_report.render_html(
            doc, show_warnings=False)
        self.assertNotIn("drift:config_line_added", html_quiet)


if __name__ == "__main__":
    unittest.main()
