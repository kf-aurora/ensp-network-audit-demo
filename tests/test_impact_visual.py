# -*- coding: utf-8 -*-
""" 影响面可视化测试：core/impact_visual.py + app.py 只读页签。

覆盖任务书 §6.2 的 7 项 + 复核修复：骨架可序列化 / 可达异常降级
warning / 降级仍返回骨架 / 页面无执行按钮 / 不生成 CLI / 不改引擎源码 /
JSON+HTML 无秘密。
"""
import json
import re
import tempfile
import unittest

import yaml
from pathlib import Path
from unittest import mock

from core import impact_visual, rule_engine_adapter

ROOT = Path(__file__).resolve().parent.parent

MODEL = {
    "devices": [{"name": "R1"}, {"name": "R2"}],
    "links": [{
        "name": "L1",
        "endpoint_a": {"device": "R1"},
        "endpoint_b": {"device": "R2"},
        "ip_a": "10.0.0.1/24",
        "ip_b": "10.0.0.2/24",
    }],
}

CANNED_TOPO = {
    "topo_meta": {"graph_digest": "abc123"},
    "nodes": [{"device": "R1"}, {"device": "R2"}],
    "edges": [{"link": "L1", "endpoint_a_device": "R1",
               "endpoint_b_device": "R2"}],
    "warnings": [],
}


class TestSkeleton(unittest.TestCase):
    def test_01_skeleton_serializable(self):
        out = impact_visual.build_impact_skeleton(MODEL)
        payload = json.dumps(out, ensure_ascii=False)
        self.assertIsInstance(json.loads(payload), dict)
        topo = out["topology"]
        self.assertIn("nodes", topo)
        self.assertIn("edges", topo)
        self.assertGreaterEqual(len(topo["nodes"]), 2)
        self.assertEqual(out["status"], "ok")


class TestDegrade(unittest.TestCase):
    def test_02_sessionstore_load_degrades_with_warning(self):
        with mock.patch.object(
                rule_engine_adapter, "run_reachability",
                side_effect=AttributeError(
                    "'SessionStore' object has no attribute 'load'")):
            out = impact_visual.run_impact_analysis(MODEL, pairs=None)
        self.assertEqual(out["status"], "degraded")
        self.assertIsNone(out["reachability"])
        self.assertTrue(out["warnings"])
        joined = " ".join(str(w) for w in out["warnings"])
        self.assertIn("降级", joined)

    def test_03_degraded_keeps_skeleton(self):
        with mock.patch.object(
                rule_engine_adapter, "build_topology",
                return_value=dict(CANNED_TOPO)), \
             mock.patch.object(
                rule_engine_adapter, "run_reachability",
                side_effect=AttributeError("no load")):
            out = impact_visual.run_impact_analysis(MODEL, pairs=None)
        self.assertEqual(out["status"], "degraded")
        self.assertEqual(out["topology"], CANNED_TOPO)


class TestAppTab(unittest.TestCase):
    def _block(self):
        src = (ROOT / "app.py").read_text(encoding="utf-8")
        idx = src.find("wf_tab_impact = st.tabs")
        self.assertGreater(idx, 0, "app.py 缺少影响面视图页签")
        return src[idx:idx + 6000]

    def test_04_app_tab_no_execute_buttons(self):
        block = self._block()
        for kw in ("exe.execute", "create_proposal", "apply_patch",
                   "approve(", "reject("):
            self.assertNotIn(kw, block,
                             "影响面页签不得含执行 / 审批 / 下发：%s" % kw)
        self.assertIn("run_impact_analysis", block)

    def test_05_no_cli_generation(self):
        src = (ROOT / "core" / "impact_visual.py").read_text(
            encoding="utf-8")
        for kw in ("render_template", "estimated_commands",
                   "create_proposal", "executor", "apply_patch"):
            self.assertNotIn(kw, src,
                             "impact_visual 不得生成 CLI / 建提案：%s" % kw)


class TestContract(unittest.TestCase):
    def test_06_engine_source_untouched(self):
        src = (ROOT / "core" / "impact_visual.py").read_text(
            encoding="utf-8")
        # 只读模块：不写任何文件（引擎仓零改动由回归阶段 git status 复验）
        for kw in ("open(", "write_text", "write_bytes", "Path("):
            self.assertNotIn(kw, src,
                             "impact_visual 不得写文件：%s" % kw)
        self.assertIn("rule_engine_adapter", src)

    def test_07_output_has_no_plaintext_secrets(self):
        with mock.patch.object(
                rule_engine_adapter, "build_topology",
                return_value=dict(CANNED_TOPO)), \
             mock.patch.object(
                rule_engine_adapter, "run_reachability",
                return_value={"status": "ok", "results": []}):
            out = impact_visual.run_impact_analysis(MODEL, pairs=None)
        payload = json.dumps(out, ensure_ascii=False)
        secret_re = re.compile(
            r"password\s+(simple|cipher)\s+(?! <redacted>)[^\s<]+"
            r"|%\$%\$|key-string\s+(?! <redacted>)[^\s<]+"
            r"|community\s+(?! <redacted>)[^\s<]+", re.I)
        hits = [ln for ln in payload.splitlines() if secret_re.search(ln)]
        self.assertEqual(hits, [], "影响面输出含明文秘密")


class TestReachabilityAPI(unittest.TestCase):
    def test_08_sample_plan_impact_not_degraded(self):
        sample = ROOT / "data" / "sample_plan_v2.yaml"
        self.assertTrue(sample.is_file(), "缺少脱敏样例规划")
        model = yaml.safe_load(sample.read_text(encoding="utf-8"))
        out = impact_visual.run_impact_analysis(model)
        self.assertNotEqual(out["status"], "degraded",
                            "适配层 API 已修复，合法样例不应永远 degraded")
        topo = out.get("topology") or {}
        self.assertGreaterEqual(len(topo.get("nodes") or []), 2)
        self.assertGreaterEqual(len(topo.get("edges") or []), 1)

    def test_09_adapter_uses_create_and_get(self):
        src = (ROOT / "core" / "rule_engine_adapter.py").read_text(
            encoding="utf-8")
        self.assertIn("SessionStore()", src)
        self.assertIn(".create(", src)
        self.assertIn("run_reachability(store", src)
        self.assertNotIn(".load(", src,
                         "不得再调用引擎不存在的 SessionStore.load")


if __name__ == "__main__":
    unittest.main(verbosity=2)
