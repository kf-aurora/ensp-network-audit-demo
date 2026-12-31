# -*- coding: utf-8 -*-
"""WP-TMPL AR4 `import-route static` 模板补齐单测（零真机写，注入式）。

覆盖（对照工作包 WP-TMPL-1/2/3）：
- 渲染确定性 + 模板哈希一致（两次渲染同命令、同哈希；binder 哈希同口径）；
- 参数 fail-closed：process_id 缺失/非法、prefix 非法 → UnsupportedTemplateError，
  不生成半截命令；
- 危险命令零容忍：渲染命令无 save/reboot/reset/delete/format、无无范围 undo；
- 分级：isis_import_static_v1 显式高风险（路由引入改变路由域）→ 强制 dry-run；
- 派生链（真变更场景）：process_id 取自设备 IS-IS 进程配置、prefix 取自动作
  文本 CIDR、prefix_name 确定性生成；进程号提取不到/同名冲突/非 static 引入
  → 方向项（executable=false），不盲覆盖、不猜值；
- 回滚命令来源 = 模板 rollback 字段原文（含 undo import-route static）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import plan_candidates, risk_policy  # noqa: E402
from core import proposal, strategy_template_binder as binder  # noqa: E402
from core import template_registry  # noqa: E402

TID = "isis_import_static_v1"
DANGEROUS = ("save", "reboot", "reset", "delete", "format")


def _render(params):
    return template_registry.render_template(TID, params)


class TestRenderDeterministic(unittest.TestCase):
    """渲染确定性 + 哈希一致 + 命令形态。"""

    def test_plain_import_static(self):
        out = _render({"device": "AR4", "process_id": "1"})
        self.assertEqual(out["commands"],
                         ["system-view", "isis 1",
                          "import-route static", "return"])
        self.assertEqual(out["verify_commands"],
                         ["display isis route", "display ip ip-prefix"])
        self.assertIn("undo import-route static", out["rollback"])

    def test_with_filter_prefix(self):
        out = _render({"device": "AR4", "process_id": "1",
                       "prefix": "192.168.8.0/24",
                       "prefix_name": "isis_import_static_AR4"})
        self.assertEqual(out["commands"], [
            "system-view", "isis 1",
            "ip ip-prefix isis_import_static_AR4 index 10 permit "
            "192.168.8.0/24",
            "import-route static filter-policy ip-prefix "
            "isis_import_static_AR4",
            "return",
        ])

    def test_default_prefix_name_deterministic(self):
        out = _render({"device": "AR4", "process_id": "1",
                       "prefix": "192.168.8.0/24"})
        self.assertIn("ip ip-prefix isis_import_static_AR4 index 10",
                      " ".join(out["commands"]))

    def test_deterministic_and_hash_consistent(self):
        params = {"device": "AR4", "process_id": "1",
                  "prefix": "192.168.8.0/24"}
        out1 = _render(params)
        out2 = _render(params)
        self.assertEqual(out1["commands"], out2["commands"])
        self.assertEqual(
            proposal.template_commands_hash(out1["commands"]),
            proposal.template_commands_hash(out2["commands"]))

    def test_no_dangerous_commands(self):
        for params in ({"device": "AR4", "process_id": "1"},
                       {"device": "AR4", "process_id": "1",
                        "prefix": "192.168.8.0/24"}):
            out = _render(params)
            for cmd in out["commands"]:
                low = cmd.lower()
                self.assertFalse(low.startswith("undo"),
                                 "渲染出 undo：%r" % cmd)
                for token in DANGEROUS:
                    self.assertNotIn(token, low)

    def test_binder_hash_same_caliber(self):
        bound = binder.bind(
            {"template_tags": ["isis_import_static"]},
            {"device": "AR4", "process_id": "1",
             "prefix": "192.168.8.0/24"})
        self.assertEqual(bound["status"], "BOUND")
        self.assertEqual(bound["template_id"], TID)
        self.assertEqual(
            bound["template_hash"],
            proposal.template_commands_hash(bound["estimated_commands"]))


class TestParamFailClosed(unittest.TestCase):
    """参数缺失/非法 → UNSUPPORTED_TEMPLATE（fail-closed，不猜值）。"""

    def test_missing_process_id(self):
        with self.assertRaises(
                template_registry.UnsupportedTemplateError) as cm:
            _render({"device": "AR4"})
        self.assertIn("process_id", str(cm.exception))

    def test_malformed_process_id_rejected(self):
        for bad in ("abc", "1; undo isis", "process 1", "1 a"):
            with self.assertRaises(
                    template_registry.UnsupportedTemplateError):
                _render({"device": "AR4", "process_id": bad})

    def test_malformed_prefix_rejected(self):
        for bad in ("192.168.8.0", "not-a-prefix", "999.1.1.1/24"):
            with self.assertRaises(
                    template_registry.UnsupportedTemplateError):
                _render({"device": "AR4", "process_id": "1",
                        "prefix": bad})

    def test_binder_missing_params_unsupported(self):
        out = binder.bind({"template_tags": ["isis_import_static"]},
                          {"device": "AR4"})
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("PARAM_MISSING", out["reason"])

    def test_binder_unknown_tag_unsupported(self):
        out = binder.bind({"template_tags": ["no_such_tag"]}, {})
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("NO_TEMPLATE_MATCH", out["reason"])


class TestRiskClassification(unittest.TestCase):
    """WP-TMPL-2：显式高风险（路由引入改变路由域）→ 强制 dry-run。"""

    def test_import_static_explicit_high(self):
        self.assertEqual(risk_policy.classify_risk(TID), "high")
        self.assertEqual(
            risk_policy.classify_risk(TID,
                                     ["import-route static"]), "high")

    def test_unmapped_still_high(self):
        self.assertEqual(risk_policy.classify_risk(
            "no_such_template_v9"), "high")


class TestDerivationFromDiagnosis(unittest.TestCase):
    """派生链（真变更场景）：参数来自设备配置/动作文本，不猜值。"""

    def _diag(self, action, procs=None, prefix_names=None):
        return {
            "analysis": {
                "change_items": [{
                    "device": "AR4", "kind": "import_route",
                    "action": action, "risk": "high",
                    "requires_confirm": False,
                }],
                "device_procs": procs or {},
                "device_prefix_names": prefix_names or {},
            },
            "evidence_hashes": {
                "AR4:display current-configuration": "a" * 64,
            },
        }

    def test_real_change_bound(self):
        diag = self._diag("AR4 import-route static 192.168.8.0/24",
                          procs={"AR4": "1"})
        cands = plan_candidates.candidates_from_diagnosis(diag)
        self.assertEqual(len(cands), 1)
        c = cands[0]
        self.assertTrue(c["executable"], c)
        self.assertEqual(c["template_id"], TID)
        self.assertEqual(c["estimated_commands"][:1], ["system-view"])
        self.assertIn("import-route static filter-policy ip-prefix "
                      "isis_import_static_AR4",
                      " ".join(c["estimated_commands"]))
        self.assertEqual(
            c["template_hash"],
            proposal.template_commands_hash(c["estimated_commands"]))
        self.assertIn("undo import-route static", c["rollback"])

    def test_real_change_plain_import(self):
        diag = self._diag("AR4 import-route static", procs={"AR4": "1"})
        cands = plan_candidates.candidates_from_diagnosis(diag)
        self.assertTrue(cands[0]["executable"])
        self.assertIn("import-route static",
                      " ".join(cands[0]["estimated_commands"]))

    def test_process_id_missing_fail_closed(self):
        diag = self._diag("AR4 import-route static")
        cands = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(cands[0]["executable"])
        self.assertIn("IS-IS 进程号提取不到", cands[0]["unsupported_reason"])

    def test_conflict_same_prefix_name_not_overwritten(self):
        diag = self._diag("AR4 import-route static 192.168.8.0/24",
                          procs={"AR4": "1"},
                          prefix_names={"AR4": ["isis_import_static_AR4"]})
        cands = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(cands[0]["executable"])
        self.assertIn("已存在同名 ip-prefix", cands[0]["unsupported_reason"])

    def test_non_static_import_unsupported(self):
        diag = self._diag("AR4 import-route isis level-1 into level-2",
                          procs={"AR4": "1"})
        cands = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(cands[0]["executable"])
        self.assertIn("非 static 引入", cands[0]["unsupported_reason"])


if __name__ == "__main__":
    unittest.main()
