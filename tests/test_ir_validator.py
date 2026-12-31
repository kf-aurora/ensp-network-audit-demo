# -*- coding: utf-8 -*-
"""P1-1a IR 校验器测试：golden 逐例驱动（ir_golden_v2.json 正 8 反 6）
+ 契约补充用例（版本/字段/枚举/脱敏通过/锚归一/分页带 normalized 拒绝）。

golden → 校验器输入（信封）的确定性装配映射（golden 文件冻结不改）：
- 必填信封字段缺省补默认：device_role=Router、captured_at 带时区、
  redacted=True、parser_backend=parser_<fact_type>_v1；
- raw_evidence_tail 存在 → raw_evidence = source_command 回显文本 +
  尾部（两段式锚定）；
- id 特例：NEG-ANCHOR-MISSING 只留尾部（无回显锚）；POS-PROMPT-ROUTER
  raw=<Router> 提示符形态；NEG-SECRET-PLAINTEXT redacted=False；
  NEG-NAIVE-TZ captured_at 去时区。
"""
import json
import unittest
from pathlib import Path

from core import ir_validator

GOLDEN = (Path(__file__).resolve().parents[1]
          / "docs" / "contracts" / "golden" / "ir_golden_v2.json")

# id → 期望校验结论（NEG 按完整 id、POS 按前缀；golden expect 字段的
# 机器可读映射）
EXPECT = {
    "POS-": ("ok", True),
    "NEG-COMPARE-BUSY": ("persistence", "PERSIST_UNCONFIRMED"),
    "NEG-PAGING-TRUNCATED": ("verdict", "DEGRADED_STATIC_ONLY"),
    "NEG-ANCHOR-MISSING": ("reject", "REJECT_ANCHOR"),
    "NEG-SECRET-PLAINTEXT": ("reject", "REJECT_SECRET"),
    "NEG-FAULT-NO-CROSSCHECK": ("transient_suspect", True),
    "NEG-NAIVE-TZ": ("reject", "REJECT_TZ"),
}


def build(case):
    """golden 样例 → 完整 IR 信封（确定性装配，见模块 docstring）。"""
    ir = {
        "ir_version": "v1",
        "fact_type": case["fact_type"],
        "device_role": case.get("device_role", "Router"),
        "source_command": case.get("source_command", "display probe"),
        "raw_evidence": None,
        "normalized": case.get("normalized", {}),
        "captured_at": case.get("captured_at",
                               "2026-12-30T19:50:00+08:00"),
        "redacted": case.get("redacted", True),
        "parser_backend": "parser_%s_v1" % case["fact_type"],
        "parse_status": case.get("parse_status", "OK"),
        "failure_reason": case.get("failure_reason"),
    }
    tail = case.get("raw_evidence_tail")
    if tail is not None:
        if case["id"] == "NEG-ANCHOR-MISSING":
            ir["raw_evidence"] = tail          # 特例：无回显锚
        else:
            ir["raw_evidence"] = ir["source_command"] + "\r\n" + tail
    elif ir["raw_evidence"] is None:
        # 无尾部样例：回显文本占位（字段级事实，raw 证据按设计缩写）
        ir["raw_evidence"] = ir["source_command"] + "\r\n"
    if case["id"] == "POS-PROMPT-ROUTER":
        ir["raw_evidence"] = ir["normalized"]["prompt"]   # 提示符形态
    if case["id"] == "NEG-SECRET-PLAINTEXT":
        ir["redacted"] = False                 # 判定：关键字 + 未脱敏
    if case["id"] == "NEG-NAIVE-TZ":
        ir["captured_at"] = "2026-12-30T19:50:00"   # 禁 naive
    return ir


class TestIrGolden(unittest.TestCase):
    """golden 正 8 反 6 逐例回归。"""

    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))

    def test_golden_cases(self):
        for case in self.golden["positive"] + self.golden["negative"]:
            with self.subTest(case=case["id"]):
                out = ir_validator.validate_ir(build(case))
                kind, want = EXPECT.get(case["id"]) or EXPECT["POS-"]
                if kind == "reject":
                    self.assertFalse(out["ok"], case["id"])
                    self.assertTrue(
                        any(want in e for e in out["errors"]), case["id"])
                else:
                    self.assertEqual(out[kind], want, case["id"])


class TestIrContractExtras(unittest.TestCase):
    """契约补充用例（golden 之外的字段级判据）。"""

    def base(self, **over):
        ir = {"ir_version": "v1", "fact_type": "ap_state",
              "device_role": "SW1", "source_command": "display ap all",
              "raw_evidence": "display ap all\r\nTotal: 2",
              "normalized": {"total": 2},
              "captured_at": "2026-12-30T19:50:00+08:00",
              "redacted": True, "parser_backend": "parser_ap_state_v1",
              "parse_status": "OK"}
        ir.update(over)
        return ir

    def test_reject_version(self):
        out = ir_validator.validate_ir(self.base(ir_version="canon_v1"))
        self.assertEqual(out["verdict"], "REJECT_VERSION")

    def test_reject_field_lists_missing(self):
        ir = self.base()
        del ir["device_role"]
        out = ir_validator.validate_ir(ir)
        self.assertEqual(out["verdict"], "REJECT_FIELD")
        self.assertTrue(any("device_role" in e for e in out["errors"]))

    def test_reject_enum_parse_status(self):
        out = ir_validator.validate_ir(self.base(parse_status="OKAY"))
        self.assertEqual(out["verdict"], "REJECT_ENUM")

    def test_reject_enum_fact_type(self):
        out = ir_validator.validate_ir(self.base(fact_type="bogus"))
        self.assertEqual(out["verdict"], "REJECT_ENUM")

    def test_secret_redacted_true_passes(self):
        """判定与样例值无关：redacted=True 且已 *** 占位 → 通过。"""
        ir = self.base(fact_type="vap_profiles",
                       source_command="display vap-profile all",
                       raw_evidence="display vap-profile all\r\n"
                                   "security wpa2 psk pass-phrase *** aes")
        out = ir_validator.validate_ir(ir)
        self.assertTrue(out["ok"], out)

    def test_anchor_whitespace_normalized(self):
        """回显锚按 normalized 匹配（压缩空白）。"""
        ir = self.base(source_command="display  ap   all",
                       raw_evidence="display ap all\r\nTotal: 2")
        out = ir_validator.validate_ir(ir)
        self.assertTrue(out["ok"], out)

    def test_reject_paging_with_normalized(self):
        """分页截断 + normalized 非空 → REJECT_PAGING（禁入证据）。"""
        ir = self.base(source_command="display current-configuration",
                       raw_evidence="display current-configuration\r\n"
                                   "---- More ----",
                       normalized={"ifs": [{"name": "x"}]})
        out = ir_validator.validate_ir(ir)
        self.assertEqual(out["verdict"], "REJECT_PAGING")

    def test_compare_same_persistence(self):
        ir = self.base(fact_type="compare_result",
                       source_command="compare configuration",
                       raw_evidence="compare configuration\r\nThe current "
                                   "configuration is the same as the next "
                                   "startup configuration file.",
                       normalized={"verdict": "SAME"})
        out = ir_validator.validate_ir(ir)
        self.assertEqual(out["persistence"], "SAME")

    def test_ap_nor_no_transient(self):
        out = ir_validator.validate_ir(self.base())
        self.assertFalse(out["transient_suspect"])

    def test_sysname_prompt_anchor(self):
        ir = self.base(fact_type="sysname_prompt",
                       source_command="登录提示符",
                       raw_evidence="<Router>")
        out = ir_validator.validate_ir(ir)
        self.assertTrue(out["ok"], out)


if __name__ == "__main__":
    unittest.main()
