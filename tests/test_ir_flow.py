# -*- coding: utf-8 -*-
"""：采集链路 IR 校验门测试（golden 口径不变 + 链路两类）。

- gate_evidence：白名单命令放行 / 明文秘密 REJECT_SECRET 前移拦下 +
  脱敏复检 / 非白名单命令 fail-closed 记 IR_FACT_TYPE_UNMAPPED；
- _evidence_for 集成：成功放行（pack 含 parse_report OK + ir envelope）、
  失败 fail-closed（pack 照常入库但 parse_report FAILED，禁静默丢弃）、
  secret 前移（envelope 零明文）。
"""
import unittest

from core import ir_flow
from core import ir_validator
from core import inspection_batch


class TestGateEvidence(unittest.TestCase):
    """gate_evidence 三类判据。"""

    def test_whitelisted_clean_passes(self):
        out = ir_flow.gate_evidence(
            "Router", ["display ap all"],
            "Total AP information:\nnor : normal [2]", "2026-12-30T19:50:00+08:00")
        self.assertTrue(out["parse_report"]["parse_status"] == "OK")
        env = out["envelope"]
        self.assertIsNotNone(env)
        self.assertEqual(env["fact_type"], "ap_state")
        v = ir_validator.validate_ir(env)
        self.assertTrue(v["ok"], v)

    def test_secret_caught_forward(self):
        """secret 防线前移：明文 pass-phrase 入库前 REJECT_SECRET 拦下
        （关键字判定与值无关），脱敏后 redacted=True 复检通过。"""
        out = ir_flow.gate_evidence(
            "AC1", ["display vap-profile all"],
            "security wpa2 psk pass-phrase Work***456 aes",
            "2026-12-30T19:50:00+08:00",
            redact_fn=lambda t: t.replace("Work***456", "***"))
        rep = out["parse_report"]
        self.assertTrue(rep["secret_caught"])
        self.assertEqual(rep["failure_reason"], "REJECT_SECRET")
        self.assertTrue(rep["recheck"]["ok"])
        env = out["envelope"]
        self.assertIsNotNone(env)
        self.assertTrue(env["redacted"])
        self.assertNotIn("Work***456", env["raw_evidence"])

    def test_secret_redaction_missed_still_flagged(self):
        """调用方脱敏口径不全（identity）→ gate 内置关键字兜底仍拦下：
        secret_caught 记档 + envelope 复检通过 + snippet 零明文。"""
        out = ir_flow.gate_evidence(
            "AC1", ["display vap-profile all"],
            "security wpa2 psk pass-phrase Work***456 aes",
            "2026-12-30T19:50:00+08:00",
            redact_fn=lambda t: t)          # 调用方脱敏口径不全
        rep = out["parse_report"]
        self.assertTrue(rep["secret_caught"])
        self.assertTrue(rep["recheck"]["ok"])
        env = out["envelope"]
        self.assertIsNotNone(env)
        self.assertNotIn("Work***456", out["snippet_redacted"])

    def test_unmapped_command_fail_closed(self):
        """非白名单命令（display current-configuration）→ fail-closed
        记 IR_FACT_TYPE_UNMAPPED，envelope=None（证据照常入库打标）。"""
        out = ir_flow.gate_evidence(
            "SW1", ["display current-configuration"],
            "---- More ----", "2026-12-30T19:50:00+08:00")
        rep = out["parse_report"]
        self.assertEqual(rep["parse_status"], "FAILED")
        self.assertEqual(rep["failure_reason"], "IR_FACT_TYPE_UNMAPPED")
        self.assertIsNone(out["envelope"])

    def test_no_commands_fail_closed(self):
        out = ir_flow.gate_evidence("Router", None, "some output",
                                    "2026-12-30T19:50:00+08:00")
        self.assertEqual(out["parse_report"]["failure_reason"],
                         "IR_FACT_TYPE_UNMAPPED")
        self.assertIsNone(out["envelope"])

    def test_compare_result_mapping(self):
        out = ir_flow.gate_evidence(
            "SW1", ["compare configuration"],
            "The current configuration is the same as the next startup "
            "configuration file.", "2026-12-30T19:50:00+08:00")
        self.assertEqual(out["envelope"]["fact_type"], "compare_result")
        self.assertEqual(out["envelope"]["normalized"], {})


class TestEvidenceForIntegration(unittest.TestCase):
    """_evidence_for 集成：成功放行 / 失败 fail-closed 打标入库。"""

    def test_clean_evidence_passes_with_envelope(self):
        pack = inspection_batch._evidence_for(
            "nor : normal [2]", "2026-12-30T19:50:00+08:00", False,
            commands=["display ap all"], device_role="Router")
        self.assertEqual(pack["parse_report"]["parse_status"], "OK")
        self.assertIsNotNone(pack["ir"])
        self.assertEqual(pack["ir"]["fact_type"], "ap_state")
        self.assertEqual(pack["evidence_sha256"],
                         inspection_batch._sha256(pack["evidence_snippet"]))

    def test_secret_redacted_before_store(self):
        pack = inspection_batch._evidence_for(
            "security wpa2 psk pass-phrase Work***456 aes",
            "2026-12-30T19:50:00+08:00", False,
            commands=["display vap-profile all"], device_role="AC1")
        rep = pack["parse_report"]
        self.assertTrue(rep["secret_caught"])
        # 证据包零明文（脱敏后入库）+ envelope 复检通过
        self.assertNotIn("Work***456", pack["evidence_snippet"])
        self.assertNotIn("Work***456", pack["ir"]["raw_evidence"])

    def test_unmapped_still_stored_flagged(self):
        """失败 fail-closed：证据包照常入库（禁静默丢弃），parse_report
        FAILED 打标。"""
        pack = inspection_batch._evidence_for(
            "vlan 10 -> 20", "2026-12-30T19:50:00+08:00", False,
            commands=["display current-configuration"], device_role="SW1")
        self.assertEqual(pack["parse_report"]["failure_reason"],
                         "IR_FACT_TYPE_UNMAPPED")
        self.assertIsNone(pack["ir"])
        self.assertIn("vlan 10 -> 20", pack["evidence_snippet"])

    def test_legacy_call_without_role(self):
        """旧签名兼容：不传 device_role 仍产出证据包（打标口径）。"""
        pack = inspection_batch._evidence_for(
            "连接预检异常：OSError", "2026-12-30T19:50:00+08:00", False)
        self.assertEqual(pack["parse_report"]["failure_reason"],
                         "IR_FACT_TYPE_UNMAPPED")
        self.assertEqual(pack["captured_at"], "2026-12-30T19:50:00+08:00")


if __name__ == "__main__":
    unittest.main()
