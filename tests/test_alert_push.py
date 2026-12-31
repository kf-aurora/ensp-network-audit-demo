# -*- coding: utf-8 -*-
""" 告警推送 dry-run 测试：core/alert_push.py + app.py 只读页签。

覆盖：触发条件（仅 FAIL / DRIFT / 执行失败 / 审计链篡改）、
DryRunSink 零网络、WebhookSink 双 env 门禁、半配置如实 note、
摘要脱敏（无秘密 / 无绝对路径 / 无真实管理网 IP）、
发送失败不阻塞主流程、app.py 预览页签只读。
"""
import json
import unittest
from pathlib import Path
from unittest import mock

from core import alert_push

ROOT = Path(__file__).resolve().parents[1]


def _audit_result(findings_by_device):
    devices = []
    for name, findings in findings_by_device.items():
        devices.append({
            "device": name, "ip": "127.0.0.1",
            "findings": [{"type": t, "interface": "GE0/0/0",
                          "missing": "", "suggestion": ""}
                         for t in findings],
        })
    return {"topology_name": "demo", "generated_at": "2026-12-22T00:00:00+08:00",
            "devices": devices}


def _drift_report(verdicts):
    return {"summary": {}, "devices": [
        {"device": d, "verdict": v, "records": []} for d, v in verdicts]}


def _chain_report(valid, tampered):
    return {"chain": {"chain_valid": valid,
                      "tampered_event_count": tampered}}


PASS_SOURCES = {
    "audit_result": _audit_result({"R1": ["warning"]}),
    "drift_report": _drift_report([("R1", "NO_DRIFT")]),
    "chain_report": _chain_report(True, 0),
    "executions": [{"proposal_id": "p1", "device": "R1",
                    "result": "success"}],
}


class TestTriggerConditions(unittest.TestCase):
    def test_01_pass_only_no_alerts(self):
        out = alert_push.build_alert_summary(PASS_SOURCES)
        self.assertEqual(out["alerts"], [])
        self.assertIn("## ", out["markdown"])

    def test_02_four_trigger_types(self):
        sources = {
            "audit_result": _audit_result(
                {"R1": ["error", "error"], "R2": ["error"]}),
            "drift_report": _drift_report([("R1", "NO_DRIFT"),
                                          ("R2", "DRIFT")]),
            "chain_report": _chain_report(False, 2),
            "executions": [{"proposal_id": "p9", "device": "R3",
                            "result": "failed"}],
        }
        out = alert_push.build_alert_summary(sources)
        alerts = out["alerts"]
        self.assertEqual(len(alerts), 4)
        by_source = {a["source"]: a for a in alerts}
        self.assertEqual(by_source["audit_result"]["severity"], "error")
        self.assertIn("R1", by_source["audit_result"]["detail"])
        self.assertIn("R2", by_source["audit_result"]["detail"])
        self.assertIn("3", by_source["audit_result"]["title"])
        self.assertEqual(by_source["drift_report"]["severity"], "error")
        self.assertIn("R2", by_source["drift_report"]["detail"])
        self.assertEqual(by_source["chain_report"]["severity"], "error")
        self.assertIn("2", by_source["chain_report"]["detail"])
        self.assertEqual(by_source["executions"]["severity"], "error")
        self.assertIn("p9", by_source["executions"]["detail"])
        # suggestion 只提示人工复核，不生成 CLI
        for a in alerts:
            self.assertIn("人工", a["suggestion"])
            for cli in ("system-view", "interface ", "undo "):
                self.assertNotIn(cli, a["suggestion"])

    def test_02b_missing_sources_skipped_with_note(self):
        out = alert_push.build_alert_summary({})
        self.assertEqual(out["alerts"], [])
        self.assertTrue(out["notes"])


class TestSinks(unittest.TestCase):
    def test_03_dry_run_sink_no_network(self):
        summary = alert_push.build_alert_summary(PASS_SOURCES)
        with mock.patch("urllib.request.urlopen") as m:
            res = alert_push.DryRunSink().send(summary)
        m.assert_not_called()
        self.assertFalse(res["sent"])
        self.assertEqual(res["mode"], "dry_run")
        self.assertIn("## ", res["preview"])

    def test_04_webhook_default_disabled(self):
        env = {"ENSP_ALERT_PUSH_ENABLED": "", "ENSP_ALERT_WEBHOOK_URL": ""}
        with mock.patch.dict("os.environ", env, clear=False):
            for k in ("ENSP_ALERT_PUSH_ENABLED",
                      "ENSP_ALERT_WEBHOOK_URL"):
                import os
                os.environ.pop(k, None)
            sink = alert_push.make_sink_from_env()
        self.assertIsInstance(sink, alert_push.DryRunSink)

    def test_05_webhook_half_config_noted(self):
        # 只 ENABLED → DryRunSink + 如实 note
        with mock.patch.dict("os.environ", {
                "ENSP_ALERT_PUSH_ENABLED": "1"}, clear=False):
            import os
            os.environ.pop("ENSP_ALERT_WEBHOOK_URL", None)
            sink = alert_push.make_sink_from_env()
        self.assertIsInstance(sink, alert_push.DryRunSink)
        self.assertIn("ENSP_ALERT_WEBHOOK_URL", getattr(sink, "note", ""))
        # 只 URL → DryRunSink + 如实 note
        with mock.patch.dict("os.environ", {
                "ENSP_ALERT_WEBHOOK_URL": "https://hooks.example/x"},
                clear=False):
            import os
            os.environ.pop("ENSP_ALERT_PUSH_ENABLED", None)
            sink = alert_push.make_sink_from_env()
        self.assertIsInstance(sink, alert_push.DryRunSink)
        self.assertIn("ENSP_ALERT_PUSH_ENABLED", getattr(sink, "note", ""))

    def test_06_summary_redacted(self):
        sources = {
            "audit_result": _audit_result({"R1": ["error"]}),
            "drift_report": _drift_report([("R2", "DRIFT")]),
            "chain_report": _chain_report(False, 1),
            "executions": [{"proposal_id": "p1", "device": "R3",
                            "result": "failed"}],
        }
        # 报告里混入秘密 / 绝对路径 / 配置行原文（结构性不应进入摘要）
        sources["drift_report"]["devices"][0]["records"] = [
            "local-user admin password simple Audit@123",
            "key-string %$%$AbCdEfGh",
            "community publicRead",
            "ip address 192.168.1.1 255.255.255.0",
            "source D:\\code\\huawei-backup-audit\\reports\\x.txt",
        ]
        out = alert_push.build_alert_summary(sources)
        blob = json.dumps(out, ensure_ascii=False)
        for secret in ("Audit@123", "%$%$", "AbCdEfGh", "password simple",
                       "key-string", "community", "192.168.1.1",
                       "D:\\code", "C:\\Users"):
            self.assertNotIn(secret, blob,
                             "摘要泄漏：%s" % secret)
        # redact_text 直接验证
        red = alert_push.redact_text(
            "password simple Audit@123; D:\\code\\x; "
            "community publicRead; Bearer abc.def.ghi")
        for leak in ("Audit@123", "D:\\code", "publicRead",
                     "abc.def.ghi"):
            self.assertNotIn(leak, red)

    def test_07_webhook_send_failure_no_raise(self):
        import urllib.error
        sink = alert_push.WebhookSink(
            webhook_url="https://hooks.example/x", enabled=True)
        summary = alert_push.build_alert_summary(PASS_SOURCES)
        with mock.patch("urllib.request.urlopen") as m:
            m.side_effect = urllib.error.HTTPError(
                "u", 502, "Bad Gateway", None, None)
            res = sink.send(summary)  # 不得抛到主流程
        self.assertFalse(res["sent"])
        self.assertEqual(res["mode"], "webhook")
        self.assertIn("502", res["error"])


class TestAppTab(unittest.TestCase):
    def _block(self):
        src = (ROOT / "app.py").read_text(encoding="utf-8")
        idx = src.find("wf_tab_alert = st.tabs")
        self.assertGreater(idx, 0, "app.py 缺少告警推送预览页签")
        return src[idx:idx + 6000]

    def test_08_app_tab_readonly(self):
        block = self._block()
        self.assertIn("build_alert_summary", block)
        # 只读页签：无真实发送通道、无触发发送的按钮
        for kw in ("WebhookSink(", "urlopen", "urllib.request",
                   "st.button", "email", "requests.post"):
            self.assertNotIn(kw, block,
                             "告警预览页签不得含发送 / 邮件 / 直连：%s" % kw)


if __name__ == "__main__":
    unittest.main()
