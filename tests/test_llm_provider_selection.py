# -*- coding: utf-8 -*-
""" LLM provider 选择与错误分类测试。

与 tests/test_llm_provider.py（Phase 6 传输层 mock）互补：
本文件只覆盖「provider 选择 / 错误分类 → needs_human / 凭据不泄漏 /
只产 v2 草稿不生成 CLI」，不改动既有文件（测试只增不减）。
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import llm_provider as lp
from core import requirement_parser as rp


class TestProviderSelection(unittest.TestCase):
    """provider 选择：无 env → 离线规则 provider；有 env → HTTP provider。"""

    def test_01_no_env_falls_back_to_offline_rule_provider(self):
        env = {"ENSP_LLM_BASE_URL": "", "ENSP_LLM_API_KEY": "",
               "ENSP_LLM_MODEL": ""}
        with mock.patch.dict("os.environ", env, clear=False):
            for k in ("ENSP_LLM_BASE_URL", "ENSP_LLM_API_KEY",
                      "ENSP_LLM_MODEL"):
                import os
                os.environ.pop(k, None)
            self.assertIsNone(lp.make_provider_from_env())
        # provider=None 时 parse_requirement 走离线规则 provider
        out = rp.parse_requirement("R1 GE0/0/0 对接 R2 GE0/0/0")
        self.assertEqual(out["draft"]["network_meta"]["name"],
                         "draft_from_nl")
        self.assertIn("R1", json.dumps(out["draft"], ensure_ascii=False))

    def test_02_env_configured_selects_http_provider(self):
        payload = {"choices": [{"message": {
            "content": "network_meta: {name: d, version: v2}"}}]}
        with mock.patch.dict("os.environ", {
                "ENSP_LLM_BASE_URL": "https://api.example.com/v1",
                "ENSP_LLM_API_KEY": "env-key-123",
                "ENSP_LLM_MODEL": "test-model"}, clear=False):
            with mock.patch("urllib.request.urlopen") as m:
                m.return_value.__enter__.return_value.read.return_value = \
                    json.dumps(payload).encode("utf-8")
                provider = lp.make_provider_from_env()
                self.assertIsInstance(provider, lp.HTTPLLMProvider)
                out = rp.parse_requirement("x", provider=provider)
        self.assertEqual(out["draft"]["network_meta"]["name"], "d")
        req = m.call_args[0][0]
        self.assertEqual(req.full_url,
                         "https://api.example.com/v1/chat/completions")
        # Bearer key 头存在（传输层断言），但 key 本身不出现在任何断言文本
        self.assertIn("Bearer env-key-123",
                      req.headers["Authorization"])
        self.assertNotIn("env-key-123",
                         json.dumps(out, ensure_ascii=False))


class TestErrorClassification(unittest.TestCase):
    """HTTP 错误 / 网络异常 / 坏响应 → needs_human（LLM_PROVIDER_ERROR），
    不静默降级为离线 provider。"""

    def _http_provider(self):
        return lp.HTTPLLMProvider(
            base_url="https://api.example.com/v1", api_key="k",
            model="test-model")

    def test_03_http_error_becomes_needs_human(self):
        import urllib.error
        provider = self._http_provider()
        with mock.patch("urllib.request.urlopen") as m:
            m.side_effect = urllib.error.HTTPError(
                "u", 401, "Unauthorized", None, None)
            with self.assertRaises(rp.RequirementParseError) as cm:
                rp.parse_requirement("x", provider=provider)
        self.assertIn("LLM provider 调用失败", str(cm.exception))
        # run_validation_loop 修正轮失败 → needs_human + LLM_PROVIDER_ERROR
        # （mock 校验返回错误，迫使进入修正轮再调 provider）
        def _bad_validation(model):
            return {"groups": {"topology": [{
                "code": "TEST_FORCE_ERROR", "entity": "links",
                "message": "forced"}]}, "warnings": []}
        with mock.patch("urllib.request.urlopen") as m, \
                mock.patch("core.rule_engine_adapter."
                           "validate_network_plan_v2",
                           side_effect=_bad_validation):
            m.side_effect = urllib.error.HTTPError(
                "u", 500, "Server Error", None, None)
            status = rp.run_validation_loop(
                {"network_meta": {"name": "d", "version": "v2"},
                 "devices": [], "links": []},
                "draft", tempfile.mkdtemp(), provider=provider)
        self.assertEqual(status["status"], "needs_human")
        codes = [e.get("code") for e in status["errors"]]
        self.assertIn("LLM_PROVIDER_ERROR", codes)

    def test_04_network_error_becomes_needs_human(self):
        import urllib.error
        provider = self._http_provider()
        with mock.patch("urllib.request.urlopen") as m:
            m.side_effect = urllib.error.URLError("dns fail")
            with self.assertRaises(rp.RequirementParseError) as cm:
                rp.parse_requirement("x", provider=provider)
        self.assertIn("LLM provider 调用失败", str(cm.exception))

    def test_05_bad_response_becomes_needs_human(self):
        for bad in (b"not-json", b"{}", b'{"choices": []}'):
            provider = self._http_provider()
            with mock.patch("urllib.request.urlopen") as m:
                m.return_value.__enter__.return_value.read.return_value = bad
                with self.assertRaises(rp.RequirementParseError) \
                        as cm:
                    rp.parse_requirement("x", provider=provider)
            self.assertIn("LLM provider 调用失败", str(cm.exception))

    def test_06_api_key_not_leaked_in_error_text(self):
        provider = self._http_provider()
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__.return_value.read.return_value = \
                b"{}"
            with self.assertRaises(rp.RequirementParseError) as cm:
                rp.parse_requirement("x", provider=provider)
        # 异常消息只含错误分类，不含 API key / Bearer 头
        self.assertNotIn("Bearer", str(cm.exception))
        self.assertNotIn("api_key", str(cm.exception))
        # 成功路径：响应正文回显 key → 草稿也不得携带（_scrub_secrets 兜底）
        payload = {"choices": [{"message": {
            "content": "network_meta: {name: d, version: v2}\n"
                       "devices: [{name: R1}]\nlinks: []"}}]}
        provider2 = lp.HTTPLLMProvider(
            base_url="https://api.example.com/v1", api_key="SECRET-KEY-9",
            model="test-model")
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__.return_value.read.return_value = \
                json.dumps(payload).encode("utf-8")
            out = rp.parse_requirement("x", provider=provider2)
        blob = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("SECRET-KEY-9", blob)

    def test_07_draft_only_v2_schema_no_cli(self):
        out = rp.parse_requirement("R1 GE0/0/0 对接 R2 GE0/0/0")
        draft = out["draft"]
        self.assertTrue(set(draft) <= rp.V2_TOP_LEVEL_FIELDS)
        text = rp.dump_yaml(draft)
        for cli in ("system-view", "interface ", "ospf 1",
                    "ip address ", "undo "):
            self.assertNotIn(cli, text)
        # 违规输出（含 CLI 痕迹）→ 字段白名单拒绝，不静默接受
        yaml_with_cli = (
            "network_meta: {name: d, version: v2}\n"
            "devices: [{name: R1}]\n"
            "links: []\n"
            "commands: [system-view, interface GE0/0/0]\n")
        r = rp.parse_requirement(
            "x", provider=rp.FakeLLMProvider([yaml_with_cli]))
        self.assertIn("root.commands", r["unknown_fields"])


if __name__ == "__main__":
    unittest.main()
