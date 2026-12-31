# -*- coding: utf-8 -*-
"""Phase 6 真实 LLM provider 测试：接口兼容、错误处理、不产 CLI。"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import llm_provider as lp
from core import requirement_parser as rp


class TestHTTPLLMProvider(unittest.TestCase):
    def test_missing_base_url_raises(self):
        with self.assertRaises(lp.LLMProviderError):
            lp.HTTPLLMProvider(base_url="")

    def test_complete_success(self):
        provider = lp.HTTPLLMProvider(
            base_url="https://api.example.com/v1", api_key="k",
            model="test-model")
        payload = {"choices": [{"message": {"content": "network_meta: {}"}}]}
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__.return_value.read.return_value = \
                json.dumps(payload).encode("utf-8")
            out = provider.complete("sys", "user")
        self.assertEqual(out, "network_meta: {}")
        req = m.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.example.com/v1/chat/"
                                      "completions")
        self.assertIn("Bearer k", req.headers["Authorization"])

    def test_http_error_raises(self):
        provider = lp.HTTPLLMProvider(base_url="https://x/v1")
        with mock.patch("urllib.request.urlopen") as m:
            m.side_effect = __import__("urllib.error", fromlist=["x"]) \
                .HTTPError("u", 401, "Unauthorized", None, None)
            with self.assertRaises(lp.LLMProviderError) as cm:
                provider.complete("sys", "user")
        self.assertIn("401", str(cm.exception))

    def test_network_error_raises(self):
        import urllib.error
        provider = lp.HTTPLLMProvider(base_url="https://x/v1")
        with mock.patch("urllib.request.urlopen") as m:
            m.side_effect = urllib.error.URLError("dns fail")
            with self.assertRaises(lp.LLMProviderError):
                provider.complete("sys", "user")

    def test_bad_payload_raises(self):
        provider = lp.HTTPLLMProvider(base_url="https://x/v1")
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__.return_value.read.return_value = \
                b"{}"
            with self.assertRaises(lp.LLMProviderError):
                provider.complete("sys", "user")

    def test_make_provider_from_env_offline(self):
        with mock.patch.dict("os.environ", {}, clear=False):
            import os
            os.environ.pop("ENSP_LLM_BASE_URL", None)
            self.assertIsNone(lp.make_provider_from_env())


class TestLLMInParseLoop(unittest.TestCase):
    """LLM provider 接入 requirement_parser：错误转交人工，不静默降级。"""

    def test_llm_error_becomes_needs_human(self):
        class _Broken:
            def complete(self, sp, ut):
                raise lp.LLMProviderError("LLM HTTP 401")

        tmp = Path(tempfile.mkdtemp())
        with self.assertRaises(rp.RequirementParseError):
            # parse_requirement 直接传播 provider 异常（不静默降级）
            rp.parse_requirement("x", provider=_Broken())

    def test_llm_draft_with_cli_commands_rejected_by_whitelist(self):
        # LLM 违规输出 CLI 命令 → 字段白名单/无 CLI 纪律仍由解析层兜底
        yaml_with_cli = (
            "network_meta: {name: d, version: v2}\n"
            "devices: [{name: R1}]\n"
            "links: []\n"
            "commands: [ospf 1]\n")
        r = rp.parse_requirement(
            "x", provider=rp.FakeLLMProvider([yaml_with_cli]))
        self.assertIn("root.commands", r["unknown_fields"])


if __name__ == "__main__":
    unittest.main()
