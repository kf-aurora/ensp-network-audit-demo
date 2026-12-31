# -*- coding: utf-8 -*-
"""真实 LLM provider（Phase 6）：OpenAI 兼容 chat/completions。

接口与 RuleBasedDraftProvider/FakeLLMProvider 一致：
    complete(system_prompt, user_text) -> YAML 文本

配置（环境变量，无凭据时保持离线默认 provider）：
    ENSP_LLM_BASE_URL  例：https://api.example.com/v1
    ENSP_LLM_API_KEY   API 密钥（仅内存传递，不落盘/不入报告）
    ENSP_LLM_MODEL     模型名（默认 gpt-4o-mini）

零第三方依赖：仅标准库 urllib；任何网络/凭据问题抛 LLMProviderError，
由上层（requirement_parser）转为 needs_human，不做静默降级。
"""
import json
import os
import urllib.error
import urllib.request

DEFAULT_TIMEOUT = 30
DEFAULT_MODEL = "gpt-4o-mini"


class LLMProviderError(Exception):
    """LLM 调用失败（网络/鉴权/响应格式）。"""


class HTTPLLMProvider:
    """OpenAI 兼容 chat/completions provider。"""

    def __init__(self, base_url=None, api_key=None, model=None,
                 timeout=DEFAULT_TIMEOUT):
        self.base_url = (base_url or os.environ.get("ENSP_LLM_BASE_URL")
                         or "").rstrip("/")
        self.api_key = api_key or os.environ.get("ENSP_LLM_API_KEY") or ""
        self.model = model or os.environ.get("ENSP_LLM_MODEL") \
            or DEFAULT_MODEL
        self.timeout = timeout
        if not self.base_url:
            raise LLMProviderError(
                "未配置 ENSP_LLM_BASE_URL，离线环境请用默认规则 provider")

    def complete(self, system_prompt, user_text):
        """调用 chat/completions，返回助手文本（应为 v2 YAML）。"""
        if not self.base_url:
            raise LLMProviderError("LLM base_url 未配置")
        url = self.base_url + "/chat/completions"
        body = json.dumps({
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_text},
            ],
            "temperature": 0,
        }).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={
                                         "Content-Type":
                                             "application/json",
                                         "Authorization":
                                             "Bearer %s" % self.api_key,
                                     })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise LLMProviderError("LLM HTTP %s：%s" % (exc.code, exc.reason))
        except (urllib.error.URLError, TimeoutError) as exc:
            raise LLMProviderError("LLM 网络失败：%s" % exc)
        except json.JSONDecodeError as exc:
            raise LLMProviderError("LLM 响应非 JSON：%s" % exc)
        try:
            content = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMProviderError("LLM 响应结构异常：%s" % exc)
        if not isinstance(content, str) or not content.strip():
            raise LLMProviderError("LLM 返回空内容")
        return content


def make_provider_from_env():
    """按环境变量选 provider：配置了 base_url → HTTPLLMProvider；
    否则回退确定性规则 provider（离线默认）。"""
    if os.environ.get("ENSP_LLM_BASE_URL"):
        try:
            return HTTPLLMProvider()
        except LLMProviderError:
            return None
    return None
