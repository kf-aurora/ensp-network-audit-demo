# -*- coding: utf-8 -*-
""" LLM 上下文裁剪器（白名单 + 脱敏 + token 预算 + 缓存）。

契约：docs/phase10d_llm_diagnosis_contract.md §1。

硬边界：
- 白名单字段（findings / diff_summary / topology_subgraph /
  template_candidates），其余丢弃；递归脱敏（秘密键剔除）；
- 字符串截断防整份配置注入；token 估算字符/4（与 10-C 同口径）；
- 按 canonical evidence_hash 内存态缓存去重（不落明文，重启失效）；
- 单次上限 + 每设备每日预算（内存态计数），超限 BUDGET_EXCEEDED
  结构化返回，不抛未捕获异常；
- 不联网、不调用 LLM（provider 注入由 fault_report 负责）。
"""
import hashlib
import json
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULT_TOKEN_CAP = 1500
DEFAULT_DAILY_BUDGET = 20000  # 每设备每日 token 预算（内存态）

SECRET_KEY_RE = re.compile(r"(password|community|key.?string|md5|secret)",
                           re.I)
SNIPPET_MAX = 400

# findings 白名单字段
FINDING_FIELDS = ("device", "severity", "evidence_commands",
                  "evidence_snippet", "evidence_sha256")
# template_candidates 白名单字段
CANDIDATE_FIELDS = ("template_id", "scene", "required_params")


class CompactorError(RuntimeError):
    """裁剪输入非法（fail-closed）。"""


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _desensitize(obj, depth=0):
    """秘密键剔除 + 字符串截断。"""
    if depth > 5:
        return None
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k):
                continue
            out[k] = _desensitize(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_desensitize(v, depth + 1) for v in obj[:20]]
    if isinstance(obj, str):
        return obj[:SNIPPET_MAX]
    return obj


def _canonical_hash(obj):
    blob = json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      default=str)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _token_estimate(text):
    return max(1, len(str(text)) // 4)


class EvidenceCompactor:
    """证据裁剪器（内存态缓存 + 每日预算计数，线程安全）。"""

    def __init__(self, token_cap=DEFAULT_TOKEN_CAP,
                 daily_budget=DEFAULT_DAILY_BUDGET):
        self.token_cap = int(token_cap)
        self.daily_budget = int(daily_budget)
        self._cache = {}          # evidence_hash -> context
        self._daily = {}          # device -> 当日已用 token
        self._daily_date = None
        self._lock = threading.Lock()

    # ---- 预算 ----
    def _roll_day(self):
        today = time.strftime("%Y-%m-%d")
        if self._daily_date != today:
            self._daily = {}
            self._daily_date = today

    def _daily_used(self, device):
        self._roll_day()
        return int(self._daily.get(device, 0))

    def _charge(self, device, tokens):
        self._roll_day()
        self._daily[device] = self._daily_used(device) + tokens

    # ---- 白名单裁剪 ----
    @staticmethod
    def _compact_finding(finding):
        if not isinstance(finding, dict):
            return None
        out = {}
        for key in FINDING_FIELDS:
            if key in finding:
                out[key] = finding[key]
        if not out.get("device"):
            return None
        return out

    @staticmethod
    def _compact_candidate(cand):
        if not isinstance(cand, dict):
            return None
        out = {}
        for key in CANDIDATE_FIELDS:
            if key in cand:
                out[key] = cand[key]
        return out or None

    def compact(self, evidence, candidates=None, device="unknown"):
        """裁剪证据包 → {context, token_estimate, evidence_hash,
        cache_hit, budget_exceeded}。

        超单次上限 → BUDGET_EXCEEDED（结构化，不抛异常）；
        超每日预算 → BUDGET_EXCEEDED（daily_detail 注明）。
        """
        if not isinstance(evidence, dict):
            raise CompactorError("evidence 必须是 dict")
        if not isinstance(device, str) or not device:
            device = "unknown"
        findings = [self._compact_finding(f) for f in
                    (evidence.get("findings") or [])]
        findings = [f for f in findings if f]
        diff_summary = _desensitize(
            evidence.get("diff_summary") or "")
        topo = _desensitize(evidence.get("topology_subgraph")
                            or {})
        cands = [c for c in (self._compact_candidate(x) for x in
                            (candidates or [])) if c]
        context = {
            "findings": findings,
            "diff_summary": diff_summary,
            "topology_subgraph": topo,
            "template_candidates": cands,
        }
        safe = _desensitize(context)
        eh = _canonical_hash(safe)
        text = json.dumps(safe, ensure_ascii=False, default=str)
        tokens = _token_estimate(text)

        with self._lock:
            # 缓存命中（同一证据哈希不重复计费；返回脱敏版）
            if eh in self._cache:
                return {
                    "context": self._cache[eh],
                    "token_estimate": tokens,
                    "evidence_hash": eh,
                    "cache_hit": True,
                    "budget_exceeded": False,
                }
            if tokens > self.token_cap:
                return {
                    "context": None,
                    "token_estimate": tokens,
                    "evidence_hash": eh,
                    "cache_hit": False,
                    "budget_exceeded": True,
                    "reason": "BUDGET_EXCEEDED：单次 %d 超上限 %d"
                              % (tokens, self.token_cap),
                }
            used = self._daily_used(device)
            if used + tokens > self.daily_budget:
                return {
                    "context": None,
                    "token_estimate": tokens,
                    "evidence_hash": eh,
                    "cache_hit": False,
                    "budget_exceeded": True,
                    "reason": "BUDGET_EXCEEDED：设备 %s 每日 %d + %d "
                              "超预算 %d" % (device, used, tokens,
                                            self.daily_budget),
                }
            self._cache[eh] = safe
            self._charge(device, tokens)
            return {
                "context": safe,
                "token_estimate": tokens,
                "evidence_hash": eh,
                "cache_hit": False,
                "budget_exceeded": False,
            }


# 模块级默认实例（app.py / fault_report 复用；测试可另建实例）
_default = EvidenceCompactor()


def compact(evidence, candidates=None, device="unknown",
            token_cap=None, daily_budget=None):
    """便捷入口（无状态参数走默认实例）。"""
    if token_cap is not None or daily_budget is not None:
        return EvidenceCompactor(
            token_cap=token_cap or DEFAULT_TOKEN_CAP,
            daily_budget=daily_budget or DEFAULT_DAILY_BUDGET,
        ).compact(evidence, candidates, device)
    return _default.compact(evidence, candidates, device)
