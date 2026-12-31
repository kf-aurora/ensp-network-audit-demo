# -*- coding: utf-8 -*-
""" 受控 RAG 兜底（仅规则未命中触发）。

契约：docs/phase10c_rag_contract.md（LONG_TERM_VISION §3.2 / §5 / §7）。

硬边界：
- 仅当 fault_signature_matcher.match() 返回 NO_SIGNATURE_MATCH 才触发；
  规则命中绝不走 RAG（should_trigger 充要条件）；
- 输入为结构化证据摘要（build_summary 产出），脱敏、无整份配置、无明文秘密；
- 检索源顺序：本地案例库（data/fault_kb_v11.yaml 只读）→ 本地 VRP 文档片段
  （data/vrp_doc_fragments.yaml 只读）；外部资料不接入；
- 硬护栏：超时 5s（线程 + 队列截断）、top-5、token 上限 1500；
  超时/空召回/向量后端缺失/校验失败 → 降级「无匹配方案，按维度人工排查」，
  不阻塞巡检主流程、不抛未捕获异常；
- 结果逐条标注「RAG 推断，非内置确定结论」；候选策略经
  strategy_template_binder 模板校验，UNSUPPORTED_TEMPLATE 仅参考思路，
  不进入提案链路；即使校验通过也不自动建提案/下发；
- 纯标准库主路径（关键词/字面打分）；可选 Chroma + MiniLM 向量后端受
  ENSP_RAG_BACKEND 开关控制，缺失/失败自动降级；不引入 LangChain/LlamaIndex；
- 不调用 workflow / executor / transport，无 CLI 生成、无网络请求。
"""
import hashlib
import json
import os
import queue
import re
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB_PATH = ROOT / "data" / "fault_kb_v11.yaml"
VRF_PATH = ROOT / "data" / "vrp_doc_fragments.yaml"

LABEL = "RAG 推断，非内置确定结论"
NO_SIGNATURE_MATCH = "NO_SIGNATURE_MATCH"

DEFAULT_TIMEOUT_S = 5.0
DEFAULT_TOP_K = 5
DEFAULT_TOKEN_CAP = 1500

# 已知异常指标白名单（未知键丢弃，防自由文本注入）
KNOWN_METRICS = (
    "neighbor_down", "route_blackhole", "nat_session_missing",
    "stp_block_uplink", "redistribution_points", "abr_summary_mismatch",
    "ping_asymmetric", "root_bridge_drift",
)
SECRET_KEY_RE = re.compile(r"(password|community|key.?string|md5|secret)",
                           re.I)
# 自由文本注入防护：摘要字段只收标量与白名单键
_TEXT_MAX = 400


class RagFallbackError(RuntimeError):
    """检索输入非法（fail-closed，不静默当无故障）。"""


# ---------------------------------------------------------------------------
# 触发判定
# ---------------------------------------------------------------------------
def should_trigger(match_result):
    """仅 NO_SIGNATURE_MATCH 触发；规则命中绝不走 RAG。"""
    if not isinstance(match_result, dict):
        return False
    if match_result.get("matched"):
        return False
    return match_result.get("reason") == NO_SIGNATURE_MATCH


# ---------------------------------------------------------------------------
# 结构化证据摘要
# ---------------------------------------------------------------------------
def _desensitize(obj, depth=0):
    """剔除秘密键；字符串截断防整份配置注入。"""
    if depth > 3:
        return None
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k):
                continue  # 秘密键一律剔除
            out[k] = _desensitize(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_desensitize(v, depth + 1) for v in obj[:20]]
    if isinstance(obj, str):
        return obj[:_TEXT_MAX]
    return obj


def _canonical_hash(obj):
    blob = json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      default=str)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _topology_types(roles):
    """从 recognize_roles 结果提取拓扑类型列表。"""
    out = []
    if not isinstance(roles, dict):
        return out
    for dev_name, flags in (roles.get("roles") or {}).items():
        if not isinstance(flags, dict):
            continue
        for key in ("dual_exit", "dual_core", "mstp_domain",
                    "ospf_area"):
            verdict = flags.get(key)
            if isinstance(verdict, dict) and \
                    verdict.get("verdict") not in (None, "", "unknown"):
                if key not in out:
                    out.append(key)
    return out


def _anomaly_metrics(evidence):
    """仅取白名单指标键（facts/顶层），未知键丢弃。"""
    out = {}
    scopes = [evidence]
    facts = evidence.get("facts")
    if isinstance(facts, dict):
        scopes.append(facts)
    for scope in scopes:
        if not isinstance(scope, dict):
            continue
        for key in KNOWN_METRICS:
            if key in scope and key not in out:
                val = scope[key]
                if isinstance(val, (int, float, bool, str)) and \
                        len(str(val)) <= 32:
                    out[key] = val
    return out


def build_summary(evidence, roles=None, model_version=None, stale=False):
    """结构化证据摘要（JSON 可序列化；脱敏、无整份配置）。"""
    if not isinstance(evidence, dict):
        raise RagFallbackError("evidence 必须是 dict（结构化事实）")
    safe = _desensitize(evidence)
    summary = {
        "topology_type": _topology_types(roles),
        "anomaly_metrics": _anomaly_metrics(safe),
        "device_model": str((model_version or {}).get("device_model") or ""),
        "vrp_version": str((model_version or {}).get("vrp_version") or ""),
        "evidence_hashes": {"sha256": _canonical_hash(safe)},
        "stale": bool(stale),
    }
    return summary


# ---------------------------------------------------------------------------
# 打分与主路径检索（标准库关键词/字面）
# ---------------------------------------------------------------------------
# 指标/拓扑键 → 中文别名（本地案例库为中文语料，字面打分需双侧词）
_ALIASES = {
    "neighbor_down": ("邻居", "ospf", "down"),
    "route_blackhole": ("黑洞", "路由", "汇总"),
    "nat_session_missing": ("nat", "会话", "映射"),
    "stp_block_uplink": ("stp", "阻塞", "mstp"),
    "redistribution_points": ("重分布", "路由"),
    "abr_summary_mismatch": ("abr", "汇总", "ospf"),
    "ping_asymmetric": ("ping", "不通"),
    "root_bridge_drift": ("根桥", "stp"),
    "dual_exit": ("双出口", "出口"),
    "dual_core": ("双核心", "核心"),
    "mstp_domain": ("mstp", "域"),
    "ospf_area": ("ospf", "区域"),
}


def _query_terms(summary):
    terms = []
    for item in summary.get("topology_type") or []:
        key = str(item).split(":")[0]
        terms.append(key)
        terms.extend(_ALIASES.get(key, ()))
    for key in summary.get("anomaly_metrics") or {}:
        terms.append(str(key))
        terms.extend(_ALIASES.get(str(key), ()))
    if summary.get("device_model"):
        terms.append(str(summary["device_model"]))
    if summary.get("vrp_version"):
        terms.append(str(summary["vrp_version"]))
    return [t for t in terms if t]


def _score(text, terms):
    """字面命中计数（大小写不敏感；同词多次命中只计一次）。"""
    low = str(text).lower()
    return sum(1 for t in set(terms) if t and t.lower() in low)


def _load_case_library():
    """本地案例库（data/fault_kb_v11.yaml 只读）。"""
    import yaml
    data = yaml.safe_load(KB_PATH.read_text(encoding="utf-8"))
    return (data or {}).get("entries") or []


def _load_doc_fragments():
    """本地 VRP 文档片段（data/vrp_doc_fragments.yaml 只读）。"""
    import yaml
    data = yaml.safe_load(VRF_PATH.read_text(encoding="utf-8"))
    return (data or {}).get("vrp_doc_fragments") or []


def _keyword_retrieve(summary, limits):
    """主路径：案例库 → 文档片段，字面打分，合并排序。"""
    terms = _query_terms(summary)
    hits = []
    for entry in _load_case_library():
        if not isinstance(entry, dict):
            continue
        text = " ".join(str(entry.get(k) or "")
                        for k in ("title", "category", "symptom",
                                  "diagnosis", "fix_suggestion"))
        score = _score(text, terms)
        if score <= 0:
            continue
        hits.append({
            "source": "local_case",
            "ref": entry.get("fault_id") or entry.get("id") or "",
            "title": str(entry.get("title") or "")[:120],
            "snippet": str(entry.get("diagnosis") or "")[:200],
            "score": score,
            "candidate_strategies": entry.get("candidate_strategies")
                                    or [],
        })
    for frag in _load_doc_fragments():
        if not isinstance(frag, dict):
            continue
        text = " ".join(str(frag.get(k) or "")
                        for k in ("topic", "keywords", "snippet"))
        score = _score(text, terms)
        if score <= 0:
            continue
        hits.append({
            "source": "local_vrp_doc",
            "ref": frag.get("fragment_id") or "",
            "title": str(frag.get("topic") or "")[:120],
            "snippet": str(frag.get("snippet") or "")[:200],
            "score": score,
            "candidate_strategies": [],
        })
    hits.sort(key=lambda h: (-h["score"], h["ref"]))
    top_k = int(limits.get("top_k", DEFAULT_TOP_K))
    return hits[:top_k]


# ---------------------------------------------------------------------------
# 可选向量后端（Chroma + MiniLM；开关 ENSP_RAG_BACKEND）
# ---------------------------------------------------------------------------
def _run_with_timeout(func, args, timeout_s):
    """线程 + 队列硬截断；超时/异常返回 (None, reason)。"""
    box = queue.Queue()

    def _worker():
        try:
            box.put(func(*args))
        except Exception as exc:  # 后端异常一律降级，不抛出
            box.put(exc)

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    try:
        value = box.get(timeout=timeout_s)
    except queue.Empty:
        return None, "VECTOR_TIMEOUT：后端超过 %.1fs 未返回" % timeout_s
    if isinstance(value, Exception):
        return None, "VECTOR_FAILED：%s" % value
    return value, None


def _vector_retrieve(summary, limits):
    """可选向量后端；任何缺失/失败返回 (None, reason) 由调用方降级。"""
    try:
        import chromadb  # noqa: F401
        from sentence_transformers import SentenceTransformer  # noqa: F401
    except ImportError as exc:
        return None, "VECTOR_BACKEND_MISSING：%s" % exc
    import yaml
    model = SentenceTransformer("all-MiniLM-L6-v2")
    entries = _load_case_library()
    if not entries:
        return [], None
    texts = ["%s %s" % (e.get("title") or "", e.get("symptom") or "")
             for e in entries]
    qvec = model.encode([" ".join(_query_terms(summary))])[0]
    # 简化向量检索：本地内存余弦（无持久化、无网络）
    import math
    embs = model.encode(texts)
    scored = []
    for emb, entry in zip(embs, entries):
        dot = float(sum(a * b for a, b in zip(emb, qvec)))
        scored.append((dot, entry))
    scored.sort(key=lambda x: -x[0])
    hits = []
    for score, entry in scored[:int(limits.get("top_k",
                                              DEFAULT_TOP_K))]:
        if score <= 0.05:
            continue
        hits.append({
            "source": "local_case_vector",
            "ref": entry.get("fault_id") or "",
            "title": str(entry.get("title") or "")[:120],
            "snippet": str(entry.get("diagnosis") or "")[:200],
            "score": round(score, 4),
            "candidate_strategies": entry.get("candidate_strategies")
                                    or [],
        })
    return hits, None


# ---------------------------------------------------------------------------
# token 估算与降级文案
# ---------------------------------------------------------------------------
def _token_estimate(text):
    """粗略估算（字符/4），仅用于预算护栏。"""
    return max(1, len(str(text)) // 4)


def _fallback_text(summary, reason):
    return (
        "无匹配方案，请人工按以下维度排查：拓扑类型 %s；异常指标 %s；"
        "设备型号 %s / VRP 版本 %s。降级原因：%s"
        % (", ".join(summary.get("topology_type") or ["未知"]),
           ", ".join("%s=%s" % (k, v)
                     for k, v in (summary.get("anomaly_metrics")
                                 or {}).items()) or "无",
           summary.get("device_model") or "未知",
           summary.get("vrp_version") or "未知",
           reason or "EMPTY_RECALL"))


def _apply_token_cap(hits, cap):
    """命中片段序列化超 token 上限时截断并注明。"""
    out = []
    used = 0
    for h in hits:
        size = _token_estimate("%s %s %s" % (h.get("title", ""),
                                            h.get("snippet", ""),
                                            h.get("ref", "")))
        if used + size > cap:
            break
        out.append(h)
        used += size
    return out, used


# ---------------------------------------------------------------------------
# 对外入口
# ---------------------------------------------------------------------------
def retrieve(summary, limits=None, match_result=None, backend=None):
    """受控检索（只读）。返回契约 §4/§5 的结构化结果 dict。

    match_result 提供时按 should_trigger 门控（规则命中绝不检索）；
    backend=None 时读 ENSP_RAG_BACKEND（默认 keyword 主路径）。
    """
    limits = limits or {}
    timeout_s = float(limits.get("timeout_s", DEFAULT_TIMEOUT_S))
    if match_result is not None and not should_trigger(match_result):
        return {
            "ok": True, "triggered": False, "sources": [],
            "hits": [], "label": LABEL, "token_estimate": 0,
            "elapsed_ms": 0, "degraded_reason": "",
            "fallback_text": "",
        }
    started = time.perf_counter()
    degraded = ""
    hits = []
    chosen = backend or os.environ.get("ENSP_RAG_BACKEND", "keyword")
    if chosen == "chroma":
        raw, run_reason = _run_with_timeout(
            _vector_retrieve, (summary, limits), timeout_s)
        if run_reason:
            # 运行层失败（超时/异常）→ 主路径兜底
            hits = _keyword_retrieve(summary, limits)
            degraded = run_reason + "；已降级到关键词主路径"
        else:
            hits, vec_reason = raw
            if vec_reason or not hits:
                # 后端自身失败/空召回 → 主路径兜底
                hits = _keyword_retrieve(summary, limits)
                degraded = (vec_reason or "EMPTY_RECALL") + \
                           "；已降级到关键词主路径"
    else:
        hits = _keyword_retrieve(summary, limits)
    if not hits:
        hits, used = [], 0
        degraded = degraded or "EMPTY_RECALL"
    else:
        before_cap = len(hits)
        hits, used = _apply_token_cap(
            hits, int(limits.get("token_cap",
                                   DEFAULT_TOKEN_CAP)))
        if len(hits) < before_cap:
            degraded = (degraded or "") + "；token 上限截断"
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    return {
        "ok": True,
        "triggered": True,
        "sources": ["local_case", "local_vrp_doc"],
        "hits": hits,
        "label": LABEL,
        "token_estimate": used,
        "elapsed_ms": elapsed_ms,
        "degraded_reason": degraded,
        "fallback_text": _fallback_text(summary, degraded) if degraded
                         else "",
    }


def enrich_with_templates(hits, context_vars=None):
    """候选策略模板校验（只读衔接 strategy_template_binder）。

    每条命中附 template_validation；UNSUPPORTED_TEMPLATE 仅参考思路标注。
    不建提案、不下发。
    """
    from core import strategy_template_binder as binder
    ctx = context_vars or {}
    out = []
    for h in hits:
        item = dict(h)
        validations = []
        for strategy in h.get("candidate_strategies") or []:
            if not isinstance(strategy, dict):
                continue
            try:
                bound = binder.bind(strategy, ctx)
            except binder.BinderError as exc:
                validations.append({
                    "strategy_id": strategy.get("strategy_id", ""),
                    "status": "UNSUPPORTED_TEMPLATE",
                    "reason": str(exc),
                })
                continue
            validations.append({
                "strategy_id": strategy.get("strategy_id", ""),
                "status": bound.get("status"),
                "template_id": bound.get("template_id", ""),
                "unsupported_reason": bound.get("reason", ""),
            })
        item["template_validation"] = validations
        item["label"] = LABEL
        out.append(item)
    return out
