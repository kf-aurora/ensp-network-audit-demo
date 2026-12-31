# -*- coding: utf-8 -*-
""" 故障排查报告生成器（8 节，证据真实、推断标注）。

契约：docs/phase10d_llm_diagnosis_contract.md §2 / §3。

硬边界：
- 8 节报告（JSON + Markdown；HTML 复用 report_exporter.render_html）；
- 证据仅来自命令输出片段、哈希、diff、finding；provider 编造内容拒绝；
- 可能原因排序逐条标注「推断」；RAG 结果标注「RAG 推断，非内置确定结论」；
- 建议动作不含未经模板渲染的自由 CLI；
- provider 失败 / 超预算 → 降级规则报告（reason 结构化），不抛未捕获异常；
- 不联网（provider 由调用方注入；本模块只调 complete() 接口）。
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from core import evidence_compactor
from core import report_exporter

ROOT = Path(__file__).resolve().parent.parent

INFERENCE_LABEL = "推断"
RAG_LABEL = "RAG 推断，非内置确定结论"
SCHEMA = "fault_diagnosis_report_v1"

SYSTEM_PROMPT = (
    "你是网络故障诊断助手。只基于给定结构化证据排序可能原因并给出"
    "验证建议；不编造证据、不生成设备 CLI、不做故障判定。"
    "输出 JSON：{\"causes\": [{\"rank\": 1, \"cause\": \"...\", "
    "\"evidence_refs\": [\"...\"]}], \"verify_hints\": [\"...\"]}")


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _provider_causes(provider, context, evidence_hash, reason_sink):
    """调用 provider 排序可能原因；任何失败写入 reason_sink 返回 None。"""
    try:
        user_text = json.dumps(context, ensure_ascii=False,
                               default=str)[:evidence_compactor.SNIPPET_MAX
                                         * 4]
        raw = provider.complete(SYSTEM_PROMPT, user_text)
        data = json.loads(raw)
        causes = []
        for item in data.get("causes") or []:
            if not isinstance(item, dict):
                continue
            causes.append({
                "rank": item.get("rank", len(causes) + 1),
                "cause": str(item.get("cause", ""))[:200],
                "evidence_refs": [
                    str(r)[:80] for r in (item.get("evidence_refs")
                                         or [])][:5],
                "label": INFERENCE_LABEL,
            })
        return causes, data.get("verify_hints") or []
    except Exception as exc:  # provider 任何失败 → 结构化降级
        reason_sink.append("PROVIDER_DEGRADED：%s" % exc)
        return None, None


def build_report(evidence, match_result=None, rag_result=None,
                 provider=None, device="unknown", batch_id="",
                 compactor=None):
    """构建 8 节故障排查报告。

    返回 {report, degraded_reasons, token_estimate, cache_hit}。
    provider=None → 纯规则报告（离线默认）。
    """
    if not isinstance(evidence, dict):
        raise ValueError("evidence 必须是 dict")
    compactor = compactor or evidence_compactor._default

    # ---- 上下文裁剪（白名单 + 脱敏 + 预算） ----
    candidates = []
    try:
        from core import template_registry
        candidates = [{
            "template_id": m["template_id"],
            "scene": m.get("scene", ""),
            "required_params": m.get("required_params") or [],
        } for m in template_registry.list_templates()]
    except Exception:
        candidates = []

    compacted = compactor.compact(evidence, candidates, device)
    context = compacted.get("context")
    reasons = []
    if compacted.get("budget_exceeded"):
        reasons.append(compacted.get("reason"))
        context = None

    # ---- provider 排序（可选） ----
    llm_causes = []
    verify_hints = []
    if provider is not None and context is not None:
        llm_causes, verify_hints = _provider_causes(
            provider, context, compacted.get("evidence_hash", ""),
            reasons)

    # ---- 8 节组装 ----
    findings = (context or {}).get("findings") or \
        evidence.get("findings") or []
    match = match_result if isinstance(match_result, dict) else {}
    rag = rag_result if isinstance(rag_result, dict) else {}

    report = {
        "schema": SCHEMA,
        "sections": {
            "overview": {
                "device": device or "unknown",
                "generated_at": _now_iso(),
                "batch_id": batch_id or "",
                "verdict": match.get("verdict")
                           or evidence.get("verdict") or "UNKNOWN",
                "stale": bool(evidence.get("stale")),
                "token_estimate": compacted.get("token_estimate", 0),
                "cache_hit": bool(compacted.get("cache_hit")),
            },
            "anomalies": [
                {
                    "device": f.get("device", ""),
                    "severity": f.get("severity", "warning"),
                    "evidence_commands": f.get("evidence_commands") or [],
                    "evidence_snippet": f.get("evidence_snippet", ""),
                    "evidence_sha256": f.get("evidence_sha256", ""),
                }
                for f in findings
            ],
            "drift_baseline": {
                "diff_summary": (context or {}).get("diff_summary")
                                or evidence.get("diff_summary") or "",
                "config_hash_note": (
                    "配置哈希为文本规范化哈希，不保证语义等价"
                    "（undo 与默认值不归一）"),
            },
            "impact": {
                "topology_subgraph": (context or {}).get(
                    "topology_subgraph")
                    or evidence.get("topology_subgraph") or {},
                "degraded_warnings": reasons if reasons else [],
            },
            "possible_causes": _possible_causes(
                match, rag, llm_causes, verify_hints, reasons),
            "suggested_actions": _suggested_actions(match, rag),
            "verification_steps": _verification_steps(
                match, rag, verify_hints),
            "audit_refs": {
                "proposal_id": evidence.get("proposal_id", ""),
                "approval_chain": evidence.get("approval_chain") or [],
                "execution_records": evidence.get("execution_records")
                                     or [],
                "token_metadata": evidence.get("token_metadata") or {},
                "evidence_hash": compacted.get("evidence_hash", ""),
            },
        },
        "degraded_reasons": reasons,
    }
    return {
        "report": report,
        "degraded_reasons": reasons,
        "token_estimate": compacted.get("token_estimate", 0),
        "cache_hit": bool(compacted.get("cache_hit")),
        "context": context,
        "evidence_hash": compacted.get("evidence_hash", ""),
    }


def _possible_causes(match, rag, llm_causes, verify_hints, reasons):
    """可能原因排序：规则命中（确定）+ RAG（标注）+ provider（「推断」）。"""
    causes = []
    for m in match.get("matches") or []:
        causes.append({
            "rank": len(causes) + 1,
            "fault_id": m.get("fault_id", ""),
            "cause": m.get("title", ""),
            "evidence_refs": m.get("evidence_refs") or [],
            "label": "规则命中（确定）",
        })
    for h in (rag.get("hits") or []):
        causes.append({
            "rank": len(causes) + 1,
            "cause": h.get("title", ""),
            "evidence_refs": [h.get("ref", "")],
            "label": RAG_LABEL,
        })
    for c in llm_causes or []:
        causes.append({
            "rank": len(causes) + 1,
            "cause": c.get("cause", ""),
            "evidence_refs": c.get("evidence_refs") or [],
            "label": INFERENCE_LABEL,
        })
    if not causes:
        causes.append({
            "rank": 1,
            "cause": "无匹配方案，按维度人工排查" if reasons else "证据不足",
            "evidence_refs": [],
            "label": (INFERENCE_LABEL if reasons
                      else "规则未命中"),
        })
    return causes


def _suggested_actions(match, rag):
    """建议动作：模板/候选/回滚；不含自由 CLI。"""
    actions = []
    for m in match.get("matches") or []:
        for s in m.get("candidate_strategies") or []:
            actions.append({
                "strategy_id": s.get("strategy_id", ""),
                "kind": "candidate_strategy",
                "text": s.get("name", ""),
                "risk": s.get("risk", ""),
            })
    for h in (rag.get("hits") or []):
        for v in h.get("template_validation") or []:
            if v.get("status") == "BOUND":
                actions.append({
                    "strategy_id": v.get("strategy_id", ""),
                    "kind": "template_bound",
                    "text": "模板 %s 命令预览（人工确认后走提案链路）"
                            % v.get("template_id", ""),
                    "risk": "需人工确认",
                })
            else:
                actions.append({
                    "strategy_id": v.get("strategy_id", ""),
                    "kind": "reference_only",
                    "text": v.get("unsupported_reason", "")
                            or "无匹配模板，仅参考思路",
                    "risk": "不进提案链路",
                })
    if not actions:
        actions.append({
            "strategy_id": "",
            "kind": "manual",
            "text": "按证据维度人工排查（拓扑类型 / 异常指标 / 型号版本）",
            "risk": "无自动动作",
        })
    return actions


def _verification_steps(match, rag, verify_hints):
    """验证步骤：诊断命令 + provider 验证提示（无自由 CLI 生成）。"""
    steps = []
    for m in match.get("matches") or []:
        for cmd in m.get("diagnosis_commands") or []:
            steps.append({"command": cmd,
                          "expected": "按诊断命令核对状态"})
    for h in (rag.get("hits") or []):
        for cmd in ((h.get("snippet") or "").split("；"))[:2]:
            if cmd.strip():
                steps.append({"command": cmd.strip()[:80],
                              "expected": "RAG 推断，待人工验证"})
    for hint in verify_hints or []:
        steps.append({"command": str(hint)[:80],
                      "expected": "provider 验证提示（推断）"})
    if not steps:
        steps.append({"command": "display version / display current-configuration",
                      "expected": "人工核对设备状态"})
    return steps


def to_markdown(report_doc):
    """8 节报告 → Markdown（结构化，不塞整份配置）。"""
    s = report_doc["sections"]
    lines = []
    ov = s["overview"]
    lines.append("# 故障排查报告")
    lines.append("")
    lines.append("- 设备：%s｜时间：%s｜批次：%s" % (
        ov["device"], ov["generated_at"], ov["batch_id"] or "无"))
    lines.append("- verdict：%s｜stale：%s｜token 估算：%d"
                 % (ov["verdict"], ov["stale"], ov["token_estimate"]))
    lines.append("")
    lines.append("## 1 异常清单")
    for a in s["anomalies"]:
        cmds = [str(c) for c in (a["evidence_commands"] or [])]
        lines.append("- [%s] %s：%s" % (
            a["severity"], a["device"],
            "、".join(cmds) or (a["evidence_snippet"] or "")[:60]))
        if a["evidence_sha256"]:
            lines.append("  - 证据哈希：%s" % a["evidence_sha256"][:20])
    lines.append("")
    lines.append("## 2 漂移与基线差异")
    lines.append("- %s" % (s["drift_baseline"]["diff_summary"]
                           or "无保护段差异"))
    lines.append("- %s" % s["drift_baseline"]["config_hash_note"])
    lines.append("")
    lines.append("## 3 影响面")
    topo = s["impact"]["topology_subgraph"] or {}
    devs = topo.get("devices") or []
    links = topo.get("links") or []
    lines.append("- 关联设备 %d 台 / 链路 %d 条" % (len(devs), len(links)))
    for lk in links:
        # WP-UI-2：物理端口关联（真值派生；取不到标 needs_confirm，不猜）
        if isinstance(lk, dict) and (lk.get("a_port") or lk.get("b_port")):
            lines.append("- 物理路径：%s %s ↔ %s %s" % (
                lk.get("a"), lk.get("a_port") or "（needs_confirm）",
                lk.get("b"), lk.get("b_port") or "（needs_confirm）"))
    for w in s["impact"]["degraded_warnings"]:
        lines.append("- 降级 warning：%s" % w)
    lines.append("")
    lines.append("## 4 可能原因排序")
    for c in s["possible_causes"]:
        lines.append("%d. %s（%s）" % (
            c["rank"], c["cause"][:80], c["label"]))
    lines.append("")
    lines.append("## 5 建议动作")
    for a in s["suggested_actions"]:
        lines.append("- [%s] %s：%s" % (
            a["kind"], a["strategy_id"] or "manual", a["text"][:80]))
    lines.append("")
    lines.append("## 6 验证步骤")
    for v in s["verification_steps"]:
        lines.append("- %s（预期：%s）" % (v["command"][:60], v["expected"]))
    lines.append("")
    lines.append("## 7 审计引用")
    ar = s["audit_refs"]
    lines.append("- 证据哈希：%s" % (ar["evidence_hash"] or "无")[:24])
    lines.append("- 提案号：%s｜审批链：%s" % (
        ar["proposal_id"] or "无",
        "、".join(ar["approval_chain"]) or "无"))
    if report_doc.get("degraded_reasons"):
        lines.append("- 降级原因：%s" % "；".join(report_doc["degraded_reasons"]))
    return "\n".join(lines)


def build_full(evidence, match_result=None, rag_result=None,
               provider=None, device="unknown", batch_id="",
               compactor=None):
    """便捷入口：report + markdown + html 片段。"""
    out = build_report(evidence, match_result, rag_result, provider,
                       device, batch_id, compactor=compactor)
    out["markdown"] = to_markdown(out["report"])
    try:
        out["html"] = report_exporter.render_html(out["report"])
    except Exception:
        out["html"] = ""
    return out
