# -*- coding: utf-8 -*-
"""Phase 9 日常巡检报告：异常聚合 + 证据包 + JSON/Markdown/HTML 输出。

契约：docs/phase9_inspection_batch_contract.md §2/§5。

- 报告字段覆盖 LONG_TERM_VISION §6.2：批次时间、设备集合、命令集、六态
  verdict 统计、漂移 verdict、异常清单（含证据命令片段/哈希/采集时间/stale）、
  配置哈希（文本规范化口径注明「不保证语义等价」）、审计引用（batch_id /
  triggered_by / scheduler_meta）；
- 秘密脱敏后输出（沿用 drift_check._redact），保留可比较哈希；
- 全部时间戳 ISO 8601 带时区；报告标注证据采集时间与 stale；
- 只读：不生成 CLI、不下发配置、不调用 MCP。
"""
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

from core.drift_check import _redact

VERDICT_STATES = ("PASS", "FAIL", "UNIMPLEMENTED", "BLOCKED", "ERROR",
                  "UNFROZEN")

ROOT = Path(__file__).resolve().parents[1]
WHITELIST_PATH = ROOT / "config" / "drift_whitelist.yaml"


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _esc(value):
    return (str(value if value is not None else "")
            .replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def load_drift_whitelist(path=None):
    """漂移行模式白名单加载（渲染层豁免；证据留原始漂移）。

    返回 (compiled, invalid)：文件缺失或整体非法 → ([], [])——白名单是
    展示层可选增强，缺失即全量展示（渲染层 fail-open，证据包不受影响）；
    单条正则非法 → 跳过并如实计入 invalid，不静默。
    """
    p = Path(path) if path else WHITELIST_PATH
    compiled = []
    invalid = []
    if not p.is_file():
        return compiled, invalid
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return compiled, invalid
    patterns = raw.get("patterns") if isinstance(raw, dict) else None
    if not isinstance(patterns, list):
        return compiled, invalid
    for pat in patterns:
        try:
            compiled.append(re.compile(str(pat)))
        except re.error:
            invalid.append(str(pat))
    return compiled, invalid


def _render_groups(doc, show_warnings=True, whitelist=None):
    """渲染层分组：topo_ref→设备两级；白名单豁免 + 降噪仅作用于展示。

    - 白名单命中（matrix_item/missing 文本）→ 不进渲染；证据包不受影响；
    - show_warnings=False → severity=warning 的 finding 不进渲染
      （error 置顶，仅展示层开关）；
    - 返回 [(topo_ref, [(device, [findings])])]，组内 error 优先。
    """
    if whitelist is None:
        whitelist = load_drift_whitelist()[0]
    groups = {}
    for f in doc["findings"]:
        text = "%s %s" % (f.get("matrix_item") or "", f.get("missing") or "")
        if any(pat.search(text) for pat in whitelist):
            continue
        if not show_warnings and f.get("severity") == "warning":
            continue
        topo = f.get("topo_ref") or doc.get("topo_ref") or "unknown"
        groups.setdefault(topo, {}).setdefault(
            f.get("device") or "（未标注）", []).append(f)
    ordered = []
    for topo in sorted(groups):
        devs = []
        for dev in sorted(groups[topo]):
            fs = sorted(groups[topo][dev],
                        key=lambda x: (0 if x.get("severity") == "error"
                                       else 1, x.get("device", ""),
                                       x.get("matrix_item", "")))
            devs.append((dev, fs))
        ordered.append((topo, devs))
    return ordered


def build_report_document(batch_meta, findings):
    """聚合批次元数据 + 异常清单 → 报告文档（脱敏后）。"""
    counts = dict(batch_meta.get("verdict_counts") or {})
    for v in VERDICT_STATES:
        counts.setdefault(v, 0)
    devices = batch_meta.get("device_set") or []
    doc = {
        "schema": "inspection_report_v1",
        "batch_id": batch_meta.get("batch_id", ""),
        "topo_ref": batch_meta.get("topo_ref") or "unknown",
        "triggered_by": batch_meta.get("triggered_by", ""),
        "started_at": batch_meta.get("started_at", ""),
        "ended_at": batch_meta.get("ended_at", ""),
        "device_set": devices,
        "command_set": batch_meta.get("command_set") or [],
        "verdict_counts": counts,
        "drift_verdict": batch_meta.get("drift_verdict", "NOT_RUN"),
        "config_hashes": batch_meta.get("config_hashes") or {},
        "config_hash_note": ("配置哈希为文本规范化哈希，不保证语义等价"
                             "（undo 与默认值不归一）"),
        "stale": 1 if batch_meta.get("stale") else 0,
        "stale_threshold_seconds": batch_meta.get(
            "stale_threshold_seconds", 86400),
        "connect_failures": batch_meta.get("connect_failures", 0),
        "inspection_persist_errors": batch_meta.get(
            "inspection_persist_errors", 0),
        "mcp_bulk_read_policy": batch_meta.get("mcp_bulk_read_policy") or {
            "policy": "deny", "env": "ENSP_MCP_BULK_READ_POLICY",
            "reason": None},
        "scheduler_meta": batch_meta.get("scheduler_meta"),
        "findings": [],
    }
    for f in findings or []:
        evidence = f.get("evidence") or {}
        doc["findings"].append({
            "device": f.get("device", ""),
            "topo_ref": f.get("topo_ref"),
            "matrix_item": f.get("matrix_item", ""),
            "verdict": f.get("verdict", ""),
            "severity": f.get("severity", "warning"),
            "error_category": f.get("error_category"),
            "failure_label": f.get("failure_label"),
            "missing": _redact(f.get("missing") or ""),
            "suggestion": _redact(f.get("suggestion") or ""),
            "evidence_commands": evidence.get("evidence_commands") or [],
            "evidence_snippet": _redact(evidence.get("evidence_snippet")
                                        or ""),
            "evidence_sha256": evidence.get("evidence_sha256") or "",
            "captured_at": evidence.get("captured_at") or "",
            "stale": 1 if evidence.get("stale") else 0,
        })
    return doc


def _markdown(doc, show_warnings=True, whitelist=None):
    lines = []
    lines.append("# 日常巡检报告（%s）" % doc["batch_id"])
    lines.append("")
    if doc.get("topo_ref") == "unknown":
        lines.append("> ⚠ **拓扑引用 unknown**：历史批次未标注 topo_ref"
                     "（报告增强迁移口径：历史路径不迁移）——按设备分组"
                     "展示，不拒绝启动。")
        lines.append("")
    lines.append("- 拓扑引用（topo_ref）：%s" % doc.get("topo_ref", ""))
    lines.append("- 批次时间：%s ~ %s（ISO 8601 UTC）" % (
        doc["started_at"], doc["ended_at"]))
    lines.append("- 触发方式：%s" % doc["triggered_by"])
    lines.append("- 设备集合：%s" % "、".join(doc["device_set"]))
    lines.append("- 命令集：%s" % "、".join(doc["command_set"]))
    lines.append("- 漂移 verdict：%s" % doc["drift_verdict"])
    lines.append("- stale：%s（证据采集时间超龄即标记，不静默）"
                 % ("是" if doc["stale"] else "否"))
    policy = doc["mcp_bulk_read_policy"] or {}
    lines.append("- MCP 批量只读策略：%s（%s）——批量链路不 import 任何 "
                 "MCP 工具；allow 需单独授权且仍不用于全量批量只读"
                 % (policy.get("policy", "deny"), policy.get("env", "")))
    lines.append("- 配置哈希口径：%s" % doc["config_hash_note"])
    lines.append("")
    lines.append("## verdict 统计（六态）")
    lines.append("")
    lines.append("| verdict | 计数 |")
    lines.append("| --- | --- |")
    for v in VERDICT_STATES:
        lines.append("| %s | %d |" % (v, doc["verdict_counts"].get(v, 0)))
    total = sum(doc["verdict_counts"].values())
    lines.append("| 合计 | %d |" % total)
    lines.append("")
    lines.append("## 异常清单（按拓扑 → 设备分组）")
    lines.append("")
    groups = _render_groups(doc, show_warnings=show_warnings,
                            whitelist=whitelist)
    if not groups:
        lines.append("无异常 finding（全部条目 PASS/UNIMPLEMENTED/UNFROZEN "
                     "或仅连接失败已单列）。")
    for topo, devs in groups:
        lines.append("### 拓扑：%s" % topo)
        lines.append("")
        for dev, fs in devs:
            lines.append("#### 设备：%s" % dev)
            lines.append("")
            for i, f in enumerate(fs, 1):
                lines.append("%d. [%s] %s / %s" % (
                    i, f["verdict"], f["device"], f["matrix_item"]))
                lines.append("")
                lines.append("- 严重级别：%s" % f["severity"])
                if f.get("error_category"):
                    lines.append("- 失败分类：%s（%s）" % (
                        f["failure_label"] or f["error_category"],
                        f["error_category"]))
                lines.append("- 证据命令：%s" % (
                    "、".join(f["evidence_commands"]) or "（无——连接预检类）"))
                lines.append("- 证据哈希：%s" % f["evidence_sha256"])
                lines.append("- 采集时间：%s" % f["captured_at"])
                lines.append("- stale：%s" % ("是" if f["stale"] else "否"))
                lines.append("- 说明：%s" % (f["missing"] or "—"))
                lines.append("- 建议：%s" % (f["suggestion"] or "—"))
                if f["evidence_snippet"]:
                    lines.append("- 回显片段：")
                    lines.append("")
                    lines.append("```text")
                    lines.append(f["evidence_snippet"][:800])
                    lines.append("```")
                lines.append("")
    lines.append("## 审计引用")
    lines.append("")
    lines.append("- batch_id：%s" % doc["batch_id"])
    lines.append("- triggered_by：%s" % doc["triggered_by"])
    lines.append("- 证据目录与报告路径由批次记录（inspection_batches）"
                 "指向；本报告为只读产物，不含任何下发动作。")
    lines.append("")
    return "\n".join(lines)


def render_html(doc, show_warnings=True, whitelist=None):
    """报告文档 → 独立 HTML 字符串（秘密已脱敏）。"""
    groups = _render_groups(doc, show_warnings=show_warnings,
                            whitelist=whitelist)
    rows = []
    for topo, devs in groups:
        for dev, fs in devs:
            for f in fs:
                rows.append(
                    "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                    % (_esc(topo), _esc(dev), _esc(f["matrix_item"]),
                       _esc(f["verdict"]), _esc(f["severity"]),
                       _esc("、".join(f["evidence_commands"]) or "—"),
                       _esc(f["evidence_sha256"][:16] + "…"),
                       _esc(f["captured_at"])))
    policy = doc["mcp_bulk_read_policy"] or {}
    banner = ""
    if doc.get("topo_ref") == "unknown":
        banner = ("<p style='background:#3a2b00;color:#ffd27a;padding:.6rem "
                  "1rem;border:1px solid #7a5c00;border-radius:4px'>"
                  "⚠ <b>拓扑引用 unknown</b>：历史批次未标注 topo_ref"
                  "（报告增强迁移口径：历史路径不迁移）——按设备分组展示，"
                  "不拒绝启动。</p>")
    parts = [
        "<!DOCTYPE html>",
        "<html lang='zh-CN'><head><meta charset='utf-8'>",
        "<title>日常巡检报告 - %s</title>" % _esc(doc["batch_id"]),
        "<style>body{font-family:sans-serif;background:#0f1420;color:#e6edf3;"
        "margin:2rem}table{border-collapse:collapse}td,th{border:1px solid "
        "#333;padding:.35rem .6rem;font-size:.85rem}</style></head><body>",
        "<h1>日常巡检报告（%s）</h1>" % _esc(doc["batch_id"]),
        banner,
        "<p>拓扑引用 %s｜批次时间 %s ~ %s（UTC）｜触发 %s｜漂移 verdict %s"
        "｜stale %s</p>"
        % (_esc(doc.get("topo_ref", "")), _esc(doc["started_at"]),
           _esc(doc["ended_at"]), _esc(doc["triggered_by"]),
           _esc(doc["drift_verdict"]), "是" if doc["stale"] else "否"),
        "<p>MCP 批量只读策略：%s（%s）——批量链路不 import 任何 MCP 工具"
        "；allow 需单独授权且仍不用于全量批量只读。配置哈希为文本规范化"
        "哈希，不保证语义等价。</p>"
        % (_esc(policy.get("policy", "deny")),
           _esc(policy.get("env", ""))),
        "<h2>verdict 统计（六态）</h2><ul>",
    ]
    for v in VERDICT_STATES:
        parts.append("<li>%s：%d</li>"
                     % (_esc(v), doc["verdict_counts"].get(v, 0)))
    parts.append("<li>合计：%d</li></ul>"
                 % sum(doc["verdict_counts"].values()))
    parts.append("<h2>异常清单（按拓扑 → 设备分组）</h2>")
    if not rows:
        parts.append("<p>无异常 finding。</p>")
    else:
        parts.append("<table><tr><th>拓扑</th><th>设备</th><th>条目</th>"
                     "<th>verdict</th><th>级别</th><th>证据命令</th>"
                     "<th>证据哈希</th><th>采集时间</th></tr>%s</table>"
                     % "".join(rows))
    parts.append("</body></html>")
    return "".join(parts)


def write_report(batch_meta, findings, evidence_dir, show_warnings=True,
                 whitelist=None):
    """写证据包 + JSON/Markdown/HTML 报告，返回 {format: path}。"""
    doc = build_report_document(batch_meta, findings)
    root = Path(evidence_dir)
    root.mkdir(parents=True, exist_ok=True)

    # 证据包：每条 finding 的证据命令片段/哈希/采集时间/stale（脱敏后；
    # 全量留档——白名单/降噪仅渲染层豁免，证据留原始漂移）
    evidence_doc = {
        "batch_id": doc["batch_id"],
        "topo_ref": doc.get("topo_ref"),
        "note": "evidence_snippet 已脱敏；evidence_sha256 对脱敏后文本"
                "计算，口径在报告中注明；findings 全量留档（渲染层豁免"
                "不影响证据）",
        "items": doc["findings"],
    }
    evidence_path = root / "evidence.json"
    evidence_path.write_text(
        json.dumps(evidence_doc, ensure_ascii=False, indent=2),
        encoding="utf-8")

    json_path = root / "report.json"
    json_path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")

    md_path = root / "report.md"
    md_path.write_text(_markdown(doc, show_warnings=show_warnings,
                                 whitelist=whitelist),
                       encoding="utf-8")

    html_path = root / "report.html"
    html_path.write_text(render_html(doc, show_warnings=show_warnings,
                                     whitelist=whitelist),
                         encoding="utf-8")

    return {"json": str(json_path), "markdown": str(md_path),
            "html": str(html_path), "evidence": str(evidence_path)}
