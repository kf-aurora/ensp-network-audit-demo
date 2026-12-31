# -*- coding: utf-8 -*-
"""HTML 审计报告导出（v2.3.1）。

读取 audit_result.json，生成自带内联 CSS 的独立 HTML 文件。
不依赖 Jinja2 / pandas，不修改原有 JSON 与 Markdown 报告。
"""
import html
import json
from pathlib import Path

from core.baseline_check import extract_rule_code

CSS = """
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
       margin: 24px; color: #24292f; background: #f6f8fa; }
h1 { margin-bottom: 4px; }
.meta { color: #57606a; margin-bottom: 20px; }
.card { background: #fff; border: 1px solid #d0d7de; border-radius: 8px;
        padding: 16px; margin-bottom: 20px; }
table { width: 100%; border-collapse: collapse; background: #fff; }
th, td { border: 1px solid #d0d7de; padding: 8px 10px; text-align: left;
         font-size: 14px; vertical-align: top; }
th { background: #f6f8fa; }
.type-error { color: #cf222e; font-weight: 600; }
.type-warning { color: #9a6700; font-weight: 600; }
.type-info { color: #0969da; font-weight: 600; }
.code { font-family: ui-monospace, Consolas, monospace; }
.empty { color: #57606a; }
"""


def _esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def _finding_rows(document):
    rows = []
    for device in document.get("devices") or []:
        name = device.get("device") or device.get("name") or ""
        for finding in device.get("findings") or []:
            rows.append({
                "device": name,
                "type": str(finding.get("type") or "").lower(),
                "rule": extract_rule_code(finding.get("missing")),
                "interface": finding.get("interface") or "",
                "missing": finding.get("missing") or "",
                "suggestion": finding.get("suggestion") or "",
            })
    return rows


def render_html(document):
    """把 audit_result 文档渲染为独立 HTML 字符串。"""
    doc = document if isinstance(document, dict) else {}
    parts = [
        "<!DOCTYPE html>",
        "<html lang='zh-CN'>",
        "<head><meta charset='utf-8'>",
        "<title>审计报告 - %s</title>" % _esc(doc.get("topology_name", "unknown")),
        "<style>%s</style>" % CSS,
        "</head><body>",
        "<h1>华为设备配置审计报告</h1>",
        "<div class='meta'>拓扑：%s ｜ 描述：%s ｜ 生成时间：%s</div>" % (
            _esc(doc.get("topology_name", "-")),
            _esc(doc.get("description", "-")),
            _esc(doc.get("generated_at", "-")),
        ),
        "<div class='card'>设备数：%s ｜ 成功：%s ｜ 告警总数：%s ｜ 失败：%s</div>" % (
            _esc(doc.get("device_count", 0)),
            _esc(doc.get("succeeded", 0)),
            _esc(doc.get("total_findings", 0)),
            _esc(len(doc.get("failed") or [])),
        ),
        "<div class='card'>",
        "<h2>告警明细</h2>",
        "<table><thead><tr><th>设备</th><th>级别</th><th>规则编号</th>"
        "<th>定位</th><th>描述</th><th>整改建议</th></tr></thead><tbody>",
    ]

    rows = _finding_rows(doc)
    if not rows:
        parts.append("<tr><td colspan='6' class='empty'>未发现告警。</td></tr>")
    for row in rows:
        kind = row["type"] or "info"
        css_class = "type-error" if kind == "error" else (
            "type-warning" if kind == "warning" else "type-info")
        parts.append(
            "<tr><td>%s</td><td class='%s'>%s</td><td class='code'>%s</td>"
            "<td>%s</td><td>%s</td><td>%s</td></tr>" % (
                _esc(row["device"]), css_class, _esc(kind.upper()),
                _esc(row["rule"] or "-"), _esc(row["interface"]),
                _esc(row["missing"]), _esc(row["suggestion"])))
    parts.extend([
        "</tbody></table>",
        "</div>",
        "<div class='card'>",
        "<h2>基线差异</h2>",
        "<table><thead><tr><th>设备</th><th>基线</th><th>规则</th>"
        "<th>状态</th><th>期望关键行</th><th>差异详情</th></tr></thead><tbody>",
    ])

    baseline_diff = doc.get("baseline_diff") or []
    if not baseline_diff:
        parts.append("<tr><td colspan='6' class='empty'>未执行基线比对或无差异。</td></tr>")
    for item in baseline_diff:
        parts.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td class='type-warning'>%s</td>"
            "<td class='code'>%s</td><td>%s</td></tr>" % (
                _esc(item.get("device")), _esc(item.get("baseline")),
                _esc(item.get("rule")), _esc(item.get("status")),
                _esc(item.get("expected")), _esc(item.get("detail"))))
    parts.extend([
        "</tbody></table>",
        "</div>",
        "</body></html>",
    ])
    return "\n".join(parts)


def export_html(audit_result_path, output_path=None):
    """读取 audit_result.json 并写出 audit_report.html，返回输出路径。"""
    source = Path(audit_result_path)
    document = json.loads(source.read_text(encoding="utf-8"))
    target = Path(output_path) if output_path is not None else source.parent / "audit_report.html"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(document), encoding="utf-8")
    return target
