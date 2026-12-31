# -*- coding: utf-8 -*-
""" 告警推送 dry-run 框架：摘要生成 + Sink 抽象 + 脱敏。

触发条件（仅四类，其余静默）：
- audit_result 存在 type=="error" finding → error 级摘要（计数 + 设备名）；
- drift_report 存在 verdict=="DRIFT" 设备 → error 级摘要；
- chain_report chain_valid==false → error 级摘要（tampered_event_count）；
- executions result=="failed" → error 级摘要（proposal_id + device）。

Sink 抽象：
- DryRunSink（默认）：只产出 Markdown/text 预览，零网络请求；
- WebhookSink（默认 disabled）：仅 ENSP_ALERT_PUSH_ENABLED=1 且
  ENSP_ALERT_WEBHOOK_URL 存在时才允许发送（stdlib urllib，POST JSON）。

脱敏口径沿用 /7C（drift_check 正则）：秘密关键字链 / %$%$ 密文
token / Bearer token / 本地绝对路径 → 占位符；摘要 detail 只含计数与
设备名（结构性避免配置行原文——配置行才可能携带真实管理网 IP 与秘密）。
推送失败不阻塞主流程（返回结构化结果，不抛异常）。
"""
import json
import os
import re
import urllib.request
from datetime import datetime, timezone

DEFAULT_TIMEOUT = 10

# ---- 脱敏正则（沿用 core/drift_check.py  口径） ----
SECRET_RE = re.compile(
    r"(password|key-string|community|simple|cipher)\s+\S+", re.I)
SECRET_CHAIN_RE = re.compile(
    r"\b(password|key-string|community)\s+"
    r"(?:simple|cipher|md5|sha256)?\s*"
    r"(%\$%\$?\S*|\S+)",
    re.I)
CIPHER_TOKEN_RE = re.compile(r"%\$%\$?\S+")
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.I)
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+")
NIX_PATH_RE = re.compile(r"(?<![\w.:])(/[A-Za-z0-9_\-./]+)")


def _now():
    return datetime.now(timezone.utc).astimezone().isoformat(
        timespec="seconds")


def redact_text(text):
    """脱敏（幂等，最多 3 轮）：秘密关键字链 / 独立关键字值 /
    %$%$ 密文 token / Bearer token / 本地绝对路径 → 占位符。"""
    if not text:
        return text
    for _ in range(3):
        prev = text
        text = SECRET_CHAIN_RE.sub(lambda m: "%s <redacted>" % m.group(1),
                                   text)
        text = SECRET_RE.sub(lambda m: "%s <redacted>" % m.group(1), text)
        text = CIPHER_TOKEN_RE.sub("<redacted>", text)
        text = BEARER_RE.sub(lambda m: "%s<redacted>" % m.group(1), text)
        text = WIN_PATH_RE.sub("<path>", text)
        text = NIX_PATH_RE.sub("<path>", text)
        if text == prev:
            break
    return text


def _as_list(value):
    if isinstance(value, list):
        return value
    return []


def _audit_alerts(audit):
    """audit_result：type=="error" finding → error 级摘要（计数 + 设备名）。"""
    if not isinstance(audit, dict):
        return []
    per_device = []
    total = 0
    for dev in _as_list(audit.get("devices")):
        if not isinstance(dev, dict):
            continue
        errs = [f for f in _as_list(dev.get("findings"))
                if isinstance(f, dict) and f.get("type") == "error"]
        if errs:
            per_device.append((str(dev.get("device", "?")), len(errs)))
            total += len(errs)
    if not per_device:
        return []
    detail = "、".join("%s(%d)" % (name, n) for name, n in per_device)
    return [{
        "source": "audit_result",
        "severity": "error",
        "title": "巡检 FAIL：%d 项" % total,
        "detail": detail,
        "suggestion": "人工复核 audit_result 对应 finding；不自动修复、"
                      "不生成 CLI",
    }]


def _drift_alerts(drift):
    """drift_report：verdict=="DRIFT" 设备 → error 级摘要。"""
    if not isinstance(drift, dict):
        return []
    drifted = [str(d.get("device", "?")) for d in _as_list(drift.get("devices"))
               if isinstance(d, dict) and d.get("verdict") == "DRIFT"]
    if not drifted:
        return []
    return [{
        "source": "drift_report",
        "severity": "error",
        "title": "漂移巡检：%d 台设备 DRIFT" % len(drifted),
        "detail": "、".join(drifted),
        "suggestion": "人工复核漂移记录；是否新建提案由人工判断",
    }]


def _chain_alerts(chain):
    """chain_report：chain_valid==false → error 级摘要（tampered 计数）。"""
    if not isinstance(chain, dict):
        return []
    block = chain.get("chain") if isinstance(chain.get("chain"), dict) \
        else chain
    if block.get("chain_valid") is False:
        tampered = block.get("tampered_event_count") or 0
        detail = "tampered_event_count=%d" % tampered
        details = block.get("details")
        if isinstance(details, dict) and details.get("tampered_rows"):
            detail += "（payload_hash 重算不一致的行已标记）"
        return [{
            "source": "chain_report",
            "severity": "error",
            "title": "审计链校验失败：chain_valid=false",
            "detail": detail,
            "suggestion": "人工复核审计链 tampered 行；确认是否历史口径"
                          "写入或事后改动",
        }]
    return []


def _execution_alerts(executions):
    """executions：result=="failed" → error 级摘要（proposal_id + device）。"""
    if not isinstance(executions, list):
        return []
    failed = []
    for row in executions:
        if not isinstance(row, dict):
            continue
        if row.get("result") == "failed":
            failed.append((str(row.get("proposal_id", "?") or "?"),
                           str(row.get("device", "?") or "?")))
    if not failed:
        return []
    detail = "、".join("%s@%s" % (pid, dev) for pid, dev in failed)
    return [{
        "source": "executions",
        "severity": "error",
        "title": "变更执行失败：%d 条" % len(failed),
        "detail": detail,
        "suggestion": "人工复核执行失败原因与回滚清单；不自动重试",
    }]


def _render_markdown(alerts, generated_at, notes):
    lines = ["## 告警推送预览（dry-run）", "",
             "生成时间：%s" % generated_at, ""]
    if not alerts:
        lines.append("当前无告警（PASS-only / NO_DRIFT / 链完整，"
                     "不生成摘要条目）。")
    for a in alerts:
        lines.extend([
            "### %s（%s）" % (redact_text(a["title"]), a["severity"]),
            "- 来源：%s" % a["source"],
            "- 详情：%s" % redact_text(a["detail"]),
            "- 建议：%s" % redact_text(a["suggestion"]),
            "",
        ])
    if notes:
        lines.extend(["### 降级说明", ""])
        for n in notes:
            lines.append("- %s" % redact_text(n))
    return "\n".join(lines).strip() + "\n"


def build_alert_summary(sources, extra_notes=None):
    """从 audit_result / drift_report / chain_report / executions
    生成告警摘要（仅 FAIL / DRIFT / 执行失败 / 审计链篡改触发）。

    sources: dict，键 audit_result / drift_report / chain_report /
    executions（值为报告 dict 或 executions 行列表；缺失 / 结构异常
    跳过并记 note，不崩溃）。extra_notes: 调用方补充的降级说明。
    返回 {"generated_at", "alerts", "notes", "markdown"}。
    """
    alerts = []
    notes = list(extra_notes or [])
    alerts.extend(_audit_alerts(sources.get("audit_result")))
    alerts.extend(_drift_alerts(sources.get("drift_report")))
    alerts.extend(_chain_alerts(sources.get("chain_report")))
    alerts.extend(_execution_alerts(sources.get("executions")))
    for key in ("audit_result", "drift_report", "chain_report",
                "executions"):
        if key not in sources:
            notes.append("%s 来源未提供，已跳过" % key)
    generated_at = _now()
    markdown = _render_markdown(alerts, generated_at, notes)
    return {"generated_at": generated_at, "alerts": alerts,
            "notes": notes, "markdown": markdown}


class DryRunSink:
    """默认 sink：只产出 Markdown/text 预览，零网络请求。"""

    note = None

    def send(self, summary):
        return {"sent": False, "mode": "dry_run",
                "preview": summary.get("markdown", "")}


class WebhookSink:
    """默认 disabled；仅 ENSP_ALERT_PUSH_ENABLED=1 且
    ENSP_ALERT_WEBHOOK_URL 存在时才允许发送（POST JSON，Slack 兼容）。"""

    def __init__(self, webhook_url=None, enabled=None):
        self.webhook_url = webhook_url or \
            os.environ.get("ENSP_ALERT_WEBHOOK_URL") or ""
        self.enabled = enabled
        if self.enabled is None:
            self.enabled = os.environ.get("ENSP_ALERT_PUSH_ENABLED") == "1"

    def send(self, summary):
        """发送（失败不抛到主流程：返回结构化结果）。"""
        if not self.enabled or not self.webhook_url:
            return {"sent": False, "mode": "webhook_disabled",
                    "error": "WebhookSink 未启用（缺 ENSP_ALERT_PUSH_ENABLED=1 "
                             "或 ENSP_ALERT_WEBHOOK_URL）"}
        try:
            payload = json.dumps(
                {"text": summary.get("markdown", "")},
                ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url, data=payload, method="POST",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req,
                                       timeout=DEFAULT_TIMEOUT) as resp:
                resp.read()
            return {"sent": True, "mode": "webhook"}
        except Exception as exc:  # 分类返回，不抛主流程
            return {"sent": False, "mode": "webhook",
                    "error": "%s: %s" % (type(exc).__name__, exc)}


def make_sink_from_env():
    """按环境变量选 sink：配置齐全 → WebhookSink；
    否则 DryRunSink；半配置 → DryRunSink + note（如实记录未启用原因，
    不静默）。"""
    enabled = os.environ.get("ENSP_ALERT_PUSH_ENABLED") == "1"
    url = (os.environ.get("ENSP_ALERT_WEBHOOK_URL") or "").strip()
    if enabled and url:
        return WebhookSink()
    sink = DryRunSink()
    if enabled and not url:
        sink.note = ("已设 ENSP_ALERT_PUSH_ENABLED=1 但缺 "
                     "ENSP_ALERT_WEBHOOK_URL，保持 dry-run")
    elif url and not enabled:
        sink.note = ("已设 ENSP_ALERT_WEBHOOK_URL 但未设 "
                     "ENSP_ALERT_PUSH_ENABLED=1，保持 dry-run")
    return sink
