# -*- coding: utf-8 -*-
"""finding 适配层（Phase 3）。

统一两套 finding 口径：
- audit_framework: type / interface / missing / suggestion
- rule_engine: code / level / message / affected_entity / expected / actual / suggestion

输出统一条目：
  source / level / code / message / device / field / expected / actual /
  suggestion / dedup_key
"""
import hashlib


def _normalize_level(level):
    """归一 level 到 error / warning。"""
    if not level:
        return "warning"
    l = str(level).strip().lower()
    if l in ("error", "warning"):
        return l
    if l in ("fail", "failed", "fatal", "critical"):
        return "error"
    return "warning"


def _dedup_key(source, code, device, field, message=""):
    """去重键：source + device + field 的确定性哈希（不含 code/level）。"""
    raw = "%s|%s|%s" % (source, device or "", field or "")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def adapt_audit_finding(raw):
    """适配审计框架 finding -> 统一条目。

    输入: {type, interface, missing, suggestion, device?}
    """
    ftype = str(raw.get("type", "info")).strip().lower()
    level = "error" if ftype in ("error", "fail", "fatal") else "warning"
    device = raw.get("device", "")
    interface = raw.get("interface", "")
    return {
        "source": "audit_framework",
        "level": level,
        "code": "AUDIT_" + ftype.upper(),
        "message": raw.get("missing", ""),
        "device": device,
        "field": interface,
        "expected": "",
        "actual": "",
        "suggestion": raw.get("suggestion", ""),
        "dedup_key": _dedup_key("audit", ftype, device, interface),
    }


def adapt_rule_issue(raw):
    """适配规则引擎 issue -> 统一条目。

    输入: {code, level, message, device, field, expected, actual, suggestion}
    """
    code = raw.get("code", "UNKNOWN")
    device = raw.get("device") or raw.get("affected_entity", "")
    field = raw.get("field", "")
    return {
        "source": "rule_engine",
        "level": _normalize_level(raw.get("level")),
        "code": code,
        "message": raw.get("message", ""),
        "device": device,
        "field": field,
        "expected": str(raw.get("expected", "")),
        "actual": str(raw.get("actual", "")),
        "suggestion": raw.get("suggestion", ""),
        "dedup_key": _dedup_key("rule", code, device, field),
    }


def unify_findings(audit_findings=None, rule_issues=None):
    """合并两套 finding，去重后返回统一列表。

    去重规则：相同 dedup_key 只保留第一条（优先 error > warning）。
    """
    seen = {}
    for raw in (audit_findings or []):
        entry = adapt_audit_finding(raw)
        key = entry["dedup_key"]
        if key not in seen:
            seen[key] = entry
        else:
            existing = seen[key]
            if entry["level"] == "error" and existing["level"] != "error":
                seen[key] = entry
    for raw in (rule_issues or []):
        entry = adapt_rule_issue(raw)
        key = entry["dedup_key"]
        if key not in seen:
            seen[key] = entry
        else:
            existing = seen[key]
            if entry["level"] == "error" and existing["level"] != "error":
                seen[key] = entry
    return sorted(seen.values(),
                  key=lambda e: (0 if e["level"] == "error" else 1,
                                 e["source"], e["code"]))


def summarize(findings):
    """统计汇总：error/warning 计数、来源分布。"""
    errors = sum(1 for f in findings if f["level"] == "error")
    warnings = sum(1 for f in findings if f["level"] == "warning")
    by_source = {}
    for f in findings:
        s = f["source"]
        by_source[s] = by_source.get(s, 0) + 1
    return {
        "total": len(findings),
        "errors": errors,
        "warnings": warnings,
        "by_source": by_source,
    }
