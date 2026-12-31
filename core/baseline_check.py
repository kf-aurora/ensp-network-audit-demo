# -*- coding: utf-8 -*-
"""基线模板比对工具（v2.3.1）。

只做“关键行”存在性检查，不做全文 diff，不改变任何插件告警。
基线模板为 YAML，默认位于 baseline/templates/*.yaml。
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = ROOT / "baseline" / "templates"
RULE_CODE_RE = re.compile(r"([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)")


def available_baselines():
    """列出 baseline/templates 下可用模板名。"""
    try:
        return sorted(path.stem for path in TEMPLATE_DIR.glob("*.yaml") if path.is_file())
    except OSError:
        return []


def resolve_template(name):
    """按模板名或路径解析 YAML；不存在返回 None。"""
    if not name:
        return None
    candidate = Path(str(name))
    if not candidate.is_file():
        candidate = TEMPLATE_DIR / ("%s.yaml" % str(name).strip())
    return candidate if candidate.is_file() else None


def load_template(name):
    path = resolve_template(name)
    if path is None:
        return None
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    return document if isinstance(document, dict) else None


def _normalize(line):
    return " ".join(str(line or "").split())


def _key(line):
    """用少量关键 token 判断是否为同一条配置，区分缺失与值不一致。"""
    parts = _normalize(line).split()
    if not parts:
        return ""
    if parts[0].lower() == "sysname":
        return "sysname"
    if parts[0].lower() == "rule" and len(parts) > 1:
        return "rule %s" % parts[1].lower()
    return " ".join(part.lower() for part in parts[:2])


def extract_rule_code(text):
    """从 finding.missing 中提取规则编号，供 HTML 报告展示。"""
    matched = RULE_CODE_RE.search(str(text or ""))
    return matched.group(1) if matched else ""


def compare_config(config_text, template_name, device=None):
    """返回基线差异列表；配置缺失或关键行不一致时逐条写入。"""
    template = load_template(template_name)
    if not template:
        return []

    normalized_config = [_normalize(line) for line in str(config_text or "").splitlines()]
    config_lines = [line for line in normalized_config if line]
    diffs = []
    rules = template.get("rules") or []
    if isinstance(rules, dict):
        rules = [{"name": name, "key_lines": values}
                 for name, values in rules.items()]
    if not isinstance(rules, (list, tuple)):
        return []

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_name = str(rule.get("name") or rule.get("rule") or "").strip()
        if not rule_name:
            continue
        expected_lines = rule.get("key_lines") or rule.get("lines") or []
        if isinstance(expected_lines, str):
            expected_lines = [expected_lines]
        for expected in expected_lines:
            expected_text = _normalize(expected)
            if not expected_text:
                continue
            if expected_text in config_lines:
                continue
            key = _key(expected_text)
            candidates = [line for line in config_lines if _key(line) == key]
            status = "mismatch" if candidates else "missing"
            diffs.append({
                "device": device,
                "baseline": str(template.get("name") or template_name),
                "rule": rule_name,
                "status": status,
                "expected": expected_text,
                "actual": "；".join(candidates) if candidates else "",
                "detail": ("关键行不一致，期望：%s；实际：%s"
                           % (expected_text, "；".join(candidates) or "未找到")),
            })
    return diffs
