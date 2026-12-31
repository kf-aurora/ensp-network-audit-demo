# -*- coding: utf-8 -*-
"""自然语言 → v2 规划 YAML 草稿（Phase 5，受控）。

硬边界：
- LLM/provider 只允许产出 v2 schema 草稿、缺失说明、校验错误修正；
- 不允许直接生成设备 CLI 命令（CLI 命令只能来自 Phase 4 模板渲染）；
- 缺失 IP/密码/密钥/版本写 TODO_CONFIRM / *_secret_ref，不编造真实值；
- 草稿只落 plans/v2/drafts/，人工确认前不进入 plans/v2/ 正式目录；
- 校验闭环：load → validate → errors 回传修正最多 2 轮，仍不过交人工。
"""
import re
import shutil
from pathlib import Path

import yaml

from core import rule_engine_adapter
from core import llm_provider as _llm

# ---- v2 schema 字段白名单（docs/network_plan_v2_schema.md，冻结） ----
V2_TOP_LEVEL_FIELDS = {
    "network_meta", "devices", "links", "vlans", "ospf", "isis",
    "bgp", "static_routes", "vrrp", "bfd_sessions", "nat_static",
    "policy_objects",
}

V2_NETWORK_META_FIELDS = {"name", "description", "version"}
V2_DEVICE_FIELDS = {"name", "role", "router_id", "vendor"}
V2_LINK_FIELDS = {"name", "link_type", "endpoint_a", "endpoint_b",
                  "ip_a", "ip_b"}
V2_ENDPOINT_FIELDS = {"device", "interface"}
V2_OSPF_FIELDS = {"instance_id", "device", "router_id", "areas",
                  "silent_interfaces"}
V2_OSPF_AREA_FIELDS = {"area_id", "auth_mode", "auth_secret_ref",
                       "networks"}
V2_BGP_FIELDS = {"instance_id", "device", "local_as", "router_id",
                 "peers"}
V2_BGP_PEER_FIELDS = {"peer_ip", "peer_device", "peer_as",
                      "password_ref", "bfd_enable", "import_policy",
                      "export_policy"}

# 顶层必填（缺失 → TODO_CONFIRM 占位）
V2_REQUIRED_TOP_LEVEL = ("network_meta", "devices", "links")

TODO_CONFIRM = "TODO_CONFIRM"
DRAFT_DIR = "plans/v2/drafts"
PLAN_DIR = "plans/v2"


class RequirementParseError(Exception):
    """需求解析失败。"""


# ===================================================================
# LLM provider 抽象（测试用 fake；生产可替换为 API provider）
# ===================================================================

class RuleBasedDraftProvider:
    """确定性草稿生成器（离线默认 provider，不依赖外网/LLM）。

    从自然语言中正则抽取设备/链路/IP，其余必填项写 TODO_CONFIRM。
    生产环境的真实 LLM provider 实现同一接口（complete → YAML 文本）。
    """

    def complete(self, system_prompt, user_text):
        draft = {"network_meta": {
            "name": "draft_from_nl", "description": user_text[:200],
            "version": "v2"},
            "devices": [], "links": []}
        devices = {}
        # 设备名（字母+数字，2-8 字符）
        for m in re.finditer(r"\b(R\d+|SW\d+|AC\d+|AP\d+|FW\d+)\b",
                             user_text):
            name = m.group(1)
            if name not in devices:
                devices[name] = {"name": name, "role": ["core-router"],
                                 "vendor": "huawei-vrp"}
        draft["devices"] = [devices[k] for k in sorted(devices)]
        # 链路：R1 GE0/0/0 对接 R2 GE0/0/0；IP 10.0.0.1/30 对端 10.0.0.2/30
        for m in re.finditer(
                r"(\w+)\s+(GE\d+/\d+/\d+)\s*(?:对接|连接|to)\s*"
                r"(\w+)\s+(GE\d+/\d+/\d+)", user_text):
            a_dev, a_if, b_dev, b_if = m.groups()
            if a_dev not in devices or b_dev not in devices:
                continue
            ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+/\d+)\s*对端\s*"
                             r"(\d+\.\d+\.\d+\.\d+/\d+)", user_text)
            ip_a = ip_m.group(1) if ip_m else TODO_CONFIRM
            ip_b = ip_m.group(2) if ip_m else TODO_CONFIRM
            draft["links"].append({
                "name": "%s-%s" % (a_dev, a_if),
                "link_type": "p2p",
                "endpoint_a": {"device": a_dev, "interface": a_if},
                "endpoint_b": {"device": b_dev, "interface": b_if},
                "ip_a": ip_a, "ip_b": ip_b,
            })
        return yaml.safe_dump(draft, allow_unicode=True, sort_keys=True)


class FakeLLMProvider:
    """测试用 provider：按轮次返回预置 YAML（模拟 LLM 修正行为）。"""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def complete(self, system_prompt, user_text):
        self.calls.append(user_text)
        if self.responses:
            return self.responses.pop(0)
        return "network_meta: {name: fallback, version: v2}\n"


SYSTEM_PROMPT = (
    "你是网络规划助手。只允许输出符合 v2 schema 的 YAML 草稿：\n"
    "1. 只用 schema 已定义字段，禁止自造字段；\n"
    "2. 缺失 IP/掩码/密码/密钥/版本等写 TODO_CONFIRM 或 *_secret_ref，"
    "禁止编造真实值；\n"
    "3. 禁止输出任何设备 CLI 命令（命令只能来自模板渲染）；\n"
    "4. 输出纯 YAML，不要 markdown 代码块。"
)


# ===================================================================
# 解析与字段白名单
# ===================================================================

def _strip_unknown(draft, known_fields, where, unknown_fields):
    """移除未知字段并记录（schema 已冻结，字段名不能自造）。"""
    cleaned = {}
    for k, v in draft.items():
        if k in known_fields:
            cleaned[k] = v
        else:
            unknown_fields.append("%s.%s" % (where, k))
    return cleaned


def parse_requirement(nl_text, provider=None, topo_skeleton=None,
                      devices=None):
    """自然语言 → v2 草稿 dict。

    返回 {"draft": dict, "missing_fields": [...], "assumptions": [...],
          "unknown_fields": [...]}。
    """
    if provider is None:
        provider = _llm.make_provider_from_env() or RuleBasedDraftProvider()
    try:
        yaml_text = provider.complete(SYSTEM_PROMPT, nl_text)
    except _llm.LLMProviderError as exc:
        raise RequirementParseError(
            "LLM provider 调用失败（交人工，不静默降级）：%s" % exc)
    try:
        draft = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise RequirementParseError("草稿 YAML 解析失败：%s" % exc)
    if not isinstance(draft, dict):
        raise RequirementParseError("草稿不是 YAML 映射结构")

    unknown_fields = []
    assumptions = []

    # 顶层未知字段拒绝（移除 + 告警）
    draft = _strip_unknown(draft, V2_TOP_LEVEL_FIELDS, "root",
                           unknown_fields)

    meta = draft.get("network_meta")
    if isinstance(meta, dict):
        meta = _strip_unknown(meta, V2_NETWORK_META_FIELDS,
                              "network_meta", unknown_fields)
        draft["network_meta"] = meta
        if meta.get("version") != "v2":
            meta["version"] = "v2"  # 固定 v2（schema 冻结）
            assumptions.append("network_meta.version 固定为 v2")
        if not meta.get("name"):
            meta["name"] = TODO_CONFIRM
    else:
        meta = {"name": TODO_CONFIRM, "version": "v2"}
        draft["network_meta"] = meta
        assumptions.append("network_meta 缺失，已补占位")

    for key in ("devices", "links"):
        draft[key] = draft.get(key) or []

    # 设备字段白名单
    clean_devices = []
    for d in draft.get("devices", []):
        if not isinstance(d, dict):
            continue
        d = _strip_unknown(d, V2_DEVICE_FIELDS, "devices", unknown_fields)
        if not d.get("name"):
            d["name"] = TODO_CONFIRM
        clean_devices.append(d)
    draft["devices"] = clean_devices

    # 链路字段白名单 + 端点白名单
    clean_links = []
    for l in draft.get("links", []):
        if not isinstance(l, dict):
            continue
        l = _strip_unknown(l, V2_LINK_FIELDS, "links", unknown_fields)
        for end_key in ("endpoint_a", "endpoint_b"):
            ep = l.get(end_key)
            if isinstance(ep, dict):
                ep = _strip_unknown(ep, V2_ENDPOINT_FIELDS,
                                    "links.%s" % end_key,
                                    unknown_fields)
                l[end_key] = ep
        if not l.get("ip_a") or l.get("ip_a") == "":
            l["ip_a"] = TODO_CONFIRM
        if not l.get("ip_b") or l.get("ip_b") == "":
            l["ip_b"] = TODO_CONFIRM
        clean_links.append(l)
    draft["links"] = clean_links

    # 缺失必填项 → missing_fields（人工确认后补全）
    missing_fields = []
    for key in V2_REQUIRED_TOP_LEVEL:
        if not draft.get(key):
            missing_fields.append(key)
    for l in draft.get("links", []):
        for side in ("ip_a", "ip_b"):
            if l.get(side) == TODO_CONFIRM:
                missing_fields.append("links.%s.%s" % (l.get("name", "?"),
                                                      side))

    # 密钥纪律：草稿中不得出现明文密码（强制 *_secret_ref）
    _scrub_secrets(draft, assumptions)

    return {"draft": draft, "missing_fields": missing_fields,
            "assumptions": assumptions, "unknown_fields": unknown_fields}


def _scrub_secrets(draft, assumptions):
    """密码/密钥明文一律替换为 secret_ref 引用标识。"""
    for d in draft.get("devices", []):
        pass  # devices 无密码字段
    for proc_key in ("ospf", "isis", "bgp"):
        for proc in draft.get(proc_key, []) or []:
            if not isinstance(proc, dict):
                continue
            for area in proc.get("areas", []) or []:
                if isinstance(area, dict) and area.get("auth_secret_ref") \
                        is None and area.get("auth_mode"):
                    area["auth_secret_ref"] = "TODO_SECRET_REF"
                    assumptions.append(
                        "ospf area %s 密钥以引用标识存储" % area.get("area_id"))
            for peer in proc.get("peers", []) or []:
                if isinstance(peer, dict) and peer.get("password_ref") is \
                        None and peer.get("peer_ip"):
                    peer["password_ref"] = "TODO_SECRET_REF"


# ===================================================================
# 草稿落盘 + 校验修正闭环
# ===================================================================

def dump_yaml(draft):
    """草稿 → YAML 文本（测试/导出用）。"""
    return yaml.safe_dump(draft, allow_unicode=True, sort_keys=True)


def save_draft(draft, name, plans_root):
    """草稿落盘到 plans/v2/drafts/（受控目录，不进正式目录）。"""
    root = Path(plans_root)
    draft_dir = root / DRAFT_DIR
    draft_dir.mkdir(parents=True, exist_ok=True)
    path = draft_dir / ("%s.yaml" % name)
    path.write_text(yaml.safe_dump(draft, allow_unicode=True,
                                  sort_keys=True), encoding="utf-8")
    return path


def _flatten_validation_errors(validation):
    """把 validate_model 分组结果展平为 code/field/expected/actual 列表。"""
    errors = []
    for group, issues in (validation.get("groups") or {}).items():
        for issue in issues:
            errors.append({
                "group": group,
                "code": issue.get("code", ""),
                "field": issue.get("entity", ""),
                "expected": issue.get("expected", ""),
                "actual": issue.get("actual", ""),
                "message": issue.get("message", ""),
            })
    for issue in validation.get("warnings") or []:
        errors.append({
            "group": "warning",
            "code": issue.get("code", ""),
            "field": issue.get("entity", ""),
            "expected": "",
            "actual": "",
            "message": issue.get("message", ""),
        })
    return errors


def run_validation_loop(draft, name, plans_root, provider=None,
                        max_rounds=2):
    """校验修正闭环：load → validate → errors 回传修正，最多 max_rounds 轮修正。

    流程：校验当前草稿；通过即 passed；未过则把 errors 回传 provider 修正，
    修正结果进入下一轮校验；修正次数达到 max_rounds 仍不过 → needs_human 交人工。

    返回 {"status": "passed"|"needs_human", "draft": dict,
          "errors": [...], "rounds": n（修正次数）, "draft_path": str}。
    """
    if provider is None:
        provider = _llm.make_provider_from_env() or RuleBasedDraftProvider()

    errors = []
    fixes = 0
    current = draft
    draft_path = None
    while True:
        draft_path = save_draft(current, name, plans_root)
        # load（只加载草稿，不覆盖正式目录）
        try:
            model, schema_problems, _count = \
                rule_engine_adapter.load_network_plan_v2(
                    plans_root, "%s/%s.yaml" % (DRAFT_DIR, name))
        except Exception as exc:  # 加载失败（含 schema 非法）
            return {"status": "needs_human", "draft": current,
                    "errors": [{"group": "load",
                                "code": type(exc).__name__,
                                "field": "",
                                "expected": "v2 schema 合法 YAML",
                                "actual": str(exc),
                                "message": str(exc)}],
                    "rounds": fixes, "draft_path": str(draft_path)}
        if schema_problems:
            # schema 层问题：回传修正（计入轮次）
            problems_text = "; ".join(
                str(p.get("message", p)) if isinstance(p, dict) else str(p)
                for p in schema_problems)
            errors = [{"group": "schema", "code": "SCHEMA_PROBLEM",
                       "field": "", "expected": "",
                       "actual": problems_text,
                       "message": problems_text}]
            errors += [{"group": "schema", "code": "SCHEMA_PROBLEM",
                        "field": "", "expected": "", "actual": p,
                        "message": p} for p in schema_problems]
        else:
            # validate
            validation = \
                rule_engine_adapter.validate_network_plan_v2(model)
            errors = _flatten_validation_errors(validation)
        if not errors:
            return {"status": "passed", "draft": current,
                    "errors": [], "rounds": fixes,
                    "draft_path": str(draft_path)}
        # errors 回传 provider 修正（计入轮次）
        if fixes >= max_rounds:
            return {"status": "needs_human", "draft": current,
                    "errors": errors, "rounds": fixes,
                    "draft_path": str(draft_path)}
        fixes += 1
        correction_prompt = (
            "以下 v2 草稿校验未通过，请只修正这些问题：\n%s\n"
            "仍只允许 schema 已定义字段；缺失值写 TODO_CONFIRM；"
            "禁止编造真实 IP/密钥。" % yaml.safe_dump(errors,
                                                       allow_unicode=True))
        try:
            fixed_text = provider.complete(SYSTEM_PROMPT, correction_prompt)
            fixed = yaml.safe_load(fixed_text)
            if isinstance(fixed, dict):
                current = fixed
            else:
                return {"status": "needs_human", "draft": current,
                        "errors": errors, "rounds": fixes,
                        "draft_path": str(draft_path)}
        except yaml.YAMLError:
            return {"status": "needs_human", "draft": current,
                    "errors": errors, "rounds": fixes,
                    "draft_path": str(draft_path)}
        except _llm.LLMProviderError as exc:
            # 真实 LLM 调用失败：交人工，不静默降级
            return {"status": "needs_human", "draft": current,
                    "errors": errors + [{
                        "group": "llm", "code": "LLM_PROVIDER_ERROR",
                        "field": "", "expected": "LLM 可用",
                        "actual": str(exc), "message": str(exc)}],
                    "rounds": fixes, "draft_path": str(draft_path)}


def promote_draft(name, plans_root, confirmed=False):
    """人工确认后把草稿复制到 plans/v2/ 正式目录。

    confirmed=False 一律拒绝（人工确认前不写正式目录）。
    """
    if not confirmed:
        raise RequirementParseError(
            "草稿未获人工确认，禁止写入正式目录 plans/v2/")
    src = Path(plans_root) / DRAFT_DIR / ("%s.yaml" % name)
    dst_dir = Path(plans_root) / PLAN_DIR
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / ("%s.yaml" % name)
    shutil.copy2(src, dst)
    return dst
