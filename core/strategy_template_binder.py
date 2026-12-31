# -*- coding: utf-8 -*-
"""3 策略→模板绑定（template_tags 索引 + 预览 + 组合试点）。

硬边界（docs/phase10b_contract.md §C）：
- template_tags 索引为派生只读：索引 core/template_registry.py 既有模板，
  不改注册表、不改渲染命令、不改 proposal.template_commands_hash；
- 绑定结果仅为 estimated / verify_commands / rollback **预览**；
  命中不到模板 / 必填参数缺失 / 渲染失败 → UNSUPPORTED_TEMPLATE，
  仅作参考思路展示，**不进入提案链路**；
- 人工选定后 build_proposal_binding 产出 template_id / template_hash /
  plan_hash / config_sha256 四元组绑定；建提案唯一入口仍为
  plan_candidates.create_proposal_from_candidate，执行走 executor 三重门禁；
- 纯标准库，无 LLM / 网络 / CLI。
"""
from core import proposal as proposal_mod
from core import template_registry

# 派生索引：语义标签 → 模板（按 template_registry scene 语义标注，只读）
TEMPLATE_TAG_INDEX = {
    "vlan": ["vlan_dhcp_basic_v1"],
    "ospf_area": ["ospf_basic_v1"],
    "bgp": ["bgp_basic_v1"],
    "static_route": ["static_route_v1"],
    "gre_tunnel": ["gre_basic_v1"],
    "ipsec_vpn": ["ipsec_basic_v1"],
    "vrrp": ["vrrp_basic_v1"],
    "bfd": ["bfd_basic_v1"],
    "nat": ["nat_static_v1"],
    "acl": ["acl_basic_v1"],
    "route_policy": ["route_policy_v1"],
    "ssh": ["ssh_local_user_v1"],
    "isis": ["isis_basic_v1"],
    "isis_leak": ["isis_route_leak_v1"],
    "isis_filter_policy": ["isis_filter_policy_v1"],
    "isis_import_static": ["isis_import_static_v1"],
}

COMBO_TAG_GRE = "gre_tunnel"
COMBO_TAG_IPSEC = "ipsec_vpn"


class BinderError(RuntimeError):
    """绑定输入非法。"""


def build_template_tags_index():
    """返回 tag → template_id 列表（只读派生，模板须均为已注册模板）。"""
    index = {}
    for tag, tids in TEMPLATE_TAG_INDEX.items():
        index[tag] = [t for t in tids
                      if template_registry.template_registered(t)]
    return index


def _strategy_tags(strategy):
    if not isinstance(strategy, dict):
        raise BinderError("strategy 必须是 dict")
    tags = strategy.get("template_tags") or []
    if not isinstance(tags, list):
        raise BinderError("template_tags 必须是列表")
    return [str(t) for t in tags if str(t)]


def _fill_params(template_id, context_vars):
    """用 context_vars 按 required_params 填参；缺失即 UNSUPPORTED。"""
    meta = template_registry.TEMPLATE_META.get(template_id)
    if not meta:
        return None, "TEMPLATE_NOT_REGISTERED：%s" % template_id
    missing = []
    params = {}
    for key in meta["required_params"]:
        if key == "device":
            params["device"] = (context_vars or {}).get("device", "")
            continue
        val = (context_vars or {}).get(key)
        if val in (None, ""):
            missing.append(key)
        else:
            params[key] = val
    for opt in meta.get("optional_params") or []:
        val = (context_vars or {}).get(opt)
        if val not in (None, ""):
            params[opt] = val
    if missing:
        return None, "PARAM_MISSING：%s 缺 %s" % (
            template_id, ", ".join(missing))
    return params, None


def _render(template_id, params):
    """渲染单模板；失败返回 (None, reason)。"""
    try:
        out = template_registry.render_template(template_id, params)
    except template_registry.UnsupportedTemplateError as exc:
        return None, str(exc.reason)
    except Exception as exc:  # 渲染链路异常（fail-closed）
        return None, "RENDER_FAILED：%s" % exc
    return out, None


def bind(strategy, context_vars=None):
    """候选策略 → 模板绑定预览。

    返回：
      {"status": "BOUND", "template_id", "template_hash",
       "estimated_commands", "verify_commands", "rollback"}
      或 {"status": "UNSUPPORTED_TEMPLATE", "reason", ...}（参考思路）
    """
    tags = _strategy_tags(strategy)
    index = build_template_tags_index()
    hits = []
    for tag in tags:
        for tid in index.get(tag, []):
            if tid not in hits:
                hits.append(tid)
    if not hits:
        return {
            "status": "UNSUPPORTED_TEMPLATE",
            "reason": "NO_TEMPLATE_MATCH：template_tags %s 无注册模板命中"
                      % tags,
            "template_tags": tags,
        }
    # 组合命中（>1 模板）时优先走组合试点；否则取首个命中
    if len(hits) > 1 and set(tags) >= {COMBO_TAG_GRE, COMBO_TAG_IPSEC}:
        return bind_combo_gre_ipsec(strategy, context_vars or {})
    tid = hits[0]
    params, err = _fill_params(tid, context_vars or {})
    if err:
        return {"status": "UNSUPPORTED_TEMPLATE", "reason": err,
                "template_tags": tags, "template_id": tid}
    out, err = _render(tid, params)
    if err:
        return {"status": "UNSUPPORTED_TEMPLATE", "reason": err,
                "template_tags": tags, "template_id": tid}
    commands = out["commands"]
    return {
        "status": "BOUND",
        "template_id": tid,
        "template_hash": proposal_mod.template_commands_hash(commands),
        "estimated_commands": commands,
        "verify_commands": out["verify_commands"],
        "rollback": out["rollback"],
    }


def bind_combo_gre_ipsec(strategy, context_vars=None):
    """GRE over IPsec 组合试点（GRE 隧道 + IPsec 提议/策略/绑定）。

    组合口径：estimated_commands = GRE 模板命令 + IPsec 模板命令的
    确定性拼接（顺序固定）；任一模板失败 → UNSUPPORTED_TEMPLATE。
    仅参考展示，不进入提案链路。
    """
    tags = _strategy_tags(strategy)
    if not {COMBO_TAG_GRE, COMBO_TAG_IPSEC} <= set(tags):
        return {
            "status": "UNSUPPORTED_TEMPLATE",
            "reason": "COMBO_TAGS_MISSING：组合试点需 template_tags 同时"
                      "含 %s 与 %s（实际 %s）" % (
                          COMBO_TAG_GRE, COMBO_TAG_IPSEC, tags),
        }
    # tag → 已注册模板 id（经只读索引解析；此前误把 tag 当模板 id）
    index = build_template_tags_index()
    parts = []
    for tag in (COMBO_TAG_GRE, COMBO_TAG_IPSEC):
        tid = (index.get(tag) or [None])[0]
        if not tid:
            return {"status": "UNSUPPORTED_TEMPLATE",
                    "reason": "TEMPLATE_NOT_REGISTERED：%s 无已注册模板" % tag,
                    "template_tags": tags}
        params, err = _fill_params(tid, context_vars or {})
        if err:
            return {"status": "UNSUPPORTED_TEMPLATE", "reason": err,
                    "template_id": tid, "template_tags": tags}
        out, err = _render(tid, params)
        if err:
            return {"status": "UNSUPPORTED_TEMPLATE", "reason": err,
                    "template_id": tid, "template_tags": tags}
        parts.append({
            "template_id": tid,
            "commands": out["commands"],
            "verify_commands": out["verify_commands"],
            "rollback": out["rollback"],
        })
    estimated = []
    for p in parts:
        estimated.extend(p["commands"])
    return {
        "status": "BOUND",
        "combo": "gre_over_ipsec",
        "template_ids": [p["template_id"] for p in parts],
        "template_hash": proposal_mod.template_commands_hash(estimated),
        "estimated_commands": estimated,
        "verify_commands": [c for p in parts
                           for c in p["verify_commands"]],
        "rollback": "；".join(p["rollback"] for p in parts),
        "note": "组合试点预览：命令为两模板确定性拼接；"
                "人工选定后才可进入提案链路（门禁不放宽）",
    }


def build_proposal_binding(strategy, context_vars=None,
                           plan_hash="", config_sha256=""):
    """人工选定策略后的四元组绑定（仅产出绑定 dict，不建提案）。

    template_hash = render_template 渲染命令哈希（与
    proposal.template_commands_hash 同口径）；plan_hash / config_sha256
    由调用方（权威规划 / 配置快照）提供。
    """
    bound = bind(strategy, context_vars)
    if bound.get("status") != "BOUND":
        raise BinderError(
            "策略未绑定模板（%s），不得进入提案链路" % bound.get("reason"))
    return {
        "template_id": bound["template_id"],
        "template_hash": bound["template_hash"],
        "plan_hash": plan_hash or "",
        "config_sha256": config_sha256 or "",
        "estimated_commands": bound["estimated_commands"],
        "verify_commands": bound["verify_commands"],
        "rollback": bound["rollback"],
    }
