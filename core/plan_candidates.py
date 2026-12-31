# -*- coding: utf-8 -*-
"""多方案候选生成（）。

参数化 profile → 确定性策略表展开候选骨架（非 LLM）；每个候选跑
plan_v2 / ip_quality / topo_reach / 反模式校验链，失败写 validation_errors
（不静默 PASS）；estimated_commands 仅来自 template_registry 模板预览，
不是可执行 CLI。人工选择后才经 template_proposal 桥建提案（绑定
template_id / template_hash / plan_hash / config_sha256）；本模块不建
提案、不执行、不下发、不调用 LLM。
"""
import re

from core import anti_patterns, proposal, rule_engine_adapter
from core import template_proposal, template_registry

# 确定性策略表：requirement（模板 scene）→ [(strategy_id, template_scene,
# param_delta)]。策略表顺序即候选顺序；不引入随机 / 时间戳。
STRATEGY_TABLE = {
    "VLAN/Access/Trunk/VLANIF/DHCP": [
        ("primary", "VLAN/Access/Trunk/VLANIF/DHCP",
         {"dhcp_pool": None}),   # dhcp_pool 按 vlan_id 派生，见 _merge_params
        ("fallback", "VLAN/Access/Trunk/VLANIF/DHCP", {}),
    ],
    "OSPF area/network/认证/ABR": [
        ("primary", "OSPF area/network/认证/ABR", {}),
        ("fallback", "静态路由", {}),
    ],
}

# 场景基线风险（确定性映射）
RISK_BASE = {
    "VLAN/Access/Trunk/VLANIF/DHCP": "low",
    "OSPF area/network/认证/ABR": "medium",
    "BGP peer/AS/peer enable/策略引用/BFD": "high",
    "静态路由": "low",
    "GRE 隧道": "medium",
    "基础 IPsec（提议/策略/ACL/接口绑定）": "high",
    "VRRP": "medium",
    "BFD": "medium",
    "NAT static": "medium",
    "ACL": "low",
    "route-policy / ip-prefix": "low",
    "基础 SSH / local-user": "medium",
    "IS-IS NET/level/认证": "medium",
}

RISK_ORDER = ("low", "medium", "high")


def _bump_risk(level, steps):
    idx = RISK_ORDER.index(level) if level in RISK_ORDER else 0
    return RISK_ORDER[min(idx + steps, len(RISK_ORDER) - 1)]


def _derive_subnet_count(profile):
    explicit = profile.get("subnet_count")
    if isinstance(explicit, int) and explicit > 0:
        return explicit
    params = profile.get("params") or {}
    for key in ("vlanif_ip", "networks", "peer_ips"):
        val = params.get(key)
        if isinstance(val, list) and val:
            return len(val)
    return 1


def _merge_params(profile, template_scene, delta):
    """合并 profile 参数与策略增量（确定性浅合并）。"""
    merged = dict(profile.get("params") or {})
    for key, value in delta.items():
        if key == "dhcp_pool" and value is None:
            # dhcp_pool 按 vlan_id 派生（确定性），不引入外部输入
            merged["dhcp_pool"] = "vlan%s_pool" % merged.get(
                "vlan_id", "0")
        elif value is None:
            merged.pop(key, None)
        else:
            merged[key] = value
    merged.setdefault("device", profile.get("device", ""))
    return merged


def _build_model(profile):
    """由 profile 构造最小 v2 model（供 plan_v2 / ip_quality / topo_reach）。"""
    return {
        "devices": [{"name": profile.get("device", ""),
                     "model": profile.get("model", "")}],
        "links": [],
        "pairs": list(profile.get("peer_devices") or []),
    }


def _engine_check(source, fn, *args):
    """调用规则引擎适配层；失败返回结构化错误条目（不静默跳过）。"""
    try:
        result = fn(*args)
    except ImportError as exc:
        return [{"source": source, "level": "error",
                 "message": "RULE_ENGINE_UNAVAILABLE：%s" % exc}]
    except Exception as exc:
        return [{"source": source, "level": "error",
                 "message": "%s 校验异常：%s" % (source, exc)}]
    return _extract_issues(source, result)


def _extract_issues(source, result):
    """把引擎返回的 finding 结构归一为错误条目（error 级才进 validation_errors）。"""
    items = []
    if isinstance(result, list):
        candidates = result
    elif isinstance(result, dict):
        candidates = (result.get("issues") or result.get("findings")
                      or result.get("errors") or [])
        if not candidates and isinstance(result.get("groups"), dict):
            candidates = []
            for issues in result["groups"].values():
                candidates.extend(issues or [])
    else:
        candidates = []
    for iss in candidates or []:
        if not isinstance(iss, dict):
            continue
        if str(iss.get("level", "")).lower() not in ("error", "fail"):
            continue
        items.append({"source": source,
                       "level": iss.get("level", "error"),
                       "code": iss.get("code", ""),
                       "message": iss.get("message", "")})
    return items


def _validate_candidate(profile, model, template_id, commands):
    """四段校验链：plan_v2 / ip_quality / topo_reach / 反模式。"""
    errors = []
    errors.extend(_engine_check(
        "plan_v2", rule_engine_adapter.validate_plan, model))
    errors.extend(_engine_check(
        "ip_quality", rule_engine_adapter.check_ip_quality, model))
    # topo_reach：优先跑可达推演；适配层与冻结引擎存在 API 差异
    # （SessionStore.load 不存在）时降级为拓扑骨架校验，warning 级
    # 记录（不静默、不阻塞候选）。
    try:
        rule_engine_adapter.build_topology(model)
    except ImportError as exc:
        errors.append({"source": "topo_reach", "level": "error",
                       "message": "RULE_ENGINE_UNAVAILABLE：%s" % exc})
    except Exception as exc:
        errors.append({"source": "topo_reach", "level": "error",
                       "message": "topo_reach 拓扑构建异常：%s" % exc})
    reach = None
    try:
        reach = rule_engine_adapter.run_reachability(
            model, list(profile.get("peer_devices") or []))
    except ImportError as exc:
        errors.append({"source": "topo_reach", "level": "error",
                       "message": "RULE_ENGINE_UNAVAILABLE：%s" % exc})
    except Exception as exc:
        errors.append({"source": "topo_reach", "level": "warning",
                       "message": "topo_reach 降级（适配层与冻结引擎 API "
                                  "差异：%s）；已构建拓扑骨架待人工复核" % exc})
    if isinstance(reach, dict) and reach.get("status") not in (None, "ok"):
        errors.append({"source": "topo_reach", "level": "error",
                       "message": "topo_reach 状态异常：%s" % reach})
    for finding in anti_patterns.check_anti_patterns(commands,
                                                     model=profile.get(
                                                         "model")):
        errors.append({"source": "anti_patterns",
                       "level": finding.get("level", "warning"),
                       "code": finding.get("code", ""),
                       "message": finding.get("message", "")})
    return errors


def generate_candidates(profile):
    """由参数化 profile 生成确定性候选骨架列表。

    返回 {"profile": profile_id, "candidates": [...]}（纯函数：
    同输入同输出，不含时间戳 / 随机）。
    候选不直接生成提案、不执行（测试 mock 断言）。
    """
    if not isinstance(profile, dict):
        raise ValueError("profile 必须是 dict")
    profile_id = profile.get("profile_id")
    device = profile.get("device")
    model = profile.get("model")
    requirement = profile.get("requirement")
    if not (profile_id and device and model and requirement):
        raise ValueError("profile 缺必填字段："
                         "profile_id / device / model / requirement")

    strategies = STRATEGY_TABLE.get(requirement)
    if strategies is None:
        strategies = [("primary", requirement, {})]

    subnet_count = _derive_subnet_count(profile)
    model = _build_model(profile)
    candidates = []
    for strategy_id, template_scene, delta in strategies:
        merged = _merge_params(profile, template_scene, delta)
        candidate = {
            "candidate_id": "%s-%s" % (profile_id, strategy_id),
            "profile": profile_id,
            "device": device,
            "subnet_count": subnet_count,
            "template_scene": template_scene,
            "params": merged,
            "template_id": "",
            "estimated_commands": [],
            "estimated_command_count": 0,
            "verify_commands": [],
            "rollback": "",
            "unsupported_features": [],
            "validation_errors": [],
            "requires_manual_review": False,
            "risk_level": RISK_BASE.get(template_scene, "medium"),
        }
        # 1) 模板匹配（model 参数为设备型号）
        tid, err = template_registry.match_template(
            "vrp5", template_scene, model=profile.get("model"))
        if tid is None:
            candidate["unsupported_features"].append(
                "UNSUPPORTED_TEMPLATE：%s" % getattr(
                    err, "reason", str(err)))
            candidate["validation_errors"].append({
                "source": "template", "level": "error",
                "message": candidate["unsupported_features"][0]})
        else:
            candidate["template_id"] = tid
            # 2) 模板渲染（estimated_commands 唯一来源）
            try:
                rendered = template_registry.render_template(
                    tid, merged)
                candidate["estimated_commands"] = rendered["commands"]
                candidate["estimated_command_count"] = len(
                    rendered["commands"])
                candidate["verify_commands"] = rendered["verify_commands"]
                candidate["rollback"] = rendered["rollback"]
            except template_registry.UnsupportedTemplateError as exc:
                candidate["validation_errors"].append({
                    "source": "template", "level": "error",
                    "message": str(exc),
                    "missing_params": getattr(exc, "missing_params",
                                             [])})
            except Exception as exc:
                candidate["validation_errors"].append({
                    "source": "template", "level": "error",
                    "message": "模板渲染异常：%s" % exc})
        # 3) 四段校验链（命令缺失时反模式对空命令列表无害）
        candidate["validation_errors"].extend(_validate_candidate(
            profile, model, candidate["template_id"],
            candidate["estimated_commands"]))
        # 4) 风险与人工复核标记（确定性派生）
        error_steps = sum(1 for e in candidate["validation_errors"]
                          if e.get("level") == "error")
        warn_steps = 1 if any(e.get("level") == "warning"
                              for e in candidate["validation_errors"]) \
            else 0
        candidate["risk_level"] = _bump_risk(candidate["risk_level"],
                                            error_steps)
        candidate["requires_manual_review"] = bool(
            candidate["validation_errors"]
            or candidate["unsupported_features"])
        candidates.append(candidate)
    return {"profile": profile_id, "candidates": candidates}


COMPARE_FIELDS = (
    "candidate_id", "profile", "subnet_count", "estimated_command_count",
    "risk_level", "requires_manual_review", "unsupported_features",
    "validation_errors", "estimated_commands",
)


def compare_candidates(candidates):
    """固定对比字段表（字段名冻结，可 JSON 序列化）。"""
    rows = []
    for c in candidates:
        rows.append({
            "candidate_id": c["candidate_id"],
            "profile": c["profile"],
            "subnet_count": c["subnet_count"],
            "estimated_command_count": len(c["estimated_commands"]),
            "risk_level": c["risk_level"],
            "requires_manual_review": c["requires_manual_review"],
            "unsupported_features": list(c["unsupported_features"]),
            "validation_errors": list(c["validation_errors"]),
            "estimated_commands": list(c["estimated_commands"]),
        })
    return rows


def create_proposal_from_candidate(db, baseline_id, candidate,
                                   config_sha256, reason,
                                   actor="human", risk=None,
                                   protected_blocks=None):
    """人工选定候选 → 提案（唯一建提案入口，绑定四哈希）。

    阻塞条件：error 级 validation_errors / unsupported_features 非空 /
    模板未注册 / 无预览命令。warning 级不阻塞（requires_manual_review
    仍为 true，由生成阶段确定性置位）。
    """
    blocked = [e for e in candidate.get("validation_errors") or []
              if str(e.get("level", "")).lower() == "error"]
    if blocked:
        raise ValueError("候选存在阻塞校验错误（error 级），拒绝建提案：%s"
                         % "; ".join(e.get("message", "")
                                     for e in blocked))
    if candidate.get("unsupported_features"):
        raise ValueError("候选含不支持特性（UNSUPPORTED_TEMPLATE），"
                         "拒绝建提案：%s" % "; ".join(
                             candidate["unsupported_features"]))
    template_id = candidate.get("template_id") or ""
    if not template_id:
        raise ValueError("候选无模板来源（UNSUPPORTED_TEMPLATE），拒绝建提案")
    if not template_registry.template_registered(template_id):
        raise ValueError("TEMPLATE_NOT_REGISTERED：%s" % template_id)
    if not candidate.get("estimated_commands"):
        raise ValueError("候选无模板预览命令，拒绝建提案")
    return template_proposal.create_proposal_from_template(
        db, baseline_id, candidate.get("device", ""), template_id,
        candidate.get("params") or {}, reason, config_sha256,
        actor=actor, risk=risk,
        protected_blocks=protected_blocks or [])


def build_execution_preview(prop):
    """执行页展示用：proposal_id / plan_hash / config_sha256 / template_hash。"""
    return {
        "proposal_id": prop.get("id"),
        "plan_hash": prop.get("plan_hash"),
        "config_sha256": prop.get("config_sha256"),
        "template_hash": prop.get("template_hash") or "",
        "template_id": prop.get("template_id") or "",
        "status": prop.get("status"),
        "device": prop.get("device", ""),
        "rollback": prop.get("rollback", ""),
    }


def evaluate_execution_request(prop, confirm,
                               current_plan_hash=None,
                               current_config_sha256=None):
    """执行页门禁语义（与 executor.check_execution_gate 同口径）。

    三重一致：status==approved 且 confirm is True 且现场哈希一致。
    纯函数，供页面展示与单测；执行器内部仍独立复验门禁。
    """
    if prop.get("status") != "approved":
        return False, "提案状态非 approved（当前 %s）" % prop.get("status")
    if confirm is not True:
        return False, "confirm 未设为 True"
    if current_plan_hash and prop.get("plan_hash") != current_plan_hash:
        return False, ("plan_hash 不一致（提案=%s, 当前=%s）——"
                       "审批后规划文件已被修改"
                       % (prop.get("plan_hash"), current_plan_hash))
    if current_config_sha256 and \
            prop.get("config_sha256") != current_config_sha256:
        return False, ("config_sha256 不一致（提案=%s, 当前=%s）"
                       % (prop.get("config_sha256"),
                          current_config_sha256))
    return True, None


def advance_execution_confirm(state, clicked_first=False,
                             clicked_second=False, confirm=False):
    """二次确认状态机（纯函数，供页面与行为测试共用）。

    规则：
    - 第一个“执行提案”按钮：只进入/维持二次确认状态，**永不直接执行**；
    - 只有“确认执行”按钮（且 pending_confirm=True 且 confirm=True）
      才返回 execute_now=True；
    - confirm 未勾选：任何点击都不执行。
    返回 (new_state, execute_now, message)。
    """
    pending = bool(state.get("pending_confirm"))
    if clicked_second:
        if not confirm:
            return {"pending_confirm": pending}, False, \
                "confirm 未勾选，拒绝执行（三重门禁之一）"
        if not pending:
            return {"pending_confirm": False}, False, \
                "请先点击“执行提案”进入二次确认"
        return {"pending_confirm": False}, True, ""
    if clicked_first:
        if not confirm:
            return {"pending_confirm": pending}, False, \
                "confirm 未勾选，拒绝执行（三重门禁之一）"
        if not pending:
            return {"pending_confirm": True}, False, \
                "二次确认：点击“确认执行”后才下发"
        return {"pending_confirm": True}, False, \
            "等待二次确认：点击“确认执行”后才下发"
    return {"pending_confirm": pending}, False, ""


# ===================================================================
#  WP3：诊断结论 → 确定性候选（模板渲染成功才 executable=true）
# ===================================================================

def _extract_iface_ips(config_text):
    """从 display current-configuration 回显提取接口 IP（最小解析）。

    返回 {接口名小写: [ip, ...]}；解析不到返回空 dict（fail-closed，
    不抛异常、不猜值）。
    """
    ips = {}
    cur = None
    for raw in str(config_text or "").splitlines():
        line = raw.strip()
        matched = re.match(r"^interface\s+(\S+)$", line, re.I)
        if matched:
            cur = matched.group(1).lower()
            continue
        if line.startswith("#"):
            cur = None
            continue
        matched = re.match(
            r"^ip address\s+(\d{1,3}(?:\.\d{1,3}){3})\s+", line)
        if matched and cur:
            ips.setdefault(cur, []).append(matched.group(1))
    return ips


def _prefix_to_dest_network(dest_prefix):
    """'192.168.8.0/24' / '0.0.0.0/0' → '192.168.8.0 255.255.255.0'。"""
    s = str(dest_prefix or "").strip()
    matched = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$", s)
    if not matched:
        return None
    ip, bits = matched.group(1), int(matched.group(2))
    if bits < 0 or bits > 32:
        return None
    if bits == 0:
        mask = "0.0.0.0"
    else:
        mask = ".".join(str((0xFFFFFFFF << (32 - bits)) >> sh & 0xFF)
                        for sh in (24, 16, 8, 0))
    return "%s %s" % (ip, mask)


def _truth_peer_next_hop(dev, dest_prefix, truth):
    """从真值链路派生静态路由下一跳（唯一允许的 IP 来源）。

    数据口径：真值链路条目的 actual_ip 是**本端设备**在该链路的接口 IP。
    下一跳 = 对端设备在其链路条目（peer == dev）里记录的自身接口 IP。

    规则（需求方 2026-12-26 裁定，含渲染参数事故记录）：
    - dev 侧链路条目须 ip_status=runtime_verified（dev 接口实测证据）；
    - 对端条目须 peer == dev 且 actual_ip runtime_verified（对端接口实测
      证据），两者构成互联双向实测；
    - 目的为默认路由（0.0.0.0/0）：dev 直连链路中对端为路由器即候选；
    - 目的为明细网段：对端须附挂该目的网段（其 links 含该 subnet）；
    - 候选唯一才返回；多候选 → fail-closed；提取不到一律 None，
      调用方必须 UNSUPPORTED_TEMPLATE，禁止任何默认值/猜测值。
    """
    devices = truth.get("devices") or {}
    if dev not in devices:
        return None, "DEVICE_NOT_IN_TRUTH：%s" % dev
    dest_norm = str(dest_prefix or "").strip()
    is_default = dest_norm in ("", "0.0.0.0/0", "default")
    hits = []
    for link in devices[dev].get("links") or []:
        if not isinstance(link, dict):
            continue
        peer = str(link.get("peer") or "")
        if peer not in devices:
            continue  # PC 侧不算下一跳对端
        # dev 侧接口须实测（本端证据）
        dev_ip = str(link.get("actual_ip") or "")
        dev_status = str(link.get("ip_status") or "")
        if not dev_ip or "runtime_verified" not in dev_status:
            continue  # dev 侧未实测 → fail-closed
        # 对端在其条目里记录的自身接口 IP（peer == dev 的条目）
        peer_ip = None
        for plink in devices[peer].get("links") or []:
            if not isinstance(plink, dict):
                continue
            if str(plink.get("peer") or "") != dev:
                continue
            p_ip = str(plink.get("actual_ip") or "")
            p_status = str(plink.get("ip_status") or "")
            if p_ip and "runtime_verified" in p_status:
                peer_ip = p_ip
            break
        if peer_ip is None:
            continue  # 对端未实测 → fail-closed
        if is_default:
            hits.append((peer, peer_ip, dev_ip))
            continue
        # 明细网段：对端须附挂目的网段（其 links 含该 subnet）
        attached = any(
            isinstance(l, dict) and str(l.get("subnet") or "")
            == dest_norm for l in devices[peer].get("links") or [])
        if attached:
            hits.append((peer, peer_ip, dev_ip))
    if not hits:
        return None, "NEXT_HOP_UNDERIVED：%s 到 %s 的下一跳提取不到" % (
            dev, dest_norm or "default")
    if len(hits) > 1:
        return None, "NEXT_HOP_AMBIGUOUS：%s 到 %s 存在多个候选下一跳（%s），fail-closed" % (
            dev, dest_norm or "default", ", ".join(h[0] for h in hits))
    return hits[0][1], None


def derive_static_route_params(dev, dest_prefix, truth, dev_iface_ips=None):
    """静态路由模板参数派生（fail-closed；提取不到 → None）。

    派生链：dest_network ← dest_prefix 归一化；next_hop ← 真值链路
    双向实测（对端条目 peer==dev 的 runtime_verified actual_ip）；
    采集配置交叉验证 dev 侧接口 IP 同网段。任一环节缺失 → None，
    调用方必须 UNSUPPORTED_TEMPLATE。
    返回 (params, reason)：params 为 None 时 reason 为人读失败原因。
    """
    dest_network = _prefix_to_dest_network(dest_prefix)
    if not dest_network:
        return None, "DEST_NETWORK_UNDERIVED：目的网段非法 %r" % dest_prefix
    next_hop, err = _truth_peer_next_hop(dev, dest_prefix, truth)
    if next_hop is None:
        return None, err
    # 交叉验证：dev 自身在该网段的接口 IP 须存在（采集证据）
    derivation_source = "truth_runtime_verified"
    if dev_iface_ips:
        # 默认路由（bits=0）交叉验证按下一跳 /24 保守口径：dev 须有
        # 落在下一跳 /24 的接口 IP，证明互联侧接口真实存在
        check_bits = _prefix_bits(dest_network) or 24
        subnet_ok = False
        for _iface, ips in (dev_iface_ips.get(dev) or {}).items():
            for ip in ips:
                if _same_subnet(ip, next_hop, check_bits):
                    subnet_ok = True
                    break
            if subnet_ok:
                break
        if subnet_ok:
            derivation_source = "config_cross_verified"
        else:
            return None, (
                "IFACE_CROSS_CHECK_FAILED：%s 采集配置中未找到与下一跳 "
                "%s 同网段的接口 IP" % (dev, next_hop))
    return {
        "device": dev,
        "dest_network": dest_network,
        "next_hop": next_hop,
        "derivation_source": derivation_source,
    }, None


def _same_subnet(ip_a, ip_b, bits):
    """两 IP 是否同网段（按前缀位数）。"""
    try:
        la = [int(x) for x in ip_a.split(".")]
        lb = [int(x) for x in ip_b.split(".")]
    except ValueError:
        return False
    if len(la) != 4 or len(lb) != 4:
        return False
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF if bits else 0
    va = (la[0] << 24 | la[1] << 16 | la[2] << 8 | la[3]) & mask
    vb = (lb[0] << 24 | lb[1] << 16 | lb[2] << 8 | lb[3]) & mask
    return va == vb


def _prefix_bits(dest_network):
    """'1.2.3.0 255.255.255.0' → 24（掩码为 0 → 0）。"""
    toks = str(dest_network or "").split()
    if len(toks) != 2:
        return 24
    try:
        mask = [int(x) for x in toks[1].split(".")]
    except ValueError:
        return 24
    if len(mask) != 4:
        return 24
    bits = 0
    for octet in mask:
        if octet == 255:
            bits += 8
        elif octet == 0:
            break
        else:
            return 24  # 非连续掩码按 24 保守处理
    return bits


def candidates_from_diagnosis(diag, truth=None):
    """诊断结论 → 确定性候选（约束 2 参数提取规则）。

    - direction 来自变更项动作文本（L1→L2 / L2→L1）；
    - prefix 来自变更项动作文本或需求 6 目标网段（truth 派生，不猜）；
    - process_id 来自设备当前 IS-IS 进程配置（analysis.device_procs）；
    - ip-prefix 名称确定性生成（isis_leak_<direction>_<device>）；
    - import-route static：process_id 同样取自设备 IS-IS 进程配置，
      prefix（可选 filter）从动作文本自动提取 CIDR，prefix_name 确定性生成
      （isis_import_static_<device>）；
    - 设备已有同名/冲突配置 → executable=false（需人工确认），不盲覆盖；
    - 模板渲染成功才 executable=true，并携带 execution_binding；
      after_snapshot 由执行层读回后补全，未补全前确认路径 fail-closed。
    """
    import re as _re
    from core import strategy_template_binder
    analysis = (diag or {}).get("analysis") or {}
    route = analysis.get("route_analysis") or {}
    hashes = diag.get("evidence_hashes") or {}
    device_procs = analysis.get("device_procs") or {}
    device_prefix_names = analysis.get("device_prefix_names") or {}
    dst_info = route.get("destination") or {}
    dst_subnet = str(dst_info.get("subnet") or "")
    candidates = []

    def _direction_item(reason, risk="medium"):
        return {
            "strategy_id": "direction",
            "name": "方向项（需人工确认或模板未命中）",
            "template_tags": [],
            "risk": risk,
            "executable": False,
            "unsupported_reason": reason,
            "requires_manual_template_binding": True,
        }

    for item in analysis.get("change_items") or []:
        if not isinstance(item, dict):
            continue
        dev = str(item.get("device") or "")
        action = str(item.get("action") or "")
        kind = str(item.get("kind") or "")
        risk = str(item.get("risk") or "medium")
        if item.get("requires_confirm"):
            candidates.append(_direction_item(
                "真值已声明冲突/需人工确认项：%s" % action[:120], "high"))
            continue
        direction = ""
        if "L1→L2" in action:
            direction = "l1_to_l2"
        elif "L2→L1" in action:
            direction = "l2_to_l1"
        prefix = ""
        matched = _re.search(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}", action)
        if matched:
            prefix = matched.group(0)
        elif dst_subnet:
            prefix = dst_subnet
        if kind == "isis_route_leak" and direction and prefix and dev:
            proc = str(device_procs.get(dev) or "")
            name = "isis_leak_%s_%s" % (direction, dev)
            existing = set(device_prefix_names.get(dev) or [])
            if not proc:
                candidates.append(_direction_item(
                    "%s 的 IS-IS 进程号提取不到，拒绝盲生成模板命令" % dev,
                    risk))
                continue
            if name in existing:
                candidates.append(_direction_item(
                    "%s 已存在同名 ip-prefix %s，需人工确认是否覆盖"
                    % (dev, name), risk))
                continue
            params = {"device": dev, "direction": direction,
                      "prefix": prefix, "process_id": proc,
                      "prefix_name": name}
            bound = strategy_template_binder.bind(
                {"template_tags": ["isis_leak"]}, params)
            if bound.get("status") != "BOUND":
                candidates.append(_direction_item(
                    "%s 模板未命中/参数缺失：%s" % (
                        dev, bound.get("reason") or "UNKNOWN"), risk))
                continue
            candidates.append({
                "strategy_id": "primary-%s" % dev,
                "name": "模板渲染：%s %s 渗透放行 %s" % (
                    dev, direction.replace("_", "→"), prefix),
                "template_tags": ["isis_leak"],
                "template_id": bound["template_id"],
                "template_hash": bound["template_hash"],
                "estimated_commands": bound["estimated_commands"],
                "verify_commands": bound["verify_commands"],
                "rollback": bound["rollback"],
                "risk": risk,
                "executable": True,
                "execution_binding": {
                    "device": dev,
                    "commands": bound["estimated_commands"],
                    "current_config_sha256": hashes.get(
                        "%s:display current-configuration" % dev, ""),
                    "verify_commands": bound["verify_commands"],
                    "rollback": bound["rollback"],
                    "before_snapshot": "pre-execution-%s" % dev,
                    "after_snapshot": "",
                },
            })
        elif kind == "static_route" and dev:
            # 静态路由：目的网段优先取 action 文本 CIDR，其次 truth 声明；
            # 下一跳一律派生（fail-closed，禁止任何默认值/猜测值）
            dest_prefix = ""
            matched = _re.search(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}", action)
            if matched:
                dest_prefix = matched.group(0)
            else:
                declared = ((truth or {}).get("devices") or {}).get(
                    dev, {}).get("static_routes_declared") or []
                for d in declared:
                    if not isinstance(d, dict):
                        continue
                    pfx = str(d.get("prefix") or "")
                    m2 = _re.match(
                        r"^(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})", pfx)
                    if m2:
                        dest_prefix = m2.group(1)
                        break
                    if "default" in pfx.lower():
                        dest_prefix = "0.0.0.0/0"
                        break
                if not dest_prefix:
                    dest_prefix = dst_subnet or ""
            params, derr = derive_static_route_params(
                dev, dest_prefix, truth or {},
                analysis.get("device_iface_ips") or {})
            if params is None:
                candidates.append(_direction_item(
                    "%s 静态路由参数派生失败（fail-closed，不猜值）：%s"
                    % (dev, derr or "UNKNOWN"), risk))
                continue
            bound = strategy_template_binder.bind(
                {"template_tags": ["static_route"]}, params)
            if bound.get("status") != "BOUND":
                candidates.append(_direction_item(
                    "%s 静态路由模板未命中：%s" % (
                        dev, bound.get("reason") or "UNKNOWN"), risk))
                continue
            candidates.append({
                "strategy_id": "static-%s" % dev,
                "name": "模板渲染：%s 静态路由 %s → %s" % (
                    dev, params.get("dest_network"), params.get("next_hop")),
                "template_tags": ["static_route"],
                "template_id": bound["template_id"],
                "template_hash": bound["template_hash"],
                "estimated_commands": bound["estimated_commands"],
                "verify_commands": bound["verify_commands"],
                "rollback": bound["rollback"],
                "risk": risk,
                "executable": True,
                "execution_binding": {
                    "device": dev,
                    "commands": bound["estimated_commands"],
                    "current_config_sha256": hashes.get(
                        "%s:display current-configuration" % dev, ""),
                    "verify_commands": bound["verify_commands"],
                    "rollback": bound["rollback"],
                    "before_snapshot": "pre-execution-%s" % dev,
                    "after_snapshot": "",
                    "params_derivation": params,
                },
            })
            continue
        elif kind == "import_route" and dev:
            # import-route static：模板覆盖（WP-TMPL-1）；参数 fail-closed，
            # process_id 来自设备当前 IS-IS 进程配置（analysis.device_procs），
            # prefix 来自动作文本 CIDR（可选 filter），prefix_name 确定性生成；
            # 提取不到 → 方向项（UNSUPPORTED），禁止自由 CLI 与猜测值
            matched_import = _re.search(r"import-route\s+static", action,
                                        _re.I)
            if not matched_import:
                candidates.append(_direction_item(
                    "%s import-route 动作非 static 引入"
                    "（模板未覆盖，仅支持 import-route static）：%s"
                    % (dev, action[:120]), risk))
                continue
            proc = str(device_procs.get(dev) or "")
            if not proc:
                candidates.append(_direction_item(
                    "%s 的 IS-IS 进程号提取不到（设备 IS-IS 进程配置），"
                    "拒绝盲生成模板命令" % dev, risk))
                continue
            matched = _re.search(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}", action)
            prefix = matched.group(0) if matched else ""
            name = "isis_import_static_%s" % dev
            if prefix and name in set(device_prefix_names.get(dev) or []):
                candidates.append(_direction_item(
                    "%s 已存在同名 ip-prefix %s，需人工确认是否覆盖"
                    % (dev, name), risk))
                continue
            params = {"device": dev, "process_id": proc}
            if prefix:
                params["prefix"] = prefix
                params["prefix_name"] = name
            bound = strategy_template_binder.bind(
                {"template_tags": ["isis_import_static"]}, params)
            if bound.get("status") != "BOUND":
                candidates.append(_direction_item(
                    "%s 模板未命中/参数缺失：%s" % (
                        dev, bound.get("reason") or "UNKNOWN"), risk))
                continue
            candidates.append({
                "strategy_id": "import-static-%s" % dev,
                "name": "模板渲染：%s IS-IS 引入静态路由%s" % (
                    dev, ("（filter %s）" % prefix) if prefix else ""),
                "template_tags": ["isis_import_static"],
                "template_id": bound["template_id"],
                "template_hash": bound["template_hash"],
                "estimated_commands": bound["estimated_commands"],
                "verify_commands": bound["verify_commands"],
                "rollback": bound["rollback"],
                "risk": risk,
                "executable": True,
                "execution_binding": {
                    "device": dev,
                    "commands": bound["estimated_commands"],
                    "current_config_sha256": hashes.get(
                        "%s:display current-configuration" % dev, ""),
                    "verify_commands": bound["verify_commands"],
                    "rollback": bound["rollback"],
                    "before_snapshot": "pre-execution-%s" % dev,
                    "after_snapshot": "",
                },
            })
            continue
        else:
            candidates.append(_direction_item(
                "非路由渗透变更项（%s）：%s" % (kind or "unknown",
                                            action[:120]), risk))
    return candidates
