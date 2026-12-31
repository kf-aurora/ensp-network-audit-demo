# -*- coding: utf-8 -*-
"""1 约束驱动规划预分配（约束池 → 草稿 + 冲突报告 + 占用表）。

硬边界（docs/phase10b_contract.md §A）：
- 约束池不完整（CONSTRAINT_MISSING）或存在冲突时禁止自由生成网段、禁止
  promote（fail-closed）；
- 草稿只落 plans/v2/drafts/；promote 仅 confirmed=True 人工触发，且必须先
  通过冲突/缺失复核（侧车状态文件缺失即拒绝提升）；
- 引擎侧只读复用（rule_engine_adapter.validate_plan /
  check_ip_quality），引擎不可用降级为 warning，不静默当通过；
- 纯标准库 ipaddress 顺序/贪心分配，无第三方硬依赖，无 LLM / 网络 / CLI。
"""
import ipaddress
import itertools
import json
import math
import re
from pathlib import Path

import yaml

from core import requirement_parser
from core import rule_engine_adapter

DRAFT_DIR = requirement_parser.DRAFT_DIR      # plans/v2/drafts
ALLOC_STATE_SUFFIX = ".alloc.json"

DOC_PREFIX_V6 = ipaddress.ip_network("2001:db8::/32")

# 冲突码（与契约 §A.3 一一对应）
CODE_MISSING = "CONSTRAINT_MISSING"
CODE_INVALID = "CONSTRAINT_INVALID"
CODE_SUBNET_OVERLAP = "SUBNET_OVERLAP"
CODE_IP_DUPLICATE = "IP_DUPLICATE"
CODE_GATEWAY_CONFLICT = "GATEWAY_CONFLICT"
CODE_VLAN_DUPLICATE = "VLAN_DUPLICATE"
CODE_AREA_BOUNDARY = "AREA_BOUNDARY"
CODE_POOL_EXHAUSTED = "POOL_EXHAUSTED"
CODE_PRECHECK_ERROR = "PRECHECK_ERROR"

V2_EMPTY_SECTIONS = {
    "isis": [], "bgp": [], "vrrp": [], "bfd_sessions": [],
    "nat_static": [], "static_routes": [],
    "policy_objects": {"ip_prefix": [], "acl": [], "route_policy": []},
}


class AllocatorError(RuntimeError):
    """约束池非法或提升被拒（fail-closed）。"""


def _conflict(code, message, affected=None, suggestion=""):
    return {"code": code, "message": message,
            "affected": list(affected or []), "suggestion": suggestion}


def _parse_exclusions(exclusions):
    """排除项 → set of IP 字符串（支持裸 IP 与 CIDR 展开）。"""
    out = set()
    for item in exclusions or []:
        if not isinstance(item, str) or not item.strip():
            continue
        try:
            net = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError:
            try:
                out.add(ipaddress.ip_address(item.strip()).compressed)
            except ValueError:
                continue  # 非法条目忽略（输入质量由调用方负责）
            continue
        if net.prefixlen == net.max_prefixlen:
            out.add(net.network_address.compressed)
        else:
            for addr in net.hosts():
                out.add(addr.compressed)
    return out


def _parse_vlan_range(text):
    """'100-200' / '100,105-110' → 升序去重 VLAN ID 列表。非法抛 ValueError。"""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("vlan_range 非法：%r" % (text,))
    ids = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^(\d+)-(\d+)$", part)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
        else:
            m = re.match(r"^(\d+)$", part)
            if not m:
                raise ValueError("vlan_range 段非法：%r" % part)
            lo = hi = int(m.group(1))
        if not (1 <= lo <= 4094 and 1 <= hi <= 4094 and lo <= hi):
            raise ValueError("vlan_range 越界（1-4094）：%r" % part)
        ids.update(range(lo, hi + 1))
    return sorted(ids)


def _carve(network, count, min_prefix=24):
    """把 network 顺序等分为 count 个子网（前缀按 ceil(log2(count)) 加长）。

    count<=1 时原样返回 [network]；无法细分时抛 ValueError（调用方转
    POOL_EXHAUSTED）。
    """
    if count <= 1:
        return [network]
    extra = int(math.ceil(math.log2(count)))
    new_prefix = network.prefixlen + extra
    if new_prefix > network.max_prefixlen or new_prefix < min_prefix:
        raise ValueError("无法细分 %s 为 %d 段" % (network, count))
    try:
        return list(itertools.islice(
            network.subnets(new_prefix=new_prefix), count))
    except ValueError as exc:
        raise ValueError("无法细分 %s：%s" % (network, exc))


def _pick_usable(net, exclusions, n):
    """顺序取 net 前 n 个不在排除项内的可用地址（跳过网络/广播）。"""
    out = []
    for addr in net.hosts():
        if addr.compressed in exclusions:
            continue
        out.append(addr)
        if len(out) >= n:
            break
    return out


def _covering_net(nets):
    """求覆盖 nets 的最小网段（引擎口径：OSPF area network 须覆盖
    该设备全部接口 IP，故多子网时聚合为共同覆盖网段）。

    从主机前缀逐级 supernet，直到同时包含 lo 与 hi；避免 strict=False
    向下取整把高位地址排除在外。
    """
    if not nets:
        return None
    if len(nets) == 1:
        return nets[0]
    lo = min(n.network_address for n in nets)
    hi = max(n.broadcast_address for n in nets)
    net = ipaddress.ip_network(lo)
    for _ in range(nets[0].max_prefixlen):
        if lo in net and hi in net:
            return net
        net = net.supernet()
    return net


def _check_doc_v6(prefix_str):
    """IPv6 前缀必须落在 2001:db8::/32 文档段（合成口径）。"""
    net = ipaddress.ip_network(prefix_str, strict=False)
    if not DOC_PREFIX_V6.overlaps(net):
        raise AllocatorError(
            "IPv6 前缀 %s 不在合成文档段 2001:db8::/32 内"
            "（防误配真实段）" % prefix_str)


def allocate(constraints, topo_skeleton=None):
    """约束池 → 分配结果（纯函数：同输入同输出，无时间戳/随机）。

    返回 dict：ok / constraint_status / missing / draft / conflict_report /
    occupancy / notes / precheck
    """
    if not isinstance(constraints, dict):
        raise AllocatorError("constraints 必须是 dict")
    if topo_skeleton is not None and not isinstance(topo_skeleton, dict):
        raise AllocatorError("topo_skeleton 必须是 dict 或 None")

    conflicts = []
    notes = []
    missing = []
    occupancy = []          # {subnet, gateway, addresses, purpose, owner}
    allocated_nets = []     # [(network, purpose, owner)]
    ip_owner = {}           # ip -> (purpose, owner)
    vlan_owner = {}         # vlan_id -> owner
    area_nets = {}          # network str -> set(area_id)

    # ---- 1. 约束池完整性（CONSTRAINT_MISSING） ----
    address_pools = constraints.get("address_pools") or []
    link_prefixes = constraints.get("link_prefixes") or []
    vlan_range = constraints.get("vlan_range")
    ospf_rules = constraints.get("ospf_area_rules") or []
    exclusions = _parse_exclusions(constraints.get("exclusions"))
    ipv6_cfg = constraints.get("ipv6") or {}
    name = constraints.get("name") or "constraint_draft"

    if not address_pools:
        missing.append("address_pools（业务网段池缺失，禁止自由生成网段）")
    if not link_prefixes:
        missing.append("link_prefixes（互联链路前缀池缺失）")
    if vlan_range is not None:
        try:
            _parse_vlan_range(vlan_range)
        except ValueError as exc:
            missing.append(str(exc))
    if missing:
        return {
            "ok": False,
            "constraint_status": CODE_MISSING,
            "missing": missing,
            "draft": _empty_draft(name, notes),
            "conflict_report": conflicts,
            "occupancy": [],
            "notes": notes,
            "precheck": None,
        }

    # ---- 2. 需求统计（骨架可选） ----
    skeleton_links = []
    skeleton_devices = []
    skeleton_vlans = []
    business_count = 0
    if isinstance(topo_skeleton, dict):
        skeleton_links = topo_skeleton.get("links") or []
        skeleton_devices = topo_skeleton.get("devices") or []
        skeleton_vlans = topo_skeleton.get("vlans") or []
        business_count = int(topo_skeleton.get("business_subnet_count")
                             or 0)

    # ---- 3. 互联链路段（贪心切 /30；prefer_31 时切 /31） ----
    link_need = max(len(skeleton_links), 1)
    link_subnets = []       # [(network, purpose, owner)]
    for spec in link_prefixes:
        if isinstance(spec, dict):
            prefix_str = spec.get("cidr") or ""
            prefer_31 = bool(spec.get("prefer_31"))
        else:
            prefix_str = str(spec)
            prefer_31 = False
        try:
            net = ipaddress.ip_network(prefix_str, strict=False)
        except ValueError as exc:
            conflicts.append(_conflict(
                CODE_INVALID,
                "链路前缀非法 %r：%s" % (prefix_str, exc),
                affected=[prefix_str],
                suggestion="修正为合法 CIDR（如 203.0.113.0/24）"))
            continue
        unit = 31 if prefer_31 else 30
        if net.version != 4 or net.prefixlen > unit:
            conflicts.append(_conflict(
                CODE_INVALID,
                "链路前缀 %s 无法按 /%d 切分（版本或前缀非法）"
                % (net, unit),
                affected=[str(net)],
                suggestion="使用 /24 或更短前缀的 IPv4 池"))
            continue
        carved = []
        for sub in net.subnets(new_prefix=unit):
            if len(_pick_usable(sub, exclusions, 2)) < 2:
                continue  # 网段可用端点不足（排除项占用）：跳过，不猜
            carved.append(sub)
            if len(carved) + len(link_subnets) >= link_need:
                break
        for i, sub in enumerate(carved):
            link_subnets.append((sub, "link",
                                 "link-%d" % (len(link_subnets) + i + 1)))
        if len(link_subnets) >= link_need:
            break
    if len(link_subnets) < link_need and link_need > 1:
        conflicts.append(_conflict(
            CODE_POOL_EXHAUSTED,
            "链路前缀池不足以切出 %d 个互联网段（仅 %d 个）"
            % (link_need, len(link_subnets)),
            affected=["link"],
            suggestion="扩充 link_prefixes 或减少链路数"))

    # ---- 4. 业务网段（顺序占用池；不足时细分末池） ----
    pool_count = len(address_pools)
    need_count = business_count if business_count > 0 else pool_count
    business_nets = []      # [(network, purpose)]
    for idx, pool in enumerate(address_pools):
        if not isinstance(pool, dict):
            continue
        purpose = pool.get("purpose") or "business-%d" % (idx + 1)
        try:
            net = ipaddress.ip_network(pool.get("cidr") or "", strict=False)
        except ValueError as exc:
            conflicts.append(_conflict(
                CODE_INVALID,
                "业务网段池非法 %r：%s" % (pool.get("cidr"), exc),
                affected=[str(pool.get("cidr"))],
                suggestion="修正为合法 CIDR"))
            continue
        remaining = need_count - len(business_nets)
        if remaining <= 0:
            break
        if idx == pool_count - 1 and remaining > 1:
            try:
                pieces = _carve(net, remaining)
            except ValueError:
                pieces = [net]
                conflicts.append(_conflict(
                    CODE_POOL_EXHAUSTED,
                    "业务池 %s 无法细分出 %d 段" % (net, remaining),
                    affected=[str(net)],
                    suggestion="扩充 address_pools 或细分末池前缀"))
        else:
            pieces = [net]
        for piece in pieces:
            business_nets.append((piece, purpose))
            if len(business_nets) >= need_count:
                break

    # ---- 5. 占用登记（冲突检测） ----
    def _register(net, purpose, owner, is_link):
        """登记网段：链路段取两个端点地址；业务段取网关。

        同一 (purpose, owner) 重复登记不算冲突；跨用途撞址记冲突。
        """
        addrs = []
        if is_link:
            addrs = _pick_usable(net, exclusions, 2)
            for addr in addrs:
                key = addr.compressed
                prev = ip_owner.get(key)
                if prev and prev != (purpose, owner):
                    conflicts.append(_conflict(
                        CODE_IP_DUPLICATE,
                        "地址 %s 已被 %s 占用" % (key, prev[0]),
                        affected=[key],
                        suggestion="调整分配顺序或排除冲突地址"))
                    continue
                ip_owner[key] = (purpose, owner)
            if not addrs:
                conflicts.append(_conflict(
                    CODE_GATEWAY_CONFLICT,
                    "链路网段 %s 无可用端点地址（排除项耗尽）" % net,
                    affected=[str(net)], suggestion="调整 exclusions"))
        else:
            gw = _pick_usable(net, exclusions, 1)
            if not gw:
                conflicts.append(_conflict(
                    CODE_GATEWAY_CONFLICT,
                    "网段 %s 无可用网关（排除项耗尽）" % net,
                    affected=[str(net)], suggestion="调整 exclusions"))
            else:
                key = gw[0].compressed
                prev = ip_owner.get(key)
                if prev and prev != (purpose, owner):
                    conflicts.append(_conflict(
                        CODE_IP_DUPLICATE,
                        "网关/地址 %s 已被 %s 占用" % (key, prev[0]),
                        affected=[key],
                        suggestion="调整分配顺序或排除冲突地址"))
                else:
                    ip_owner[key] = (purpose, owner)
                    addrs = [key]
        allocated_nets.append((net, purpose, owner))
        occ_addrs = [a if isinstance(a, str) else a.compressed
                     for a in addrs]
        occupancy.append({
            "subnet": str(net),
            "gateway": occ_addrs[0] if occ_addrs else "",
            "addresses": occ_addrs,
            "purpose": purpose, "owner": owner,
        })

    for net, purpose, owner in link_subnets:
        _register(net, purpose, owner, is_link=True)
    for net, purpose in business_nets:
        _register(net, purpose, "business", is_link=False)

    # ---- 6. 子网重叠（互联段 vs 业务段） ----
    nets = [n for n, _, _ in allocated_nets]
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            if nets[i].overlaps(nets[j]):
                conflicts.append(_conflict(
                    CODE_SUBNET_OVERLAP,
                    "网段 %s 与 %s 相交" % (nets[i], nets[j]),
                    affected=[str(nets[i]), str(nets[j])],
                    suggestion="调整约束池避免网段相交"))

    # ---- 7. VLAN 分配 ----
    assigned_vlans = []
    if vlan_range is not None:
        try:
            vlan_ids = _parse_vlan_range(vlan_range)
        except ValueError:
            vlan_ids = []
        for i, v in enumerate(skeleton_vlans):
            if i >= len(vlan_ids):
                conflicts.append(_conflict(
                    CODE_POOL_EXHAUSTED,
                    "VLAN 区间 %s 耗尽（需求 %d）"
                    % (vlan_range, len(skeleton_vlans)),
                    affected=["vlans"], suggestion="扩充 vlan_range"))
                break
            vid = vlan_ids[i]
            if vid in vlan_owner:
                conflicts.append(_conflict(
                    CODE_VLAN_DUPLICATE,
                    "VLAN %d 重复分配" % vid,
                    affected=["vlan:%d" % vid],
                    suggestion="修正 vlan_range 或规则"))
                continue
            vlan_owner[vid] = "vlan-%d" % vid
            assigned_vlans.append({"vlan_id": vid,
                                   "name": v.get("name")
                                   or "vlan-%d" % vid})

    # ---- 8. OSPF 区域（按角色规则；无命中留空 + warning） ----
    dev_link_nets = {}
    if skeleton_links and link_subnets:
        for idx, lk in enumerate(skeleton_links):
            if idx >= len(link_subnets):
                break
            net = link_subnets[idx][0]
            for ep_key in ("endpoint_a", "endpoint_b"):
                ep = lk.get(ep_key) or {}
                dev_link_nets.setdefault(ep.get("device", ""),
                                         []).append(net)
    ospf_entries = []
    if ospf_rules and skeleton_devices:
        for dev in skeleton_devices:
            role = dev.get("role") or []
            if isinstance(role, str):
                role = [role]
            role = role[0] if role else ""
            area_id = None
            for rule in ospf_rules:
                if isinstance(rule, dict) and rule.get("role") == role:
                    area_id = rule.get("area_id")
                    break
            if area_id is None:
                notes.append("设备 %s 无 OSPF 区域规则命中，区域留空待人工"
                             % dev.get("name"))
                continue
            dev_nets = dev_link_nets.get(dev.get("name"), [])
            if not dev_nets:
                continue
            cover = _covering_net(dev_nets)
            if len(dev_nets) > 1:
                notes.append("设备 %s 的 %d 个互联网段聚合为覆盖网段 %s"
                             "（引擎口径：OSPF network 须覆盖该设备"
                             "全部接口 IP）"
                             % (dev.get("name"), len(dev_nets), cover))
            area_nets.setdefault(str(cover), set()).add(str(area_id))
            ospf_entries.append({
                "instance_id": 1, "device": dev.get("name", ""),
                "router_id": "", "areas": [{
                    "area_id": area_id,
                    "networks": [str(cover)],
                }],
            })
    for net_str, areas in area_nets.items():
        if len(areas) > 1:
            conflicts.append(_conflict(
                CODE_AREA_BOUNDARY,
                "网段 %s 被划入互斥区域 %s" % (net_str, sorted(areas)),
                affected=["ospf:%s" % net_str],
                suggestion="修正 ospf_area_rules 避免一网段多区域"))

    # ---- 9. IPv6（可选，仅合成文档段；只登记占用表，不进草稿字段） ----
    if ipv6_cfg.get("enabled"):
        for key in ("business_prefix", "link_prefix"):
            if not ipv6_cfg.get(key):
                missing.append("ipv6.%s 缺失（启用但未给前缀）" % key)
        if not any(m.startswith("ipv6.") for m in missing):
            try:
                _check_doc_v6(ipv6_cfg.get("business_prefix"))
                _check_doc_v6(ipv6_cfg.get("link_prefix"))
            except AllocatorError as exc:
                conflicts.append(_conflict(
                    CODE_INVALID, str(exc), affected=["ipv6"],
                    suggestion="仅允许 2001:db8::/32 文档段"))
            else:
                try:
                    biz_net = ipaddress.ip_network(
                        ipv6_cfg["business_prefix"], strict=False)
                    v6_business = _carve(biz_net, max(need_count, 1),
                                         min_prefix=64)
                    for net in v6_business:
                        occupancy.append({
                            "subnet": str(net), "gateway": "",
                            "addresses": [], "purpose": "business_v6",
                            "owner": "ipv6-synthetic",
                        })
                except (ValueError, AllocatorError) as exc:
                    notes.append("IPv6 业务段分配跳过：%s" % exc)
                try:
                    lnk_net = ipaddress.ip_network(
                        ipv6_cfg["link_prefix"], strict=False)
                    v6_links = list(itertools.islice(
                        lnk_net.subnets(new_prefix=126),
                        max(link_need, 1)))
                    for sub in v6_links:
                        occupancy.append({
                            "subnet": str(sub), "gateway": "",
                            "addresses": [], "purpose": "link_v6",
                            "owner": "ipv6-synthetic",
                        })
                except ValueError as exc:
                    notes.append("IPv6 互联段分配跳过：%s" % exc)

    # ---- 10. 草稿组装 ----
    draft = _build_draft(name, topo_skeleton, link_subnets,
                         business_nets, assigned_vlans, ospf_entries,
                         exclusions, notes)

    # ---- 11. 引擎只读预检（降级不静默） ----
    precheck = None
    try:
        v = rule_engine_adapter.validate_plan(draft)
        q = rule_engine_adapter.check_ip_quality(draft)
        precheck = {"validate": v, "ip_quality": q}
        for group, issues in ((v.get("groups") or {})
                              if isinstance(v, dict) else {}).items():
            for err in issues or []:
                if err.get("level") != "error":
                    continue
                conflicts.append(_conflict(
                    CODE_PRECHECK_ERROR,
                    "预检（plan_validator/%s）：%s"
                    % (group, err.get("message", "")),
                    affected=[err.get("entity") or group],
                    suggestion="按预检提示修正草稿"))
        if isinstance(q, dict) and q.get("status") == "error":
            for err in q.get("errors") or []:
                msg = err.get("message") if isinstance(err, dict) else err
                conflicts.append(_conflict(
                    CODE_PRECHECK_ERROR,
                    "预检（ip_quality）：%s" % msg,
                    affected=["ip_quality"],
                    suggestion="按预检提示修正草稿"))
    except ImportError as exc:
        notes.append("RULE_ENGINE_UNAVAILABLE：%s（预检降级，不阻塞）" % exc)

    ok = not conflicts
    return {
        "ok": ok,
        "constraint_status": CODE_MISSING if missing else "ok",
        "missing": missing,
        "draft": draft,
        "conflict_report": conflicts,
        "occupancy": occupancy,
        "notes": notes,
        "precheck": precheck,
    }


def _empty_draft(name, notes):
    notes.append("约束池不完整：仅产出空草稿与缺失说明，不生成任何网段")
    return {
        "network_meta": {"version": "v2", "name": name, "description": ""},
        "devices": [], "links": [], "vlans": [], "ospf": [],
        **V2_EMPTY_SECTIONS,
    }


def _build_draft(name, topo_skeleton, link_subnets, business_nets,
                 assigned_vlans, ospf_entries, exclusions, notes):
    """组装 v2 草稿（schema 字段白名单同 requirement_parser）。"""
    if not isinstance(topo_skeleton, dict):
        notes.append("无拓扑骨架：草稿仅含约束池分配结果，"
                     "链路/VLAN/OSPF 字段待骨架接入")
        return {
            "network_meta": {"version": "v2", "name": name,
                             "description": "约束驱动预分配草稿（无骨架）"},
            "devices": [], "links": [], "vlans": [], "ospf": [],
            **V2_EMPTY_SECTIONS,
        }
    devices = []
    for d in topo_skeleton.get("devices") or []:
        devices.append({
            "name": d.get("name", ""),
            "role": d.get("role") or ["unknown"],
            "vendor": d.get("vendor", "huawei-ensp"),
            "router_id": d.get("router_id") or "",
        })
    links = []
    for idx, lk in enumerate(topo_skeleton.get("links") or []):
        if idx >= len(link_subnets):
            notes.append("链路 %s 无可用互联网段（池不足）" % lk.get("name"))
            continue
        net, _, _ = link_subnets[idx]
        if net.num_addresses > 2:
            addrs = _pick_usable(net, exclusions, 2)
        else:  # /31：两个地址即端点
            addrs = [a for a in net.hosts()
                     if a.compressed not in exclusions]
        ip_a = "%s/%d" % (addrs[0].compressed, net.prefixlen)             if addrs else ""
        ip_b = "%s/%d" % (addrs[1].compressed, net.prefixlen)             if len(addrs) > 1 else ""
        links.append({
            "name": lk.get("name", "link-%d" % (idx + 1)),
            "link_type": lk.get("link_type", "p2p"),
            "endpoint_a": lk.get("endpoint_a", {}),
            "endpoint_b": lk.get("endpoint_b", {}),
            "ip_a": ip_a,
            "ip_b": ip_b,
        })
    return {
        "network_meta": {"version": "v2", "name": name,
                         "description": "约束驱动预分配草稿（1）"},
        "devices": devices, "links": links,
        "vlans": assigned_vlans, "ospf": ospf_entries,
        **V2_EMPTY_SECTIONS,
    }


# ===================================================================
# 落盘与人工提升闸门
# ===================================================================

def save_draft(result, name, plans_root):
    """分配结果落盘：草稿 YAML + 侧车状态 JSON（同目录）。

    侧车供 promote 复核冲突/缺失（fail-closed：侧车缺失即拒绝提升）。
    """
    root = Path(plans_root)
    draft_dir = root / DRAFT_DIR
    draft_dir.mkdir(parents=True, exist_ok=True)
    draft_path = draft_dir / ("%s.yaml" % name)
    draft_path.write_text(
        yaml.safe_dump(result.get("draft") or {}, allow_unicode=True,
                       sort_keys=True), encoding="utf-8")
    state = {
        "name": name,
        "ok": bool(result.get("ok")),
        "constraint_status": result.get("constraint_status"),
        "missing": result.get("missing") or [],
        "conflict_codes": [c.get("code") for c in
                           result.get("conflict_report") or []],
    }
    state_path = draft_dir / (name + ALLOC_STATE_SUFFIX)
    state_path.write_text(
        json.dumps(state, ensure_ascii=False, indent=2,
                   sort_keys=True), encoding="utf-8")
    return {"draft_path": str(draft_path), "state_path": str(state_path)}


def promote(name, plans_root, confirmed=False):
    """人工提升：confirmed=False 或侧车复核不过一律拒绝（fail-closed）。"""
    if not confirmed:
        raise AllocatorError("未获人工确认，禁止提升草稿到 plans/v2/")
    state_path = Path(plans_root) / DRAFT_DIR / (name + ALLOC_STATE_SUFFIX)
    if not state_path.is_file():
        raise AllocatorError(
            "ALLOC_STATE_MISSING：未找到分配状态侧车，拒绝提升"
            "（未经约束分配复核的草稿不得进入正式目录）")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AllocatorError("ALLOC_STATE_INVALID：侧车读取失败：%s" % exc)
    if not state.get("ok"):
        raise AllocatorError(
            "ALLOC_BLOCKED：草稿存在缺失（%s）或冲突（%s），禁止提升"
            % (", ".join(state.get("missing") or []) or "无",
               ", ".join(state.get("conflict_codes") or []) or "无"))
    return requirement_parser.promote_draft(name, plans_root,
                                           confirmed=True)
