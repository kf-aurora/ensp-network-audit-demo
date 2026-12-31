# -*- coding: utf-8 -*-
"""3 拓扑角色识别（dual-exit / dual-core / MSTP 域 / OSPF 区域角色）。

硬边界（docs/phase10b_contract.md §C.1）：
- 只读消费拓扑（v2 模型 / 骨架 dict），不修改任何输入；
- 不修改引擎 topo_reach.py（冻结）；
- 证据不足 → 角色留空 + warning，不猜测；
- 纯标准库确定性计算，无 LLM / 网络 / CLI。
"""
import ipaddress

ROLE_KEYS = ("dual_exit", "dual_core", "mstp_domain", "ospf_area_role")

CORE_ROLES = ("router", "core-switch")
ACCESS_ROLES = ("access-switch",)


class RoleError(RuntimeError):
    """拓扑输入非法。"""


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _links_of(model):
    return [l for l in (model or {}).get("links") or []
            if isinstance(l, dict)]


def _devices_of(model):
    return [d for d in (model or {}).get("devices") or []
            if isinstance(d, dict)]


def _device_role(dev):
    roles = _as_list(dev.get("role"))
    return roles[0] if roles else ""


def recognize_roles(model):
    """识别四类拓扑角色。

    返回 {roles: {device: {...}}, evidence: [...], warnings: [...]}。
    证据不足的角色留空（warning 注明），不猜测。
    """
    if not isinstance(model, dict):
        raise RoleError("model 必须是 dict")

    links = _links_of(model)
    devices = _devices_of(model)
    warnings = []
    evidence = []
    roles = {}

    for dev in devices:
        name = dev.get("name", "")
        roles[name] = {}

    # ---- dual_exit：出口链路数 ≥2（出口 = 对端为 router/core 的链路） ----
    exit_links = {}   # device -> count of links to core/router devices
    for lk in links:
        for end_key in ("endpoint_a", "endpoint_b"):
            ep = lk.get(end_key) or {}
            dev_name = ep.get("device", "")
            peer_name = (lk.get("endpoint_b") if end_key == "endpoint_a"
                         else lk.get("endpoint_a") or {})
            peer_name = (peer_name or {}).get("device", "")
            dev = next((d for d in devices if d.get("name") == dev_name),
                       None)
            peer = next((d for d in devices
                         if d.get("name") == peer_name), None)
            if dev is None or peer is None:
                continue
            if _device_role(peer) in CORE_ROLES and \
                    _device_role(dev) not in CORE_ROLES:
                exit_links[dev_name] = exit_links.get(dev_name, 0) + 1
                evidence.append(
                    {"device": dev_name, "kind": "exit_link",
                     "peer": peer_name, "link": lk.get("name", "")})
    for name, count in exit_links.items():
        if count >= 2:
            roles[name]["dual_exit"] = {
                "exit_link_count": count, "verdict": "dual_exit",
            }
        else:
            roles[name]["dual_exit"] = {
                "exit_link_count": count, "verdict": "single_exit",
            }
    for name in roles:
        if "dual_exit" not in roles[name] and name in {
                d.get("name", "") for d in devices}:
            if name not in exit_links:
                warnings.append(
                    "设备 %s 无出口链路证据，dual_exit 留空" % name)

    # ---- dual_core：核心设备 ≥2 且互相有互联 ----
    core_devices = [d.get("name", "") for d in devices
                    if _device_role(d) in CORE_ROLES]
    core_links = set()
    for lk in links:
        a = (lk.get("endpoint_a") or {}).get("device", "")
        b = (lk.get("endpoint_b") or {}).get("device", "")
        if a in core_devices and b in core_devices and a != b:
            core_links.add((a, b))
    dual_core = len(core_devices) >= 2 and len(core_links) >= 1
    roles["__dual_core__"] = {
        "core_device_count": len(core_devices),
        "core_interconnect_count": len(core_links),
        "verdict": "dual_core" if dual_core else
                   ("single_core" if core_devices else "no_core_evidence"),
    }
    if not core_devices:
        warnings.append("无核心设备证据（role 缺失或不识别），"
                        "dual_core 留空")
    for name in core_devices:
        roles[name]["dual_core"] = {
            "is_core": True,
            "interconnects": sorted(
                [b if a == name else a for a, b in core_links
                 if name in (a, b)]),
        }

    # ---- mstp_domain：按共享 VLAN 的接入交换机组域 ----
    vlan_members = {}   # vlan_id -> set(device)
    for lk in links:
        members = {(lk.get("endpoint_a") or {}).get("device", ""),
                   (lk.get("endpoint_b") or {}).get("device", "")}
        for v in (model.get("vlans") or []):
            if not isinstance(v, dict):
                continue
            # VLAN 归属：以 vlan 条目 name 前缀匹配设备名（合成口径）
            vname = str(v.get("name", ""))
            for dev_name in members:
                if dev_name and dev_name.lower().replace(" ", "") \
                        in vname.lower():
                    vlan_members.setdefault(
                        v.get("vlan_id", vname), set()).add(dev_name)
    access_devices = [d.get("name", "") for d in devices
                      if _device_role(d) in ACCESS_ROLES]
    domains = []
    if vlan_members and access_devices:
        # 接入交换机按共享 VLAN 连通分量分组
        parent = {n: n for n in access_devices}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        for members in vlan_members.values():
            present = sorted(m for m in members
                             if m in parent)
            for m in present[1:]:
                union(present[0], m)
        groups = {}
        for n in access_devices:
            groups.setdefault(find(n), []).append(n)
        for members in groups.values():
            if len(members) >= 2:
                domains.append({
                    "domain_id": "mstp-%s" % "-".join(sorted(members)),
                    "members": sorted(members),
                    "root_candidate": sorted(members)[0],
                    "note": "根桥候选按设备名序推断，需 display stp 人工确认",
                })
        for d in domains:
            for m in d["members"]:
                roles[m]["mstp_domain"] = {
                    "domain_id": d["domain_id"],
                    "root_candidate": d["root_candidate"],
                }
            evidence.append({"kind": "mstp_domain",
                             "domain": d["domain_id"]})
    if not domains:
        warnings.append("无 MSTP 域证据（VLAN 归属缺失或接入设备 <2），"
                        "mstp_domain 留空")

    # ---- ospf_area_role：按设备 OSPF 区域判定 ----
    for dev in devices:
        name = dev.get("name", "")
        area_ids = set()
        for inst in model.get("ospf") or []:
            if not isinstance(inst, dict) or \
                    inst.get("device") != name:
                continue
            for area in inst.get("areas") or []:
                if isinstance(area, dict) and area.get("area_id") is not None:
                    area_ids.add(str(area.get("area_id")))
        if not area_ids:
            warnings.append("设备 %s 无 OSPF 区域证据，"
                            "ospf_area_role 留空" % name)
            continue
        if "0" in area_ids and len(area_ids) > 1:
            roles[name]["ospf_area_role"] = {
                "area_ids": sorted(area_ids, key=lambda x: (len(x), x)),
                "verdict": "abr",
            }
            evidence.append({"device": name, "kind": "abr",
                             "areas": sorted(area_ids)})
        elif "0" in area_ids:
            roles[name]["ospf_area_role"] = {
                "area_ids": sorted(area_ids), "verdict": "backbone",
            }
            evidence.append({"device": name, "kind": "backbone",
                             "areas": sorted(area_ids)})
        else:
            roles[name]["ospf_area_role"] = {
                "area_ids": sorted(area_ids), "verdict": "normal",
            }
            evidence.append({"device": name, "kind": "normal_area",
                             "areas": sorted(area_ids)})

    return {"roles": roles, "evidence": evidence, "warnings": warnings}
