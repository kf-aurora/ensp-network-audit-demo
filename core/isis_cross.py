# -*- coding: utf-8 -*-
""" IS-IS 跨设备一致性审计（只读，纯函数）。

吃  facts_sink（复用现有字段，零新增）+ 配置快照（自行解析接口 IP
按 ip address + mask 推导同网段互联链路，不限 /30）+ 可选运行态
（runtime_facts["display isis peer"] 原文），输出跨设备一致性 finding。

五条规则（判定条件见 docs/PLAT7F_TASK.md §3）：
- ISIS-CROSS-01 同 System ID 同域复用 → error；基线隔离不同域 / 缺域依据 → info；
- ISIS-CROSS-02 L1 邻接 area 不一致 → error；L2-only 跨 area 合法不报；
  运行态缺失仅静态推导 → info（不静默 PASS）；
- ISIS-CROSS-03 level 不兼容：仅运行态确认建邻 + 一端纯 L1 另一端纯 L2 +
  两端均无 L1-2 兜底 → error；静态推导 / 无运行态 → info；
- ISIS-CROSS-04 接口认证 mode / 存在性不一致 → error；cipher 存在性 / 长度 /
  格式 / 密文内容差异 → 一律 info（固定文案，不比较密文内容）；
- ISIS-CROSS-05 同区域同进程 area-authentication-mode 不一致 → warning；
  密文差异 → info。

NET 段解析（NSAP 2-4-4-4-4-2，与  PEER_ROW_RE 口径一致）：
Area address = 段1+段2；System ID = 段3+段4+段5；SEL = 段6。

只读：不生成 CLI、不自动修复、不下发配置、不让 LLM 参与判定、不写文件。
"""
import re
from ipaddress import ip_network

from plugins.isis_audit import NET_RE  # 复用  固定正则口径

CROSS_01 = "ISIS-CROSS-01"
CROSS_02 = "ISIS-CROSS-02"
CROSS_03 = "ISIS-CROSS-03"
CROSS_04 = "ISIS-CROSS-04"
CROSS_05 = "ISIS-CROSS-05"
CIPHER_INFO = "VRP5 cipher 密文不可跨设备直接比较，需人工核对"

INTERFACE_RE = re.compile(r"^interface\s+(\S+)\s*$", re.I)
IP_RE = re.compile(r"^ip address\s+(\S+)\s+(\S+)\s*$", re.I)
IF_AUTH_RE = re.compile(r"^isis\s+authentication-mode\s+(\S+)", re.I)
CIPHER_TOKEN_RE = re.compile(r"%\$%\$?\S+")
AREA_AUTH_RE = re.compile(r"^area-authentication-mode\s+(\S+)", re.I)
PEER_ROW_RE = re.compile(
    r"^\s*([0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})\s+"
    r"(\S+)\s+\S+\s+(Up\w*)\s+\S+\s+(L1|L2|L1-2)\s", re.I)

L1_LEVELS = ("level-1", "level-1-2")


def _item(kind, interface, missing, suggestion):
    return {"type": kind, "interface": interface,
            "missing": missing, "suggestion": suggestion}


def _parse_net(net):
    """NET → {area, sysid, sel}；格式非法返回 None（单机 ISIS-02 已报）。"""
    if not isinstance(net, str) or not NET_RE.match(net):
        return None
    parts = net.split(".")
    return {"area": parts[0] + "." + parts[1],
            "sysid": ".".join(parts[2:5]),
            "sel": parts[5]}


def _parse_interface_ips(config_text):
    """配置快照 → {interface: (ip, mask)}（cross 模块内部推导链路用）。"""
    ips = {}
    current = None
    for raw in (config_text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        matched = INTERFACE_RE.match(line)
        if matched:
            current = matched.group(1)
            continue
        if current is None:
            continue
        matched = IP_RE.match(line)
        if matched:
            ips[current] = (matched.group(1), matched.group(2))
    return ips


def _parse_iface_auth(config_text):
    """接口认证 mode 集合与 cipher token 列表（密文只用于结构差异 info）。"""
    auth, ciphers = {}, {}
    current = None
    for raw in (config_text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        matched = INTERFACE_RE.match(line)
        if matched:
            current = matched.group(1)
            continue
        if current is None:
            continue
        matched = IF_AUTH_RE.match(line)
        if matched:
            auth.setdefault(current, set()).add(matched.group(1).lower())
            token = CIPHER_TOKEN_RE.search(line)
            if token:
                ciphers.setdefault(current, []).append(token.group(0))
    return auth, ciphers


def _parse_area_auth(config_text):
    """进程 area-authentication-mode mode 集合与 cipher token 列表。"""
    modes, ciphers = set(), []
    for raw in (config_text or "").splitlines():
        line = raw.strip()
        matched = AREA_AUTH_RE.match(line)
        if matched:
            modes.add(matched.group(1).lower())
            token = CIPHER_TOKEN_RE.search(line)
            if token:
                ciphers.append(token.group(0))
    return modes, ciphers


def _parse_peer_rows(text):
    """运行态 display isis peer 邻接行（ PEER_ROW_RE 口径 + Type）。"""
    rows = []
    for raw in (text or "").splitlines():
        matched = PEER_ROW_RE.match(raw)
        if matched:
            rows.append({"sysid": matched.group(1).lower(),
                         "interface": matched.group(2),
                         "state": matched.group(3).lower(),
                         "type": matched.group(4).upper()})
    return rows


def _network_of(ip, mask):
    try:
        return str(ip_network("%s/%s" % (ip, mask), strict=False))
    except ValueError:
        return None


class _Device(object):
    def __init__(self, entry):
        self.name = str(entry.get("device") or "?")
        self.config_text = entry.get("config_text") or ""
        facts = entry.get("facts_sink") or {}
        runtime = entry.get("runtime_facts") or {}
        if not isinstance(facts, dict):
            facts = {}
        if not isinstance(runtime, dict):
            runtime = {}
        self.processes = []
        for p in facts.get("isis_process") or []:
            if isinstance(p, dict):
                parsed = _parse_net(p.get("net"))
                if parsed is None:
                    continue  # NET 非法：单机 ISIS-02 已报，跨设备跳过
                self.processes.append({
                    "pid": p.get("process_id"),
                    "area": parsed["area"],
                    "sysid": parsed["sysid"],
                    "sel": parsed["sel"],
                    "level": str(p.get("level") or "").lower(),
                    "area_auth": set(p.get("area_auth") or []),
                })
        self.ifaces = {}
        for i in facts.get("isis_interfaces") or []:
            if isinstance(i, dict) and i.get("interface"):
                self.ifaces[i["interface"]] = {
                    "enable": set(i.get("enable") or []),
                    "auth": set(i.get("auth") or []),
                }
        self.iface_ips = _parse_interface_ips(self.config_text)
        self.iface_auth, self.iface_ciphers = _parse_iface_auth(
            self.config_text)
        self.area_auth_modes, self.area_ciphers = _parse_area_auth(
            self.config_text)
        self.peers = _parse_peer_rows(
            str(runtime.get("display isis peer") or ""))
        self.has_runtime = bool(str(runtime.get("display isis peer")
                                    or "").strip())


def _derive_links(devices):
    """按 ip address + mask 推导同网段互联链路（不限 /30）。"""
    by_net = {}
    for dev in devices:
        for iface, (ip, mask) in dev.iface_ips.items():
            net = _network_of(ip, mask)
            if net is None:
                continue
            by_net.setdefault(net, []).append((dev, iface))
    links = []
    for net, members in sorted(by_net.items()):
        if len({m[0].name for m in members}) < 2:
            continue  # 同网段但无跨设备互联（非互联链路）
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                links.append({
                    "network": net,
                    "a": {"device": members[i][0].name,
                          "interface": members[i][1]},
                    "b": {"device": members[j][0].name,
                          "interface": members[j][1]},
                })
    return links


def _devices_by_name(devices):
    return {d.name: d for d in devices}


def _sysid_owner_map(devices):
    owners = {}
    for dev in devices:
        for proc in dev.processes:
            owners.setdefault(proc["sysid"], []).append(
                (dev.name, proc["area"], proc["pid"]))
    return owners


def _dev_process(dev, iface_name):
    """接口 isis enable 引用的进程 level（取第一个已定义进程）。"""
    enabled = dev.ifaces.get(iface_name, {}).get("enable") or set()
    for proc in dev.processes:
        if proc["pid"] in enabled:
            return proc
    for proc in dev.processes:  # enable 缺失时按进程 level 参与判定降级
        return proc
    return None


def audit_isis_cross(devices_in):
    """跨设备一致性审计入口。

    devices_in: [{"device", "config_text", "facts_sink", "runtime_facts"}]
    返回 {"findings": [...], "notes": [...]}；note 仅写进留证报告，
    不生成 finding。
    """
    devices = [_Device(e) for e in devices_in]
    by_name = _devices_by_name(devices)
    findings = []
    notes = []

    links = _derive_links(devices)
    link_keys = {(l["a"]["device"], l["b"]["device"]) for l in links}
    owners = _sysid_owner_map(devices)

    # ---- ISIS-CROSS-01：同 System ID 同域复用 → error；隔离域 / 缺依据 → info
    for sysid, entries in sorted(owners.items()):
        if len({e[0] for e in entries}) < 2:
            continue
        for i in range(len(entries)):
            for j in range(i + 1, len(entries)):
                name_a, area_a, pid_a = entries[i]
                name_b, area_b, pid_b = entries[j]
                interface = "%s ↔ %s" % (name_a, name_b)
                same_domain = (area_a is not None and area_a == area_b) \
                    or ((name_a, name_b) in link_keys)
                if area_a is None or area_b is None:
                    findings.append(_item(
                        "info", interface,
                        "[%s] System ID %s 复用：%s（area 缺失，无法判定"
                        "同域，请人工确认）" % (CROSS_01, sysid, sysid),
                        "人工确认 System ID 归属域后再统一规划"))
                elif same_domain:
                    findings.append(_item(
                        "error", interface,
                        "[%s] System ID 复用：%s（area %s，%s 进程 %s / "
                        "%s 进程 %s）" % (CROSS_01, sysid, area_a,
                                         name_a, pid_a, name_b, pid_b),
                        "同域 System ID 必须唯一；请人工重新规划 NET 后"
                        "走变更提案人工审批"))
                else:
                    findings.append(_item(
                        "info", interface,
                        "[%s] System ID %s 复用：跨域基线隔离口径（%s "
                        "area %s / %s area %s），请人工确认" % (
                            CROSS_01, sysid, name_a, area_a, name_b, area_b),
                        "跨域复用属隔离口径；请人工确认无冲突后再放行"))

    # ---- 邻接候选：链路两端均 isis enable
    candidates = []
    for link in links:
        dev_a = by_name.get(link["a"]["device"])
        dev_b = by_name.get(link["b"]["device"])
        if dev_a is None or dev_b is None:
            continue
        enabled_a = bool(dev_a.ifaces.get(link["a"]["interface"], {})
                         .get("enable"))
        enabled_b = bool(dev_b.ifaces.get(link["b"]["interface"], {})
                         .get("enable"))
        if enabled_a and enabled_b:
            candidates.append({
                "link": link,
                "dev_a": dev_a, "dev_b": dev_b,
                "proc_a": _dev_process(dev_a, link["a"]["interface"]),
                "proc_b": _dev_process(dev_b, link["b"]["interface"]),
            })

    # ---- ISIS-CROSS-02：L1 邻接 area 不一致
    runtime_l1_pairs = set()
    for dev in devices:
        for row in dev.peers:
            if not row["state"].startswith("up") or row["type"] != "L1":
                continue
            owners_of_sysid = [e for e in owners.get(row["sysid"], [])
                               if e[0] != dev.name]
            if not owners_of_sysid:
                continue
            peer_name = owners_of_sysid[0][0]
            if (dev.name, peer_name) not in link_keys:
                continue
            peer_iface = "?"
            for link in links:
                if {link["a"]["device"], link["b"]["device"]} == \
                        {dev.name, peer_name}:
                    peer_iface = (link["b"]["interface"]
                                  if link["a"]["device"] == dev.name
                                  else link["a"]["interface"])
                    break
            runtime_l1_pairs.add((dev.name, peer_name))
            dev_a, dev_b = by_name[dev.name], by_name[peer_name]
            area_a = next((p["area"] for p in dev_a.processes), None)
            area_b = next((p["area"] for p in dev_b.processes), None)
            if area_a and area_b and area_a != area_b:
                findings.append(_item(
                    "error", "%s:%s ↔ %s:%s" % (
                        dev.name, row["interface"], peer_name, peer_iface),
                    "[%s] L1 邻接 area 不一致：%s vs %s" % (
                        CROSS_02, area_a, area_b),
                    "L1 邻接要求两端 area address 一致；请人工核对 NET "
                    "规划后走变更提案"))
    for cand in candidates:
        proc_a, proc_b = cand["proc_a"], cand["proc_b"]
        if proc_a is None or proc_b is None:
            continue
        l1_capable = (proc_a["level"] in L1_LEVELS
                      and proc_b["level"] in L1_LEVELS)
        l2_only = (proc_a["level"] == "level-2"
                   and proc_b["level"] == "level-2")
        if not l1_capable or l2_only:
            continue
        if (cand["dev_a"].name, cand["dev_b"].name) in runtime_l1_pairs:
            continue  # 运行态已判定（error 已落或 area 一致）
        area_a, area_b = proc_a["area"], proc_b["area"]
        if area_a == area_b:
            continue
        if cand["dev_a"].has_runtime or cand["dev_b"].has_runtime:
            findings.append(_item(
                "error", "%s:%s ↔ %s:%s" % (
                    cand["dev_a"].name, cand["link"]["a"]["interface"],
                    cand["dev_b"].name, cand["link"]["b"]["interface"]),
                "[%s] L1 邻接 area 不一致：%s vs %s" % (
                    CROSS_02, area_a, area_b),
                "L1 邻接要求两端 area address 一致；请人工核对 NET 规划"))
        else:
            findings.append(_item(
                "info", "%s:%s ↔ %s:%s" % (
                    cand["dev_a"].name, cand["link"]["a"]["interface"],
                    cand["dev_b"].name, cand["link"]["b"]["interface"]),
                "[%s] 运行态未采集，L1 area 一致性基于静态推导降级 info"
                "：%s vs %s" % (CROSS_02, area_a, area_b),
                "开启 --enable-runtime 复核 display isis peer 后再判定"))

    # ---- ISIS-CROSS-03：level 能力不兼容（error 仅认运行态确认）
    runtime_pairs = {}
    for dev in devices:
        for row in dev.peers:
            if not row["state"].startswith("up"):
                continue
            owners_of_sysid = [e for e in owners.get(row["sysid"], [])
                               if e[0] != dev.name]
            if not owners_of_sysid:
                continue
            peer_name = owners_of_sysid[0][0]
            if (dev.name, peer_name) not in link_keys:
                continue
            runtime_pairs[(dev.name, peer_name)] = row["type"]
    for cand in candidates:
        proc_a, proc_b = cand["proc_a"], cand["proc_b"]
        if proc_a is None or proc_b is None:
            continue
        levels = {proc_a["level"], proc_b["level"]}
        if "level-1-2" in levels:
            continue  # L1-2 兜底：任意组合合法
        if levels == {"level-1", "level-2"}:
            pair = tuple(sorted((cand["dev_a"].name,
                                 cand["dev_b"].name)))
            confirmed = any(
                {k[0], k[1]} == {cand["dev_a"].name, cand["dev_b"].name}
                for k in runtime_pairs)
            if confirmed:
                findings.append(_item(
                    "error", "%s ↔ %s" % (cand["dev_a"].name,
                                         cand["dev_b"].name),
                    "[%s] 邻接 level 不兼容：一端 %s、另一端 %s，"
                    "两端均无 L1-2 兜底（运行态确认建邻）" % (
                        CROSS_03, proc_a["level"], proc_b["level"]),
                    "纯 L1 与纯 L2 无法建立邻接；请人工核对 level "
                    "规划后走变更提案"))
            else:
                findings.append(_item(
                    "info", "%s ↔ %s" % (cand["dev_a"].name,
                                        cand["dev_b"].name),
                    "[%s] level 兼容性基于静态推导降级 info：一端 %s、"
                    "另一端 %s" % (CROSS_03, proc_a["level"],
                                  proc_b["level"]),
                    "开启 --enable-runtime 复核后再判定"))
        # L1-L1 / L2-L2 组合合法，不报

    # ---- ISIS-CROSS-04：接口认证 mode / 存在性不一致 → error；
    #      cipher 结构 / 内容差异 → info
    for cand in candidates:
        dev_a, dev_b = cand["dev_a"], cand["dev_b"]
        auth_a = dev_a.ifaces.get(cand["link"]["a"]["interface"], {}) \
            .get("auth", set())
        auth_b = dev_b.ifaces.get(cand["link"]["b"]["interface"], {}) \
            .get("auth", set())
        if auth_a != auth_b:
            findings.append(_item(
                "error", "%s:%s ↔ %s:%s" % (
                    dev_a.name, cand["link"]["a"]["interface"],
                    dev_b.name, cand["link"]["b"]["interface"]),
                "[%s] 接口认证不一致：%s %s / %s %s" % (
                    CROSS_04, dev_a.name,
                    "/".join(sorted(auth_a)) or "未配置",
                    dev_b.name, "/".join(sorted(auth_b)) or "未配置"),
                "邻接接口认证模式需一致；请人工核对后走变更提案"))
            continue
        cipher_a = dev_a.iface_ciphers.get(
            cand["link"]["a"]["interface"], [])
        cipher_b = dev_b.iface_ciphers.get(
            cand["link"]["b"]["interface"], [])
        if _cipher_structural_diff(cipher_a, cipher_b):
            findings.append(_item(
                "info", "%s:%s ↔ %s:%s" % (
                    dev_a.name, cand["link"]["a"]["interface"],
                    dev_b.name, cand["link"]["b"]["interface"]),
                "[%s] %s" % (CROSS_04, CIPHER_INFO),
                "密文差异仅提示人工核对；不比较密文内容"))

    # ---- ISIS-CROSS-05：同区域同进程 area-auth 模式不一致 → warning；
    #      密文差异 → info
    groups = {}
    for dev in devices:
        for proc in dev.processes:
            groups.setdefault((proc["area"], proc["pid"]), []).append(dev)
    for (area, pid), devs in sorted(groups.items(), key=lambda kv: str(kv[0])):
        if len({d.name for d in devs}) < 2:
            continue
        for i in range(len(devs)):
            for j in range(i + 1, len(devs)):
                dev_a, dev_b = devs[i], devs[j]
                modes_a = next((p["area_auth"] for p in dev_a.processes
                                if p["pid"] == pid), set())
                modes_b = next((p["area_auth"] for p in dev_b.processes
                                if p["pid"] == pid), set())
                if modes_a != modes_b:
                    findings.append(_item(
                        "warning", "%s ↔ %s（area %s 进程 %s）" % (
                            dev_a.name, dev_b.name, area, pid),
                        "[%s] area-authentication-mode 不一致：%s %s / "
                        "%s %s" % (CROSS_05, dev_a.name,
                                   "/".join(sorted(modes_a)) or "未配置",
                                   dev_b.name,
                                   "/".join(sorted(modes_b)) or "未配置"),
                        "同区域 area-auth 模式建议一致；请人工核对后"
                        "走变更提案"))
                if _cipher_structural_diff(dev_a.area_ciphers,
                                           dev_b.area_ciphers):
                    findings.append(_item(
                        "info", "%s ↔ %s（area %s 进程 %s）" % (
                            dev_a.name, dev_b.name, area, pid),
                        "[%s] %s" % (CROSS_05, CIPHER_INFO),
                        "密文差异仅提示人工核对；不比较密文内容"))

    return {"findings": findings, "notes": notes}


def _cipher_structural_diff(cipher_a, cipher_b):
    """cipher 存在性 / 长度 / 格式 / 内容差异 → True（一律 info）。"""
    if not cipher_a and not cipher_b:
        return False
    if len(cipher_a) != len(cipher_b):
        return True
    for token_a, token_b in zip(cipher_a, cipher_b):
        if not token_a or not token_b:
            return True
        if not token_a.startswith("%$%$") or not token_b.startswith("%$%$"):
            return True
        if token_a != token_b:
            return True
        if len(token_a) != len(token_b):
            return True
    return False
