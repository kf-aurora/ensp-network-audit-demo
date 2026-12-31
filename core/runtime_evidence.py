# -*- coding: utf-8 -*-
""" WP2 运行态只读取证与解析（纯函数）。

硬边界：
- 只解析白名单 display 命令回显；不生成/不执行任何写命令；
- 每个解析器返回 ParseReport（ok/errors/classified），解析失败显式降级，
  禁止用半截数据得出运行态结论（约束 4）；
- 命令集：通用命令固定；`display ip routing-table <prefix>` 由
  truth/requirements_6 派生（约束 1：禁止硬编码实验网段）；
- 标准库优先、零新硬依赖。
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

# 通用运行态命令（固定；全部已在 transport 只读白名单内）
GENERIC_RUNTIME_COMMANDS = [
    "display isis peer",
    "display isis lsdb",
    "display isis route",
    "display ip interface brief",
    "display interface brief",
]

_PREFIX_CMD_HEAD = "display ip routing-table"
_MORE_RESIDUE = "---- More ----"
_SYSID_RE = re.compile(r"^\d{4}\.\d{4}\.\d{4}")
_LSP_ID_RE = re.compile(r"^(\d{4}\.\d{4}\.\d{4})\.\d{2}-\d{2}$")
_ROUTE_ROW_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+(\S+)\s+(\d+)\s+(\d+)\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3}|\*)\s+(\S+)")
_IFACE_ROW_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9/._\-]*)\s+"
    r"(\S+)\s+(\S+)\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|(?:unassigned|--))\s*$")


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _report(ok, classified, errors=None):
    return {"ok": bool(ok), "classified": classified,
            "errors": list(errors or [])}


def _has_more_residue(text):
    return bool(text) and _MORE_RESIDUE in text


# ---- 命令派生（约束 1：从 truth 派生，不硬编码网段）----

def derive_prefix_commands(truth):
    """由 truth 的 PC 网段派生 `display ip routing-table <prefix> <mask>`。

    只使用 truth.pcs[*].subnet（需求 6 目标网段的真值来源），
    缺网段/非法前缀跳过，不猜。
    """
    truth_root = (truth or {}).get("truth") or {}
    pcs = truth_root.get("pcs") or {}
    cmds = []
    seen = set()
    for info in pcs.values():
        if not isinstance(info, dict):
            continue
        subnet = info.get("subnet")
        if not subnet or str(subnet) in ("needs_confirm", ""):
            continue
        subnet = str(subnet)
        if subnet in seen:
            continue
        parts = subnet.split("/")
        if len(parts) != 2 or not parts[1].isdigit():
            continue
        try:
            ipaddress.ip_network(subnet, strict=False)
        except Exception:  # noqa: BLE001
            continue
        seen.add(subnet)
        cmds.append("%s %s %s" % (_PREFIX_CMD_HEAD, parts[0], parts[1]))
    return cmds


def runtime_commands(truth):
    """诊断运行态命令集：通用固定命令 + truth 派生前缀查询命令。"""
    cmds = list(GENERIC_RUNTIME_COMMANDS)
    seen = set(cmds)
    for cmd in derive_prefix_commands(truth):
        if cmd not in seen:
            seen.add(cmd)
            cmds.append(cmd)
    return cmds


# ---- 解析器（纯函数 + ParseReport）----

def parse_isis_peer(text):
    """解析 display isis peer → 邻居事实列表。

    VRP 回显为列式表格；容忍列序差异，按“首列为 System ID 的行”提取。
    """
    out = []
    errors = []
    if not str(text or "").strip():
        return out, _report(False, "empty", ["回显为空"])
    if _has_more_residue(text):
        return out, _report(False, "paging_residue",
                            ["回显含未消费的 ---- More ---- 分页残留"])
    header_seen = False
    for raw in str(text).splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if "sysid" in low or "circuit id" in low or "holdtime" in low:
            header_seen = True
            continue
        toks = line.split()
        if len(toks) >= 4 and _SYSID_RE.match(toks[0]):
            out.append({
                "sys_id": toks[0],
                "interface": toks[1] if len(toks) > 1 else "",
                "state": toks[2] if len(toks) > 2 else "",
                "hold_time": toks[3] if len(toks) > 3 else "",
                "type": toks[4] if len(toks) > 4 else "",
            })
    if not out and not header_seen:
        return out, _report(False, "garbled",
                            ["未识别到 IS-IS 邻居表头或数据行"])
    return out, _report(True, "ok" if out else "no_peer")


def parse_isis_lsdb(text):
    """解析 display isis lsdb → LSP 条目事实列表（容忍列序差异）。"""
    out = []
    errors = []
    if not str(text or "").strip():
        return out, _report(False, "empty", ["回显为空"])
    if _has_more_residue(text):
        return out, _report(False, "paging_residue",
                            ["回显含未消费的 ---- More ---- 分页残留"])
    header_seen = False
    level = ""
    for raw in str(text).splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if "lsp id" in low or "lspids" in low:
            header_seen = True
            continue
        if low.startswith("level") or low.startswith("lvl"):
            level = low.split()[0]
            continue
        toks = line.split()
        lsp_match = _LSP_ID_RE.match(toks[0]) if toks else None
        if len(toks) >= 4 and (lsp_match or _SYSID_RE.match(toks[0])):
            out.append({
                "lsp_id": toks[0],
                "level": level or (toks[-1] if toks[-1].upper().startswith(
                    "L") else ""),
                "raw_first": toks[1] if len(toks) > 1 else "",
            })
    if not out and not header_seen:
        return out, _report(False, "garbled",
                            ["未识别到 LSDB 表头或数据行"])
    return out, _report(True, "ok" if out else "no_lsp")


def parse_routing_table(text):
    """解析 display ip routing-table <prefix> → 路由事实列表。

    只提取目标查询命中的明细路由行；回显为空表示“路由表中无该前缀”，
    这是有效事实（无路由），不算解析失败。
    """
    out = []
    errors = []
    if not str(text or "").strip():
        return out, _report(False, "empty", ["回显为空"])
    if _has_more_residue(text):
        return out, _report(False, "paging_residue",
                            ["回显含未消费的 ---- More ---- 分页残留"])
    for raw in str(text).splitlines():
        matched = _ROUTE_ROW_RE.match(raw)
        if not matched:
            continue
        prefix, proto, _pre, _cost, next_hop, iface = matched.groups()
        level = ""
        if proto.upper().startswith("IS_L1"):
            level = "L1"
        elif proto.upper().startswith("IS_L2"):
            level = "L2"
        out.append({
            "prefix": prefix, "protocol": proto, "next_hop": next_hop,
            "interface": iface, "level": level,
        })
    return out, _report(True, "ok" if out else "no_route")


def parse_interface_brief(text):
    """解析 display ip/interface brief → 接口事实列表。"""
    out = []
    errors = []
    if not str(text or "").strip():
        return out, _report(False, "empty", ["回显为空"])
    if _has_more_residue(text):
        return out, _report(False, "paging_residue",
                            ["回显含未消费的 ---- More ---- 分页残留"])
    header_seen = False
    for raw in str(text).splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if "Interface" in line and ("IP Address" in line or "Physical" in line):
            header_seen = True
            continue
        matched = _IFACE_ROW_RE.match(raw)
        if matched:
            name, physical, protocol, ip = matched.groups()
            if ip in ("unassigned", "--", ""):
                ip = ""
            out.append({
                "name": name, "ip": ip, "physical": physical,
                "protocol": protocol, "up": physical.lower() == "up",
            })
    if not out and not header_seen:
        return out, _report(False, "garbled",
                            ["未识别到接口表头或数据行"])
    return out, _report(True, "ok" if out else "no_interface")


# ---- 事实聚合 ----

def _parse_command(dev, cmd, out):
    """单条运行态命令 → (key, facts, report)。"""
    text = str(out or "")
    if cmd.startswith("display isis peer"):
        facts, rep = parse_isis_peer(text)
        return "isis_peers", facts, rep
    if cmd.startswith("display isis lsdb"):
        facts, rep = parse_isis_lsdb(text)
        return "isis_lsdb", facts, rep
    if cmd.startswith("display isis route"):
        facts, rep = parse_routing_table(text)
        return "isis_routes", facts, rep
    if cmd.startswith(_PREFIX_CMD_HEAD):
        facts, rep = parse_routing_table(text)
        return "routes", facts, rep
    if cmd.startswith("display ip interface brief") or \
            cmd.startswith("display interface brief"):
        facts, rep = parse_interface_brief(text)
        return "interfaces", facts, rep
    return None, None, _report(False, "unknown_command",
                               ["非运行态白名单命令：%s" % cmd])


def build_runtime_facts(collected):
    """聚合多命令回显 → 运行态事实 + 显式缺失/解析失败清单。

    返回 {"facts": {dev: {key: [...]}}, "missing": [...], "parse_errors": [...],
          "collected_at": iso, "stale": bool, "verdict_kind": str}
    verdict_kind：STATIC_ONLY（无运行态数据）/ RUNTIME_VERIFIED（全部解析
    成功且有数据）/ MIXED（部分成功）。解析失败项计入 parse_errors，
    结论不得升级为 RUNTIME_*（约束 4）。
    """
    facts = {}
    missing = []
    parse_errors = []
    for dev, data in sorted((collected or {}).items()):
        if isinstance(data, dict) and data.get("status"):
            missing.append(dev)
            continue
        cmds = (data or {}).get("commands") or {}
        dev_facts = {}
        for cmd, out in cmds.items():
            if cmd == "display current-configuration":
                continue  # 配置面证据，不属于运行态事实
            if isinstance(out, dict) and out.get("status"):
                parse_errors.append("%s：%s 采集失败（%s）" % (
                    dev, cmd, out.get("message", "未知错误")))
                continue
            key, parsed, rep = _parse_command(dev, cmd, out)
            if key is None:
                parse_errors.append("%s：%s" % (dev, rep["errors"][0]))
                continue
            if not rep["ok"]:
                parse_errors.append("%s：%s（%s）" % (
                    dev, cmd, "；".join(rep["errors"])))
                continue
            if parsed:
                dev_facts[key] = parsed
        if not dev_facts:
            missing.append(dev)
        facts[dev] = dev_facts
    if facts and not missing and not parse_errors:
        verdict_kind = "RUNTIME_VERIFIED"
    elif facts:
        verdict_kind = "MIXED"
    else:
        verdict_kind = "STATIC_ONLY"
    return {
        "facts": facts,
        "missing": missing,
        "parse_errors": parse_errors,
        "collected_at": _now_iso(),
        "stale": False,
        "verdict_kind": verdict_kind,
    }
