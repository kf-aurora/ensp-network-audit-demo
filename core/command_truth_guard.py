# -*- coding: utf-8 -*-
""" 命令级接口真值守卫（方案 B，需求方 2026-12-29 裁定）。

背景（wlan2 第三段事故）：场景包 AR1 模板把互联 IP 配在 G0/0/0，
而 wlan2.topo 实测 AR1↔AR2 直连在 GE0/0/1（G0/0/0 对端 Cloud1）——
模板段有真值守卫（topo_link_truth.check_rendered_ports），**fix 段
（post_batch5_fixes）绕过真值核对直达设备**，形成互联 ARP 黑洞。

口径（裁定落地）：
- **命令批统一守卫**：模板渲染集 / fix / 池一律过本守卫——「模板/fix
  一视同仁」（措施 1）；凡含接口引用命令下发前过真值核对，推导不出
  → PORT_TRUTH_MISSING fail-closed；
- **整批预检**：一条对不上整批拒（allow=False），执行器零调用
  （guarded_execute 语义，措施 2）；
- **场景加载即校验**：加载期建「接口引用覆盖矩阵」，错口加载期拦
  （validate_scenario_load，措施 3）；
- **迁移即重派生**：变体场景包 fix 含接口引用必须声明 truth_basis
  （真值来源），未声明拒载（措施 4）——禁止复制旧场景端口。

依赖：只读复用 topo_link_truth（import 不改）——真值表、真值查询、
信号常量；topo_link_truth.py 零改动（方案 B 判据）。
"""
from __future__ import annotations

import re

from core.topo_link_truth import (  # noqa: F401  只读复用，零改动
    TopoTruthTable,
    PortTruthMissing,
    SIGNAL_PORT_MAPPING_SUSPECT,
    SIGNAL_PORT_TRUTH_MISSING,
)

# 接口引用正则：短名→全名映射同 topo_link_truth（GE→GigabitEthernet）；
# 覆盖 interface 声明式与裸引用；子接口 X.Y 核对父口 X。
_IFACE_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(XGigabitEthernet|GigabitEthernet|XGE|Vlanif|GE|Ethernet)"
    r"(\d+(?:/\d+)*(?:\.\d+)?)?"
)
_SHORT_TO_FULL = {"GE": "GigabitEthernet", "XGE": "XGigabitEthernet",
                  "Eth": "Ethernet", "Ethernet": "Ethernet"}


def _normalize_ref(name: str, suffix):
    """短名→全名；返回 (kind, ref)。kind: port / vlanif / None（非法）。"""
    if suffix is None:
        return None, None  # 无编号引用（帮助文本类）——不作端口引用
    if name == "Vlanif":
        if "/" in suffix or not suffix.isdigit():
            return None, None
        return "vlanif", "Vlanif" + suffix
    full = _SHORT_TO_FULL.get(name, name)
    return "port", full + suffix


def scan_interface_refs(commands) -> list:
    """整批接口引用扫描 → [(kind, ref, source_cmd)]（去重保序）。

    覆盖：GigabitEthernet / XGigabitEthernet(XGE) / GE / Vlanif /
    Ethernet——模板渲染集、fix、池命令一视同仁（措施 1）。
    """
    out = []
    seen = set()
    for cmd in commands:
        text = str(cmd)
        for m in _IFACE_REF_RE.finditer(text):
            kind, ref = _normalize_ref(m.group(1), m.group(2))
            if kind is None:
                continue
            key = (kind, ref)
            if key in seen:
                continue
            seen.add(key)
            out.append((kind, ref, text))
    return out


def check_command_refs(table: TopoTruthTable, device: str, commands: list,
                       declared_vlans=None) -> dict:
    """接口引用逐条核对真值表（下发前守卫）。

    - 物理端口引用（含子接口 X.Y 核对父口 X）：必须在真值表有连线，
      不在 → PORT_MAPPING_SUSPECT（错口即拒）；
    - Vlanif 引用：须在 declared_vlans 声明（虚拟口无 topo 真值，
      以场景声明为真值源），未声明 → PORT_MAPPING_SUSPECT；
    - 物理端口引用而真值表缺失/设备未知 → PORT_TRUTH_MISSING
      fail-closed（推导不出即拒，不猜）。
    """
    declared = set()
    for v in (declared_vlans or []):
        declared.add("Vlanif%s" % v if not str(v).startswith("Vlanif")
                     else str(v))
    refs = scan_interface_refs(commands)
    signals = []
    for kind, ref, cmd in refs:
        if kind == "vlanif":
            if ref in declared:
                continue
            signals.append({
                "signal": SIGNAL_PORT_MAPPING_SUSPECT,
                "detail": "Vlanif %s 未在场景声明 VLAN（虚拟口真值源"
                          "= 场景声明）——疑似错口 %s" % (ref, device),
                "command": cmd,
            })
            continue
        if table is None:
            raise PortTruthMissing(
                "命令含物理端口引用 %s 而真值表不可得——推导不出即拒"
                "（PORT_TRUTH_MISSING，fail-closed）" % ref)
        parent = ref.split(".")[0]
        if table.has_link(device, parent):
            continue
        signals.append({
            "signal": SIGNAL_PORT_MAPPING_SUSPECT,
            "detail": "命令接口 %s（父口 %s）不在 %s 真值表连线——"
                      "疑似错口" % (ref, parent, device),
            "truth_ports": sorted(table.ports_of(device)),
            "command": cmd,
        })
    return {"allow": not signals, "signals": signals,
            "refs": [(k, r) for k, r, _ in refs]}


def guard_fix_dispatch(table: TopoTruthTable, device: str, commands: list,
                       declared_vlans=None) -> dict:
    """fix 段同权守卫（措施 1）：与模板渲染集一视同仁的真值核对。"""
    return check_command_refs(table, device, commands, declared_vlans)


def precheck_command_batch(table: TopoTruthTable, device: str,
                           commands: list, declared_vlans=None) -> dict:
    """整批预检入口（措施 2）：一条对不上整批拒。

    裁决 allow=False 时调用方必须零调用执行器（guarded_execute
    已内建该门控；批脚本直接调用本函数时同样遵守）。
    """
    verdict = check_command_refs(table, device, commands, declared_vlans)
    verdict["batch_rejected"] = not verdict["allow"]
    return verdict


def guarded_execute(table: TopoTruthTable, device: str, commands: list,
                    executor=None, declared_vlans=None) -> dict:
    """命令批唯一下发入口（守卫真拦下发，需求方条件②）。

    裁决 allow=False → executor **零调用**（fail-closed）；
    allow=True 才转发（与 topo_link_truth.dispatch_guarded 同语义）。
    """
    verdict = precheck_command_batch(table, device, commands,
                                    declared_vlans)
    if not verdict["allow"]:
        return {"dispatched": False, "guard": verdict}
    if executor is not None:
        executor(device, commands)
    return {"dispatched": True, "guard": verdict}


# ---------------------------------------------------------------- 场景加载即校验

def build_reference_matrix(scenario: dict) -> dict:
    """加载期建「接口引用覆盖矩阵」{device: {(kind, ref): [来源]}}。

    来源：fix 段（post_batch5_fixes）与池段（dhcp_pools）的物化命令
    ——模板渲染集在渲染后由 dispatch 守卫覆盖（topo_link_truth +
    本守卫 render 后同权）。
    """
    matrix = {}
    for key, source_tag in (("post_batch5_fixes", "fix"),
                            ("dhcp_pools", "pool")):
        for entry in scenario.get(key, []):
            device = entry.get("device")
            for cmd in entry.get("commands", []):
                for kind, ref, _ in scan_interface_refs([cmd]):
                    matrix.setdefault(device, {}).setdefault(
                        (kind, ref), []).append(
                        "%s:%s" % (source_tag, (entry.get("note") or "")
                                  [:30]))
    return matrix


def validate_scenario_load(scenario: dict, table: TopoTruthTable = None,
                          declared_vlans=None) -> dict:
    """场景加载即校验（措施 3 + 措施 4）。

    - 覆盖矩阵引用映射真值表：错口加载期拦（allow=False + 信号）；
    - fix 段含物理端口引用而未声明 truth_basis → 拒载
      （FIX_TRUTH_BASIS_MISSING——迁移即重派生：变体场景包端口
      必须从新 topo 真值派生并声明来源，禁止复制旧场景）；
    - 真值表缺失：物理端口引用记 PORT_TRUTH_MISSING 信号（如实记
      缺，不静默放行——加载期可无 topo，dispatch 期必须带）。
    """
    matrix = build_reference_matrix(scenario)
    signals = []
    for device, refs in sorted(matrix.items()):
        for (kind, ref), sources in sorted(refs.items()):
            if kind == "vlanif":
                declared = set()
                for v in (declared_vlans or []):
                    declared.add("Vlanif%s" % v if not
                                 str(v).startswith("Vlanif") else str(v))
                if ref not in declared:
                    signals.append({
                        "signal": SIGNAL_PORT_MAPPING_SUSPECT,
                        "detail": "场景 Vlanif %s（%s，来源 %s）未声明"
                                  "VLAN——加载期拦" % (ref, device,
                                                     ",".join(sources)),
                    })
                continue
            parent = ref.split(".")[0]
            if table is None:
                signals.append({
                    "signal": SIGNAL_PORT_TRUTH_MISSING,
                    "detail": "场景接口引用 %s（%s，来源 %s）无真值表"
                              "可核对——dispatch 期必须带真值表" % (
                                  ref, device, ",".join(sources)),
                })
                continue
            if not table.has_link(device, parent):
                signals.append({
                    "signal": SIGNAL_PORT_MAPPING_SUSPECT,
                    "detail": "场景接口 %s（父口 %s，%s，来源 %s）"
                              "不在真值表连线——错口加载期拦" % (
                                  ref, parent, device,
                                  ",".join(sources)),
                })
    # 措施 4：fix 段接口引用须声明真值来源
    for entry in scenario.get("post_batch5_fixes", []):
        has_port_ref = any(kind == "port"
                           for kind, _, _ in scan_interface_refs(
                               entry.get("commands", [])))
        if has_port_ref and not entry.get("truth_basis"):
            signals.append({
                "signal": "FIX_TRUTH_BASIS_MISSING",
                "device": entry.get("device"),
                "detail": "fix 段含物理端口引用而未声明 truth_basis"
                          "（真值来源）——迁移即重派生，禁止复制旧场景"
                          "端口（%s）" % (entry.get("note") or "")[:40],
            })
    return {"allow": not signals, "signals": signals,
            "matrix": matrix}


# ---------------------------------------------------------------- 案例库

CASE_LIBRARY = {
    "case_id": "fix_segment_wrong_port_wlan2_phase3",
    "title": "fix 段错口漏检（wlan2 第三段）",
    "date": "2026-12-29",
    "symptom": "场景包 AR1 模板把互联 IP 配在 G0/0/0，wlan2.topo 实测"
               " AR1↔AR2 直连在 GE0/0/1——互联 ARP 黑洞，AR1→STA/PC"
               " 全断（模板段有真值守卫，fix 段绕过）",
    "root_cause": "守卫层只覆盖模板渲染集，post_batch5_fixes 命令批"
                  "绕过真值核对直达设备",
    "fix": "：命令级独立守卫（command_truth_guard.py）"
           "——fix 同权 + 整批预检 + 加载期矩阵校验 + 迁移重派生强制",
    "prevention": ["fix 同权守卫（措施 1）", "整批预检扫描（措施 2）",
                   "场景加载即校验（措施 3）", "迁移即重派生（措施 4）"],
}
