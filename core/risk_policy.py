# -*- coding: utf-8 -*-
"""WP11-1 分级自动下发策略（审定版口径，docs/wp11_1_risk_policy.md）。

纯函数分类器：模板 + 渲染命令 → low/medium/high。
- 未映射模板默认高风险（门槛宁可高、不可漏）；
- 渲染命令含 undo 前缀 → 高风险（删除/覆盖既有状态）；
- vrrp：仅增量建组为低，priority 类变更归中；
- static_route：仅新增为低，undo 删除/覆盖为高（undo 规则已覆盖）。
"""
from __future__ import annotations

# 审定映射表（WP11-1 成文 14 模板 + WP-TMPL 增补 1 模板 = 15；案 A 场景语义分级）
RISK_MAP = {
    # ---- 低：增量式、可逆、不影响既有转发 ----
    "vlan_dhcp_basic_v1": "low",
    "static_route_v1": "low",          # 仅新增条目（undo 判高见通用规则）
    "vrrp_basic_v1": "low",           # 仅增量建组（priority 判中见规则）
    "bfd_basic_v1": "low",
    "nat_static_v1": "low",
    # ---- 中：修改既有路由/邻接语义，回退可构造但有窗口 ----
    "ospf_basic_v1": "medium",
    "bgp_basic_v1": "medium",
    "isis_basic_v1": "medium",
    # ---- 高：半径大或语义改既有状态 ----
    "gre_basic_v1": "high",
    "ipsec_basic_v1": "high",
    "acl_basic_v1": "high",
    "isis_route_leak_v1": "high",     # 渗透类（审定修正 b）
    "route_policy_v1": "high",
    "isis_filter_policy_v1": "high",
    "ssh_local_user_v1": "high",      # 凭据管理
    # ---- 高（WP-TMPL 增补，呈需求方审定）：路由引入改变路由域、半径大 ----
    "isis_import_static_v1": "high",
    # ---- WP-W2 WLAN 模板（Q4 分级：LSW1 低 / AR2 中 / AR1 低 / AC1 模板中 /
    #     AC1 纳管高 / capwap 中）----
    "wlan_lsw_trunk_v1": "low",
    "wlan_ar1_route_v1": "low",
    "wlan_ar2_subif_dhcp_v1": "medium",
    "wlan_ac_vlanif_v1": "medium",
    "wlan_ac_ssid_sec_vap_v1": "medium",
    "wlan_ac_capwap_v1": "medium",
    "wlan_ac_uplink_trunk_v1": "low",  # 批 4 补批：上联口 trunk，可逆
    "wlan_ac_radio_ap_v1": "high",   # ap 纳管多命令模式切换，强制 dry-run 先行
    # ----  混合转发（分级同源：trunk 低 / L3+DHCP 中 / 纳管高）----
    "wlan_mixed_sw2_trunk_v1": "low",
    "wlan_mixed_router_vlan200_v1": "low",
    "wlan_mixed_sw1_l3_dhcp_v1": "medium",
    "wlan_mixed_ac_dhcp_v1": "medium",
    "wlan_mixed_ac_dual_ssid_vap_v1": "medium",
    "wlan_mixed_ac_radio_ap_v1": "high",   # ap 纳管同源，强制 dry-run 先行
}

VRRP_PRIORITY_MARKERS = ("priority",)


def classify_risk(template_id, commands=None):
    """分级判据：返回 "low" / "medium" / "high"。

    template_id: 模板注册表 id（未映射 → high）；
    commands: 渲染命令列表（None/缺失按模板默认；undo 前缀 → high）。
    """
    tid = str(template_id or "").strip()
    risk = RISK_MAP.get(tid, "high")  # 未映射默认高（审定修正 a）
    cmds = [str(c).strip() for c in (commands or []) if str(c).strip()]

    # 通用判高：undo 前缀（删除/覆盖既有状态）——凌驾映射表
    for c in cmds:
        if c.startswith("un" + "do") or c.startswith(" un" + "do"):
            return "high"

    # vrrp 细分：priority 类变更归中（审定修正 d）
    if tid == "vrrp_basic_v1":
        blob = " ".join(cmds).lower()
        if any(m in blob for m in VRRP_PRIORITY_MARKERS):
            return "medium"
        return "low"

    return risk


def risk_label(risk):
    """风险级 → 中文标签（报告用）。"""
    return {"low": "低（自动下发）", "medium": "中（一键）",
            "high": "高（强制 dry-run）"}.get(risk, risk)
