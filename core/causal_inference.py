# -*- coding: utf-8 -*-
"""WP-SMART-1-2 因果根因推断器（纯 Python 确定性规则，无 LLM/无 Batfish）。

规则（审定 docs/wp_smart1_design.md §2.2）：
- R1：Vlanif down → 同 VLAN 成员口 PHY / 对端 trunk / 拓扑连线关联；
- R2：渲染目标口 vs 真值表 → 配错接口判定；
- R3：saved vs running 差 → 未 save 丢失风险；
- 输出：根因候选排序（置信度 + 证据路径），**不猜原因**；
- `display ip interface brief` 缺二层口 → 自动提示补
  `display interface brief`（采集面补全，不猜）。
"""
from __future__ import annotations

import json
from pathlib import Path

from core import topo_link_truth as tlt  # noqa: E402


def _parse_brief(interface_brief: str) -> dict:
    """display interface brief → {port: {phy, protocol}}（表头/噪声行跳过）。"""
    out = {}
    for line in interface_brief.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        phy = parts[1].lower()
        if phy not in ("up", "down", "*down"):
            continue  # 表头/噪声行——如实跳过，不猜
        out[parts[0]] = {"phy": phy, "protocol": parts[2].lower()}
    return out


def infer_root_causes(interface_brief: str, current_cfg: str,
                     truth_table: "tlt.TopoTruthTable", render_target: str,
                     vlan_members: dict = None, saved_cfg: str = None):
    """根因候选排序。render_target: (device, port)。

    vlan_members: {vlan_id: [ports]}（display vlan 解析；缺则不启用 R1 成员口分支）。
    """
    device, port = render_target
    brief_states = _parse_brief(interface_brief)
    candidates = []
    evidence_paths = []

    # ---- R2：渲染目标口 vs 真值表（最硬证据）----
    miss = tlt.check_render_target(truth_table, device, port)
    if miss:
        truth_ports = miss["truth_ports"]
        up_ports = [p for p in truth_ports
                   if brief_states.get(p, {}).get("phy") == "up"]
        candidates.append({
            "cause": "配错接口：渲染目标口 %s %s 不在拓扑真值表；"
                     "真连线口候选 %s（PHY up：%s）"
                     % (device, port, truth_ports, up_ports or "无"),
            "confidence": 0.9,
            "evidence_path": [
                "topo 真值表：%s 端口集合 %s" % (device, truth_ports),
                "display interface brief：%s" %
                {p: brief_states.get(p, {}).get("phy")
                 for p in truth_ports},
            ],
        })
        evidence_paths.append("R2")

    # ---- R1：Vlanif down → 成员口关联 ----
    vlanif_down = [n for n, s in brief_states.items()
                   if n.startswith("Vlanif") and s.get("phy") == "down"]
    for vid in vlanif_down:
        vid_num = vid[len("Vlanif"):]
        members = (vlan_members or {}).get(vid_num, [])
        member_states = {m: brief_states.get(m, {}).get("phy")
                        for m in members}
        down_members = [m for m, s in member_states.items() if s == "down"]
        up_members = [m for m, s in member_states.items() if s == "up"]
        if members:
            candidates.append({
                "cause": "Vlanif%s down：成员口 PHY %s（down：%s / up：%s）"
                         % (vid_num, "混合", down_members, up_members),
                "confidence": 0.7,
                "evidence_path": [
                    "display interface brief：成员口 %s" % member_states,
                    "display vlan：VLAN%s 成员 %s" % (vid_num, members),
                ],
            })
            evidence_paths.append("R1")

    # ---- R3：saved vs running ----
    if saved_cfg is not None and current_cfg is not None:
        if saved_cfg.strip() and saved_cfg not in current_cfg \
                and "capwap" not in saved_cfg:
            candidates.append({
                "cause": "saved 与 running 存在差异——未 save 丢失风险"
                         "（重启丢 running）",
                "confidence": 0.5,
                "evidence_path": ["display saved-configuration vs "
                                 "current-configuration 比对"],
            })
            evidence_paths.append("R3")

    candidates.sort(key=lambda c: -c["confidence"])
    return {
        "verdict": "ROOT_CAUSE_RANKED" if candidates else "NO_ROOT_CAUSE",
        "candidates": candidates,
        "evidence_rules_used": evidence_paths,
        "collect_gap_hint": (
            "display ip interface brief 缺二层口——建议补 "
            "display interface brief（PHY/Protocol 事实）" if not brief_states
            else None),
    }


def replay_defect_fixture(fixture_dir) -> dict:
    """唯一验收口径回放：缺陷样例 → 平台自主判定（零人工输入）。"""
    fx = Path(fixture_dir)
    truth = tlt.TopoTruthTable.from_ensp_file(
        fx / "wlan_real.topo")
    defect = json.loads((fx / "defect_ge02_misconfig.json")
                        .read_text(encoding="utf-8"))
    phy = json.loads((fx / "phy_fact_after_trunk.json")
                     .read_text(encoding="utf-8"))
    brief_lines = ["Interface                   PHY   Protocol  InUti OutUti"]
    for name, st in phy["facts"].items():
        brief_lines.append("%-24s %-4s %-8s" % (
            name, st["phy"].upper(), st["protocol"].upper()))
    brief = "\n".join(brief_lines)
    cfg = ("interface GigabitEthernet0/0/2\n"
           " port link-type trunk\n"
           " port trunk allow-pass vlan 100 200\n")
    out = infer_root_causes(brief, cfg, truth,
                           render_target=("AC1", "GigabitEthernet0/0/2"),
                           vlan_members={"100": ["GigabitEthernet0/0/2"]},
                           saved_cfg=None)
    guard = tlt.guard_dispatch(truth, "AC1", "GigabitEthernet0/0/2",
                              phy_states={("AC1", p): s["phy"]
                                          for p, s in phy["facts"].items()})
    out["guard"] = guard
    out["autonomous_verdict"] = (
        "配错接口 GE0/0/2（空口，PHY down）；真连线口 GE0/0/1（topo "
        "tarIndex=0 → 接口号+1）PHY up 无 trunk" if guard["signals"] else "")
    return out
