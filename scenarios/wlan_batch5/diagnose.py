# -*- coding: utf-8 -*-
"""排错自动诊断（场景包层：把 6ab686f 排错清单转为自动规则）。

输入：final_state_4in1.json（终态四连证据）+ 可选 topo 真值表；
输出：根因候选列表（而非人工逐条试）——每条规则对应
docs/wlan_troubleshooting_template.md 一节。

规则（按证据信号）：
- station Total=0 → AP 未纳管/未关联 → 查 ap 状态 + Option43 + 信道；
- vap Total=0 → vap-profile 未绑定/未启用；
- station 有 IP 但回显 IP 列空 → DHCP 缺项（Discover>0 Ack=0）；
- ap 状态 idle → DHCP 三件套缺 select（守卫 E 根因）；
- radio 信道非 1/6/11 → 信道配置未生效；
- 证据缺 PC 网关 ARP → 端口真值核对（topo 真值表 vs 配置口）。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _total(echo, marker="Total:"):
    for line in (echo or "").splitlines():
        s = line.strip()
        if s.startswith("Total:") or s.startswith("Total items displayed"):
            digits = "".join(ch for ch in s if ch.isdigit())
            return int(digits) if digits else 0
    return None


def diagnose(evidence: dict) -> list:
    """证据 → 根因候选（自动规则）。"""
    out = []

    ap_echo = (evidence.get("ap") or {}).get("echo", "")
    radio_echo = (evidence.get("radio") or {}).get("echo", "")
    vap_echo = (evidence.get("vap") or {}).get("echo", "")
    station_echo = (evidence.get("station") or {}).get("echo", "")

    ap_total = _total(ap_echo)
    station_total = _total(station_echo)

    if ap_total == 0:
        out.append({
            "rule": "ap_total_zero",
            "root_cause": "AP 未纳管——查 DHCP 三件套（dhcp select "
                         "global 缺项即 Discover 计 0）+ Option43 + "
                         "capwap source",
            "guard": "E（DHCP 三件套守卫）+ F（形态库）",
        })
    elif ap_echo and "idle" in ap_echo.lower():
        out.append({
            "rule": "ap_idle",
            "root_cause": "AP 注册 idle——CAPWAP 未建立，查 DHCP 三件套",
            "guard": "E",
        })

    if _total(vap_echo) == 0:
        out.append({
            "rule": "vap_total_zero",
            "root_cause": "VAP 未启用——查 vap-profile 绑定（ssid/"
                         "security profile 引用）+ service-vlan",
            "guard": "F（成功形态库）",
        })

    if station_total == 0 and ap_total:
        out.append({
            "rule": "station_zero_with_ap",
            "root_cause": "STA 未关联——查信道 1/6/11 + WPA2-PSK + "
                         "SSID 广播",
            "guard": "终态四连 radio/vap 列",
        })

    if station_echo and "192.168.200." not in station_echo:
        out.append({
            "rule": "station_ip_missing",
            "root_cause": "STA 无 IP——DHCP 缺项（Discover>0 但 Ack=0）",
            "guard": "E（DHCP 三件套）",
        })

    if radio_echo:
        for ch in ("1/20M", "6/20M", "11/20M"):
            if ch not in radio_echo:
                out.append({
                    "rule": "channel_missing",
                    "root_cause": "信道 %s 未生效——查 radio 视图 "
                                 "channel 20mhz 形态" % ch.split("/")[0],
                    "guard": "F（G2 成功形态）",
                })
                break

    out.append({
        "rule": "pc_gateway_arp",
        "root_cause": "PC 网关 ARP 不通——端口真值核对（topo 真值表 "
                      "vs 配置口；批 5 事故：PC1 在 AR2 GE0/0/0 非 "
                      "GE0/0/1）",
        "guard": "A（端口真值强制绑定）",
    })
    out.append({
        "rule": "tunnel_three_elements",
        "root_cause": "PC↔STA 不通——tunnel 三要素（Vlanif200 + 到 "
                      "STA 网段路由 + 到 PC 网段路由；删路由会断回包）",
        "guard": "D（路由非环校验）",
    })
    out.append({
        "rule": "vlan_dual_l3",
        "root_cause": "同网段双 L3 冲突——AC Vlanif 与 AR2 子接口 "
                      "同配 192.168.200.0/24",
        "guard": "E（IP 冲突守卫）",
    })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence", help="final_state_4in1.json 路径")
    args = ap.parse_args()
    evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    findings = diagnose(evidence)
    print(json.dumps(findings, ensure_ascii=False, indent=2))
    print("\n根因候选 %d 条（详见 docs/wlan_troubleshooting_template.md）"
          % len(findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
