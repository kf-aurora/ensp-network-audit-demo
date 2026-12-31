# -*- coding: utf-8 -*-
"""反模式规则库（Phase 4）。

反模式：BGP VRP5 缺 peer enable、IPsec 接口/ACL 未绑定、
WLAN AC/AP 顺序、OSPF area 冲突、default-route-advertise cost、
老设备不支持 VXLAN 等。
"""
from core.finding_adapter import adapt_rule_issue

ANTI_PATTERNS = [
    {
        "code": "ANTI_BGP_MISSING_PEER_ENABLE",
        "level": "warning",
        "message": "BGP VRP5 缺 peer enable（邻居不激活）",
        "check": lambda cmds: any(
            c.strip().lower().startswith("peer ") and
            " enable" not in c.lower() and
            "as-number" not in c.lower()
            for c in cmds),
        "suggestion": "确认 BGP peer 配置含 peer <ip> enable",
    },
    {
        "code": "ANTI_IPSEC_NO_BIND",
        "level": "warning",
        "message": "IPsec 接口/ACL 未绑定",
        "check": lambda cmds: any(
            "ipsec policy" in c and "interface" not in c.lower()
            for c in cmds),
        "suggestion": "确认 IPsec policy 绑定到接口",
    },
    {
        "code": "ANTI_VLAN_NO_TRUNK_ALLOW",
        "level": "warning",
        "message": "Trunk 端口未放行 VLAN",
        "check": lambda cmds: any(
            "link-type trunk" in c and
            not any("allow-pass vlan" in x for x in cmds)
            for c in cmds),
        "suggestion": "Trunk 端口需 port trunk allow-pass vlan <id>",
    },
    {
        "code": "ANTI_UNSUPPORTED_VXLAN",
        "level": "warning",
        "message": "老设备不支持 VXLAN",
        "check": lambda cmds, model=None: model is not None and \
            "vxlan" in " ".join(cmds).lower() and \
            model in ("S3700", "S2700", "AR2200"),
        "suggestion": "确认设备型号支持 VXLAN；老设备返回 UNSUPPORTED_TEMPLATE",
    },
]


def check_anti_patterns(commands, model=None):
    """检查命令列表中的反模式。

    返回 list of unified findings (warning)。
    """
    findings = []
    for ap in ANTI_PATTERNS:
        try:
            hit = ap["check"](commands, model=model)
        except TypeError:
            hit = ap["check"](commands)
        if hit:
            findings.append(adapt_rule_issue({
                "code": ap["code"],
                "level": ap["level"],
                "message": ap["message"],
                "device": "",
                "field": "commands",
                "expected": ap["suggestion"],
                "actual": "检测到反模式",
                "suggestion": ap["suggestion"],
            }))
    return findings
