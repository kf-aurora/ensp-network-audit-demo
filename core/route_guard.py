# -*- coding: utf-8 -*-
""" D：路由非环确定性校验（治"凭直觉判环误删路由"）。

确定性规则：下一跳指向对端且对端直连该网段 → 非环；
- check_route_nonloop(route, peer_direct_networks)：静态校验；
- assess_route_deletion(route, ...)：路由删除须高风险评估——
  删除会断回包路径（tunnel 模式 AC→PC 网段路由）→ 高风险，
  须批准，不得仅凭"看起来成环"undo；
- 误删回放：AC1→192.168.1.0/24 路由删除 → 高风险拒绝。
"""
from __future__ import annotations

import ipaddress

RISK_HIGH = "high"
RISK_LOW = "low"
DELETION_APPROVAL_REQUIRED = "DELETION_APPROVAL_REQUIRED"


def _net(entry) -> ipaddress.IPv4Network:
    """'192.168.1.0/24' 或 '192.168.1.0 255.255.255.0' → network。"""
    if "/" in entry:
        return ipaddress.ip_network(entry, strict=False)
    ip, mask = entry.split()
    return ipaddress.ip_network("%s/%s" % (ip, _mask_to_prefix(mask)),
                                strict=False)


def _mask_to_prefix(mask: str) -> int:
    return sum(bin(int(x)).count("1") for x in mask.split("."))


def check_route_nonloop(route: dict, peer_direct_networks: list) -> dict:
    """确定性非环校验。

    route: {"dest": "192.168.1.0/24", "next_hop": "192.168.100.1"}
    peer_direct_networks: 对端直连网段列表（如 AR2 的 GE0/0/0 直连
    192.168.1.0/24）
    → next_hop 在对端直连网段内 → 非环（确定性）；否则疑似环。
    """
    dest = _net(route["dest"])
    nh = ipaddress.ip_address(route["next_hop"])
    for entry in peer_direct_networks:
        net = _net(entry)
        if nh in net:
            return {"nonloop": True, "reason":
                    "下一跳 %s 在对端直连网段 %s 内 → 非环"
                    % (route["next_hop"], net)}
    return {"nonloop": False, "reason":
            "下一跳 %s 不在任何对端直连网段——疑似环或路由缺失，"
            "须确定性核验后再动" % route["next_hop"]}


def assess_route_deletion(route: dict, peer_direct_networks: list,
                          protected_destinations: list = None) -> dict:
    """路由删除高风险评估（治误删 AC1→PC 网段路由）。

    protected_destinations: 业务保护网段（STA/PC 回包路径）——
    命中即高风险，删除须批准（DELETION_APPROVAL_REQUIRED）。
    """
    verdict = check_route_nonloop(route, peer_direct_networks)
    dest = _net(route["dest"])
    protected = False
    for entry in protected_destinations or []:
        if dest == _net(entry):
            protected = True
            break
    risk = RISK_HIGH if protected else RISK_LOW
    return {
        "risk": risk,
        "nonloop": verdict["nonloop"],
        "approval_required": protected,
        "reason": ("删除将断业务回包路径（%s 属保护网段）——"
                   "须批准，禁止仅凭'看起来成环'undo"
                   % route["dest"]) if protected else
                  ("非保护网段，删除风险 %s" % risk),
    }
