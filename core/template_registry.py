# -*- coding: utf-8 -*-
"""VRP5 模板注册表（Phase 4）。

加载 templates/vrp5/*.j2 + 元数据，匹配按 platform+version+scene。
渲染失败返回 UNSUPPORTED_TEMPLATE（结构化错误，不生成半截命令）。
模板不允许输出 save/reboot/reset/delete/format/无范围 undo。
"""
import json
import re
from pathlib import Path

try:
    from jinja2 import Environment, FileSystemLoader, TemplateNotFound
    HAS_JINJA = True
except ImportError:
    HAS_JINJA = False

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_DIRS = {
    "vrp5": ROOT / "templates" / "vrp5",
    "vrp8": ROOT / "templates" / "vrp8",  # 预留
}

# 模板元数据（与 .j2 文件同名）
TEMPLATE_META = {
    "vlan_dhcp_basic_v1": {
        "template_id": "vlan_dhcp_basic_v1",
        "platform": "vrp5",
        "supported_models": ["S5700", "S3700", "S2700", "S6720"],
        "vrp_version": "V200R003+",
        "scene": "VLAN/Access/Trunk/VLANIF/DHCP",
        "required_params": ["device", "vlan_id", "vlanif_ip"],
        "optional_params": ["trunk_ports", "dhcp_pool"],
    },
    "ospf_basic_v1": {
        "template_id": "ospf_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200", "S5700"],
        "vrp_version": "V200R003+",
        "scene": "OSPF area/network/认证/ABR",
        "required_params": ["device", "process_id", "area_id", "network"],
        "optional_params": ["auth_mode", "abr_role"],
    },
    "bgp_basic_v1": {
        "template_id": "bgp_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "NE40E"],
        "vrp_version": "V200R003+",
        "scene": "BGP peer/AS/peer enable/策略引用/BFD",
        "required_params": ["device", "as_number", "peer_ip"],
        "optional_params": ["peer_enable", "policy_ref", "bfd"],
    },
    "static_route_v1": {
        "template_id": "static_route_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200", "S5700"],
        "vrp_version": "V200R003+",
        "scene": "静态路由",
        "required_params": ["device", "dest_network", "next_hop"],
        "optional_params": ["preference"],
    },
    "gre_basic_v1": {
        "template_id": "gre_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200"],
        "vrp_version": "V200R003+",
        "scene": "GRE 隧道",
        "required_params": ["device", "tunnel_id", "source_ip", "dest_ip"],
        "optional_params": [],
    },
    "ipsec_basic_v1": {
        "template_id": "ipsec_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200"],
        "vrp_version": "V200R003+",
        "scene": "基础 IPsec（提议/策略/ACL/接口绑定）",
        "required_params": ["device", "peer_ip", "acl_id"],
        "optional_params": ["ike_peer"],
    },
    "vrrp_basic_v1": {
        "template_id": "vrrp_basic_v1",
        "platform": "vrp5",
        "supported_models": ["S5700", "S3700"],
        "vrp_version": "V200R003+",
        "scene": "VRRP",
        "required_params": ["device", "vrid", "virtual_ip"],
        "optional_params": ["priority"],
    },
    "bfd_basic_v1": {
        "template_id": "bfd_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "S5700"],
        "vrp_version": "V200R003+",
        "scene": "BFD",
        "required_params": ["device", "peer_ip"],
        "optional_params": [],
    },
    "nat_static_v1": {
        "template_id": "nat_static_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200"],
        "vrp_version": "V200R003+",
        "scene": "NAT static",
        "required_params": ["device", "global_ip", "inside_ip"],
        "optional_params": [],
    },
    "acl_basic_v1": {
        "template_id": "acl_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "S5700", "S3700"],
        "vrp_version": "V200R003+",
        "scene": "ACL",
        "required_params": ["device", "acl_id"],
        "optional_params": ["rules"],
    },
    "route_policy_v1": {
        "template_id": "route_policy_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "S5700"],
        "vrp_version": "V200R003+",
        "scene": "route-policy / ip-prefix",
        "required_params": ["device", "policy_name"],
        "optional_params": [],
    },
    "ssh_local_user_v1": {
        "template_id": "ssh_local_user_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "S5700"],
        "vrp_version": "V200R003+",
        "scene": "基础 SSH / local-user",
        "required_params": ["device", "username"],
        "optional_params": [],
    },
    "isis_basic_v1": {
        "template_id": "isis_basic_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "NE40E"],
        "vrp_version": "V200R003+",
        "scene": "IS-IS NET/level/认证",
        "required_params": ["device", "net_id", "level"],
        "optional_params": ["auth_mode"],
    },
    "isis_route_leak_v1": {
        "template_id": "isis_route_leak_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200", "NE40E"],
        "vrp_version": "V200R003+",
        "scene": "IS-IS 路由渗透 L1→L2/L2→L1",
        "required_params": ["device", "direction", "prefix", "process_id"],
        "optional_params": ["prefix_name"],
    },
    "isis_filter_policy_v1": {
        "template_id": "isis_filter_policy_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200", "NE40E"],
        "vrp_version": "V200R003+",
        "scene": "IS-IS filter-policy/ip-prefix",
        "required_params": ["device", "policy_name", "prefix"],
        "optional_params": [],
    },
    "isis_import_static_v1": {
        "template_id": "isis_import_static_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200", "NE40E"],
        "vrp_version": "V200R003+",
        "scene": "IS-IS 引入静态路由（import-route static）",
        "required_params": ["device", "process_id"],
        "optional_params": ["prefix", "prefix_name"],
    },
    # ---- WP-W2 WLAN 模板（要求驱动，参数自输入参数表/topo 解析钉死）----
    "wlan_lsw_trunk_v1": {
        "template_id": "wlan_lsw_trunk_v1",
        "platform": "vrp5",
        "supported_models": ["S5700"],
        "vrp_version": "V200R001+",
        "scene": "WLAN LSW trunk（VLAN100/200 + 上联/AC/AP 口 trunk）",
        "required_params": ["device", "up_ports", "ac_ports", "ap_ports"],
        "optional_params": ["service_vlan"],
        "capability_note": "WP-W0/W2 实测：vlan INTEGER<1-4094>、"
                          "port trunk allow-pass vlan INTEGER|all；"
                          "WP-W3 实测：eNSP S5700 拒 GE 缩写（Wrong "
                          "parameter），渲染自动规范化为 GigabitEthernet "
                          "全称（参数白名单不变）；pvid 命令形态为 "
                          "port trunk pvid vlan <id>（带 vlan 关键字）",
    },
    "wlan_ar2_subif_dhcp_v1": {
        "template_id": "wlan_ar2_subif_dhcp_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200"],
        "vrp_version": "V200R003+",
        "scene": "WLAN AR2 互联口 + 单臂路由子接口 + DHCP 双池（排除段）+ Option43",
        "required_params": ["device"],
        "optional_params": ["service_vlan", "service_net", "service_gateway"],
        "capability_note": "批 2 呈审核对项：渲染集首条 dhcp enable"
                          "（池生效前置，WP-W0 dhcp ? 实测有 enable 项）；"
                          "excluded-ip-address 语法 WP-W3 ? 实测"
                          "（start [end]；网关 .1 不可排除——模拟器强制，"
                          "由网关属性天然排除；排除 .2-.9（ap-pool .2=AC）"
                          "+ .201-.254 → 可分配 .10~.200）；"
                          "互联口 G0/0/0（192.168.12.2/24）Q6 转正口径"
                          "并入渲染集；"
                           "子接口 dhcp select global（ 批 5 "
                           "实测补正：dhcp pool 配了但子接口未绑 select "
                           "global → DHCP Discover 计 0、AP 拿不到 IP、"
                           "idle——select global 是 DHCP 服务器生效的"
                           "必要步骤，与 dhcp enable 全局前置并列）",
    },
    "wlan_ar1_route_v1": {
        "template_id": "wlan_ar1_route_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200"],
        "vrp_version": "V200R003+",
        "scene": "WLAN AR1 互联口 + 有线网段静态路由",
        "required_params": ["device", "dest_network", "dest_network_200",
                            "next_hop"],
        "optional_params": ["service_net"],
        "capability_note": "Q6 转正批准口径：互联口 192.168.12.1/24、"
                          "next_hop 192.168.12.2；fail-closed 无 next_hop "
                          "不渲染",
    },
    "wlan_ac_vlanif_v1": {
        "template_id": "wlan_ac_vlanif_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": "WLAN AC Vlanif100 管理网关（Q2：Vlanif200 不配）",
        "required_params": ["device"],
        "optional_params": ["service_vlan"],
        "capability_note": "Q2 裁定：tunnel 模式 STA 网关由 AR2 承担，"
                          "AC 侧不配 Vlanif200",
    },
    "wlan_ac_ssid_sec_vap_v1": {
        "template_id": "wlan_ac_ssid_sec_vap_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": "WLAN AC ssid/security/vap 模板（tunnel 转发 + service-vlan 200）",
        "required_params": ["device", "ssid_name", "ssid_value",
                            "vap_profile_name", "security_profile_name",
                            "psk"],
        "optional_params": ["service_vlan"],
        "capability_note": "**G1 改判（2026-12-28 十月报告证据）**："
                          "security wpa2 psk pass-phrase <PSK> aes 可用——"
                          "此前失败系命令形态错误（漏 name 关键字 + "
                          "视图路径），非模拟器裁剪；PSK 仅 params 注入，"
                          "证据一律脱敏 ***（Q5）",
    },
    "wlan_ac_radio_ap_v1": {
        "template_id": "wlan_ac_radio_ap_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": "WLAN AC ap 纳管（mac-auth + ap-id type-id 56 + radio 信道）",
        "required_params": ["device", "ap_macs", "vap_profile_name"],
        "optional_params": ["ap_channels"],
        "capability_note": "**G2 改判（十月报告证据）**：信道命令形态为 "
                          "ap-id X type-id 56 ap-mac <MAC> → radio 0 → "
                          "channel 20mhz {1,6,11}（radio 视图）——此前 "
                          "radio-2g-profile 视图试 channel 系视图放错，"
                          "非模拟器裁剪；ap-id 创建命令形态 "
                          "ap-id <id> type-id 56 ap-mac <MAC>",
    },
    "wlan_ac_capwap_v1": {
        "template_id": "wlan_ac_capwap_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": "WLAN AC capwap source（Vlanif100）",
        "required_params": ["device"],
        "optional_params": [],
        "capability_note": "capwap source 实测在 system-view（capwap 组）",
    },
    "wlan_ac_uplink_trunk_v1": {
        "template_id": "wlan_ac_uplink_trunk_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": "WLAN AC 上联口 trunk（与 LSW1 侧对称，放行 VLAN100/200）",
        "required_params": ["device", "uplink_port", "vlans"],
        "optional_params": ["service_vlan"],
        "capability_note": "WP-W3 批 4 补批：批 1 只配 LSW1 侧 trunk，"
                          "AC1 侧缺失——Vlanif100 UP 与批 5 AP "
                          "纳管的配置面必要条件；GE 缩写自动规范化为 "
                          "GigabitEthernet 全称（eNSP AC 拒缩写，实测）。"
                          "**端口映射根因（2026-12-28 更正）**：topo 连线 "
                          "LSW1 GE0/0/2 ↔ AC1 GE0/0/1（0-based "
                          "tarIndex=0 → 接口号+1）——上联口是 GE0/0/1，"
                          "GE0/0/2 无连线（此前误配 GE0/0/2 致 PHY down）",
    },
    # ----  双 SSID 混合转发（work tunnel / guest direct-forward）----
    "wlan_mixed_sw2_trunk_v1": {
        "template_id": "wlan_mixed_sw2_trunk_v1",
        "platform": "vrp5",
        "supported_models": ["S5700"],
        "vrp_version": "V200R001+",
        "scene": " SW2 trunk（上联 SW1 + 下联 AP1/AP2，放行 100/101/102）",
        "required_params": ["device", "uplink_port", "ap_ports", "vlans"],
        "optional_params": [],
        "capability_note": "混合转发实验（需求方①表真值）：SW2 GE0/0/3<->SW1、"
                          "GE0/0/1<->AP1、GE0/0/2<->AP2；AP 口 pvid vlan 100"
                          "（管理 VLAN）",
    },
    "wlan_mixed_sw1_l3_dhcp_v1": {
        "template_id": "wlan_mixed_sw1_l3_dhcp_v1",
        "platform": "vrp5",
        "supported_models": ["S5700"],
        "vrp_version": "V200R001+",
        "scene": " SW1 L3 网关 + 业务 DHCP 双池（VLAN101/102）",
        "required_params": ["device", "sw2_port", "ac_port", "router_port"],
        "optional_params": [],
        "capability_note": "Vlanif101/102 网关 .254 + select global + 双池；"
                          "Vlanif200 192.168.200.1/30 与 Router 互联；"
                          "GE0/0/3 access vlan 200（①表真值）",
    },
    "wlan_mixed_router_vlan200_v1": {
        "template_id": "wlan_mixed_router_vlan200_v1",
        "platform": "vrp5",
        "supported_models": ["AR2220", "AR2200"],
        "vrp_version": "V200R003+",
        "scene": " Router VLAN200 互联（L3 直连 .2/30，无 port vlan）",
        "required_params": ["device", "uplink_port"],
        "optional_params": [],
        "capability_note": "需求方确认：路由器不配 port link-type access/trunk、"
                          "port default vlan（AR2220 模拟器接口视图实测拒——"
                          "裁剪 + L3 设备不需要 L2 配置）；GE0/0/0 直配 "
                          "192.168.200.2/30 与 SW1 Vlanif200 .1/30 互通",
    },
    "wlan_mixed_ac_dhcp_v1": {
        "template_id": "wlan_mixed_ac_dhcp_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": " AC1 Vlanif100 管理网关 + ap-pool DHCP",
        "required_params": ["device"],
        "optional_params": [],
        "capability_note": "DHCP 三件套：dhcp enable + network/gateway-list + "
                          "Vlanif100 select global；option 43 指向 AC 自身"
                          "（192.168.100.254，实测口径同批 5）",
    },
    "wlan_mixed_ac_dual_ssid_vap_v1": {
        "template_id": "wlan_mixed_ac_dual_ssid_vap_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": " AC 双 SSID/vap（work tunnel VLAN101 + guest direct-forward VLAN102）",
        "required_params": ["device", "ssid_profiles"],
        "optional_params": [],
        "capability_note": "forward-mode 参数化（tunnel/direct-forward）；"
                          "PSK ${WLAN_PSK_*} 占位——进程内注入即用即弃，"
                          "不落盘不回显；ssid_profiles 为列表参数",
    },
    "wlan_mixed_ac_radio_ap_v1": {
        "template_id": "wlan_mixed_ac_radio_ap_v1",
        "platform": "vrp5",
        "supported_models": ["AC6605"],
        "vrp_version": "V200R007+",
        "scene": " AC ap 纳管（mac-auth + vap 绑定 + 信道，分频段）",
        "required_params": ["device", "ap_macs", "radio_binds"],
        "optional_params": ["per_ap_radio_binds"],
        "capability_note": "radio 视图双 vap-profile 绑定（work wlan 1 / guest wlan 2——"
                          "实测记档：eNSP AC 每射频每 WLAN ID 单 vap，双 SSID 须双 "
                          "WLAN ID）；per_ap_radio_binds 可逐 AP 错开信道（避免双 AP "
                          "同信道同 SSID 时 AP2 guest 关联失败）；"
                          "MAC 4-4-4 小写（topo system_mac 派生）",
    },
}


class TemplateError(Exception):
    pass


class UnsupportedTemplateError(TemplateError):
    def __init__(self, reason, missing_params=None):
        super().__init__(reason)
        self.reason = reason
        self.missing_params = missing_params or []


def match_template(platform, scene, model=None):
    """匹配模板：按 platform + scene + model。

    返回 (template_id, meta) 或 (None, UnsupportedTemplateError)。
    """
    for tid, meta in TEMPLATE_META.items():
        if meta["platform"] != platform:
            continue
        if meta["scene"] != scene:
            continue
        if model and model not in meta["supported_models"]:
            continue
        return tid, meta
    return None, UnsupportedTemplateError(
        "无匹配模板：platform=%s scene=%s model=%s" % (platform, scene, model))


def template_registered(template_id):
    """template_id 是否在注册表（防伪造来源标记）。"""
    return isinstance(template_id, str) and template_id in TEMPLATE_META


def check_required_params(meta, params):
    """检查必填参数，返回 missing 列表。"""
    missing = []
    for p in meta["required_params"]:
        if not params.get(p):
            missing.append(p)
    return missing


def _check_dhcp_three_piece(commands, template_id):
    """DHCP 三件套守卫（批 5 根因回归）：池存在时必须三件齐全——
    `dhcp enable`（全局）+ 池 network/gateway-list + select 绑定
    （dhcp select global/interface）。缺任一项即拦（fail-closed），
    禁止"池配了但没绑 select"这类配置面看起来全对的半成品。
    """
    joined = "\n".join(commands)
    has_pool = ("ip pool " in joined
                or "dhcp server ip-pool " in joined)
    if not has_pool:
        return
    missing = []
    if not re.search(r"(?m)^dhcp enable\s*$", joined):
        missing.append("dhcp enable（全局前置）")
    if "network" not in joined:
        missing.append("network（池网段）")
    if "gateway-list" not in joined:
        missing.append("gateway-list（池网关）")
    if not ("dhcp select global" in joined
            or "dhcp select interface" in joined):
        missing.append("dhcp select global/interface（池绑定）")
    if missing:
        raise UnsupportedTemplateError(
            "DHCP 三件套不完整（%s）：缺 %s——批 5 根因：池配了但"
            "子接口未绑 select，Discover 计 0、AP/STA 拿不到地址"
            % (template_id, "；".join(missing)))


def _check_ip_conflicts(commands, template_id):
    """IP 冲突守卫：同一设备渲染集内——
    1. 同 IP 配多个接口；
    2. 同网段双 L3 接口（VLAN 双 L3 冲突类：AC Vlanif200 与
       AR2 子接口 .200 同配 192.168.200.0/24 即此类）。
    """
    import ipaddress

    iface = None
    entries = []  # (iface, ip, network)
    for cmd in commands:
        s = cmd.strip()
        m = re.match(r"^interface\s+(\S+)$", s)
        if m:
            iface = m.group(1)
            continue
        m = re.match(
            r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$",
            s)
        if m and iface:
            ip_s, mask_s = m.group(1), m.group(2)
            entries.append((iface, ipaddress.ip_address(ip_s),
                            ipaddress.ip_network(
                                "%s/%s" % (ip_s, mask_s), strict=False)))
    by_ip = {}
    by_net = {}
    for iface, ip, net in entries:
        by_ip.setdefault(ip, set()).add(iface)
        by_net.setdefault(net, set()).add(iface)
    for ip, ifs in by_ip.items():
        if len(ifs) > 1:
            raise UnsupportedTemplateError(
                "IP 冲突守卫（%s）：%s 同时配在 %s——同 IP 多接口"
                % (template_id, ip, ", ".join(sorted(ifs))))
    for net, ifs in by_net.items():
        if len(ifs) > 1:
            raise UnsupportedTemplateError(
                "同网段双 L3 接口守卫（%s）：%s 同时配在 %s——"
                "VLAN 双 L3 冲突类（AC Vlanif 与 AR2 子接口同网段）"
                % (template_id, net, ", ".join(sorted(ifs))))


def render_template(template_id, params):
    """渲染模板命令。

    返回 dict：commands / verify_commands / rollback / expected_results
    或 raise UnsupportedTemplateError。
    """
    meta = TEMPLATE_META.get(template_id)
    if not meta:
        raise UnsupportedTemplateError("模板不存在：%s" % template_id)

    missing = check_required_params(meta, params)
    if missing:
        raise UnsupportedTemplateError(
            "缺少必填参数：%s" % ", ".join(missing), missing_params=missing)

    # 危险命令检查（渲染后）
    commands = _build_commands(template_id, params)
    for cmd in commands:
        lower = cmd.strip().lower()
        if lower in ("save", "reboot", "reset", "delete", "format"):
            raise UnsupportedTemplateError("模板渲染出危险命令：%r" % cmd)
        # 无范围 undo：裸 undo / undo 无参数（undo shutdown 等有范围 undo 合法）
        if lower == "undo" or lower.startswith("undo") and \
                cmd[5:].strip() == "":
            raise UnsupportedTemplateError("模板渲染出无范围 undo：%r" % cmd)

    # DHCP 三件套守卫 + IP 冲突守卫（批 5 根因回归，fail-closed）
    _check_dhcp_three_piece(commands, template_id)
    _check_ip_conflicts(commands, template_id)

    verify = _build_verify(template_id, params)
    rollback = _build_rollback(template_id, params)
    return {
        "commands": commands,
        "verify_commands": verify,
        "rollback": rollback,
        "expected_results": _build_expected(template_id, params),
        "meta": meta,
    }


def _service_params(params):
    """业务 VLAN/网段参数（→ 参数化）。

    service_vlan / service_net / service_gateway 三参数（可只传 vlan，
    网段/网关从 vlan 派生 /24 口径）；默认 200 / 192.168.200.0/24 /
    192.168.200.1——**向后兼容已签 VLAN200 场景**（不传参渲染逐字符
    不变）；202 变体传 202 / 192.168.202.0/24 / 192.168.202.1。

    返回 (vlan, net_cidr, gateway, base, mask)。
    """
    vlan = str(params.get("service_vlan") or "200")
    net = str(params.get("service_net")
              or ("192.168.%s.0/24" % vlan))
    base = net.split("/")[0]
    try:
        import ipaddress
        mask = str(ipaddress.ip_network(net, strict=False).netmask)
    except Exception:  # noqa: BLE001
        mask = "255.255.255.0"
    gw = str(params.get("service_gateway") or
           (base.rsplit(".", 1)[0] + ".1"))
    return vlan, net, gw, base, mask


def _oct(base, n):
    """业务网段基址的末字节替换（.2/.9/.201/.254 排除段派生）。"""
    return base.rsplit(".", 1)[0] + ".%d" % n


def _build_commands(template_id, params):
    """确定性渲染命令（Jinja2 可选，缺失时纯 Python 拼接）。"""
    if template_id == "vlan_dhcp_basic_v1":
        cmds = ["vlan %s" % params["vlan_id"],
                "description VLAN-%s" % params["vlan_id"]]
        if params.get("trunk_ports"):
            for p in params["trunk_ports"]:
                cmds.append("interface %s" % p)
                cmds.append(" port link-type trunk")
                cmds.append(" port trunk allow-pass vlan %s" % params["vlan_id"])
        if params.get("vlanif_ip") or params.get("dhcp_pool"):
            cmds.append("interface Vlanif%s" % params["vlan_id"])
            if params.get("vlanif_ip"):
                cmds.append(" ip address %s" % params["vlanif_ip"])
            if params.get("dhcp_pool"):
                # DHCP 三件套守卫：池必须绑定 select（批 5 根因回归）
                cmds.append(" dhcp select global")
        if params.get("dhcp_pool"):
            # DHCP 池命令（可选参数 dhcp_pool 非空时确定性追加）
            import ipaddress
            vlanif = params.get("vlanif_ip") or "192.168.10.1/24"
            net = ipaddress.ip_network(vlanif, strict=False)
            gateway = vlanif.split("/")[0]
            cmds.append("dhcp enable")
            cmds.append("dhcp server ip-pool %s" % params["dhcp_pool"])
            cmds.append(" gateway-list %s" % gateway)
            cmds.append(" network %s mask %s" % (
                net.network_address, net.netmask))
        return cmds
    if template_id == "ospf_basic_v1":
        cmds = ["ospf %s" % params["process_id"],
                " area %s" % params["area_id"],
                "  network %s" % params["network"]]
        if params.get("auth_mode"):
            cmds.append("  authentication-mode %s" % params["auth_mode"])
        return cmds
    if template_id == "bgp_basic_v1":
        cmds = ["bgp %s" % params["as_number"],
                " peer %s as-number %s" % (params["peer_ip"], params["as_number"])]
        if params.get("peer_enable", True):
            cmds.append(" peer %s enable" % params["peer_ip"])
        if params.get("policy_ref"):
            cmds.append(" peer %s route-policy %s import" % (
                params["peer_ip"], params["policy_ref"]))
        return cmds
    if template_id == "static_route_v1":
        pref = " preference %s" % params["preference"] if params.get("preference") else ""
        return ["ip route-static %s %s%s" % (
            params["dest_network"], params["next_hop"], pref)]
    if template_id == "gre_basic_v1":
        return ["interface Tunnel%s" % params["tunnel_id"],
                " source %s" % params["source_ip"],
                " destination %s" % params["dest_ip"]]
    if template_id == "ipsec_basic_v1":
        return ["acl %s" % params["acl_id"],
                " rule 5 permit ip source any destination any",
                "ipsec proposal prop1",
                "ipsec policy pol1 1 isakmp",
                "interface %s" % params.get("bind_interface", "GE0/0/0"),
                " ipsec policy pol1"]
    if template_id == "vrrp_basic_v1":
        prio = " priority %s" % params["priority"] if params.get("priority") else ""
        return ["interface Vlanif%s" % params.get("vlan_id", "1"),
                "vrrp vrid %s virtual-ip %s%s" % (
                    params["vrid"], params["virtual_ip"], prio)]
    if template_id == "bfd_basic_v1":
        return ["bfd",
                " bfd-for %s bind %s" % (params["peer_ip"], params.get("bind_interface", "GE0/0/0"))]
    if template_id == "nat_static_v1":
        return ["interface %s" % params.get("bind_interface", "GE0/0/0"),
                "nat static global %s inside %s" % (
                    params["global_ip"], params["inside_ip"])]
    if template_id == "acl_basic_v1":
        cmds = ["acl %s" % params["acl_id"]]
        if params.get("rules"):
            for r in params["rules"]:
                cmds.append(" rule %s" % r)
        return cmds
    if template_id == "route_policy_v1":
        return ["ip ip-prefix %s index 10 permit %s" % (
            params["policy_name"], params.get("prefix", "0.0.0.0/0")),
            "route-policy %s permit node 10" % params["policy_name"],
            " if-match ip-prefix %s" % params["policy_name"]]
    if template_id == "ssh_local_user_v1":
        return ["local-user %s" % params["username"],
                " service-type ssh",
                " ssh server enable"]
    if template_id == "isis_basic_v1":
        cmds = ["isis",
                " isis %s" % params.get("process_id", "1"),
                " network-entity %s" % params["net_id"]]
        if params.get("level"):
            cmds.append(" is-level %s" % params["level"])
        return cmds
    if template_id == "isis_route_leak_v1":
        direction = str(params.get("direction") or "").strip()
        if direction == "l1_to_l2":
            leak = "import-route isis level-1 into level-2" \
                " filter-policy ip-prefix %s" % (
                    params.get("prefix_name") or
                    "isis_leak_%s_%s" % (direction, params["device"]))
        elif direction == "l2_to_l1":
            leak = "import-route isis level-2 into level-1" \
                " filter-policy ip-prefix %s" % (
                    params.get("prefix_name") or
                    "isis_leak_%s_%s" % (direction, params["device"]))
        else:
            raise UnsupportedTemplateError(
                "direction 非法：%r（仅支持 l1_to_l2 / l2_to_l1）" % direction)
        name = params.get("prefix_name") or \
            "isis_leak_%s_%s" % (direction, params["device"])
        return [
            "system-view",
            "isis %s" % params["process_id"],
            "ip ip-prefix %s index 10 permit %s" % (name, params["prefix"]),
            leak,
            "return",
        ]
    if template_id == "isis_filter_policy_v1":
        return [
            "system-view",
            "ip ip-prefix %s index 10 permit %s" % (
                params["policy_name"], params["prefix"]),
            "return",
        ]
    if template_id == "isis_import_static_v1":
        # 参数白名单校验（fail-closed，不渲染半截命令）
        proc = str(params.get("process_id") or "").strip()
        if not re.match(r"^\d+$", proc):
            raise UnsupportedTemplateError(
                "process_id 非法：%r（须为数字进程号）" % params.get("process_id"))
        prefix = str(params.get("prefix") or "").strip()
        if prefix and not re.match(
                r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)/\d{1,2}$", prefix):
            raise UnsupportedTemplateError(
                "prefix 非法：%r（须为合法 CIDR 网段）" % prefix)
        name = str(params.get("prefix_name") or "").strip()
        if not name:
            name = "isis_import_static_%s" % params["device"]
        cmds = ["system-view", "isis %s" % proc]
        if prefix:
            cmds.append("ip ip-prefix %s index 10 permit %s" % (name, prefix))
            cmds.append(
                "import-route static filter-policy ip-prefix %s" % name)
        else:
            cmds.append("import-route static")
        cmds.append("return")
        return cmds
    if template_id == "wlan_lsw_trunk_v1":
        # LSW1 trunk：VLAN100/200 + 上联/AC 口 trunk + AP 口 trunk PVID100
        # 端口映射自 topo lines 解析（WP-W2）：up=GE0/0/1(AR2)、
        # ac=GE0/0/2(AC1)、ap=GE0/0/3-5（AP1/2/3）
        # WP-W3 实测：eNSP S5700 模拟器拒 GE 缩写（Wrong parameter），
        # 只认 GigabitEthernet 全称——渲染时规范化（参数白名单不变）
        _IF_RX = re.compile(r"^GE(\d.*)$")
        def _full_if(p):
            return "GigabitEthernet" + _IF_RX.match(p).group(1) \
                if _IF_RX.match(p) else p
        svc_vlan = _service_params(params)[0]
        cmds = ["vlan 100", "vlan %s" % svc_vlan]
        for p in params["up_ports"]:
            cmds += ["interface %s" % _full_if(p), " port link-type trunk",
                     " port trunk allow-pass vlan 100 %s" % svc_vlan]
        for p in params["ac_ports"]:
            cmds += ["interface %s" % _full_if(p), " port link-type trunk",
                     " port trunk allow-pass vlan 100 %s" % svc_vlan]
        for p in params["ap_ports"]:
            cmds += ["interface %s" % _full_if(p), " port link-type trunk",
                     " port trunk pvid vlan 100",
                     " port trunk allow-pass vlan 100 %s" % svc_vlan]
        return cmds
    if template_id == "wlan_ar2_subif_dhcp_v1":
        # AR2 单臂路由：G0/0/0 互联（Q6 批准口径 192.168.12.2/24）+
        # G0/0/2.100/.200 终结 VLAN + DHCP 双池（排除段 .1-.9/.201-.254
        # → 可分配 .10~.200）+ Option43
        # 批 2 呈审核对项：dhcp enable 全局首条（池生效前置）；
        # excluded-ip-address 语法 WP-W3 ? 实测（start [end]）
        svc_vlan, svc_net, svc_gw, svc_base, svc_mask = _service_params(
            params)
        cmds = ["dhcp enable",
                "interface G0/0/0",
                " ip address 192.168.12.2 255.255.255.0",
                " undo shutdown",
                "interface G0/0/2.100",
                " dot1q termination vid 100",
                " ip address 192.168.100.1 255.255.255.0",
                " undo shutdown",
                " dhcp select global",
                "interface G0/0/2.%s" % svc_vlan,
                " dot1q termination vid %s" % svc_vlan,
                " ip address %s 255.255.255.0" % svc_gw,
                " undo shutdown",
                " dhcp select global",
                "ip pool ap-pool",
                " network 192.168.100.0 mask 255.255.255.0",
                " gateway-list 192.168.100.1",
                " excluded-ip-address 192.168.100.2 192.168.100.9",
                " excluded-ip-address 192.168.100.201 192.168.100.254",
                " option 43 ascii 192.168.100.2",
                "ip pool sta-pool",
                " network %s mask %s" % (svc_base, svc_mask),
                " gateway-list %s" % svc_gw,
                " excluded-ip-address %s %s" % (_oct(svc_base, 2), _oct(svc_base, 9)),
                " excluded-ip-address %s %s" % (_oct(svc_base, 201),
                                               _oct(svc_base, 254))]
        return cmds
    if template_id == "wlan_ar1_route_v1":
        # AR1 互联口 G0/0/0（Q6 批准口径 192.168.12.1/24）+ 有线网段
        # 静态路由（next_hop 192.168.12.2——Q6 转正批准值；fail-closed
        # 无 next_hop 不渲染）
        svc_base = _service_params(params)[3]
        return ["interface G0/0/0",
                " ip address 192.168.12.1 255.255.255.0",
                " undo shutdown",
                "ip route-static %s 255.255.255.0 %s" % (
                    params["dest_network"], params["next_hop"]),
                "ip route-static %s 255.255.255.0 %s" % (
                    svc_base, params["next_hop"])]
    if template_id == "wlan_ac_vlanif_v1":
        # AC1 Vlanif100 管理网关（Q2：Vlanif200 不配）
        return ["vlan batch 100 %s" % _service_params(params)[0],
                "interface Vlanif100",
                " ip address 192.168.100.2 255.255.255.0"]
    if template_id == "wlan_ac_ssid_sec_vap_v1":
        # ssid/security/vap 模板（十月报告正确形态：**带 name 关键字**；
        # G1 改判：security wpa2 psk pass-phrase 可用——命令形态修正后
        # 模拟器接受；PSK 仅 params 注入，证据一律脱敏 ***）
        return ["wlan",
                "ssid-profile name %s" % params["ssid_name"],
                " ssid %s" % params["ssid_value"],
                "quit",
                "security-profile name %s" % params["security_profile_name"],
                " security wpa2 psk pass-phrase %s aes" % params["psk"],
                "quit",
                "vap-profile name %s" % params["vap_profile_name"],
                " forward-mode tunnel",
                " service-vlan vlan-id %s" % _service_params(params)[0],
                " ssid-profile %s" % params["ssid_name"],
                " security-profile %s" % params["security_profile_name"],
                "quit",
                "quit"]
    if template_id == "wlan_ac_radio_ap_v1":
        # ap 纳管（十月报告正确形态：ap-id type-id 56 + radio 0 +
        # channel 20mhz；G2 改判：信道命令在 radio 视图可用）
        ap_macs = params["ap_macs"]
        channels = params.get("ap_channels", [1, 6, 11])
        cmds = ["wlan", "ap auth-mode mac-auth"]
        for idx, (mac, ch) in enumerate(zip(ap_macs, channels), start=1):
            cmds += ["ap-id %d type-id 56 ap-mac %s" % (idx, mac),
                     " radio 0",
                     "  vap-profile %s wlan 1" % params["vap_profile_name"],
                     "  channel 20mhz %d" % ch,
                     " quit"]
        cmds.append("quit")
        return cmds
    if template_id == "wlan_ac_capwap_v1":
        return ["capwap source interface Vlanif100"]
    if template_id == "wlan_ac_uplink_trunk_v1":
        # AC 上联口 trunk（与 LSW1 侧对称）；GE 缩写规范化
        # （eNSP AC 拒缩写——WP-W3 实测口径同 S5700）
        _IF_RX = re.compile(r"^GE(\d.*)$")
        port = ("GigabitEthernet" + _IF_RX.match(params["uplink_port"]).group(1)
                if _IF_RX.match(params["uplink_port"])
                else params["uplink_port"])
        return ["interface %s" % port,
                " port link-type trunk",
                " port trunk allow-pass vlan %s" % params["vlans"]]
    if template_id == "wlan_mixed_sw2_trunk_v1":
        #  SW2 trunk（①表真值：GE0/0/3↔SW1、GE0/0/1↔AP1、GE0/0/2↔AP2）
        _IF_RX = re.compile(r"^GE(\d.*)$")
        def _full_if(p):
            return "GigabitEthernet" + _IF_RX.match(p).group(1) \
                if _IF_RX.match(p) else p
        vlans = params["vlans"]
        cmds = ["vlan batch %s" % vlans]
        for p in [params["uplink_port"]] + list(params["ap_ports"]):
            cmds += ["interface %s" % _full_if(p), " port link-type trunk",
                     " port trunk allow-pass vlan %s" % vlans]
            if p in params["ap_ports"]:
                cmds += [" port trunk pvid vlan 100"]
        return cmds
    if template_id == "wlan_mixed_sw1_l3_dhcp_v1":
        #  SW1：trunk×2 + access vlan200 + Vlanif101/102/200 + 双池
        _IF_RX = re.compile(r"^GE(\d.*)$")
        def _full_if(p):
            return "GigabitEthernet" + _IF_RX.match(p).group(1) \
                if _IF_RX.match(p) else p
        cmds = ["vlan batch 100 101 102 200", "dhcp enable"]
        for p in (params["sw2_port"], params["ac_port"]):
            cmds += ["interface %s" % _full_if(p), " port link-type trunk",
                     " port trunk allow-pass vlan 100 101 102", "quit"]
        cmds += ["interface %s" % _full_if(params["router_port"]),
                 " port link-type access", " port default vlan 200", "quit",
                 "interface Vlanif101",
                 " ip address 192.168.101.254 255.255.255.0",
                 " dhcp select global", "quit",
                 "interface Vlanif102",
                 " ip address 192.168.102.254 255.255.255.0",
                 " dhcp select global", "quit",
                 "interface Vlanif200",
                 " ip address 192.168.200.1 255.255.255.252",
                 " dhcp select global", "quit",
                 "ip pool work-pool",
                 " network 192.168.101.0 mask 255.255.255.0",
                 " gateway-list 192.168.101.254",
                 " excluded-ip-address 192.168.101.2 192.168.101.9",
                 "ip pool guest-pool",
                 " network 192.168.102.0 mask 255.255.255.0",
                 " gateway-list 192.168.102.254",
                 " excluded-ip-address 192.168.102.2 192.168.102.9"]
        return cmds
    if template_id == "wlan_mixed_router_vlan200_v1":
        #  Router L3 直连（需求方确认：路由器不配 port vlan——
        # AR2220 模拟器接口视图实测拒 port link-type access/trunk +
        # port default vlan；GE0/0/0 直配 .2/30 与 SW1 Vlanif200 .1/30 互通）
        _IF_RX = re.compile(r"^GE(\d.*)$")
        port = ("GigabitEthernet" + _IF_RX.match(params["uplink_port"]).group(1)
                if _IF_RX.match(params["uplink_port"])
                else params["uplink_port"])
        return ["interface %s" % port,
                " ip address 192.168.200.2 255.255.255.252",
                " undo shutdown"]
    if template_id == "wlan_mixed_ac_dhcp_v1":
        #  AC Vlanif100 + ap-pool（DHCP 三件套）
        # 实测记档（2026-12-30）：eNSP AC6605 的 option 43 只支持 hex
        # 类型（ascii 报 'option 43 ascii ... only supports hex type.'），
        # C0A864FE = 192.168.100.254——这是 AP 发现 AC 的关键配置。
        return ["dhcp enable",
                "vlan batch 100 101 102",
                "interface Vlanif100",
                " ip address 192.168.100.254 255.255.255.0",
                " dhcp select global",
                "quit",
                "ip pool ap-pool",
                " network 192.168.100.0 mask 255.255.255.0",
                " gateway-list 192.168.100.254",
                " excluded-ip-address 192.168.100.2 192.168.100.9",
                " option 43 hex C0A864FE"]
    if template_id == "wlan_mixed_ac_dual_ssid_vap_v1":
        #  双 SSID/vap：work tunnel VLAN101 + guest direct VLAN102
        # PSK ${WLAN_PSK_*} 占位——进程内注入，不落盘不回显
        cmds = ["wlan"]
        for prof in params["ssid_profiles"]:
            cmds += ["ssid-profile name %s" % prof["ssid_name"],
                     " ssid %s" % prof["ssid_value"],
                     "quit",
                     "security-profile name %s" % prof["security_profile_name"],
                     " security wpa2 psk pass-phrase %s aes" % prof["psk"],
                     "quit",
                     "vap-profile name %s" % prof["vap_profile_name"],
                     " forward-mode %s" % prof["forward_mode"],
                     " service-vlan vlan-id %s" % prof["service_vlan"],
                     " ssid-profile %s" % prof["ssid_name"],
                     " security-profile %s" % prof["security_profile_name"],
                     "quit"]
        cmds.append("quit")
        return cmds
    if template_id == "wlan_mixed_ac_radio_ap_v1":
        #  ap 纳管：mac-auth + vap 绑定 + 信道（radio_binds
        # 参数化：[vap, wlan_id, radio, 信道]——实测记档：eNSP AC 每射频
        # 每 WLAN ID 单 vap；需求方定信道规划：work 2.4G(radio 0 ch1) /
        # guest 5G(radio 1 ch36) 分频段区分）。
        ap_macs = params["ap_macs"]
        default_binds = params.get("radio_binds") or [
            [vp[0], vp[1], 0, ch]
            for vp, ch in zip(params.get("vap_profiles", []),
                             params.get("ap_channels", [1, 6]))]
        per_ap_binds = params.get("per_ap_radio_binds")
        cmds = ["wlan", "ap auth-mode mac-auth"]
        for idx, mac in enumerate(ap_macs, start=1):
            binds = (per_ap_binds[idx - 1]
                     if per_ap_binds and idx - 1 < len(per_ap_binds)
                     else default_binds)
            cmds += ["ap-id %d type-id 56 ap-mac %s" % (idx, mac)]
            for vap, wlan_id, radio, ch in binds:
                cmds += [" radio %d" % radio,
                         "  vap-profile %s wlan %d" % (vap, wlan_id),
                         "  channel 20mhz %d" % ch,
                         "quit"]
            cmds.append("quit")
        cmds.append("quit")
        return cmds
    raise UnsupportedTemplateError("模板渲染未实现：%s" % template_id)


def _build_verify(template_id, params):
    """验证命令。"""
    base = {
        "vlan_dhcp_basic_v1": ["display vlan", "display interface Vlanif%s" % params.get("vlan_id", "")],
        "ospf_basic_v1": ["display ospf peer brief", "display ospf routing"],
        "bgp_basic_v1": ["display bgp peer", "display bgp routing-table"],
        "static_route_v1": ["display ip routing-table %s" % params.get("dest_network", "")],
        "gre_basic_v1": ["display interface Tunnel%s" % params.get("tunnel_id", "")],
        "ipsec_basic_v1": ["display ipsec sa", "display ike sa"],
        "vrrp_basic_v1": ["display vrrp brief"],
        "bfd_basic_v1": ["display bfd session all"],
        "nat_static_v1": ["display nat static"],
        "acl_basic_v1": ["display acl %s" % params.get("acl_id", "")],
        "route_policy_v1": ["display ip ip-prefix", "display route-policy"],
        "ssh_local_user_v1": ["display local-user", "display ssh server status"],
        "isis_basic_v1": ["display isis peer", "display isis route"],
        "isis_route_leak_v1": ["display isis route", "display ip ip-prefix"],
        "isis_filter_policy_v1": ["display ip ip-prefix", "display route-policy"],
        "isis_import_static_v1": ["display isis route", "display ip ip-prefix"],
        "wlan_lsw_trunk_v1": ["display vlan", "display interface brief"],
        "wlan_ar2_subif_dhcp_v1": ["display ip pool",
                                "display interface G0/0/2.100",
                                "display interface G0/0/2.%s" % _service_params(params)[0]],
        "wlan_ar1_route_v1": ["display ip routing-table %s" % params.get("dest_network", "")],
        "wlan_ac_vlanif_v1": ["display vlan", "display interface Vlanif100"],
        "wlan_ac_ssid_sec_vap_v1": ["display ssid-profile", "display vap-profile"],
        "wlan_ac_radio_ap_v1": ["display ap all", "display radio all"],
        "wlan_ac_capwap_v1": ["display current-configuration"],
        "wlan_ac_uplink_trunk_v1": ["display current-configuration"],
        "wlan_mixed_sw2_trunk_v1": ["display vlan", "display interface brief"],
        "wlan_mixed_sw1_l3_dhcp_v1": ["display vlan",
                                 "display interface Vlanif101",
                                 "display interface Vlanif102",
                                 "display interface Vlanif200",
                                 "display ip pool"],
        "wlan_mixed_router_vlan200_v1": ["display interface Vlanif200",
                                     "display ip interface brief"],
        "wlan_mixed_ac_dhcp_v1": ["display interface Vlanif100",
                              "display ip pool"],
        "wlan_mixed_ac_dual_ssid_vap_v1": ["display ssid-profile",
                                        "display vap-profile"],
        "wlan_mixed_ac_radio_ap_v1": ["display ap all", "display radio all",
                                  "display vap all"],
    }
    return base.get(template_id, ["display current-configuration"])


def _build_rollback(template_id, params):
    """回滚命令/说明。"""
    base = {
        "vlan_dhcp_basic_v1": "undo vlan %s（或恢复备份配置）" % params.get("vlan_id", ""),
        "ospf_basic_v1": "undo ospf %s（或恢复备份配置）" % params.get("process_id", ""),
        "bgp_basic_v1": "undo bgp %s（或恢复备份配置）" % params.get("as_number", ""),
        "static_route_v1": "undo ip route-static %s %s（或恢复备份配置）" % (
            params.get("dest_network", ""), params.get("next_hop", "")),
        "gre_basic_v1": "undo interface Tunnel%s（或恢复备份配置）" % params.get("tunnel_id", ""),
        "ipsec_basic_v1": "undo ipsec policy（或恢复备份配置）",
        "vrrp_basic_v1": "undo vrrp vrid %s（或恢复备份配置）" % params.get("vrid", ""),
        "bfd_basic_v1": "undo bfd（或恢复备份配置）",
        "nat_static_v1": "undo nat static（或恢复备份配置）",
        "acl_basic_v1": "undo acl %s（或恢复备份配置）" % params.get("acl_id", ""),
        "route_policy_v1": "undo route-policy %s（或恢复备份配置）" % params.get("policy_name", ""),
        "ssh_local_user_v1": "undo local-user %s（或恢复备份配置）" % params.get("username", ""),
        "isis_basic_v1": "undo isis（或恢复备份配置）",
        "isis_route_leak_v1": (
            "undo import-route isis（按渗透方向撤销）+ "
            "undo ip ip-prefix <prefix_name>（或恢复备份配置）"),
        "isis_filter_policy_v1": (
            "undo ip ip-prefix <policy_name>（或恢复备份配置）"),
        "isis_import_static_v1": (
            "undo import-route static（在 IS-IS 进程视图下撤销引入）"
            "+ undo ip ip-prefix <prefix_name>（或恢复备份配置）"),
        "wlan_lsw_trunk_v1": (
            "undo vlan 100 / undo vlan %s（或恢复备份配置）"
            % _service_params(params)[0]),
        "wlan_ar2_subif_dhcp_v1": (
            "undo 各池参数（network/gateway-list/option 43）+ "
            "undo 子接口配置（或恢复备份配置）"),
        "wlan_ar1_route_v1": ("undo ip route-static %s %s（或恢复备份配置）"
                            % (params.get("dest_network", ""),
                               params.get("next_hop", ""))),
        "wlan_ac_vlanif_v1": (
            "undo Vlanif100 ip address / undo vlan batch（或恢复备份配置）"),
        "wlan_ac_ssid_sec_vap_v1": (
            "undo ssid-profile / undo vap-profile / "
            "undo security-profile（或恢复备份配置）"),
        "wlan_ac_radio_ap_v1": (
            "undo ap-id 0/1/2（或恢复备份配置）——回滚按批内命令"
            "逆序 undo 预授权"),
        "wlan_ac_capwap_v1": "undo capwap source（或恢复备份配置）",
        "wlan_ac_uplink_trunk_v1": (
            "undo port trunk allow-pass vlan 100 %s\n"
            "undo port link-type trunk（或恢复备份配置）"
            % _service_params(params)[0]),
        "wlan_mixed_sw2_trunk_v1": (
            "undo 各 trunk 口 allow-pass/pvid（或恢复备份配置）"),
        "wlan_mixed_sw1_l3_dhcp_v1": (
            "undo Vlanif101/102/200 + undo 双池 + undo access 口"
            "（或恢复备份配置）"),
        "wlan_mixed_router_vlan200_v1": (
            "undo interface <uplink_port> ip address（或恢复备份配置）"),
        "wlan_mixed_ac_dhcp_v1": (
            "undo Vlanif100 ip address + undo ap-pool（或恢复备份配置）"),
        "wlan_mixed_ac_dual_ssid_vap_v1": (
            "undo 双 vap-profile / undo 双 ssid-profile / "
            "undo 双 security-profile（或恢复备份配置）"),
        "wlan_mixed_ac_radio_ap_v1": (
            "undo ap-id 0/1（或恢复备份配置）——回滚按批内命令"
            "逆序 undo 预授权"),
    }
    return base.get(template_id, "恢复备份配置")


def _build_expected(template_id, params):
    """预期结果。"""
    return {
        "vlan_dhcp_basic_v1": "VLAN %s 已创建，VLANIF IP 已配置" % params.get("vlan_id", ""),
        "ospf_basic_v1": "OSPF 进程 %s area %s 已配置" % (
            params.get("process_id", ""), params.get("area_id", "")),
        "bgp_basic_v1": "BGP AS %s peer %s 已建立" % (
            params.get("as_number", ""), params.get("peer_ip", "")),
        "static_route_v1": "静态路由 %s -> %s 已生效" % (
            params.get("dest_network", ""), params.get("next_hop", "")),
        "wlan_lsw_trunk_v1": "VLAN100/%s 已创建，trunk 口已放行" % _service_params(params)[0],
        "wlan_ar2_subif_dhcp_v1": "子接口终结 VLAN100/%s + DHCP 双池已生效" % _service_params(params)[0],
        "wlan_ar1_route_v1": "静态路由 %s 已生效" % params.get("dest_network", ""),
        "wlan_ac_vlanif_v1": "Vlanif100 管理网关已配置",
        "wlan_ac_ssid_sec_vap_v1": "ssid/security/vap 模板已创建"
                                  "（tunnel 转发 + WPA2-PSK）",
        "wlan_ac_radio_ap_v1": "ap mac-auth + ap-id×3 已纳管"
                              "（信道 1/6/11）",
        "wlan_ac_capwap_v1": "capwap source Vlanif100 已配置",
        "wlan_ac_uplink_trunk_v1": "AC 上联口 trunk 已放行 VLAN100/200（与 LSW1 侧对称）",
        "wlan_mixed_sw2_trunk_v1": "SW2 trunk 已放行 VLAN100/101/102（AP 口 pvid 100）",
        "wlan_mixed_sw1_l3_dhcp_v1": "SW1 Vlanif101/102 网关 .254 + 双池已生效（200 互联 .1/30）",
        "wlan_mixed_router_vlan200_v1": "Router access vlan200 + Vlanif200 .2/30 已生效",
        "wlan_mixed_ac_dhcp_v1": "AC Vlanif100 网关 .254 + ap-pool 已生效",
        "wlan_mixed_ac_dual_ssid_vap_v1": "双 SSID/vap 已创建（work tunnel VLAN101 / guest direct VLAN102）",
        "wlan_mixed_ac_radio_ap_v1": "ap mac-auth + ap-id×2 已纳管（双 vap 绑定）",
    }.get(template_id, "模板渲染完成，待验证")


def list_templates(platform="vrp5"):
    """列出平台模板。"""
    return [meta for meta in TEMPLATE_META.values()
            if meta["platform"] == platform]
