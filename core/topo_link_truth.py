# -*- coding: utf-8 -*-
"""WP-SMART-1-1 拓扑接口真值表（审定口径）。

口径（需求方 2026-12-29 审定）：
- **只从 .topo 原文件解析**——按设备 slot 定义逐槽展开接口序号；
- **不能唯一解析 → PORT_TRUTH_MISSING fail-closed**，禁止全局 index+1
  硬推（多槽设备 slot 分段计数，全局 +1 会错推）；
- 夹具注释不作真值源。

守卫信号（接入下发入口，fail-closed 不发）：
- PORT_MAPPING_SUSPECT：渲染目标口不在真值表 / 本端 PHY down 但拓扑
  全绿 / 对端无对应 trunk；
- PORT_TRUTH_MISSING：topo 缺失/解析失败/设备未知/索引越界；
- PHY_ASYMMETRY：本端 down 对端 up（或反之）——转链路层核查单。

守卫必须真拦住下发：`dispatch_guarded` 是唯一下发入口——信号存在
时 executor/transport **零调用**（负向用例断言，需求方条件②）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SIGNAL_PORT_MAPPING_SUSPECT = "PORT_MAPPING_SUSPECT"
SIGNAL_PORT_TRUTH_MISSING = "PORT_TRUTH_MISSING"
SIGNAL_PHY_ASYMMETRY = "PHY_ASYMMETRY"


class PortTruthMissing(RuntimeError):
    """真值表不可得（fail-closed）。"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.signal = SIGNAL_PORT_TRUTH_MISSING
        self.reason = reason


@dataclass
class PortLayout:
    """设备端口布局（自 .topo device/slot 段解析——不作硬编码）。

    slots: slot_id -> {"prefix", "count", "start"}（夹具格式）；
    port_list: 真实 eNSP 格式预展开端口表（groups 顺序 + base 基准）；
    base: 端口命名基准偏移（型号标定：S5700/AC 1-based、AR2220
    0-based——自记档事实标定，禁全局 index+1 硬推）。
    """
    device: str
    model: str = ""
    base: int = 1
    slots: dict = field(default_factory=dict)
    port_list: list = field(default_factory=list)


# 实验室端口命名基准标定（记档事实，非猜测）：
# - S5700/AC6605：1-based（2026-12-28 事故 PHY 实证：tarIndex=0 的连线口
#   display 为该设备第 1 口且 PHY up，即 index+1）；
# - AR2220/AP6050/PC/Cloud：0-based（AR2220 标准端口图从 0 起；eNSP
#   interface 段 count=1+count=2 连续展开）。
# 未标定型号 → PORT_TRUTH_MISSING fail-closed（不猜基准）。
LAB_PORT_BASE = {"S5700": 1, "AC6605": 1, "AR2220": 0,
                 "AP6050": 0, "PC": 0, "Cloud": 0}


class TopoTruthTable:
    """(设备, 接口) ↔ (设备, 接口) 真值表。"""

    def __init__(self, layouts: dict, links: list):
        # layouts: {device: PortLayout}; links: [(devA, idxA, devB, idxB)]
        self.layouts = layouts
        self._raw_links = links
        self.links = []
        for dev_a, idx_a, dev_b, idx_b in links:
            self.links.append((dev_a, self.expand_port(dev_a, idx_a),
                              dev_b, self.expand_port(dev_b, idx_b)))

    # ---- 解析 ----
    @staticmethod
    def _parse_xml(topo_path):
        """读 .topo 并解析 XML——eNSP 声明 encoding="UNICODE" 非标准，
        按字节恢复（UTF-8 优先、GBK 兜底），剥声明后解析。"""
        import re
        import xml.etree.ElementTree as ET
        try:
            data = Path(str(topo_path)).read_bytes()
        except OSError as exc:
            raise PortTruthMissing("topo 文件不可读：%s" % exc)
        for enc in ("utf-8", "gbk"):
            try:
                text = data.decode(enc)
            except UnicodeDecodeError:
                continue
            text = re.sub(r"<\?xml[^>]*\?>", "", text, count=1)
            try:
                return ET.fromstring(text)
            except ET.ParseError:
                continue
        raise PortTruthMissing("topo 文件解析失败（编码恢复不唯一）")

    @classmethod
    def from_topo_file(cls, topo_path) -> "TopoTruthTable":
        root = cls._parse_xml(topo_path)
        layouts = {}
        for dev in root.iter("device"):
            name = dev.get("name")
            if not name:
                raise PortTruthMissing("topo device 段缺 name")
            slots = {}
            for slot in dev.iter("slot"):
                sid = slot.get("id")
                ports = slot.find("port")
                if ports is None or not ports.get("prefix") \
                        or not ports.get("count"):
                    raise PortTruthMissing(
                        "设备 %s slot %s 端口定义不完整" % (name, sid))
                try:
                    start = int(ports.get("start", 1))
                except ValueError:
                    raise PortTruthMissing(
                        "设备 %s slot %s start 非法" % (name, sid))
                slots[sid] = {"prefix": ports.get("prefix"),
                              "count": int(ports.get("count")),
                              "start": start}
            if not slots:
                raise PortTruthMissing("设备 %s 无 slot 定义" % name)
            layouts[name] = PortLayout(device=name, slots=slots)
        raw_links = []
        for link in root.iter("link"):
            for attr in ("srcDevice", "srcIndex", "tarDevice", "tarIndex"):
                if link.get(attr) is None:
                    raise PortTruthMissing("link 段缺 %s" % attr)
            raw_links.append((link.get("srcDevice"),
                              int(link.get("srcIndex")),
                              link.get("tarDevice"),
                              int(link.get("tarIndex"))))
        if not raw_links:
            raise PortTruthMissing("topo 无连线记录")
        return cls(layouts, raw_links)

    # ---- 索引展开（按 slot 分段/预展开表；不可唯一 → fail-closed）----
    def expand_port(self, device: str, index: int) -> str:
        layout = self.layouts.get(device)
        if layout is None:
            raise PortTruthMissing("设备 %s 不在 topo（真值表未覆盖）" % device)
        if index < 0:
            raise PortTruthMissing("%s 索引 %d 非法" % (device, index))
        if layout.port_list:      # 真实 eNSP 格式：预展开表直查
            if index < len(layout.port_list):
                return layout.port_list[index]
            raise PortTruthMissing(
                "%s 索引 %d 越界（端口展开后无对应端口）" % (device, index))
        # 夹具格式：逐槽展开——全局索引 → (slot_id, 槽内序号)；槽序按 id 升序
        ordered = sorted(layout.slots.items(), key=lambda kv: int(kv[0]))
        remaining = index
        for sid, spec in ordered:
            count = spec["count"]
            if remaining < count:
                return "%s%d" % (spec["prefix"], remaining + spec["start"])
            remaining -= count
        raise PortTruthMissing(
            "%s 索引 %d 越界（槽展开后无对应端口）" % (device, index))

    # ---- 真实 eNSP .topo 格式（dev/slot/interface + line/interfacePair）----
    @classmethod
    def from_ensp_file(cls, topo_path, port_base=None) -> "TopoTruthTable":
        """真实 eNSP 格式解析（唯一真值源 = .topo 原文件）。

        port_base：型号端口命名基准标定 {model: base}——缺省用
        LAB_PORT_BASE（记档事实）；未标定型号 → PORT_TRUTH_MISSING
        fail-closed（禁猜基准）。
        """
        root = cls._parse_xml(topo_path)
        base_map = dict(LAB_PORT_BASE) if port_base is None else port_base
        id_names = {}
        layouts = {}
        for dev in root.iter("dev"):
            name, model = dev.get("name"), dev.get("model")
            if not name:
                raise PortTruthMissing("topo dev 段缺 name")
            base = base_map.get(model)
            groups = []
            for slot in dev.iter("slot"):
                for iface in slot.iter("interface"):
                    if not iface.get("interfacename") \
                            or not iface.get("count"):
                        raise PortTruthMissing(
                            "设备 %s slot 端口定义不完整" % name)
                    # eNSP 短名 → VRP 全名（display/CLI 证据同形比对）
                    iname = {"GE": "GigabitEthernet", "Eth": "Ethernet",
                             "Ethernet": "Ethernet"}.get(
                                 iface.get("interfacename"),
                                 iface.get("interfacename"))
                    groups.append((iname + "0/0/",
                                   int(iface.get("count"))))
            if not groups:
                # 无 interface 段设备（STA 等无线终端）——无端口，
                # 不需求命名基准；连线引用其端口时 expand 兜底 fail-closed
                layouts[name] = PortLayout(device=name, model=model,
                                           base=base, port_list=[])
                id_names[dev.get("id")] = name
                continue
            if base is None:
                raise PortTruthMissing(
                    "设备 %s（型号 %s）无端口命名基准标定——"
                    "fail-closed，不猜" % (name, model))
            port_list = []
            for prefix, count in groups:
                for _ in range(count):
                    port_list.append(prefix + str(len(port_list) + base))
            layouts[name] = PortLayout(device=name, model=model,
                                       base=base, port_list=port_list)
            id_names[dev.get("id")] = name
        raw_links = []
        for line in root.iter("line"):
            ip = line.find("interfacePair")
            if ip is None:
                continue
            for attr in ("srcDeviceID", "destDeviceID"):
                if line.get(attr) is None:
                    raise PortTruthMissing("line 段缺 %s" % attr)
            for attr in ("srcIndex", "tarIndex"):
                if ip.get(attr) is None:
                    raise PortTruthMissing("interfacePair 段缺 %s" % attr)
            dev_a = id_names.get(line.get("srcDeviceID"))
            dev_b = id_names.get(line.get("destDeviceID"))
            if dev_a is None or dev_b is None:
                raise PortTruthMissing("line 引用未知设备 ID")
            raw_links.append((dev_a, int(ip.get("srcIndex")),
                              dev_b, int(ip.get("tarIndex"))))
        if not raw_links:
            raise PortTruthMissing("topo 无连线记录")
        return cls(layouts, raw_links)

    # ---- 查询 ----
    def ports_of(self, device: str) -> set:
        out = set()
        for a, pa, b, pb in self.links:
            if a == device:
                out.add(pa)
            if b == device:
                out.add(pb)
        return out

    def peer_port(self, device: str, port: str):
        for a, pa, b, pb in self.links:
            if a == device and pa == port:
                return (b, pb)
            if b == device and pb == port:
                return (a, pa)
        return None

    def has_link(self, device: str, port: str) -> bool:
        return self.peer_port(device, port) is not None


# ---- 守卫信号 ----
def check_render_target(table: TopoTruthTable, device: str, port: str):
    """渲染目标口不在真值表 → PORT_MAPPING_SUSPECT。"""
    if not table.has_link(device, port):
        return {
            "signal": SIGNAL_PORT_MAPPING_SUSPECT,
            "detail": "渲染目标口 %s %s 不在拓扑真值表（疑似配错接口）"
                      % (device, port),
            "truth_ports": sorted(table.ports_of(device)),
        }
    return None


def check_phy_symmetry(table: TopoTruthTable, phy_states: dict):
    """phy_states: {(device, port): "up"/"down"}——拓扑连线对端状态
    不对称 → PHY_ASYMMETRY（转链路层核查单，不猜原因）。"""
    asym = []
    for a, pa, b, pb in table.links:
        sa = phy_states.get((a, pa))
        sb = phy_states.get((b, pb))
        if sa is None or sb is None:
            continue  # 状态未采集——不猜（如实记缺采集）
        if sa != sb:
            asym.append({"link": [a + ":" + pa, b + ":" + pb],
                        "states": {a + ":" + pa: sa, b + ":" + pb: sb}})
    if asym:
        return {"signal": SIGNAL_PHY_ASYMMETRY, "asymmetries": asym}
    return None


def guard_dispatch(table: TopoTruthTable, device: str, port: str,
                  phy_states: dict = None):
    """下发入口守卫：信号存在 → allow=False。"""
    signals = []
    miss = check_render_target(table, device, port)
    if miss:
        signals.append(miss)
    if phy_states:
        asym = check_phy_symmetry(table, phy_states)
        if asym:
            signals.append(asym)
    return {"allow": not signals, "signals": signals}


def dispatch_guarded(table: TopoTruthTable, device: str, port: str,
                     executor=None, transport=None, phy_states: dict = None):
    """唯一下发入口（守卫真拦下发，需求方条件②）。

    guard 信号存在 → executor/transport **零调用**（fail-closed）；
    allow=True 才转发。executor/transport 以注入 callable 传入
    （核心不 import 下发路径，由批脚本注入真实实现）。
    """
    verdict = guard_dispatch(table, device, port, phy_states)
    if not verdict["allow"]:
        return {"dispatched": False, "guard": verdict}
    if executor is not None:
        executor(device, port)
    if transport is not None:
        transport(device, port)
    return {"dispatched": True, "guard": verdict}


# ---------------------------------------------------------------- A：端口真值强制绑定

# 模板 → 端口角色（值只从 .topo 连线真值派生，禁止硬编码）
# role: (本设备, 对端设备名片段) —— 对端按名字包含匹配
TEMPLATE_PORT_ROLES = {
    "wlan_ar2_subif_dhcp_v1": {
        "interconnect_port": ("AR2", "AR1"),   # 互联口：连 AR1 的口
        "subif_parent": ("AR2", "LSW1"),      # 子接口父口：连 LSW1 的口
    },
    "wlan_ar1_route_v1": {
        "interconnect_port": ("AR1", "AR2"),
    },
    "wlan_lsw_trunk_v1": {
        "up_ports": ("LSW1", "AR2"),          # 上联口列表
        "ac_ports": ("LSW1", "AC1"),
        "ap_ports": ("LSW1", "AP"),           # AP 口：对端名以 AP 开头
    },
    "wlan_ac_uplink_trunk_v1": {
        "uplink_port": ("AC1", "LSW1"),
    },
}


def derive_ports_from_truth(table: TopoTruthTable, device: str,
                            partner: str) -> list:
    """本设备连「对端名包含 partner」的全部端口（真值派生）。"""
    out = []
    for a, pa, b, pb in table.links:
        if a == device and partner in b:
            out.append(pa)
        elif b == device and partner in a:
            out.append(pb)
    return sorted(set(out))


def bind_template_ports(template_id: str, params: dict,
                        table: TopoTruthTable) -> dict:
    """模板接口字段唯一来源 = .topo 真值表（ A）。

    按 TEMPLATE_PORT_ROLES 派生端口角色并注入 params；派生不出
    （topo 缺设备/缺对端连线）→ PORT_TRUTH_MISSING fail-closed，
    禁止回退硬编码默认口。
    """
    roles = TEMPLATE_PORT_ROLES.get(template_id)
    if not roles:
        return params  # 无接口字段的模板（VAP/ssid/capwap 等）直通
    merged = dict(params)
    for role, (device, partner) in roles.items():
        if device != merged.get("device"):
            raise PortTruthMissing(
                "模板 %s 端口角色 %s 要求设备 %s，params 设备 %s——"
                "真值绑定失败" % (template_id, role, device,
                                 merged.get("device")))
        found = derive_ports_from_truth(table, device, partner)
        if not found:
            raise PortTruthMissing(
                "模板 %s 端口角色 %s：%s 连 %s 的端口在 topo 真值表"
                "推导不出（PORT_TRUTH_MISSING，禁硬编码回退）"
                % (template_id, role, device, partner))
        if role.endswith("_ports"):        # 列表角色：整体注入
            merged[role] = found
        elif len(found) > 1:               # 单口角色：多口连线 → fail-closed
            raise PortTruthMissing(
                "模板 %s 端口角色 %s：%s 连 %s 有多个口 %s——"
                "真值不唯一，禁猜" % (template_id, role, device,
                                    partner, found))
        else:
            merged[role] = found[0]
    return merged


_IFACE_RE = re.compile(r"(?:interface\s+)?((?:GigabitEthernet|GE)"
                       r"0/0/\d+(?:\.\d+)?)")


def check_rendered_ports(table: TopoTruthTable, device: str,
                         commands: list) -> dict:
    """渲染命令里的接口引用逐条核对真值表（下发前守卫）。

    - 父口（无 .sub）必须在真值表有连线；
    - 子接口（X.Y）核对父口 X 有连线（子接口是父口的终结）；
    - 不在真值表 → PORT_MAPPING_SUSPECT（错口即拒）。
    """
    signals = []
    seen = set()
    for cmd in commands:
        for m in _IFACE_RE.finditer(str(cmd)):
            iface = m.group(1)
            if iface in seen:
                continue
            seen.add(iface)
            parent = iface.split(".")[0]
            if table.has_link(device, parent):
                continue
            signals.append({
                "signal": SIGNAL_PORT_MAPPING_SUSPECT,
                "detail": "渲染命令接口 %s（父口 %s）不在 %s "
                          "真值表连线——疑似错口" % (iface, parent, device),
                "truth_ports": sorted(table.ports_of(device)),
            })
    return {"allow": not signals, "signals": signals}


def guard_template_dispatch(table: TopoTruthTable, device: str,
                            commands: list):
    """模板下发守卫（ A）：渲染命令接口核对真值表。"""
    return check_rendered_ports(table, device, commands)
