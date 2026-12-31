# -*- coding: utf-8 -*-
""" 闸门 1：真值源网关（治「全靠猜」）。

契约：LONG_TERM_VISION.md §5.1 / §7 、PLATFORM_ROADMAP.md §11、
DECISIONS.md ADR-015。

硬边界：
- load_truth(path)：校验必填字段、System ID 唯一、IP/区域冲突；
  区分已声明冲突（conflicts 列表 + needs_confirm）与未声明冲突；
- 输出白名单校验：设备名、区域号、接口、PC 归属不在 truth 中 → TRUTH_MISMATCH；
- 模型能力登记在工作台调用封装层：models.<name>.input_modalities，
  带图片附件且 text_only → CAPABILITY_UNSUPPORTED；
- 真值文件统一放工作台仓 topo_guide/<lab>_truth.yaml，不放冻结引擎仓。
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

# ---- 结构化状态码 ----
TRUTH_INVALID = "TRUTH_INVALID"
TRUTH_MISMATCH = "TRUTH_MISMATCH"
CAPABILITY_UNSUPPORTED = "CAPABILITY_UNSUPPORTED"
NO_SIGNATURE_MATCH = "NO_SIGNATURE_MATCH"
UNVERIFIED = "UNVERIFIED"
BLOCKED = "BLOCKED"
UNSUPPORTED = "UNSUPPORTED"
PAGING_INCOMPLETE = "PAGING_INCOMPLETE"
PAGING_SETUP_UNSUPPORTED = "PAGING_SETUP_UNSUPPORTED"

# ---- 真值文件必填顶层字段 ----
REQUIRED_TOP_FIELDS = (
    "meta", "devices", "pcs", "conflicts", "requirements_6", "guardrails",
)

# ---- 设备必填字段（路由器） ----
REQUIRED_DEVICE_FIELDS = ("isis_region", "isis_level", "system_id", "links")

# 非路由器设备（如交换机）允许用 role 替代 isis_region 等字段
NON_ROUTER_ROLES = ("l2_switch", "l3_switch", "access_switch", "core_switch")

# ---- requirements_6 必填字段（先读实际落盘文件再写校验） ----
REQUIRED_R6_FIELDS = (
    "exact_text", "auth_expectation_from_requirements",
    "interpretation_notes", "status",
)

# ---- 冲突声明状态 ----
DECLARED_CONFLICT_STATUS = "needs_confirm"

# ---- System ID 格式（XXXX.XXXX.XXXX） ----
_SYSTEM_ID_RE = re.compile(r"^\d{4}\.\d{4}\.\d{4}$")

# ---- 模型能力登记（工作台调用封装层维护） ----
# 格式：{"xing4.1": {"input_modalities": ["text"]}, ...}
# 带图片附件且模型 text_only → CAPABILITY_UNSUPPORTED
MODEL_CAPABILITY_REGISTRY: dict[str, dict[str, Any]] = {}


class TruthGateError(ValueError):
    """真值源校验失败。"""


def register_model_capability(name: str, modalities: list[str]) -> None:
    """登记模型输入模态（工作台调用封装层调用）。

    modalities: ["text"] / ["text", "image"] / ...
    """
    MODEL_CAPABILITY_REGISTRY[name] = {"input_modalities": list(modalities)}


def check_model_capability(model_name: str, has_image_attachment: bool) -> dict[str, Any]:
    """检查模型是否支持图片输入。

    返回 {"ok": bool, "status": str, "reason": str}。
    - 模型未登记 → BLOCKED（不得猜测）
    - text_only 且带图片 → CAPABILITY_UNSUPPORTED
    - 否则 ok
    """
    entry = MODEL_CAPABILITY_REGISTRY.get(model_name)
    if entry is None:
        return {
            "ok": False, "status": BLOCKED,
            "reason": "模型 %s 未登记输入模态，不得猜测" % model_name,
        }
    modalities = entry.get("input_modalities", [])
    if has_image_attachment and "image" not in modalities:
        return {
            "ok": False, "status": CAPABILITY_UNSUPPORTED,
            "reason": "模型 %s 仅支持 %s，不支持图片附件；"
                      "须先落盘文本真值，禁止 fallback 猜测"
                      % (model_name, "/".join(modalities) or "无"),
        }
    return {"ok": True, "status": "", "reason": ""}


def _validate_system_id(sid: Any, device_name: str) -> None:
    """System ID 格式与唯一性校验。"""
    if sid is None:
        return  # 非 IS-IS 设备允许 null
    sid_str = str(sid)
    if not _SYSTEM_ID_RE.match(sid_str):
        raise TruthGateError(
            "设备 %s system_id=%r 格式非法（应为 XXXX.XXXX.XXXX）"
            % (device_name, sid))


def _collect_system_ids(truth: dict) -> dict[str, str]:
    """收集所有非 null system_id，返回 {system_id: device_name}。"""
    ids: dict[str, str] = {}
    for dev_name, dev in (truth.get("devices") or {}).items():
        sid = dev.get("system_id")
        if sid is not None:
            sid_str = str(sid)
            if sid_str in ids:
                raise TruthGateError(
                    "System ID 重复：%s 同时出现在 %s 和 %s"
                    % (sid_str, ids[sid_str], dev_name))
            ids[sid_str] = dev_name
    return ids


def _collect_declared_conflict_ids(truth: dict) -> set[str]:
    """收集已声明冲突 ID（conflicts 列表中 status=needs_confirm）。"""
    declared: set[str] = set()
    for c in (truth.get("conflicts") or []):
        if isinstance(c, dict):
            cid = str(c.get("id", ""))
            status = str(c.get("status", ""))
            if cid and status == DECLARED_CONFLICT_STATUS:
                declared.add(cid)
    return declared


def _check_ip_conflicts(truth: dict, declared: set[str]) -> list[str]:
    """检查 IP/区域冲突：未声明的冲突报 TRUTH_INVALID，已声明的不报。"""
    conflicts_found: list[str] = []
    devices = truth.get("devices") or {}

    # 收集所有子网 → 设备映射
    subnet_map: dict[str, list[str]] = {}
    for dev_name, dev in devices.items():
        for link in (dev.get("links") or []):
            if not isinstance(link, dict):
                continue
            subnet = link.get("subnet")
            if subnet and subnet != "needs_confirm":
                subnet_map.setdefault(str(subnet), []).append(dev_name)

    # 检查子网是否被多台非直连设备使用（粗略冲突检测）
    # 注意：同一子网出现在直连设备对端是正常的（如 AR1↔AR5 都用 10.10.15.0/24）
    # 这里只检查是否有冲突引用且未声明
    for dev_name, dev in devices.items():
        for link in (dev.get("links") or []):
            if not isinstance(link, dict):
                continue
            conflict_ref = link.get("conflict_ref")
            if conflict_ref:
                cref = str(conflict_ref)
                if cref not in declared:
                    conflicts_found.append(
                        "设备 %s 链路冲突引用 %s 未在 conflicts 列表声明"
                        % (dev_name, cref))
    return conflicts_found


def _validate_requirements_6(r6: Any) -> None:
    """校验 requirements_6 schema（先读实际落盘文件再写校验）。"""
    if not isinstance(r6, dict):
        raise TruthGateError("requirements_6 必须是 dict")
    for field in REQUIRED_R6_FIELDS:
        if field not in r6:
            raise TruthGateError(
                "requirements_6 缺字段 %s（须对齐实际落盘结构）" % field)
    exact_text = r6.get("exact_text")
    if not isinstance(exact_text, list) or not exact_text:
        raise TruthGateError("requirements_6.exact_text 必须是非空列表")
    auth_exp = r6.get("auth_expectation_from_requirements")
    if not isinstance(auth_exp, dict):
        raise TruthGateError("requirements_6.auth_expectation_from_requirements 必须是 dict")
    interp = r6.get("interpretation_notes")
    if not isinstance(interp, list):
        raise TruthGateError("requirements_6.interpretation_notes 必须是列表")
    status = r6.get("status")
    if not isinstance(status, str) or not status:
        raise TruthGateError("requirements_6.status 必须是非空字符串")


def _validate_physical_links(dev: dict, device_name: str) -> None:
    """WP-UI-2：physical_links 可选字段校验（schema 2.0）。

    本端端口须为非空字符串；peer_device 须非空；未知项保持 needs_confirm
    字符串——结构非法抛 TruthGateError（fail-closed，不猜）。
    """
    plinks = dev.get("physical_links")
    if plinks is None:
        return  # 可选字段，缺省兼容 schema 1.0
    if not isinstance(plinks, list):
        raise TruthGateError(
            "设备 %s physical_links 必须是列表" % device_name)
    for idx, pl in enumerate(plinks):
        if not isinstance(pl, dict):
            raise TruthGateError(
                "设备 %s physical_links[%d] 必须是 dict" % (device_name, idx))
        local_port = pl.get("local_port")
        if not isinstance(local_port, str) or not local_port.strip():
            raise TruthGateError(
                "设备 %s physical_links[%d].local_port 须为非空字符串"
                % (device_name, idx))
        peer_device = pl.get("peer_device")
        if not isinstance(peer_device, str) or not peer_device.strip():
            raise TruthGateError(
                "设备 %s physical_links[%d].peer_device 须为非空字符串"
                % (device_name, idx))
        for opt in ("peer_port", "patch_panel"):
            val = pl.get(opt)
            if val is not None and not isinstance(val, str):
                raise TruthGateError(
                    "设备 %s physical_links[%d].%s 须为字符串或省略"
                    % (device_name, idx, opt))


def load_truth(path: str | Path) -> dict[str, Any]:
    """加载并校验真值文件。

    返回 {"truth": dict, "whitelist": {...}, "declared_conflicts": [...]}。
    校验失败抛 TruthGateError（结构化错误码 + 原因）。
    """
    p = Path(path)
    if not p.is_file():
        raise TruthGateError("真值文件不存在：%s" % path)

    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise TruthGateError("真值文件 YAML 解析失败：%s" % exc) from exc
    if not isinstance(raw, dict):
        raise TruthGateError("真值文件不是 YAML 映射结构")

    # 1. 必填顶层字段
    for field in REQUIRED_TOP_FIELDS:
        if field not in raw:
            raise TruthGateError(
                "真值文件缺必填顶层字段 %s" % field)

    meta = raw.get("meta") or {}
    if not isinstance(meta, dict):
        raise TruthGateError("meta 必须是 dict")
    if not meta.get("lab_id"):
        raise TruthGateError("meta.lab_id 不能为空")

    devices = raw.get("devices")
    if not isinstance(devices, dict) or not devices:
        raise TruthGateError("devices 必须是非空 dict")

    pcs = raw.get("pcs")
    if not isinstance(pcs, dict):
        raise TruthGateError("pcs 必须是 dict")

    conflicts = raw.get("conflicts")
    if not isinstance(conflicts, list):
        raise TruthGateError("conflicts 必须是列表")

    r6 = raw.get("requirements_6")
    _validate_requirements_6(r6)

    guardrails = raw.get("guardrails")
    if not isinstance(guardrails, dict):
        raise TruthGateError("guardrails 必须是 dict")

    # 2. 设备必填字段 + System ID 唯一性
    system_ids: dict[str, str] = {}
    valid_devices: dict[str, dict] = {}
    for dev_name, dev in devices.items():
        if not isinstance(dev, dict):
            raise TruthGateError("设备 %s 必须是 dict" % dev_name)
        # 非路由器设备（如交换机 LSW1）用 role 替代 isis_region 等字段
        is_router = "role" not in dev or dev.get("role") not in \
            NON_ROUTER_ROLES
        if is_router:
            for field in REQUIRED_DEVICE_FIELDS:
                if field not in dev:
                    raise TruthGateError(
                        "设备 %s 缺字段 %s" % (dev_name, field))
            _validate_system_id(dev.get("system_id"), dev_name)
            sid = dev.get("system_id")
            if sid is not None:
                sid_str = str(sid)
                if sid_str in system_ids:
                    raise TruthGateError(
                        "System ID 重复：%s 同时出现在 %s 和 %s"
                        % (sid_str, system_ids[sid_str], dev_name))
                system_ids[sid_str] = dev_name
        else:
            # 非路由器：role 必填
            if not dev.get("role"):
                raise TruthGateError("非路由器设备 %s 缺 role" % dev_name)
        _validate_physical_links(dev, dev_name)
        valid_devices[dev_name] = dev

    # 3. 已声明冲突收集
    declared = _collect_declared_conflict_ids(raw)

    # 4. IP/区域冲突检查（未声明的才报）
    undeclared_conflicts = _check_ip_conflicts(raw, declared)
    if undeclared_conflicts:
        raise TruthGateError(
            "TRUTH_INVALID：未声明的 IP/区域冲突：%s"
            % "; ".join(undeclared_conflicts))

    # 5. 构建输出白名单
    whitelist = _build_whitelist(valid_devices, pcs)

    return {
        "truth": raw,
        "whitelist": whitelist,
        "declared_conflicts": sorted(declared),
        "system_ids": system_ids,
        "device_count": len(valid_devices),
        "pc_count": len([k for k in pcs if k != "note"]),
    }


def _build_whitelist(devices: dict, pcs: dict) -> dict[str, Any]:
    """构建输出白名单：设备名、区域号、接口、PC 归属。"""
    device_names = set(devices.keys())
    region_numbers: set[str] = set()
    interfaces: set[str] = set()
    pc_attachment: dict[str, str] = {}

    for dev_name, dev in devices.items():
        region = dev.get("isis_region")
        if region is not None:
            region_numbers.add(str(region))
        for link in (dev.get("links") or []):
            if isinstance(link, dict):
                local_if = link.get("local")
                if local_if:
                    interfaces.add(str(local_if))

    for pc_name, pc in pcs.items():
        if pc_name == "note" or not isinstance(pc, dict):
            continue
        attached = pc.get("attached_to")
        if attached:
            pc_attachment[pc_name] = str(attached)

    return {
        "device_names": sorted(device_names),
        "region_numbers": sorted(region_numbers),
        "interfaces": sorted(interfaces),
        "pc_attachment": pc_attachment,
    }


def validate_output(output: dict[str, Any], whitelist: dict[str, Any]) -> dict[str, Any]:
    """输出白名单校验：设备名、区域号、接口、PC 归属不在 truth 中 → TRUTH_MISMATCH。

    返回 {"ok": bool, "status": str, "unknown": [...]}。
    """
    unknown: list[str] = []
    known_devices = set(whitelist.get("device_names", []))
    known_regions = set(whitelist.get("region_numbers", []))
    known_interfaces = set(whitelist.get("interfaces", []))
    known_pc_attach = whitelist.get("pc_attachment", {})

    # 检查设备名
    for dev_name in (output.get("device_names") or []):
        if dev_name not in known_devices:
            unknown.append("设备名: %s" % dev_name)

    # 检查区域号
    for region in (output.get("region_numbers") or []):
        if str(region) not in known_regions:
            unknown.append("区域号: %s" % region)

    # 检查接口
    for iface in (output.get("interfaces") or []):
        if iface not in known_interfaces:
            unknown.append("接口: %s" % iface)

    # 检查 PC 归属
    for pc_name, attached in (output.get("pc_attachment") or {}).items():
        expected = known_pc_attach.get(pc_name)
        if expected is None:
            unknown.append("PC %s 不在 truth 中" % pc_name)
        elif attached != expected:
            unknown.append(
                "PC %s 归属错挂：输出=%s, truth=%s" % (pc_name, attached, expected))

    if unknown:
        return {
            "ok": False, "status": TRUTH_MISMATCH,
            "unknown": unknown,
            "reason": "输出含 truth 白名单外标识符：%s" % "; ".join(unknown),
        }
    return {"ok": True, "status": "", "unknown": [], "reason": ""}


def command_hash(command: str) -> str:
    """计算命令哈希（用于结构化拒绝证据）。"""
    return hashlib.sha256(
        command.encode("utf-8")).hexdigest()[:16]
