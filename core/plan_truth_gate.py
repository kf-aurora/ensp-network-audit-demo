# -*- coding: utf-8 -*-
"""：DAG 计划生成前真值门禁（纯确定性，零 IO 零 LLM）。

接入点：plan_dag 产出执行计划后、任何命令进入下发链前，逐原子过
真值门禁。任一不符即 fail-closed——零计划放行、executor 零调用。

复用四守卫（按原子事实类型分派，不混口径）：
- 端口/接口引用 → topo_link_truth.check_rendered_ports /
  command_truth_guard.check_command_refs（含 fix 段同权）；
- 路由事实 → route_guard.check_route_nonloop（下一跳对端直连 → 非环）；
- 设备型号能力 → truth_gate.check_model_capability；
- 推导不出 → PORT_TRUTH_MISSING / UNSUPPORTED_TEMPLATE fail-closed。

守卫层零改动——只 import 复用既有入口。
"""
from __future__ import annotations

from core import command_truth_guard
from core import route_guard
from core import topo_link_truth
from core import truth_gate

# fact_type → 守卫分派（不混口径）
_PORT_FACT_TYPES = ("vlanif",)          # 端口/接口引用
_ROUTE_FACT_TYPES = ("router_addr",)   # 路由事实（下一跳非环）
_MODEL_FACT_TYPES = ("radio_bind",)    # AC 型号能力核验


class TruthGateError(Exception):
    """真值门禁拒绝（携带 TRUTH_* 码）。"""


def _gate_port_atom(atom, table, declared_vlans):
    """端口/接口引用原子过 check_rendered_ports + check_command_refs。"""
    device = atom.get("device_role", "")
    commands = atom.get("commands") or []
    if table is None:
        raise TruthGateError(
            "TRUTH_PORT_MISSING: 原子 %s 端口事实缺失（table=None），"
            "不猜不补" % atom.get("id"))
    # check_rendered_ports：物理端口引用核对真值表连线
    rp = topo_link_truth.check_rendered_ports(table, device, commands)
    if not rp["allow"]:
        raise TruthGateError(
            "TRUTH_PORT_MAPPING_SUSPECT: 原子 %s 渲染命令接口不在真值表"
            "连线——%s" % (atom.get("id"),
                         "; ".join(s["detail"] for s in rp["signals"])))
    # check_command_refs：含 Vlanif 声明核验 + fix 段同权
    cr = command_truth_guard.check_command_refs(
        table, device, commands, declared_vlans=declared_vlans)
    signals = cr.get("signals") if isinstance(cr, dict) else cr
    if signals:
        raise TruthGateError(
            "TRUTH_PORT_MAPPING_SUSPECT: 原子 %s 命令引用核对失败——%s"
            % (atom.get("id"),
               "; ".join(s.get("detail", str(s)) for s in signals)))


def _gate_route_atom(atom, peer_direct_networks):
    """路由事实原子过 check_route_nonloop（下一跳对端直连 → 非环）。"""
    route = atom.get("route")
    if route is None:
        raise TruthGateError(
            "TRUTH_ROUTE_MISSING: 原子 %s 无路由事实（route=None），"
            "不猜不补" % atom.get("id"))
    if not peer_direct_networks:
        raise TruthGateError(
            "TRUTH_PEER_MISSING: 原子 %s 无对端直连网段（推导不出非环），"
            "不猜" % atom.get("id"))
    result = route_guard.check_route_nonloop(route, peer_direct_networks)
    if not result.get("nonloop"):
        raise TruthGateError(
            "TRUTH_ROUTE_LOOP: 原子 %s 路由疑似环——%s"
            % (atom.get("id"), result.get("reason", "")))


def _gate_model_atom(atom, model_registry):
    """设备型号能力原子过 check_model_capability。"""
    model_name = atom.get("model_name")
    if model_name is None:
        raise TruthGateError(
            "TRUTH_MODEL_MISSING: 原子 %s 无型号事实（model_name=None），"
            "不猜" % atom.get("id"))
    has_image = bool(atom.get("has_image_attachment", False))
    result = truth_gate.check_model_capability(model_name, has_image)
    if not result.get("ok"):
        raise TruthGateError(
            "TRUTH_MODEL_UNSUPPORTED: 原子 %s 型号能力不符——%s"
            % (atom.get("id"), result.get("reason", "")))


def gate_plan(atoms, table=None, peer_direct_networks=None,
              model_registry=None, declared_vlans=None):
    """DAG 计划真值门禁：逐原子过四守卫，fail-closed。

    atoms: plan_dag 产出的分层执行序中的原子集合（每项含 id /
      fact_type / device_role / commands / route / model_name 等）。
    table: TopoTruthTable（端口真值表）；None → 端口原子 TRUTH_PORT_MISSING。
    peer_direct_networks: 对端直连网段列表；None → 路由原子 TRUTH_PEER_MISSING。
    model_registry: 型号能力注册表（truth_gate 内置，透传）。
    declared_vlans: 场景声明 VLAN 列表（Vlanif 真值源）。

    返回 {"allow": bool, "gated": [atom_id...], "rejected": [{...}]}。
    任一原子被拒 → allow=False，rejected 带结构化原因码。
    executor 零调用（本模块纯算法，不碰下发链）。
    """
    gated = []
    rejected = []
    for atom in atoms:
        aid = atom.get("id", "<no-id>")
        fact_type = atom.get("fact_type", "")
        try:
            if fact_type in _PORT_FACT_TYPES:
                _gate_port_atom(atom, table, declared_vlans)
            if fact_type in _ROUTE_FACT_TYPES:
                _gate_route_atom(atom, peer_direct_networks)
            if fact_type in _MODEL_FACT_TYPES:
                _gate_model_atom(atom, model_registry)
            if not any([fact_type in _PORT_FACT_TYPES,
                       fact_type in _ROUTE_FACT_TYPES,
                       fact_type in _MODEL_FACT_TYPES]):
                # 推导不出事实类型 → fail-closed（不猜不补不降级）
                raise TruthGateError(
                    "TRUTH_UNSUPPORTED_TEMPLATE: 原子 %s fact_type=%r "
                    "无对应真值守卫——不猜不补" % (aid, fact_type))
            gated.append(aid)
        except TruthGateError as exc:
            rejected.append({"atom_id": aid,
                             "reason_code": str(exc).split(":")[0],
                             "detail": str(exc)})
    return {"allow": not rejected, "gated": gated, "rejected": rejected}
