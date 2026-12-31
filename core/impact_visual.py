# -*- coding: utf-8 -*-
"""影响面可视化（）。

调用冻结引擎确定性能力（rule_engine_adapter.build_topology /
run_reachability）构建设备 / 链路骨架；run_reachability 抛
可达推演异常（引擎不可用 / 输入非法等）
时降级为拓扑骨架 + warning——不静默 PASS、不阻塞、不改引擎冻结代码。
适配层 API 漂移（SessionStore.load）已于 2026-12-21 修复。

本模块全只读：不写库、不生成 CLI、不调用 LLM、不建提案。
"""
from core import rule_engine_adapter


def build_impact_skeleton(model):
    """构建影响面骨架：build_topology 结果（topo_meta / nodes / edges /
    warnings），可 JSON 序列化。build_topology 失败时抛异常（由调用方
    run_impact_analysis 转结构化 error）。"""
    topo = rule_engine_adapter.build_topology(model)
    return {
        "status": "ok",
        "topology": topo,
        "warnings": list(topo.get("warnings") or []),
    }


def run_impact_analysis(model, pairs=None):
    """影响面分析：先建骨架，再试可达推演；推演异常降级（不静默）。"""
    warnings = []
    try:
        skeleton = build_impact_skeleton(model)
        warnings.extend(skeleton["warnings"])
    except Exception as exc:
        return {
            "status": "error",
            "topology": None,
            "reachability": None,
            "warnings": [
                "build_topology 失败（%s: %s）；无骨架可展示"
                % (type(exc).__name__, exc)],
        }
    try:
        reachability = rule_engine_adapter.run_reachability(model, pairs)
        return {
            "status": "ok",
            "topology": skeleton["topology"],
            "reachability": reachability,
            "warnings": warnings,
        }
    except Exception as exc:
        warnings.append(
            "topo_reach 降级（%s: %s）；已构建拓扑骨架待人工复核"
            % (type(exc).__name__, exc))
        return {
            "status": "degraded",
            "topology": skeleton["topology"],
            "reachability": None,
            "warnings": warnings,
        }
