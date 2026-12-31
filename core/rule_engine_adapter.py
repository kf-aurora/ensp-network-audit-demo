# -*- coding: utf-8 -*-
"""规则引擎适配层（Phase 4 修正）。

修正（Phase 3 遗留）：
- 优先读环境变量 ENSP_PROJECT_ROOT；
- 否则相对工作台仓库同级 ../project_A_enhance；
- 找不到返回结构化错误，不硬编码绝对路径。
"""
import os
import sys
from pathlib import Path

FROZEN_VERSION = {
    "tests": 509,
    "tools": 19,
    "error_codes": 88,
    "self_test": "38/38",
    "phase1_tests": 38,
    "source": "project_A_enhance (P0-P7-C frozen)",
    "date": "2026-12-19",
}

_ENHANCE_ROOT = None


def _resolve_enhance_root():
    """解析 project_A_enhance 根目录。

    优先级：环境变量 ENSP_PROJECT_ROOT > 工作台仓库同级 ../project_A_enhance
    返回 Path 或 None（找不到）。
    """
    global _ENHANCE_ROOT
    if _ENHANCE_ROOT is not None:
        return _ENHANCE_ROOT if _ENHANCE_ROOT != "NOT_FOUND" else None

    # 1. 环境变量
    env_root = os.environ.get("ENSP_PROJECT_ROOT", "")
    if env_root and Path(env_root).is_dir():
        _ENHANCE_ROOT = Path(env_root)
        return _ENHANCE_ROOT

    # 2. 工作台仓库同级 ../project_A_enhance
    workbench = Path(__file__).resolve().parent.parent
    sibling = workbench.parent / "project_A_enhance"
    if sibling.is_dir():
        _ENHANCE_ROOT = sibling
        return _ENHANCE_ROOT

    _ENHANCE_ROOT = "NOT_FOUND"
    return None


def _import_modules():
    """动态 import tools.vrp_plan 模块。"""
    root = _resolve_enhance_root()
    if root is None:
        raise ImportError(
            "无法定位 project_A_enhance 根目录；"
            "请设置环境变量 ENSP_PROJECT_ROOT")
    root_str = str(root)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    from tools.vrp_plan import plan_v2, ip_quality, topo_reach
    from tools.vrp_plan import ensp_topo_parse
    return plan_v2, ip_quality, topo_reach, ensp_topo_parse


def validate_plan(model):
    plan_v2, _, _, _ = _import_modules()
    return plan_v2.validate_model(model)


def load_network_plan_v2(root, plan_rel):
    """加载 v2 规划（对应 engine 侧 ext_load_network_plan_v2）。

    root: 项目根（plans/v2 相对此根）；plan_rel: plans/v2/ 下相对路径。
    返回 (model, schema_problems, count)。
    """
    plan_v2, _, _, _ = _import_modules()
    from pathlib import Path
    return plan_v2.load_plan(Path(root), plan_rel)


def validate_network_plan_v2(model):
    """校验 v2 规划模型（对应 engine 侧 ext_validate_network_plan_v2）。

    返回 {"groups": {...}, "warnings": [...]}。
    """
    plan_v2, _, _, _ = _import_modules()
    return plan_v2.validate_model(model)


def check_ip_quality(model):
    _, ip_quality, _, _ = _import_modules()
    return ip_quality.check_ip_quality(model)


def build_topology(model):
    _, _, topo_reach, _ = _import_modules()
    return topo_reach.build_topology(model)


def _pairs_from_model(topo_reach, model):
    """从 v2 model 的 links 派生最少 src/dst pair（合成样例/内部只读用）。

    仅取 endpoint_a/endpoint_b 的 device 与 ip_a/ip_b 的主机位；
    不做外部输入路径解析，也不生成设备 CLI。
    """
    pairs = []
    for link in model.get("links") or []:
        if not isinstance(link, dict):
            continue
        a = link.get("endpoint_a") or {}
        b = link.get("endpoint_b") or {}
        ip_a = str(link.get("ip_a") or "").split("/")[0]
        ip_b = str(link.get("ip_b") or "").split("/")[0]
        src = a.get("device") if isinstance(a, dict) else None
        dst = b.get("device") if isinstance(b, dict) else None
        if src and dst and ip_a and ip_b:
            pairs.append({
                "src_device": src, "src_ip": ip_a,
                "dst_device": dst, "dst_ip": ip_b,
            })
    return pairs


def run_reachability(model, pairs=None):
    """调用冻结引擎的真实会话接口：create + get + run_reachability。

    修复  复核发现的适配层 API 漂移：
    旧实现调用引擎不存在的 load 方法，导致影响面永远 degraded。
    引擎实际接口为：
      topo = build_topology(model)
      graph = LogicalGraph(model)
      sess = SessionStore().create(graph, topo["warnings"],
                                   dynamic_present=topo["dynamic_present"])
      run_reachability(store, sess["id"], pairs)
    """
    _, _, topo_reach, _ = _import_modules()
    topo = topo_reach.build_topology(model)
    graph = topo_reach.LogicalGraph(model)
    store = topo_reach.SessionStore()
    sess = store.create(
        graph, topo.get("warnings") or [],
        dynamic_present=bool(topo.get("dynamic_present")))
    if pairs is None:
        pairs = _pairs_from_model(topo_reach, model)
    if not pairs:
        return {
            "status": "ok",
            "note": "已从 model 建立拓扑会话；无可用 pair，未执行逐对可达推演",
            "topo_session_id": sess["id"],
        }
    return topo_reach.run_reachability(store, sess["id"], pairs)


def parse_ensp_topo(data):
    _, _, _, ensp_topo_parse = _import_modules()
    return ensp_topo_parse.parse_topo_xml(data)


def get_frozen_version():
    return dict(FROZEN_VERSION)


def get_enhance_root():
    return _resolve_enhance_root()
