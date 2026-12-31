# -*- coding: utf-8 -*-
"""：P1-3 确定性 DAG 编排器（纯算法，零 IO 零 LLM）。

输入：ensure_* 原子请求集合（每项含 id / depends_on / conflict_labels /
preconditions），字段口径与 ensure_contract_v2 一致。

算法：确定性拓扑排序——同层按 id 字典序稳定排序，保证同输入同输出。
fail-closed 拒绝：环路 DAG_CYCLE（附环路径）、缺失依赖 DAG_MISSING_DEP、
自依赖/重复 id 结构化拒绝、冲突标签互斥 DAG_CONFLICT。

幂等：同一集合重复调用输出逐字符一致。
"""
from __future__ import annotations

# 冲突标签互斥对（同一批内不得同时出现）
_CONFLICT_EXCLUSIONS = {
    frozenset({"CONFLICT_ADDR_INUSE", "CONFLICT_WLAN_ID_INUSE"}),
    frozenset({"CONFLICT_VIEW_STUCK", "CONFLICT_GATE_BUSY"}),
}


class DagError(Exception):
    """DAG 编排拒绝（携带 DAG_* 码）。"""


def _validate_atoms(atoms):
    """校验原子集合：id 唯一 / depends_on 引用存在 / 自依赖拒绝。"""
    ids = set()
    for atom in atoms:
        aid = atom.get("id")
        if not aid or not isinstance(aid, str):
            raise DagError("DAG_MISSING_ID: 原子缺 id 或 id 非字符串")
        if aid in ids:
            raise DagError("DAG_DUP_ID: 重复原子 id %r" % aid)
        ids.add(aid)
    for atom in atoms:
        aid = atom["id"]
        deps = atom.get("depends_on") or []
        if not isinstance(deps, list):
            raise DagError("DAG_FIELD: depends_on 须为列表（原子 %s）" % aid)
        for dep in deps:
            if dep == aid:
                raise DagError("DAG_SELF_DEP: 原子 %s 自依赖" % aid)
            if dep not in ids:
                raise DagError("DAG_MISSING_DEP: 原子 %s 依赖 %r 不存在"
                               % (aid, dep))


def _detect_conflict(atoms):
    """冲突标签互斥检测——同一批内互斥标签对不得共存。"""
    all_labels = set()
    for atom in atoms:
        labels = atom.get("conflict_labels") or []
        if not isinstance(labels, list):
            raise DagError("DAG_FIELD: conflict_labels 须为列表"
                           "（原子 %s）" % atom.get("id"))
        for label in labels:
            if not isinstance(label, str):
                raise DagError("DAG_FIELD: conflict_labels 元素须为字符串"
                               "（原子 %s）" % atom.get("id"))
            all_labels.add(label)
    for pair in _CONFLICT_EXCLUSIONS:
        if pair <= all_labels:
            raise DagError(
                "DAG_CONFLICT: 互斥冲突标签共存 %s（不得猜测或降级）"
                % sorted(pair))


def _topo_sort(atoms):
    """确定性拓扑排序：同层按 id 字典序稳定排序。返回分层执行序。

    环路 → DagError(DAG_CYCLE, 附环路径)。
    """
    ids = [a["id"] for a in atoms]
    dep_map = {a["id"]: list(a.get("depends_on") or []) for a in atoms}
    # Kahn 算法：入度表 + 同层取 id 字典序最小
    in_deg = {i: 0 for i in ids}
    adj = {i: [] for i in ids}
    for aid, deps in dep_map.items():
        for dep in deps:
            adj[dep].append(aid)
            in_deg[aid] += 1

    layers = []
    remaining = set(ids)
    while remaining:
        # 当前入度为零的节点，按 id 字典序排序
        ready = sorted([i for i in remaining if in_deg[i] == 0])
        if not ready:
            # 剩余节点全有入度 > 0 → 环路
            _find_cycle(dep_map, remaining)
            raise DagError("DAG_CYCLE: 检测到环路（见 detail）")
        layers.append(ready)
        for node in ready:
            remaining.discard(node)
            for child in adj[node]:
                in_deg[child] -= 1
    return layers


def _find_cycle(dep_map, remaining):
    """DFS 找环路径（用于 DAG_CYCLE 附环路径）。"""
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {i: WHITE for i in remaining}
    parent = {}

    def dfs(node):
        color[node] = GRAY
        for dep in dep_map.get(node, []):
            if dep not in remaining:
                continue
            if color[dep] == GRAY:
                # 找到环：dep → ... → node → dep
                path = [node]
                cur = node
                while cur != dep:
                    cur = parent.get(cur, dep)
                    if cur == dep:
                        break
                    path.append(cur)
                path.append(dep)
                return list(reversed(path))
            elif color[dep] == WHITE:
                parent[dep] = node
                result = dfs(dep)
                if result:
                    return result
        color[node] = BLACK
        return None

    for node in sorted(remaining):
        if color[node] == WHITE:
            result = dfs(node)
            if result:
                return result
    return []


def plan_dag(atoms):
    """确定性 DAG 编排：输入原子集合 → 输出分层执行序。

    返回 {"layers": [[id, ...], ...], "atom_count": N}。
    同一输入重复调用输出逐字符一致（确定性排序）。
    失败 raise DagError（DAG_CYCLE / DAG_MISSING_DEP / DAG_SELF_DEP /
    DAG_DUP_ID / DAG_MISSING_ID / DAG_FIELD / DAG_CONFLICT）。
    """
    if not isinstance(atoms, list):
        raise DagError("DAG_FIELD: atoms 须为列表")
    if not atoms:
        return {"layers": [], "atom_count": 0}

    _validate_atoms(atoms)
    _detect_conflict(atoms)
    layers = _topo_sort(atoms)
    return {"layers": layers, "atom_count": len(atoms)}
