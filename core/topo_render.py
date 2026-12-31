# -*- coding: utf-8 -*-
"""拓扑可视化数据构建（v2.4）。

只负责：
- 从 devices*.yaml 读取当前拓扑的设备节点与显式 links
- 从 audit_result.json 统计每台设备最高告警等级
- 生成 streamlit-agraph 的 Node / Edge 与物理布局配置

不猜测链路：YAML 未配置 links 时只渲染独立节点，不生成虚假边。
"""
import html
import json
import logging
import re
import traceback
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LOGGER = logging.getLogger(__name__)
_TOPO_CACHE_KEY = None
_TOPO_CACHE_PATH = None
_TOPO_CACHE_NODES = []
_TOPO_CACHE_EDGES = []

SEVERITY_ORDER = {"error": 3, "warning": 2, "info": 1}
SEVERITY_COLORS = {
    "error": "#ff4b4b",
    "warning": "#f0b400",
    "info": "#4096ff",
    "none": "#4096ff",
}

# 深色页面下的节点样式（仅影响渲染，不改变告警等级判断）。
NODE_COLORS = {
    "error": "#ff4444",
    "warning": "#ffbb33",
    "info": "#33c76a",
    "none": "#33c76a",
}
NODE_BORDER_COLOR = "white"
NODE_FONT = {"color": "white", "size": 18, "face": "Arial"}

# 物理布局：拉开节点距离、提高排斥力，避免 eNSP 多节点挤成一团。
AGRAPH_CONFIG = {
    "height": "500px",
    "width": "100%",
    "directed": False,
    "hierarchical": False,
    "physics": True,
    "stabilization": {"iterations": 250},
    "interaction": {"hover": True, "tooltipDelay": 180},
    "nodes": {"shape": "dot", "physics": True},
    "edges": {"color": {"color": "#8c959f"}, "width": 2,
              "smooth": {"enabled": True}},
    "layout": {"improvedLayout": True},
    # 物理布局：springLength / nodeSpacing / 负 gravitationalConstant 提供排斥力。
    "solver": "barnesHut",
    "barnesHut": {
        "springLength": 200,
        "nodeSpacing": 150,
        "gravitationalConstant": -4000,
        "centralGravity": 0.08,
        "springConstant": 0.025,
        "damping": 0.5,
        "avoidOverlap": 1,
    },
    "minVelocity": 0.75,
}


RENDER_HEIGHT = "550px"
RENDER_LAYOUT = {
    # forceAtlas2Based：弱化排斥、提高中心引力，配合 fit 自动居中。
    "solver": "forceAtlas2Based",
    "centralGravity": 0.35,
    "gravitationalConstant": -1500,
    "springLength": 150,
    "springStrength": 0.005,
    "gravity": -20,
    "nodeSpacing": 150,
    "damping": 0.9,
    "avoidOverlap": 1,
    "fit": True,
}


def resolve_topology_yaml(topology, root=None, preferred_config=None):
    """扫描 devices*.yaml，返回 (path, config)；找不到返回 (None, None)。"""
    base = Path(root) if root is not None else ROOT
    candidates = []
    if preferred_config:
        candidates.append(Path(preferred_config)
                          if Path(preferred_config).is_absolute()
                          else base / str(preferred_config))
    candidates.extend(sorted(base.glob("devices*.yaml"),
                             key=lambda path: (path.name != "devices.yaml", path.name)))

    seen = set()
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        try:
            data = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        topologies = data.get("topologies") or {}
        if isinstance(topologies, dict) and topology in topologies:
            return resolved, data
    return None, None


def parse_topology_nodes_links(config, topology):
    """从 topology 配置中提取节点和显式链路；无 links 时 edges 为空。"""
    if not isinstance(config, dict):
        return [], []
    topology_cfg = (config.get("topologies") or {}).get(topology) or {}
    devices = topology_cfg.get("device_list") or []
    nodes = []
    seen = set()
    for item in devices:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("ip") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        ip = str(item.get("ip") or "").strip()
        nodes.append({"id": name, "label": "%s\n%s" % (name, ip or "-"),
                      "title": "IP：%s" % (ip or "-")})

    edges = []
    links = topology_cfg.get("links") or []
    for link in links:
        pair = None
        if isinstance(link, dict):
            pair = (link.get("source") or link.get("from") or link.get("a"),
                    link.get("target") or link.get("to") or link.get("b"))
        elif isinstance(link, (list, tuple)) and len(link) >= 2:
            pair = (link[0], link[1])
        if not pair or not pair[0] or not pair[1]:
            continue
        source, target = str(pair[0]), str(pair[1])
        if source in seen and target in seen and source != target:
            edges.append({"source": source, "target": target})
    return nodes, edges


def device_alarm_levels(document, cache=None):
    """构建/复用 {设备名: 最高等级} 字典，供 O(1) 查表。"""
    levels = cache if isinstance(cache, dict) else {}
    if levels:
        return levels
    for device in (document or {}).get("devices") or []:
        name = str(device.get("device") or device.get("name") or "").strip()
        if not name:
            continue
        level = "none"
        for finding in device.get("findings") or []:
            kind = str(finding.get("type") or "info").strip().lower()
            if SEVERITY_ORDER.get(kind, 1) > SEVERITY_ORDER.get(level, 0):
                level = kind
        levels[name] = level
    return levels


def device_severity(document):
    """兼容旧调用名；实际统计走 device_alarm_levels。"""
    return device_alarm_levels(document)


def _agraph_types():
    """延迟导入 agraph 类型，未安装依赖时由调用方展示 warning。"""
    from streamlit_agraph import Config, Node, Edge
    return Config, Node, Edge


def _build_config():
    """构造 streamlit-agraph 的 Config 实例，禁止传裸 dict。"""
    Config, _, _ = _agraph_types()
    config = Config(
        width=500,
        height=500,
        directed=False,
        physics=True,
        hierarchical=False,
        solver="barnesHut",
        minVelocity=AGRAPH_CONFIG["minVelocity"],
    )
    # Config 会强制追加 px；高度固定 550px，宽度保持 100%。
    config.width = AGRAPH_CONFIG["width"]
    config.height = RENDER_HEIGHT
    layout = RENDER_LAYOUT
    config.physics = {
        "enabled": True,
        "solver": layout["solver"],
        "forceAtlas2Based": {
            "centralGravity": layout["centralGravity"],
            "gravitationalConstant": layout["gravitationalConstant"],
            "springLength": layout["springLength"],
            "springStrength": layout["springStrength"],
            "springConstant": AGRAPH_CONFIG["barnesHut"]["springConstant"],
            "gravity": layout["gravity"],
            "damping": layout["damping"],
            "avoidOverlap": layout["avoidOverlap"],
        },
        "minVelocity": AGRAPH_CONFIG["minVelocity"],
        "stabilization": {"enabled": True, "iterations": 100},
        "fit": True,
        # vis-network 的 forceAtlas2Based 不识别 nodeSpacing，额外放一份供包装层读取。
        "nodeSpacing": layout["nodeSpacing"],
    }
    config.fit = True
    config.nodes = AGRAPH_CONFIG["nodes"]
    config.edges = AGRAPH_CONFIG["edges"]
    config.layout["improvedLayout"] = True
    config.interaction = AGRAPH_CONFIG["interaction"]
    config.stabilization = {"enabled": True, "iterations": 100}
    return config


TOOLTIP_HINT = "点击节点查看该设备审计详情"
SAFE_TOOLTIP = "设备信息不可用\n" + TOOLTIP_HINT
UNSAFE_TITLE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _format_tooltip(title):
    """纯文本 tooltip：去掉历史 HTML 包裹，使用换行展示统计与操作提示。"""
    raw = str(title or "")
    # 兼容旧数据里可能残留的 <br> / <div>，统一还原成纯文本。
    raw = re.sub(r"<br\s*/?>", "\n", raw, flags=re.I)
    raw = html.unescape(re.sub(r"<[^>]*>", "", raw))
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if TOOLTIP_HINT not in lines:
        lines.append(TOOLTIP_HINT)
    return "\n".join(lines)


def _is_unsafe_title(text):
    """判断标题是否可能被 agraph 0.0.45 双击分支当作 URL/path 打开。"""
    stripped = str(text or "").strip()
    lowered = stripped.lower()
    if lowered.startswith(("http", "https", "file", "/", "\\")):
        return True
    if "://" in stripped:
        return True
    return bool(UNSAFE_TITLE_RE.match(stripped))


def _safe_tooltip_title(title):
    """校验并净化 tooltip；命中 URL/路径特征时替换为安全占位符。"""
    formatted = _format_tooltip(title)
    if _is_unsafe_title(formatted):
        LOGGER.warning("节点标题疑似 URL/路径，已替换为安全占位符: %r", formatted)
        return SAFE_TOOLTIP
    return formatted


def _severity_from_title(title):
    """从模块过滤后的 tooltip 统计反推节点颜色，保证图/表口径一致。"""
    text = str(title or "")
    error = re.search(r"Error:\s*(\d+)", text, re.I)
    warning = re.search(r"Warning:\s*(\d+)", text, re.I)
    info = re.search(r"Info:\s*(\d+)", text, re.I)
    if error and int(error.group(1)) > 0:
        return "error"
    if warning and int(warning.group(1)) > 0:
        return "warning"
    if info and int(info.group(1)) > 0:
        return "info"
    return "none"


def _node_from_info(info):
    _, Node, _ = _agraph_types()

    level = info.get("severity", "none")
    background = NODE_COLORS.get(level, NODE_COLORS["none"])
    # 只传入受控字段；href/url/link 一律不进入组件数据。
    graph_node = Node(
        id=info["id"],
        label=info.get("label") or info["id"],
        title=_safe_tooltip_title(info.get("title") or ""),
        color={"background": background, "border": NODE_BORDER_COLOR},
        borderWidth=2,
        font=dict(NODE_FONT),
        size=32,
        shape="dot",
    )
    graph_node.severity = level
    return graph_node


def _edge_from_info(info):
    _, _, Edge = _agraph_types()

    return Edge(source=info["source"], target=info["target"])


def _render_nodes(nodes, selected):
    """基于缓存基节点生成渲染节点；选中节点清空 tooltip，避免 0.0.45 误跳。"""
    render_nodes = []
    selected_id = str(selected or "")
    for node in nodes or []:
        info = {
            "id": str(_node_value(node, "id") or ""),
            "label": str(_node_value(node, "label") or ""),
            "title": str(_node_value(node, "title") or ""),
            "severity": str(getattr(node, "severity", "none") or "none"),
        }
        graph_node = _node_from_info(info)
        if selected_id and str(graph_node.id) == selected_id:
            graph_node.title = ""
        render_nodes.append(graph_node)
    return render_nodes


def _node_value(node, attr):
    if isinstance(node, dict):
        return node.get(attr)
    return getattr(node, attr, None)


def build_node_device_map(nodes, document):
    """构建「节点 id -> 设备名」映射，供点击返回值校准。"""
    by_name = {}
    by_ip = {}
    for device in (document or {}).get("devices") or []:
        name = str(device.get("device") or device.get("name") or "").strip()
        if not name:
            continue
        by_name[name] = name
        ip = str(device.get("ip") or "").strip()
        if ip:
            by_ip[ip] = name

    mapping = {}
    for node in nodes or []:
        node_id = str(_node_value(node, "id") or "").strip()
        if not node_id:
            continue
        label = str(_node_value(node, "label") or "")
        first_line = label.splitlines()[0].strip() if label else ""
        candidates = [node_id]
        if first_line and first_line != node_id:
            candidates.append(first_line)
        device = next((by_name[item] for item in candidates if item in by_name), None)
        if device is None:
            device = next((by_ip[item] for item in candidates if item in by_ip), None)
        mapping[node_id] = device or node_id
    return mapping


def build_graph(topology, document, root=None, preferred_config=None,
                alarm_levels=None, node_titles=None, return_mapping=False):
    """返回 (nodes, edges, Config, yaml_path[, id->设备名映射])。"""
    global _TOPO_CACHE_KEY
    path, config = resolve_topology_yaml(topology, root, preferred_config)
    cache_key = (
        str(topology or ""),
        str(path or ""),
        str(alarm_levels or {}),
        str(node_titles or {}),
    )
    if cache_key == _TOPO_CACHE_KEY:
        try:
            render_nodes = _render_nodes(_TOPO_CACHE_NODES, _selected_device())
            result = (render_nodes, _TOPO_CACHE_EDGES,
                      _build_config(), _TOPO_CACHE_PATH)
            if return_mapping:
                return result + (build_node_device_map(_TOPO_CACHE_NODES, document),)
            return result
        except Exception:
            # 缓存分支异常时回退到完整重建，历史报告页面不因缓存数据中断。
            LOGGER.exception("拓扑缓存渲染失败，回退到完整重建")
            _TOPO_CACHE_KEY = None
    return _build_graph_uncached(
        topology, document, root, preferred_config, alarm_levels, node_titles,
        return_mapping)


def _build_graph_uncached(topology, document, root=None, preferred_config=None,
                alarm_levels=None, node_titles=None, return_mapping=False):
    """返回 (nodes, edges, Config, yaml_path[, id->设备名映射])。"""
    global _TOPO_CACHE_KEY, _TOPO_CACHE_PATH, _TOPO_CACHE_NODES, _TOPO_CACHE_EDGES
    try:
        path, config = resolve_topology_yaml(topology, root, preferred_config)
        cache_key = (
            str(topology or ""),
            str(path or ""),
            str(alarm_levels or {}),
            str(node_titles or {}),
        )
        nodes, edges = parse_topology_nodes_links(config, topology)
        levels = device_alarm_levels(document, alarm_levels)
        if not nodes:
            # 没有 YAML 节点时，以 audit_result 中的设备作为独立节点渲染。
            for name in sorted(levels):
                nodes.append({"id": name, "label": name, "title": name})

        # 防御：节点 id 必须唯一且非空，重复/空 id 不进入组件。
        valid_nodes = []
        seen_ids = set()
        for node in nodes:
            node_id = str(node.get("id") or "").strip()
            if not node_id:
                LOGGER.warning("跳过空 id 节点: %r", node)
                continue
            if node_id in seen_ids:
                LOGGER.warning("跳过重复 id 节点: %s", node_id)
                continue
            seen_ids.add(node_id)
            info = dict(node)
            info["id"] = node_id
            valid_nodes.append(info)
        nodes = valid_nodes
        edges = [edge for edge in edges
                 if edge.get("source") in seen_ids and edge.get("target") in seen_ids]

        titles = node_titles if isinstance(node_titles, dict) else {}
        selected = _selected_device()
        base_nodes = []
        for node in nodes:
            info = dict(node)
            # 明确剔除历史数据可能残留的跳转字段。
            for unsafe_key in ("href", "url", "link"):
                info.pop(unsafe_key, None)
            title = titles.get(node["id"])
            if title is not None:
                info["title"] = title
                info["severity"] = _severity_from_title(title)
            else:
                info["severity"] = levels.get(node["id"], "none")
            base_nodes.append(_node_from_info(info))
        base_edges = [_edge_from_info(edge) for edge in edges]
        device_map = build_node_device_map(base_nodes, document)
        render_nodes = _render_nodes(base_nodes, selected)
        result = (render_nodes, base_edges, _build_config(), path)
        _TOPO_CACHE_KEY = cache_key
        _TOPO_CACHE_PATH = path
        _TOPO_CACHE_NODES = base_nodes
        _TOPO_CACHE_EDGES = base_edges
        if return_mapping:
            return result + (device_map,)
        return result
    except Exception:
        # 页面层只展示 warning；这里输出完整栈，便于定位 agraph 版本兼容问题。
        traceback.print_exc()
        raise


def clicked_node_id(clicked):
    """兼容 streamlit-agraph 返回值：dict / object / str / None。"""
    if clicked is None:
        return ""
    if isinstance(clicked, str):
        return clicked.strip()
    if isinstance(clicked, dict):
        return str(clicked.get("id") or clicked.get("node") or "").strip()
    node_id = getattr(clicked, "id", None)
    return str(node_id).strip() if node_id else ""


def _selected_device():
    """当前已筛选设备；仅用于避免二次点击触发 agraph 的标题打开行为。"""
    try:
        import streamlit as st
        return str(st.session_state.get("topo_selected_device") or "").strip()
    except Exception:
        return ""


def _agraph_with_key(nodes, edges, config, key):
    """0.0.45 的 agraph() 不接受 key，这里直接调用底层组件补上。"""
    import streamlit as st
    from streamlit_agraph import _agraph

    node_ids = [node.id for node in nodes]
    if len(node_ids) > len(set(node_ids)):
        st.warning("Duplicated node IDs exist.")
    data = {
        "nodes": [node.to_dict() for node in nodes],
        "edges": [edge.to_dict() for edge in edges],
    }
    return _agraph(data=json.dumps(data),
                   config=json.dumps(config.__dict__),
                   key=key)


def _install_agraph_click_patch():
    """补 key 与 on_node_click 支持，并移除 href/url/link 自动跳转属性。"""
    try:
        import streamlit_agraph
    except Exception:
        return
    original = getattr(streamlit_agraph, "agraph", None)
    if original is None or getattr(original, "_topo_click_patched", False):
        return

    def agraph(nodes, edges, config, on_node_click=None, key=None):
        for node in nodes or []:
            # 老组件会把 title/div 当 URL 打开；跳转属性一律不交给前端。
            for attr in ("href", "url", "link"):
                if hasattr(node, attr):
                    try:
                        delattr(node, attr)
                    except Exception:
                        pass
        result = (_agraph_with_key(nodes, edges, config, key)
                  if key else original(nodes, edges, config))
        node_id = clicked_node_id(result)
        if node_id and callable(on_node_click):
            on_node_click(node_id)
        return result

    agraph._topo_click_patched = True
    streamlit_agraph.agraph = agraph


_install_agraph_click_patch()
