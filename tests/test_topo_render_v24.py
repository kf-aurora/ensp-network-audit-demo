# -*- coding: utf-8 -*-
"""v2.4 拓扑解析与告警染色数据测试（不依赖 streamlit-agraph）。"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import topo_render  # noqa: E402

YAML = """\
topologies:
  lab:
    device_list:
      - name: AR1
        ip: 100.100.20.11
      - name: AR2
        ip: 100.100.20.12
    links:
      - source: AR1
        target: AR2
  no_links:
    device_list:
      - name: SW1
        ip: 10.0.0.1
      - name: SW2
        ip: 10.0.0.2
"""

DOCUMENT = {
    "devices": [
        {"device": "AR1", "findings": [{"type": "error"}]},
        {"device": "AR2", "findings": [{"type": "warning"}, {"type": "info"}]},
        {"device": "SW1", "findings": []},
    ]
}


class TopoRenderTest(unittest.TestCase):
    def test_01_resolve_and_parse_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "devices_lab.yaml").write_text(YAML, encoding="utf-8")
            path, config = topo_render.resolve_topology_yaml("lab", base)
            self.assertIsNotNone(path)
            nodes, edges = topo_render.parse_topology_nodes_links(config, "lab")
            self.assertEqual([node["id"] for node in nodes], ["AR1", "AR2"])
            self.assertEqual(edges, [{"source": "AR1", "target": "AR2"}])

    def test_02_no_links_does_not_guess_edges(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "devices_lab.yaml").write_text(YAML, encoding="utf-8")
            _, config = topo_render.resolve_topology_yaml("no_links", base)
            nodes, edges = topo_render.parse_topology_nodes_links(config, "no_links")
            self.assertEqual(len(nodes), 2)
            self.assertEqual(edges, [])

    def test_03_device_severity(self):
        status = topo_render.device_severity(DOCUMENT)
        self.assertEqual(status["AR1"], "error")
        self.assertEqual(status["AR2"], "warning")
        self.assertEqual(status["SW1"], "none")
        self.assertEqual(topo_render.SEVERITY_COLORS["error"], "#ff4b4b")
        self.assertEqual(topo_render.SEVERITY_COLORS["warning"], "#f0b400")
        self.assertEqual(topo_render.SEVERITY_COLORS["info"], "#4096ff")

    def test_04_clicked_node_id(self):
        self.assertEqual(topo_render.clicked_node_id({"id": "AR1"}), "AR1")
        self.assertEqual(topo_render.clicked_node_id(None), "")

    def test_05_graph_config_layout(self):
        config = topo_render.AGRAPH_CONFIG
        self.assertEqual(config["height"], "500px")
        self.assertEqual(config["width"], "100%")
        self.assertTrue(config["physics"])
        self.assertFalse(config["hierarchical"])
        self.assertEqual(config["barnesHut"]["springLength"], 200)
        self.assertEqual(config["barnesHut"]["nodeSpacing"], 150)

    def test_06_alarm_level_cache(self):
        cache = {"AR1": "error"}
        result = topo_render.device_alarm_levels(DOCUMENT, cache)
        self.assertIs(result, cache)
        self.assertEqual(result["AR1"], "error")


if __name__ == "__main__":
    unittest.main(verbosity=2)
