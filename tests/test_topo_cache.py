# -*- coding: utf-8 -*-
"""v2.4.7 拓扑缓存专项测试：首次渲染 / 缓存命中 / 快照失效 / 异常回退。"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
"""

DOCUMENT = {
    "devices": [
        {"device": "AR1", "findings": [{"type": "error"}]},
        {"device": "AR2", "findings": []},
    ]
}


class FakeNode:
    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


class FakeEdge:
    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


class FakeConfig:
    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)
        self.layout = {}


def fake_agraph_types():
    return FakeConfig, FakeNode, FakeEdge


class TopoCacheTest(unittest.TestCase):
    def setUp(self):
        self._reset_cache()
        self.addCleanup(self._reset_cache)
        self._patches = [
            mock.patch.object(topo_render, "_agraph_types", side_effect=fake_agraph_types),
            mock.patch.object(topo_render, "_selected_device", return_value=""),
        ]
        for patch in self._patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        (self.base / "devices_lab.yaml").write_text(YAML, encoding="utf-8")

    def _reset_cache(self):
        topo_render._TOPO_CACHE_KEY = None
        topo_render._TOPO_CACHE_PATH = None
        topo_render._TOPO_CACHE_NODES = []
        topo_render._TOPO_CACHE_EDGES = []

    def _build(self, **kwargs):
        return topo_render.build_graph("lab", DOCUMENT, root=self.base, **kwargs)

    def test_01_first_render_builds_without_cache(self):
        """首次渲染：缓存为空，必须走完整构建并写入缓存。"""
        with mock.patch.object(topo_render, "_build_graph_uncached",
                               wraps=topo_render._build_graph_uncached) as spy:
            result = self._build(return_mapping=True)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(len(result), 5)
        self.assertIsNotNone(topo_render._TOPO_CACHE_KEY)
        self.assertEqual(len(topo_render._TOPO_CACHE_NODES), 2)
        self.assertEqual(result[4], {"AR1": "AR1", "AR2": "AR2"})

    def test_02_second_render_hits_cache(self):
        """二次渲染：参数不变时必须命中缓存，不再完整构建。"""
        self._build(return_mapping=True)
        with mock.patch.object(topo_render, "_build_graph_uncached",
                               wraps=topo_render._build_graph_uncached) as spy:
            result = self._build(return_mapping=True)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(len(result), 5)
        self.assertEqual(result[4], {"AR1": "AR1", "AR2": "AR2"})
        severities = {node.id: node.severity for node in result[0]}
        self.assertEqual(severities["AR1"], "error")

    def test_03_snapshot_change_invalidates_cache(self):
        """缓存失效：快照/告警等级变化后必须重新构建。"""
        self._build(return_mapping=True)
        old_key = topo_render._TOPO_CACHE_KEY
        changed_levels = {"AR1": "warning", "AR2": "none"}
        with mock.patch.object(topo_render, "_build_graph_uncached",
                               wraps=topo_render._build_graph_uncached) as spy:
            result = self._build(return_mapping=True, alarm_levels=changed_levels)
        self.assertEqual(spy.call_count, 1)
        self.assertNotEqual(topo_render._TOPO_CACHE_KEY, old_key)
        self.assertEqual(len(result), 5)

    def test_04_cache_exception_falls_back_to_rebuild(self):
        """异常回退：缓存分支报错时必须记录日志并回退完整构建。"""
        first = self._build(return_mapping=True)
        original = topo_render.build_node_device_map
        calls = {"n": 0}

        def flaky(nodes, document):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("cache mapping boom")
            return original(nodes, document)

        with mock.patch.object(topo_render.LOGGER, "exception"), \
                mock.patch.object(topo_render, "build_node_device_map",
                                  side_effect=flaky), \
                mock.patch.object(topo_render, "_build_graph_uncached",
                                  wraps=topo_render._build_graph_uncached) as spy:
            second = self._build(return_mapping=True)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(len(second), 5)
        self.assertEqual(second[4], first[4])
        self.assertEqual(calls["n"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
