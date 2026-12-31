# -*- coding: utf-8 -*-
"""晋升后 OSPFv3 邻居状态插件回归（目录策略 A）。

覆盖：
- loaded_by_run_py: true（注册表 + run.py discover_audit_tasks 可见 + 可实例化）；
- 适配层不依赖 formal_plugins/（运行时只认 plugins/ 晋升产物）；
- PASS / FAIL 样本 golden：适配层输出与沙箱 audit_ospfv3_peer 一致；
- finding 四字段契约 type / interface / missing / suggestion；
- 运行态回显缺失时显式 warning，不静默 PASS。
"""
import unittest
from pathlib import Path

import run
from plugins import PLUGIN_REGISTRY, load_plugin
from plugins.ospfv3_neighbor_state_audit import (
    Ospfv3NeighborStateAuditPlugin, RUNTIME_COMMAND)
from plugins.ospfv3_neighbor_state_v1.src.ospfv3_neighbor_state import (
    audit_ospfv3_peer)
import yaml

ROOT = Path(__file__).resolve().parents[1]
TASK_DIR = ROOT / "plugins" / "ospfv3_neighbor_state_v1"


class TestPromotedOspfv3NeighborState(unittest.TestCase):
    def setUp(self):
        self.rules = yaml.safe_load(
            (TASK_DIR / "rules" / "ospfv3_neighbor_state.yaml").read_text(encoding="utf-8"))
        self.pass_text = (TASK_DIR / "samples" / "pass_display_ospfv3_peer.txt").read_text(
            encoding="utf-8")
        self.fail_text = (TASK_DIR / "samples" / "fail_display_ospfv3_peer.txt").read_text(
            encoding="utf-8")
        self.plugin = load_plugin("ospfv3_neighbor_state")

    def test_01_loaded_by_run_py_true(self):
        self.assertIn("ospfv3_neighbor_state", run.AUDIT_TASKS)
        self.assertEqual(
            PLUGIN_REGISTRY["ospfv3_neighbor_state"],
            ("plugins.ospfv3_neighbor_state_audit", "Ospfv3NeighborStateAuditPlugin"))
        plugin = load_plugin("ospfv3_neighbor_state")
        self.assertIsInstance(plugin, Ospfv3NeighborStateAuditPlugin)
        self.assertEqual(plugin.name, "ospfv3_neighbor_state")
        self.assertTrue(callable(getattr(plugin, "execute", None)))

    def test_02_adapter_does_not_depend_on_formal_plugins(self):
        adapter = (ROOT / "plugins" / "ospfv3_neighbor_state_audit.py").read_text(
            encoding="utf-8")
        import_lines = [
            line for line in adapter.splitlines()
            if line.lstrip().startswith(("import ", "from "))
        ]
        self.assertEqual(
            [line for line in import_lines if "formal_plugins" in line], [])

    def test_03_pass_sample_golden(self):
        findings = self.plugin.execute(
            self.pass_text, runtime_facts={RUNTIME_COMMAND: self.pass_text})
        self.assertEqual(findings, [])
        self.assertEqual(findings, audit_ospfv3_peer(self.pass_text, self.rules))

    def test_04_fail_sample_golden_and_four_field_contract(self):
        findings = self.plugin.execute(
            self.fail_text, runtime_facts={RUNTIME_COMMAND: self.fail_text})
        self.assertTrue(findings)
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing", "suggestion"})
            self.assertIn("OSPFV3-PEER-01", item["missing"])
        self.assertEqual(findings, audit_ospfv3_peer(self.fail_text, self.rules))

    def test_05_runtime_missing_warns_not_silent(self):
        findings = self.plugin.execute(
            "display current-configuration 样例", runtime_facts={})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "warning")
        self.assertIn(RUNTIME_COMMAND, findings[0]["missing"])


if __name__ == "__main__":
    unittest.main()
