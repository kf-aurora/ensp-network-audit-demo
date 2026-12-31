# -*- coding: utf-8 -*-
"""v1.2.1 配置 diff 单元测试（离线，构造目录，不连任何设备）。

环境说明：本机无 pytest（pip 无外网、项目要求零硬依赖），
因此用 unittest + tempfile.TemporaryDirectory 等价替代 pytest 的 tmp_path，
用 unittest.mock.patch.object 等价替代 monkeypatch。
这些用例在安装 pytest 的环境里同样会被 pytest 收集执行。
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent

OLD = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 100
#
return
"""

NEW = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 200
#
return
"""


def load_run():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("run_diff_under_test", ROOT / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ConfigDiffTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_run()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.reports = Path(self.tmp.name) / "reports"
        self.reports.mkdir(parents=True)
        self.patcher = mock.patch.object(self.mod, "REPORTS", self.reports)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def snapshot(self, topology, stamp, ip="100.100.20.12", text=OLD):
        folder = self.reports / topology / stamp
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{ip}_config_{stamp}.txt"
        path.write_text(text, encoding="utf-8")
        return path

    # --- 1 ---
    def test_diff_reports_added_and_removed_lines(self):
        """存在配置变化：md 必须含 +/- 行，且带对应 IP。"""
        self.snapshot("topoA", "20261124-100000", text=OLD)
        self.snapshot("topoA", "20261125-100000", text=NEW)

        path = self.mod.build_config_diff("topoA", "20261125-100000")

        self.assertTrue(path.exists())
        text = path.read_text(encoding="utf-8")
        self.assertIn("## 100.100.20.12", text)
        self.assertIn("```diff", text)
        self.assertIn("- port default vlan 100", text)
        self.assertIn("+ port default vlan 200", text)
        self.assertIn("- 基线备份：20261124-100000", text)

    # --- 2 ---
    def test_diff_same_config_marks_no_difference(self):
        """完全无变化：文件仍要生成，设备段落写“无差异”。"""
        self.snapshot("topoA", "20261124-100000", text=OLD)
        self.snapshot("topoA", "20261125-100000", text=OLD)

        path = self.mod.build_config_diff("topoA", "20261125-100000")

        self.assertTrue(path.exists())
        text = path.read_text(encoding="utf-8")
        self.assertIn("## 100.100.20.12", text)
        self.assertIn("无差异", text)
        self.assertNotIn("```diff", text)

    # --- 3 ---
    def test_diff_without_baseline(self):
        """首次运行：生成 md 并写“无基线可比（首次运行）”，不报错。"""
        self.snapshot("topoA", "20261125-100000", text=OLD)

        path = self.mod.build_config_diff("topoA", "20261125-100000")

        self.assertTrue(path.exists())
        text = path.read_text(encoding="utf-8")
        self.assertIn("无基线可比（首次运行）", text)
        self.assertIn("- 基线备份：（无）", text)

    # --- 4 ---
    def test_diff_is_topology_scoped(self):
        """拓扑隔离：topoA 的 diff 绝不能读到 topoB 的数据。"""
        self.snapshot("topoA", "20261124-100000", text=OLD)
        self.snapshot("topoA", "20261125-100000", text=NEW)

        topo_b_old = OLD.replace("sysname SW1", "sysname TOPO_B_ONLY")
        topo_b_new = NEW.replace("sysname SW1", "sysname TOPO_B_ONLY")
        self.snapshot("topoB", "20261124-100000", text=topo_b_old)
        self.snapshot("topoB", "20261125-100000", text=topo_b_new)

        path = self.mod.build_config_diff("topoA", "20261125-100000")
        text = path.read_text(encoding="utf-8")

        self.assertIn("100.100.20.12", text)
        self.assertIn("port default vlan 200", text)
        self.assertNotIn("TOPO_B_ONLY", text)

        # topoB 目录本身没有被写过 diff
        self.assertFalse((self.reports / "topoB" / "20261125-100000" / "config_diff.md").exists())

    # --- 5 ---
    def test_no_diff_flag_skips_file_and_keeps_audit_result(self):
        """--no-diff：不生成 config_diff.md，audit_result.json 结构不变、无 diff 引用。"""
        self.snapshot("topoA", "20261124-100000", text=OLD)
        current = self.snapshot("topoA", "20261125-100000", text=NEW)

        payload = {
            "generated_at": "2026-11-25T10:00:00+08:00",
            "device": "SW1",
            "ip": "100.100.20.12",
            "source": str(current),
            "config_sha256": "deadbeefdeadbeef",
            "total": 0,
            "findings": [],
        }
        result_path = self.mod.write_audit_result(
            current.parent, "topoA", "拓扑A", [payload], [], 1
        )
        before = result_path.read_text(encoding="utf-8")

        created = self.mod._maybe_build_diff(Namespace(no_diff=True), "topoA", "20261125-100000")

        self.assertFalse(created)
        self.assertFalse((current.parent / "config_diff.md").exists())
        after = result_path.read_text(encoding="utf-8")
        self.assertEqual(before, after)
        self.assertNotIn("config_diff", after)
        self.assertEqual(
            set(json.loads(after)),
            {
                "topology_name", "description", "generated_at", "device_count",
                "succeeded", "total_findings", "failed", "devices",
            },
        )

if __name__ == "__main__":
    unittest.main(verbosity=2)
