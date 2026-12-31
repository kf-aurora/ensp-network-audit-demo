# -*- coding: utf-8 -*-
"""v1.2.3 回归：offline 快照复制 + --strict-baseline 强制模式。

全程离线构造目录，不连任何设备。
"""
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CLEAN = """#
sysname SW1
#
interface GigabitEthernet0/0/1
 port link-type access
 port default vlan 100
#
return
"""

CONFIG = """\
defaults:
  device_type: huawei
  username: admin
  password: huawei
topologies:
  t1:
    description: 离线与强制基线用例
    device_list:
      - name: SW1
        ip: 100.100.20.12
"""


def load_run():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("run_offline_strict", ROOT / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OfflineStrictBaselineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_run()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.reports = self.dir / "reports"
        self.baseline_stamp = "20261124-100000"
        folder = self.reports / "t1" / self.baseline_stamp
        folder.mkdir(parents=True)
        self.source = folder / f"100.100.20.12_config_{self.baseline_stamp}.txt"
        self.source.write_text(CLEAN, encoding="utf-8")
        self.config = self.dir / "devices.yaml"
        self.config.write_text(CONFIG, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *extra):
        argv = ["--topo", "t1", "--offline", "--config", str(self.config),
                "--reports-dir", str(self.reports), *extra]
        return self.mod.main(argv)

    def run_stamps(self):
        return sorted(
            path for path in (self.reports / "t1").iterdir()
            if path.is_dir() and path.name.startswith("2026")
            and path.name != self.baseline_stamp
        )

    # --- 1 ---
    def test_offline_copies_snapshot(self):
        """offline 必须把源快照复制到本次目录，diff 不再误报“已移除设备”。"""
        code = self.run_main()
        self.assertEqual(code, 0)

        stamps = self.run_stamps()
        self.assertEqual(len(stamps), 1)
        stamp = stamps[0].name
        copied = stamps[0] / f"100.100.20.12_config_{stamp}.txt"
        self.assertTrue(copied.exists(), f"缺少本次快照：{copied}")
        self.assertEqual(copied.read_text(encoding="utf-8"), CLEAN)

        diff_path = stamps[0] / "config_diff.md"
        self.assertTrue(diff_path.exists())
        text = diff_path.read_text(encoding="utf-8")
        self.assertNotIn("【已移除设备】", text)
        self.assertIn("## 100.100.20.12", text)
        self.assertIn("无差异", text)

        result = json.loads((stamps[0] / "audit_result.json").read_text(encoding="utf-8"))
        self.assertEqual(result["succeeded"], 1)
        self.assertEqual(result["failed"], [])

    # --- 2 ---
    def test_strict_baseline_fails_without_pointer(self):
        """无 .baseline.json 且带 --strict-baseline：退出码 2，且不建目录、不回退扫描。"""
        self.assertFalse((self.reports / "t1" / ".baseline.json").exists())

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = self.run_main("--strict-baseline")

        self.assertEqual(code, 2)
        message = stderr.getvalue()
        self.assertIn("强制模式", message)
        self.assertIn("--strict-baseline", message)
        self.assertEqual(self.run_stamps(), [], "失败时不应创建本次运行目录")


if __name__ == "__main__":
    unittest.main(verbosity=2)
