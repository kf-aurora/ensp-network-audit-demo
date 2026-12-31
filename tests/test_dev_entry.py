# -*- coding: utf-8 -*-
"""dev.py 门面冒烟测试。"""
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scan_project  # noqa: E402


def run_dev(*args):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    result = subprocess.run(
        [sys.executable, str(ROOT / "dev.py"), *args],
        cwd=str(ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env)
    return result


class DevEntryTest(unittest.TestCase):
    def test_01_scan_output_contains_all_plugins(self):
        result = run_dev("scan")
        self.assertEqual(result.returncode, 0, result.stderr)
        names = [item["name"] for item in scan_project.scan_plugins()]
        self.assertTrue(names)
        for name in names:
            self.assertIn(name, result.stdout)

    def test_02_help_contains_all_subcommands(self):
        result = run_dev("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("audit", "web", "test", "scan", "readme"):
            self.assertIn(command, result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
