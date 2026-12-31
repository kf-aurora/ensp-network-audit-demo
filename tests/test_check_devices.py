# -*- coding: utf-8 -*-
"""tools/check_devices.py 的单元测试（不连设备）。"""
import importlib.util
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_devices_under_test", ROOT / "tools" / "check_devices.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CheckDevicesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mod = load_checker()

    def run_main(self, argv):
        out = StringIO()
        with redirect_stdout(out):
            code = self.mod.main(argv)
        return code, out.getvalue()

    def test_good_yaml_passes(self):
        path = Path(self.tmp.name) / "devices.yaml"
        path.write_text(
            """topologies:
  t1:
    device_list:
      - name: R1
        ip: 127.0.0.1
        port: 2001
        protocol: telnet
""",
            encoding="utf-8")
        code, output = self.run_main(["--config", str(path)])
        self.assertEqual(code, 0, output)
        self.assertIn("校验通过", output)

    def test_bad_indent_fails_with_location(self):
        path = Path(self.tmp.name) / "devices.yaml"
        path.write_text(
            """topologies:
  t1:
    device_list:
      - name: R1
        ip: 127.0.0.1
     - name: R2
        ip: 127.0.0.1
""",
            encoding="utf-8")
        code, output = self.run_main(["--config", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", output)
        self.assertIn(":6:", output)

    def test_generate_writes_parseable_yaml(self):
        out = Path(self.tmp.name) / "generated.yaml"
        code, output = self.run_main([
            "--generate", "--topology", "t1", "--out", str(out),
            "R1:2001", "R2:2002",
        ])
        self.assertEqual(code, 0, output)
        data = yaml.safe_load(out.read_text(encoding="utf-8"))
        items = data["topologies"]["t1"]["device_list"]
        self.assertEqual([item["name"] for item in items], ["R1", "R2"])
        self.assertEqual([item["port"] for item in items], [2001, 2002])


if __name__ == "__main__":
    unittest.main()
