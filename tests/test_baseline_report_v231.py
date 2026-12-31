# -*- coding: utf-8 -*-
"""v2.3.1 基线比对与 HTML 报告导出测试。"""
import argparse
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import dev  # noqa: E402
import run  # noqa: E402
from core import baseline_check, report_exporter, report_manager  # noqa: E402

OK_CONFIG = """
sysname SW-ACCESS
vlan batch 10 20
interface GigabitEthernet0/0/1
 stp edged-port enable
interface Vlanif10
"""

MISS_CONFIG = """
sysname SW-ACCESS
vlan batch 10 20
interface Vlanif10
"""

MISMATCH_CONFIG = """
sysname SW-OTHER
vlan batch 10 20
stp edged-port enable
interface Vlanif10
"""


class BaselineReportTest(unittest.TestCase):
    def test_01_templates_available(self):
        names = baseline_check.available_baselines()
        for name in ("access", "aggregation", "egress_gateway"):
            self.assertIn(name, names)

    def test_02_compare_clean(self):
        self.assertEqual(baseline_check.compare_config(OK_CONFIG, "access", "SW1"), [])

    def test_03_compare_missing_and_mismatch(self):
        missing = baseline_check.compare_config(MISS_CONFIG, "access", "SW1")
        self.assertTrue(any(item["status"] == "missing" for item in missing))
        mismatch = baseline_check.compare_config(MISMATCH_CONFIG, "access", "SW1")
        self.assertTrue(any(item["status"] == "mismatch" for item in mismatch))

    def test_04_audit_result_has_baseline_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report"
            path = report_manager.write_audit_result(
                out, "t1", "desc", [], [], 0,
                baseline_diff=[{"device": "SW1", "rule": "R1"}])
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["baseline_diff"][0]["device"], "SW1")

    def test_05_html_export(self):
        document = {
            "topology_name": "t1",
            "description": "demo",
            "generated_at": "2026-12-05T00:00:00+08:00",
            "device_count": 1,
            "succeeded": 1,
            "total_findings": 1,
            "failed": [],
            "devices": [{
                "device": "SW1",
                "findings": [{
                    "type": "error",
                    "interface": "GE0/0/1",
                    "missing": "[VLAN-01] 缺少配置",
                    "suggestion": "补齐配置",
                }],
            }],
            "baseline_diff": [{
                "device": "SW1", "baseline": "access", "rule": "设备命名规范",
                "status": "mismatch", "expected": "sysname SW-ACCESS",
                "detail": "实际 sysname SW1",
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "audit_result.json"
            source.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
            target = report_exporter.export_html(source)
            text = target.read_text(encoding="utf-8")
        self.assertEqual(target.name, "audit_report.html")
        self.assertIn("type-error", text)
        self.assertIn("VLAN-01", text)
        self.assertIn("基线差异", text)
        self.assertIn("sysname SW-ACCESS", text)

    def test_06_baseline_arg_forwarded(self):
        args = run.parse_args(["--topo", "t1", "--baseline", "access"])
        self.assertEqual(args.baseline, "access")

        namespace = argparse.Namespace(
            topo="t1", tasks="vlan,diff", offline=False, config=None,
            reports_dir=None, no_diff=True, strict_baseline=False,
            ospf_runtime=False, enable_runtime=False, baseline="access")
        with mock.patch.object(dev, "_run", return_value=0) as runner:
            dev._cmd_audit(namespace)
        command = runner.call_args.args[0]
        self.assertIn("--baseline", command)
        self.assertIn("access", command)


if __name__ == "__main__":
    unittest.main(verbosity=2)
