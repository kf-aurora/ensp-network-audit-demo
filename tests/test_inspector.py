# -*- coding: utf-8 -*-
"""Phase 1 巡检器 + transport 拆分测试。

不依赖真实设备；collect_state / apply_patch 用 mock；
巡检器用离线 fixture 判定。
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import transport  # noqa: E402
from core import inspector  # noqa: E402


# ---------------------------------------------------------------------------
# transport.split tests
# ---------------------------------------------------------------------------

class TestCollectStateWhitelist(unittest.TestCase):
    """collect_state 白名单校验。"""

    def test_valid_command_passes(self):
        validated, errors = transport.validate_state_commands(
            ["display ospf peer brief"])
        self.assertEqual(len(validated), 1)
        self.assertEqual(errors, [])

    def test_injection_rejected(self):
        validated, errors = transport.validate_state_commands(
            ["display ospf peer brief; rm -rf /"])
        self.assertEqual(validated, [])
        self.assertTrue(any("注入" in e for e in errors))

    def test_pipe_rejected(self):
        validated, errors = transport.validate_state_commands(
            ["display ospf peer brief | include Full"])
        self.assertEqual(validated, [])
        self.assertTrue(any("注入" in e for e in errors))

    def test_unknown_command_rejected(self):
        validated, errors = transport.validate_state_commands(
            ["configure terminal"])
        self.assertEqual(validated, [])
        self.assertTrue(any("白名单" in e for e in errors))

    def test_dangerous_command_rejected(self):
        validated, errors = transport.validate_state_commands(
            ["save"])
        self.assertEqual(validated, [])
        self.assertTrue(any("危险" in e for e in errors))

    def test_multiple_commands_mixed(self):
        validated, errors = transport.validate_state_commands(
            ["display ospf peer brief", "save", "display vlan"])
        self.assertEqual(len(validated), 2)
        self.assertEqual(len(errors), 1)

    def test_empty_commands(self):
        validated, errors = transport.validate_state_commands([])
        self.assertEqual(validated, [])
        self.assertEqual(errors, [])


class TestApplyPatchGates(unittest.TestCase):
    """apply_patch 门禁：默认关闭、未授权拒绝、危险命令拒绝。"""

    def test_missing_proposal_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["display ospf peer brief"])
        self.assertIn("proposal_id", str(cm.exception))

    def test_missing_confirm_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["display ospf peer brief"],
                proposal_id="P-001")
        self.assertIn("confirm", str(cm.exception))

    def test_missing_hash_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["display ospf peer brief"],
                proposal_id="P-001", confirm=True)
        self.assertIn("hash", str(cm.exception))

    def test_dangerous_command_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["save"],
                proposal_id="P-001", confirm=True,
                plan_hash="h", config_sha256="s")
        self.assertIn("危险", str(cm.exception))

    def test_injection_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["display ospf peer brief; rm -rf /"],
                proposal_id="P-001", confirm=True,
                plan_hash="h", config_sha256="s")
        self.assertIn("注入", str(cm.exception))

    def test_non_display_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["interface GE0/0/0"],
                proposal_id="P-001", confirm=True,
                plan_hash="h", config_sha256="s")
        self.assertIn("未授权", str(cm.exception))

    def test_gated_ok_with_full_gates(self):
        r = transport.apply_patch(
            {"name": "R1", "conn": {"ip": "10.0.0.1"}},
            ["display ospf peer brief"],
            verify_commands=["display ospf peer brief"],
            proposal_id="P-001", confirm=True,
            plan_hash="abc123", config_sha256="def456")
        self.assertEqual(r["status"], "gated_ok")
        self.assertEqual(r["proposal_id"], "P-001")

    def test_undo_no_scope_rejected(self):
        with self.assertRaises(transport.ApplyPatchError) as cm:
            transport.apply_patch(
                {"name": "R1", "conn": {"ip": "10.0.0.1"}},
                ["undo"],
                proposal_id="P-001", confirm=True,
                plan_hash="h", config_sha256="s")
        self.assertIn("undo", str(cm.exception))


# ---------------------------------------------------------------------------
# inspector tests
# ---------------------------------------------------------------------------

class TestInspectorOffline(unittest.TestCase):
    """巡检器离线模式判定。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p1_ins_"))
        # acceptance_matrix
        self.matrix = self.tmp / "acceptance_matrix.yaml"
        self.matrix.write_text(
            "items:\n"
            "  - id: ACC-001\n"
            "    device: R1\n"
            "    check_type: ospf_peer\n"
            "    command: display ospf peer brief\n"
            "    expected: Full\n"
            "    implemented: true\n"
            "  - id: ACC-002\n"
            "    device: SW1\n"
            "    check_type: vlan\n"
            "    command: display vlan\n"
            "    expected: VLAN created\n"
            "    implemented: true\n"
            "  - id: ACC-003\n"
            "    device: R2\n"
            "    check_type: bfd\n"
            "    command: display bfd session all\n"
            "    expected: Up\n"
            "    implemented: false\n",
            encoding="utf-8")
        # protected_blocks (pending_freeze)
        self.blocks = self.tmp / "protected_blocks.yaml"
        self.blocks.write_text(
            "items:\n"
            "  - id: PROT-001\n"
            "    device: R1\n"
            "    block_type: ospf_area0\n"
            "    sha256: pending_freeze\n",
            encoding="utf-8")
        # manifest (not frozen)
        self.manifest = self.tmp / "manifest.json"
        self.manifest.write_text(
            json.dumps({
                "project": "test", "version": "0.1",
                "frozen": False, "devices": []
            }), encoding="utf-8")
        # offline snapshot for R1
        self.snap_dir = self.tmp / "snapshots"
        self.snap_dir.mkdir()
        (self.snap_dir / "R1.txt").write_text(
            "display ospf peer brief\n"
            "Full neighbor count >= 1\n"
            "10.0.0.1  192.168.1.1  Full  00:00:00\n",
            encoding="utf-8")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, True)

    def test_unimplemented(self):
        r = inspector.inspect_item(
            {"id": "ACC-003", "implemented": False},
            snapshot_dir=str(self.snap_dir))
        self.assertEqual(r["verdict"], "UNIMPLEMENTED")

    def test_pass_offline(self):
        r = inspector.inspect_item(
            {"id": "ACC-001", "device": "R1",
             "command": "display ospf peer brief",
             "expected": "Full", "implemented": True},
            snapshot_dir=str(self.snap_dir))
        self.assertEqual(r["verdict"], "PASS")
        self.assertIsNotNone(r["actual"])

    def test_fail_offline(self):
        r = inspector.inspect_item(
            {"id": "ACC-002", "device": "SW1",
             "command": "display vlan",
             "expected": "VLAN created", "implemented": True},
            snapshot_dir=str(self.snap_dir))
        # SW1 has no snapshot -> BLOCKED
        self.assertEqual(r["verdict"], "BLOCKED")

    def test_unfrozen(self):
        # manifest not frozen + no snapshot -> UNFROZEN (not BLOCKED)
        r = inspector.inspect_item(
            {"id": "ACC-001", "device": "R1",
             "command": "display ospf peer brief",
             "expected": "Full", "implemented": True},
            snapshot_dir=None, frozen=False)
        self.assertEqual(r["verdict"], "UNFROZEN")

    def test_run_inspection_summary(self):
        result = inspector.run_inspection(
            str(self.matrix), str(self.blocks), str(self.manifest),
            snapshot_dir=str(self.snap_dir))
        s = result["summary"]
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["UNIMPLEMENTED"], 1)
        self.assertEqual(s["PASS"], 1)
        self.assertFalse(s["frozen"])
        self.assertFalse(s["protected_blocks_frozen"])

    def test_json_report(self):
        result = inspector.run_inspection(
            str(self.matrix), str(self.blocks), str(self.manifest),
            snapshot_dir=str(self.snap_dir))
        out = self.tmp / "report.json"
        inspector.generate_json_report(result, out)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertIn("summary", data)
        self.assertIn("items", data)
        self.assertEqual(data["summary"]["total"], 3)

    def test_html_report(self):
        result = inspector.run_inspection(
            str(self.matrix), str(self.blocks), str(self.manifest),
            snapshot_dir=str(self.snap_dir))
        out = self.tmp / "report.html"
        inspector.generate_html_report(result, out)
        html = out.read_text(encoding="utf-8")
        self.assertIn("Inspection Report", html)
        self.assertIn("ACC-001", html)
        self.assertIn("PASS", html)

    def test_no_secret_in_report(self):
        result = inspector.run_inspection(
            str(self.matrix), str(self.blocks), str(self.manifest),
            snapshot_dir=str(self.snap_dir))
        out = self.tmp / "report.json"
        inspector.generate_json_report(result, out)
        text = out.read_text(encoding="utf-8")
        self.assertNotIn("password", text.lower())
        self.assertNotIn("community", text.lower())


class TestInspectorFrozen(unittest.TestCase):
    """基线冻结后巡检。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p1_frozen_"))
        self.matrix = self.tmp / "acceptance_matrix.yaml"
        self.matrix.write_text(
            "items:\n"
            "  - id: ACC-001\n"
            "    device: R1\n"
            "    check_type: ospf_peer\n"
            "    command: display ospf peer brief\n"
            "    expected: Full\n"
            "    implemented: true\n",
            encoding="utf-8")
        self.blocks = self.tmp / "protected_blocks.yaml"
        self.blocks.write_text("items: []\n", encoding="utf-8")
        self.manifest = self.tmp / "manifest.json"
        self.manifest.write_text(
            json.dumps({
                "project": "test", "version": "1.0",
                "frozen": True,
                "devices": [{"name": "R1", "sha256": "abc123"}]
            }), encoding="utf-8")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, True)

    def test_frozen_manifest(self):
        manifest = inspector.load_manifest(str(self.manifest))
        self.assertTrue(inspector._is_frozen(manifest))

    def test_frozen_blocks(self):
        blocks = inspector.load_protected_blocks(str(self.blocks))
        self.assertTrue(inspector._check_protected_blocks_frozen(blocks))


if __name__ == "__main__":
    unittest.main()
