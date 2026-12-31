# -*- coding: utf-8 -*-
"""轻量沙箱门禁「批准人默认化与锁定」单测（tempfile 沙箱，不污染真实任务目录）。

覆盖：
1) 不传 --approved-by 时默认批准人 = git config user.name，source=git_config；
2) 显式传入与 git config 相同可放行，source=cli；
3) 签字 1 锁定后 validate / promote dry-run / promote --confirm-promote 均沿用锁定批准人；
4) 显式传入与锁定值不一致时 validate / promote fail-closed 拒绝；
5) BGP 历史签字与 promote_log 文件内容哈希不变（只读断言）；
6) 既有负向门禁不回归：样本篡改拒绝、dry-run 哈希锁定后篡改拒绝；
7) git config user.name 缺失/失败时清晰报错，禁止硬编码回退。
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import promote_plugin_from_sandbox as gate  # noqa: E402

SRC_TASK = ROOT / "sandbox_plugin_workspace" / "tasks" / "bgp_peer_state"
GIT_NAME = subprocess.run(["git", "config", "user.name"], cwd=str(ROOT),
                          capture_output=True, text=True).stdout.strip()


def _make_task(tmp):
    """复制 BGP 任务契约（不含历史 artifacts），返回任务目录。"""
    dst = Path(tmp) / "tasks" / "bgp_peer_state"
    shutil.copytree(SRC_TASK, dst)
    if (dst / "artifacts").exists():
        shutil.rmtree(dst / "artifacts")
    (dst / "artifacts").mkdir()  # 门禁按既有口径要求 artifacts/ 预存在
    return dst


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


BGP_HISTORY_FILES = [
    SRC_TASK / "artifacts" / "sample_signoff.json",
    SRC_TASK / "artifacts" / "validation_signoff.json",
    SRC_TASK / "artifacts" / "promote_manifest.json",
    SRC_TASK / "artifacts" / "test_result.json",
    SRC_TASK / "artifacts" / "stage_state.json",
    ROOT / "formal_plugins" / "inspector" / "bgp_peer_state_v1" / "artifacts" / "test_result.json",
    ROOT / "formal_plugins" / "inspector" / "bgp_peer_state_v1" / "artifacts" / "stage_summary.md",
]
BGP_HISTORY_FILES += sorted((ROOT / "sandbox_plugin_workspace" / "promote_log").glob("*.json"))


def _history_hashes():
    return {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in BGP_HISTORY_FILES}


class GateApproverTest(unittest.TestCase):
    def test_01_default_from_git_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            gate.cmd_check_samples(task_dir, gate._load_task(task_dir))
            signoff = _read_json(task_dir / "artifacts" / "sample_signoff.json")
            self.assertEqual(signoff["approved_by"], GIT_NAME)
            self.assertEqual(signoff["approved_by_source"], "git_config")

    def test_02_explicit_same_as_git_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            gate.cmd_check_samples(task_dir, gate._load_task(task_dir),
                                   approver=GIT_NAME)
            signoff = _read_json(task_dir / "artifacts" / "sample_signoff.json")
            self.assertEqual(signoff["approved_by"], GIT_NAME)
            self.assertEqual(signoff["approved_by_source"], "cli")

    def test_03_lock_reused_across_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            task = gate._load_task(task_dir)
            formal = Path(tmp) / "formal_plugins"
            gate.cmd_check_samples(task_dir, task)
            gate.cmd_validate(task_dir, task)
            gate.cmd_promote(task_dir, task, formal_dir=str(formal))
            manifest = _read_json(task_dir / "artifacts" / "promote_manifest.json")
            self.assertEqual(manifest["approved_by"], GIT_NAME)
            self.assertEqual(manifest["approved_by_source"], "sample_signoff")
            validation = _read_json(task_dir / "artifacts" / "validation_signoff.json")
            self.assertEqual(validation["approved_by"], GIT_NAME)
            self.assertEqual(validation["approved_by_source"], "sample_signoff")
            # confirm-promote 审计记录也沿用同一批准人（promote_log 重定向到临时目录）
            with mock.patch.object(gate, "SANDBOX", Path(tmp) / "sandbox"):
                gate.cmd_promote(task_dir, task, formal_dir=str(formal), confirm=True)
            self.assertTrue((formal / "inspector" / "bgp_peer_state_v1").is_dir())
            logs = sorted((Path(tmp) / "sandbox" / "promote_log").glob("*.json"))
            self.assertEqual(len(logs), 1)
            self.assertEqual(_read_json(logs[0])["approved_by"], GIT_NAME)

    def test_04_mismatch_rejected_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            task = gate._load_task(task_dir)
            formal = Path(tmp) / "formal_plugins"
            gate.cmd_check_samples(task_dir, task)
            with self.assertRaises(SystemExit):
                gate.cmd_validate(task_dir, task, approver="someone-else")
            # 锁定值不被覆盖：重读 sample_signoff 仍是原批准人
            signoff = _read_json(task_dir / "artifacts" / "sample_signoff.json")
            self.assertEqual(signoff["approved_by"], GIT_NAME)
            gate.cmd_validate(task_dir, task)
            with self.assertRaises(SystemExit):
                gate.cmd_promote(task_dir, task, approver="someone-else",
                                 formal_dir=str(formal))
            gate.cmd_promote(task_dir, task, formal_dir=str(formal))
            with self.assertRaises(SystemExit):
                gate.cmd_promote(task_dir, task, approver="someone-else",
                                 formal_dir=str(formal), confirm=True)

    def test_05_bgp_history_hashes_unchanged(self):
        before = _history_hashes()
        self.assertEqual(_read_json(BGP_HISTORY_FILES[0])["approved_by"], "kf-aurora")
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            gate.cmd_check_samples(task_dir, gate._load_task(task_dir))
            gate.cmd_validate(task_dir, gate._load_task(task_dir))
        after = _history_hashes()
        self.assertEqual(before, after)

    def test_06_negative_regression(self):
        # 样本篡改：check-samples 通过后改样本，重跑 check-samples 必须拒绝
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            task = gate._load_task(task_dir)
            gate.cmd_check_samples(task_dir, task)
            sample = task_dir / "samples" / "pass_display_bgp_peer.txt"
            sample.write_text("tampered", encoding="utf-8")
            with self.assertRaises(SystemExit):
                gate.cmd_check_samples(task_dir, task)
        # dry-run 哈希锁定后篡改：confirm-promote 必须拒绝且不复制
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = _make_task(tmp)
            task = gate._load_task(task_dir)
            formal = Path(tmp) / "formal_plugins"
            gate.cmd_check_samples(task_dir, task)
            gate.cmd_validate(task_dir, task)
            gate.cmd_promote(task_dir, task, formal_dir=str(formal))
            src = task_dir / "src" / "bgp_peer_state.py"
            src.write_text("# tampered after dry-run\n", encoding="utf-8")
            with mock.patch.object(gate, "SANDBOX", Path(tmp) / "sandbox"):
                with self.assertRaises(SystemExit):
                    gate.cmd_promote(task_dir, task, formal_dir=str(formal),
                                     confirm=True)
            self.assertFalse((formal / "inspector" / "bgp_peer_state_v1").exists())

    def test_07_default_approver_unavailable(self):
        with mock.patch.object(gate.subprocess, "run",
                               side_effect=OSError("no git")):
            with self.assertRaises(SystemExit) as ctx:
                gate._default_approved_by()
            self.assertIn("git config user.name", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
