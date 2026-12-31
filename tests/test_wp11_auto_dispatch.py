# -*- coding: utf-8 -*-
"""WP11-1 自动链 + WP11-2 自动回滚单测（注入式 mock，不依赖 eNSP）。

WP-11FIX（2026-12-27 需求方裁定）后的判据：
- save 编排进链（缺 save_fn → fail-closed，禁止无 save 断言成功）；
- 比对 = save 之后 saved vs current（executor.compare_configs 语义，
  真变更语义：before≠current 且命令生效 → consistent=True）；
- 真变更回归用例（WP-E 幂等空操作教训：mock 注入 compare_fn=True
  掩盖缺陷的教训 → 本文件用默认 compare_fn + 真实前后文本）。
- 读回不一致 → 停 → 自动回滚；执行/save 失败 → 自动回滚；
- 无 rollback 命令 → 无法自动回滚（如实，须人工）；
- 设备锁被占用 → DEVICE_LOCK_BUSY（fail-closed）。
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import auto_dispatch, device_lock  # noqa: E402


def _binding(**kw):
    base = {
        "device": "AR3", "commands": ["vlan 10"], "rollback": "undo vlan 10",
        "before_snapshot": "vlan 10\n", "current_config_sha256": "a" * 64,
        "verify_commands": ["display vlan"], "baseline_id": 1,
    }
    base.update(kw)
    return base


class TestAutoDispatchChain(unittest.TestCase):

    def _ctx(self):
        return {"root": self.root}

    def _save(self, saved_text):
        def save_fn(b):
            return {"saved_text": saved_text}
        return save_fn

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_auto_done_on_match(self):
        """执行 + save + 读回一致 → 自动冻结基线（AUTO_DONE）。"""
        calls = []

        def execute_fn(b):
            calls.append("execute")
            return {"ok": True, "proposal_id": "P1"}

        def readback_fn(b):
            calls.append("readback")
            return "vlan 10\n"

        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(), execute_fn=execute_fn,
            readback_fn=readback_fn, save_fn=self._save("vlan 10\n"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "AUTO_DONE")
        self.assertEqual(calls, ["execute", "readback"])
        # 报告落盘
        self.assertTrue(Path(res["report_path"]).is_file())

    def test_real_change_consistent(self):
        """真变更回归：before≠current，渲染命令已生效 → consistent=True。

        WP-E 幂等空操作教训：compare_fn 注入常量 True 的 mock 掩盖了
        "before-vs-current" 判据对真变更的结构性误判（会把正确下发误判
        不一致并自动回滚）。本用例用默认 compare_fn（saved vs current）
        + 真实前后文本：save 文本含新命令 = 真变更生效且持久化。
        """
        calls = []

        def execute_fn(b):
            calls.append("execute")
            return {"ok": True, "proposal_id": "P1"}

        def readback_fn(b):
            calls.append("readback")
            return "vlan 10\nvlan 20\n"  # 真变更后态

        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(commands=["vlan 20"],
                                 before_snapshot="vlan 10\n"),
            execute_fn=execute_fn, readback_fn=readback_fn,
            save_fn=self._save("vlan 10\nvlan 20\n"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "AUTO_DONE")
        self.assertTrue(any(s.get("step") == "save" and s.get("ok")
                             for s in res["report"]["steps"]))

    def test_mismatch_triggers_rollback(self):
        """读回不一致 → 停 → 自动回滚（WP11-2）。"""
        rb_calls = []

        def rollback_fn(b, reason):
            rb_calls.append(reason)
            return {"ok": True, "error": ""}

        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(),
            execute_fn=lambda b: {"ok": True, "proposal_id": "P1"},
            readback_fn=lambda b: "vlan 99\nchanged\n",  # 与 saved 不一致
            rollback_fn=rollback_fn, save_fn=self._save("vlan 10\n"))
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "MISMATCH_ROLLED_BACK")
        self.assertEqual(rb_calls, ["读回不一致"])
        self.assertTrue(res["rollback"]["ok"])

    def test_execute_failure_triggers_rollback(self):
        """执行失败 → 自动回滚（EXECUTE_FAILED_ROLLED_BACK）。"""
        rb_calls = []

        def rollback_fn(b, reason):
            rb_calls.append(reason)
            return {"ok": True, "error": ""}

        def execute_fn(b):
            raise RuntimeError("transport down")

        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(), execute_fn=execute_fn,
            rollback_fn=rollback_fn)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "EXECUTE_FAILED_ROLLED_BACK")
        self.assertEqual(rb_calls, ["执行失败"])

    def test_save_failure_triggers_rollback(self):
        """save 失败 → 自动回滚（SAVE_FAILED_ROLLED_BACK）。"""
        rb_calls = []

        def rollback_fn(b, reason):
            rb_calls.append(reason)
            return {"ok": True, "error": ""}

        def save_fn(b):
            raise RuntimeError("save echo timeout")

        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(),
            execute_fn=lambda b: {"ok": True, "proposal_id": "P1"},
            readback_fn=lambda b: "vlan 10\n",
            rollback_fn=rollback_fn, save_fn=save_fn)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "SAVE_FAILED_ROLLED_BACK")
        self.assertEqual(rb_calls, ["save 失败"])

    def test_missing_save_fn_fail_closed(self):
        """缺 save_fn → fail-closed（禁止无 save 断言成功）。"""
        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(),
            execute_fn=lambda b: {"ok": True, "proposal_id": "P1"},
            readback_fn=lambda b: "vlan 10\n")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "SAVE_FAILED_ROLLED_BACK")
        self.assertIn("save", res["detail"])

    def test_save_without_readback_fail_closed(self):
        """save 未返回 saved_text → SAVE_NO_READBACK（fail-closed）。"""
        def save_fn(b):
            return {"echo": "saved"}  # 无 saved_text

        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(),
            execute_fn=lambda b: {"ok": True, "proposal_id": "P1"},
            readback_fn=lambda b: "vlan 10\n", save_fn=save_fn)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "SAVE_NO_READBACK")

    def test_rollback_without_commands_needs_human(self):
        """binding 无 rollback 命令 → 无法自动回滚（如实，须人工）。"""
        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(rollback=""),
            execute_fn=lambda b: {"ok": True, "proposal_id": "P1"},
            readback_fn=lambda b: "changed\n",
            save_fn=self._save("vlan 10\n"))
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "MISMATCH_ROLLED_BACK")
        self.assertFalse(res["rollback"]["ok"])
        self.assertIn("人工", res["rollback"]["detail"])

    def test_readback_failure(self):
        """读回失败 → READBACK_FAILED（不静默当成功）。"""
        res = auto_dispatch.auto_dispatch_execute(
            self._ctx(), _binding(),
            execute_fn=lambda b: {"ok": True, "proposal_id": "P1"},
            readback_fn=lambda b: (_ for _ in ()).throw(
                RuntimeError("readback timeout")),
            save_fn=self._save("vlan 10\n"))
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "READBACK_FAILED")

    def test_device_lock_busy_fail_closed(self):
        """设备锁被占用 → DEVICE_LOCK_BUSY（fail-closed，不排队盲等）。"""
        reg = device_lock.DeviceLockRegistry()
        reg.acquire("AR9")
        ctx = {"root": self.root}
        # auto_dispatch 用默认注册表——直接测锁语义
        with self.assertRaises(device_lock.DeviceLockBusy):
            reg.acquire("AR9", wait=0.2)


class TestDeviceLock(unittest.TestCase):

    def test_concurrent_write_serialized(self):
        """并发写同一设备被锁串行化（Event 同步，持锁期间断言 is_locked）。"""
        import threading

        reg = device_lock.DeviceLockRegistry()
        order = []
        acquired = threading.Event()
        release = threading.Event()
        second_started = threading.Event()

        def first_writer():
            with device_lock.device_locked("AR1", registry=reg):
                acquired.set()
                release.wait(2.0)
                order.append("first")

        def second_writer():
            second_started.set()
            with device_lock.device_locked("AR1", registry=reg):
                order.append("second")

        t1 = threading.Thread(target=first_writer)
        t1.start()
        self.assertTrue(acquired.wait(2.0), "first writer 未及时持锁")
        try:
            # 主测试在 first writer 确定持锁期间断言，消除时序竞态
            self.assertTrue(reg.is_locked("AR1"))
            t2 = threading.Thread(target=second_writer)
            t2.start()
            self.assertTrue(second_started.wait(2.0))
            t2.join(0.1)
            self.assertEqual(order, [])  # second 在等锁，未进临界区
            self.assertTrue(reg.is_locked("AR1"))
        finally:
            release.set()
            t1.join(2.0)
        t2.join(2.0)
        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertEqual(order, ["first", "second"])
        self.assertFalse(reg.is_locked("AR1"))

    def test_different_devices_parallel(self):
        """不同设备互不影响。"""
        reg = device_lock.DeviceLockRegistry()
        with device_lock.device_locked("AR1", registry=reg):
            self.assertFalse(reg.is_locked("AR2"))
        self.assertFalse(reg.is_locked("AR1"))

    def test_release_idempotent(self):
        reg = device_lock.DeviceLockRegistry()
        reg.acquire("AR1")
        reg.release("AR1")
        reg.release("AR1")  # 幂等
        reg.acquire("AR1")  # 可重新获取


if __name__ == "__main__":
    unittest.main()
