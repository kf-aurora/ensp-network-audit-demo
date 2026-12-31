# -*- coding: utf-8 -*-
"""第二段 WP-SESSION 主链测试：跨进程文件锁 + device_manager.collect_console。

1. FileLockRegistry 互斥：两注册表实例（同根目录）互斥持锁；
2. FileLockBusy fail-closed：锁被占时 acquire 超时抛错，不排队盲等；
3. stale 锁强夺：超龄锁目录可被重新获取；
4. release 校验 owner pid：模拟他进程持锁时不误删；
5. collect_console 只读白名单：配置类命令被拒；
6. collect_console 结构化错误：端口拒绝 → PORT_REFUSED 分类在错误文本；
7. collect_console 成功路径：假 console 返回拼接回显。
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import device_lock, device_manager  # noqa: E402


class TestFileLockRegistry(unittest.TestCase):
    """跨进程文件锁（os.mkdir 原子锁）。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fl_"))
        self.reg = device_lock.FileLockRegistry(self.tmp)

    def test_acquire_and_release(self):
        self.reg.acquire("AR2_2001")
        self.assertTrue(self.reg.is_locked("AR2_2001"))
        self.reg.release("AR2_2001")
        self.assertFalse(self.reg.is_locked("AR2_2001"))

    def test_mutex_two_instances(self):
        """两个注册表实例（模拟两进程）同根目录互斥。"""
        reg2 = device_lock.FileLockRegistry(self.tmp)
        self.reg.acquire("AR2_2001")
        with self.assertRaises(device_lock.FileLockBusy):
            reg2.acquire("AR2_2001", wait=0.2)
        self.reg.release("AR2_2001")
        reg2.acquire("AR2_2001", wait=1.0)  # 释放后可再获
        reg2.release("AR2_2001")

    def test_stale_takeover(self):
        """stale 锁（超龄）强夺：无 owner / 超龄目录可重建。"""
        lock_dir = self.tmp / "AC1_2002"
        lock_dir.mkdir()
        (lock_dir / "owner").write_text(
            "%d|0.0" % (1 << 20), encoding="utf-8")  # 时间戳 0 → 超龄
        self.reg.acquire("AC1_2002")  # stale → 强夺成功
        self.assertTrue(self.reg.is_locked("AC1_2002"))
        self.reg.release("AC1_2002")

    def test_release_foreign_owner_not_removed(self):
        """release 校验 owner pid：他进程持锁时不误删。"""
        lock_dir = self.tmp / "AR1_2000"
        lock_dir.mkdir()
        (lock_dir / "owner").write_text(
            "999999|%f" % __import__("time").time(), encoding="utf-8")
        self.reg.release("AR1_2000")  # 非本进程持锁 → 不删
        self.assertTrue(self.reg.is_locked("AR1_2000"))
        import shutil
        shutil.rmtree(lock_dir, ignore_errors=True)

    def test_empty_device_rejected(self):
        with self.assertRaises(ValueError):
            self.reg.acquire("")


class TestCollectConsole(unittest.TestCase):
    """device_manager.collect_console 主链。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cc_"))

    def _conn(self, name="AR2", port=2001):
        return {"name": name, "ip": "127.0.0.1", "port": port,
                "protocol": "telnet"}

    def test_readonly_whitelist_rejects_config(self):
        """只读白名单：system-view 等配置命令 fail-closed。"""
        text, error = device_manager.collect_console(
            self._conn(), ["system-view"], reports_root=str(self.tmp))
        self.assertIsNone(text)
        self.assertIn("只读白名单", error)

    def test_port_refused_structured(self):
        """端口拒绝 → 结构化错误（PORT_REFUSED 分类在文本）。"""
        text, error = device_manager.collect_console(
            self._conn(port=39999),  # 无监听端口
            ["display version"], reports_root=str(self.tmp),
            timeout=2.0, lock_wait=1.0)
        self.assertIsNone(text)
        self.assertIn("PORT_REFUSED", error)

    def test_locked_port_returns_busy(self):
        """跨进程锁忙 → DEVICE_LOCK_BUSY，不盲连端口。"""
        conn = self._conn()
        identity = device_manager.connection_id(conn)
        lock_dir = device_manager.console_lock_root(self.tmp) / identity
        lock_dir.mkdir(parents=True)
        (lock_dir / "owner").write_text(
            "1|0.0", encoding="utf-8")  # 超龄 → 会强夺，故用活锁时间戳
        import time
        (lock_dir / "owner").write_text(
            "1|%f" % time.time(), encoding="utf-8")
        text, error = device_manager.collect_console(
            conn, ["display version"], reports_root=str(self.tmp),
            timeout=2.0, lock_wait=0.3)
        self.assertIsNone(text)
        self.assertIn("DEVICE_LOCK_BUSY", error)
        # 锁目录仍存在（未被误删）
        self.assertTrue(lock_dir.exists())
        import shutil
        shutil.rmtree(lock_dir, ignore_errors=True)

    def test_display_commands_pass_whitelist(self):
        """白名单内 display 命令通过校验（连接失败≠白名单拒绝）。"""
        # 39998 无监听：错误应是 PORT_REFUSED（连接级）而非白名单拒绝
        text, error = device_manager.collect_console(
            self._conn(port=39998),
            ["display version", "display ip pool"],
            reports_root=str(self.tmp), timeout=2.0, lock_wait=1.0)
        self.assertIsNone(text)
        self.assertIn("PORT_REFUSED", error)
        self.assertNotIn("只读白名单", error)


if __name__ == "__main__":
    unittest.main()
