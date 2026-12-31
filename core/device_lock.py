# -*- coding: utf-8 -*-
"""WP11-3 设备级并发锁（threading 进程级 + 跨进程文件锁）。

- 每设备一把锁；写操作（下发/回滚/快照）持锁，防并发写同一设备；
- 锁超时 → fail-closed（DEVICE_LOCK_BUSY），禁排队盲等；
- 进程级语义：threading 锁覆盖进程内并发；
- 跨进程文件锁（WP-SESSION 第二段）：os.mkdir 原子锁，覆盖多进程
  撞同一 eNSP Console 端口场景；stale 锁强夺仅限超龄（STALE_SECONDS），
  release 校验 owner pid 不误删他进程锁。
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

LOCK_WAIT_SECONDS = 30.0
DEVICE_LOCK_BUSY = "DEVICE_LOCK_BUSY"

# 跨进程文件锁参数
FILE_LOCK_STALE_SECONDS = 120.0
FILE_LOCK_POLL_SECONDS = 0.5


class DeviceLockBusy(RuntimeError):
    """设备锁被占用（fail-closed，不排队盲等）。"""


class DeviceLockRegistry:
    """进程级设备锁注册表（每设备独立锁）。"""

    def __init__(self) -> None:
        self._locks: dict[str, threading.Lock] = {}
        self._meta: dict[str, dict] = {}
        self._guard = threading.Lock()

    def acquire(self, device: str, wait: float = LOCK_WAIT_SECONDS) -> None:
        name = str(device or "").strip()
        if not name:
            raise ValueError("device 不能为空")
        with self._guard:
            lock = self._locks.get(name)
            if lock is None:
                lock = threading.Lock()
                self._locks[name] = lock
                self._meta[name] = {"acquired_by": None}
        acquired = lock.acquire(timeout=wait)
        if not acquired:
            raise DeviceLockBusy(
                "设备 %s 锁被占用 %.0fs（DEVICE_LOCK_BUSY，fail-closed）"
                % (name, wait))
        with self._guard:
            self._meta[name]["acquired_by"] = threading.get_ident()

    def release(self, device: str) -> None:
        name = str(device or "").strip()
        with self._guard:
            lock = self._locks.get(name)
            meta = self._meta.get(name)
        if lock is None or meta is None:
            return  # 未持锁释放：幂等
        with self._guard:
            self._meta[name]["acquired_by"] = None
        try:
            lock.release()
        except RuntimeError:
            pass  # 未持锁释放：幂等

    def is_locked(self, device: str) -> bool:
        name = str(device or "").strip()
        with self._guard:
            meta = self._meta.get(name)
        return bool(meta and meta.get("acquired_by"))


# 进程级默认注册表（写操作经此持锁）
DEFAULT_REGISTRY = DeviceLockRegistry()


class device_locked:  # noqa: N801 - context manager 命名
    """with device_locked(dev): ... —— 写操作持锁上下文。"""

    def __init__(self, device: str, registry=None, wait: float = LOCK_WAIT_SECONDS):
        self.device = device
        self.registry = registry or DEFAULT_REGISTRY
        self.wait = wait

    def __enter__(self):
        self.registry.acquire(self.device, wait=self.wait)
        return self

    def __exit__(self, *exc_info):
        self.registry.release(self.device)
        return False


# ---------------------------------------------------------------- 跨进程文件锁


class FileLockBusy(DeviceLockBusy):
    """跨进程设备锁被占用（fail-closed，不排队盲等）。"""


class FileLockRegistry:
    """跨进程文件锁注册表（os.mkdir 原子锁，Windows/POSIX 通用）。

    - mkdir 原子性保证互斥：锁目录已存在即被占用；
    - 锁目录内写 owner 文件（pid+时间戳）供诊断与 stale 判定；
    - 持锁进程崩溃留下 stale 锁：超龄（STALE_SECONDS）才允许强夺
      （rmtree + mkdir）——不排队盲等、不误删他进程活锁；
    - release 校验 owner pid 匹配才删目录。
    """

    def __init__(self, lock_root, stale_seconds: float = FILE_LOCK_STALE_SECONDS):
        self._root = Path(lock_root)
        self._stale = float(stale_seconds)

    def _dir(self, device: str) -> Path:
        name = str(device or "").strip()
        if not name:
            raise ValueError("device 不能为空")
        return self._root / name

    def _read_owner(self, path: Path):
        try:
            return path.joinpath("owner").read_text(
                encoding="utf-8", errors="replace").strip()
        except OSError:
            return None

    def _is_stale(self, path: Path) -> bool:
        owner = self._read_owner(path)
        if owner is None:
            return True  # 无 owner 文件（异常残留）→ 视为 stale
        try:
            ts = float(owner.split("|", 1)[1])
        except (ValueError, IndexError):
            return True
        return (time.time() - ts) > self._stale

    def acquire(self, device: str, wait: float = LOCK_WAIT_SECONDS) -> None:
        path = self._dir(device)
        path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + max(wait, 0.0)
        while True:
            try:
                path.mkdir(parents=False, exist_ok=False)
            except FileExistsError:
                if self._is_stale(path):
                    # 强夺 stale 锁：只删超龄目录，不排队盲等
                    try:
                        import shutil
                        shutil.rmtree(path, ignore_errors=True)
                        continue
                    except OSError:
                        pass
                if time.monotonic() >= deadline:
                    raise FileLockBusy(
                        "设备 %s 跨进程锁被占用 %.0fs（DEVICE_LOCK_BUSY，"
                        "fail-closed，禁排队盲等）" % (device, wait))
                time.sleep(FILE_LOCK_POLL_SECONDS)
                continue
            # 持锁：写 owner 文件（pid|时间戳）
            try:
                path.joinpath("owner").write_text(
                    "%d|%f" % (os.getpid(), time.time()),
                    encoding="utf-8")
            except OSError:
                pass
            return

    def release(self, device: str) -> None:
        path = self._dir(device)
        owner = self._read_owner(path)
        if owner is not None and "|" in owner:
            try:
                pid = int(owner.split("|", 1)[0])
            except ValueError:
                pid = None
            if pid is not None and pid != os.getpid():
                return  # 锁已不属于本进程（被 stale 强夺）：不误删
        try:
            import shutil
            shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass

    def is_locked(self, device: str) -> bool:
        return self._dir(device).exists()
