# -*- coding: utf-8 -*-
""" 离线 mock 只读回显函数（测试夹具）。

mock_read_fn(device_name, command, timeout=None) → 返回固定 display 回显。
不连真实设备；仅用于 tests/test_request_orchestrator.py 离线验收。
"""
import json
from pathlib import Path

_FIXED = Path(__file__).resolve().parent / "fixed_collected_state.json"


def _load():
    try:
        return json.loads(_FIXED.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def mock_read_fn(device_name, command, timeout=None):
    """按设备名返回固定 display 回显。"""
    state = _load()
    dev_state = state.get(device_name) or {}
    cmds = dev_state.get("commands") or {}
    return cmds.get(command, "")
