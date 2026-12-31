# -*- coding: utf-8 -*-
""" WP1 正常入口连接档案（约束 5/6）。

- profile 文件不入 git：`config/connection_profiles.yaml` 由 .gitignore 忽略，
  仓库只提供 `connection_profiles.example.yaml` 模板；
- 凭据只支持 ${ENV_VAR} 引用，解析时从环境变量读取，不落盘明文；
- `resolve_profile` 与 truth 白名单设备名全量比对，端口复用
  request_orchestrator._resolve_port_map 的 fail-closed 校验（不猜端口）；
- `build_connect_fn` 返回的连接只暴露只读命令执行 + disconnect
  （ReadonlyConnection）：write_channel 仅放行白名单 display 命令，
  非只读命令一律拒绝；供 transport.read_only_display 消费；
- 标准库优先、零新硬依赖。
"""
from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
DEFAULT_PROFILE_PATH = CONFIG_DIR / "connection_profiles.yaml"
EXAMPLE_PROFILE_PATH = CONFIG_DIR / "connection_profiles.example.yaml"

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ProfileError(RuntimeError):
    """连接档案非法（结构化原因，不静默降级）。"""


def list_profiles(config_dir=None):
    """列出可用的连接档案文件名（含 example 模板；实际档案由 .gitignore 忽略）。"""
    directory = Path(config_dir) if config_dir else CONFIG_DIR
    names = []
    for path in sorted(directory.glob("connection_profiles*.yaml")):
        names.append(path.name)
    return names


def _resolve_env(value):
    """把 ${VAR} 引用解析为环境变量值；缺失返回空串（不落盘明文）。"""
    if not isinstance(value, str):
        return value
    missing = []

    def _sub(match):
        name = match.group(1)
        val = os.environ.get(name)
        if val is None:
            missing.append(name)
            return ""
        return val

    resolved = _ENV_REF.sub(_sub, value)
    return resolved, missing


def load_profile(path=None):
    """加载连接档案 YAML → {lab_id, devices: {name: {port, protocol, ip}}}。

    凭据字段 username/password 仅支持 ${ENV_VAR} 引用，解析后不保留明文。
    """
    import yaml
    profile_path = Path(path) if path else DEFAULT_PROFILE_PATH
    if not profile_path.is_file():
        raise ProfileError("连接档案不存在：%s（请复制 "
                           "connection_profiles.example.yaml 后填写本地端口）"
                           % profile_path)
    try:
        raw = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ProfileError("连接档案 YAML 解析失败：%s" % exc)
    if not isinstance(raw, dict):
        raise ProfileError("连接档案必须是映射结构")
    devices = raw.get("devices")
    if not isinstance(devices, dict) or not devices:
        raise ProfileError("连接档案 devices 必须是非空 dict")
    lab_id = str(raw.get("lab_id") or "")
    clean = {}
    for name, dev in devices.items():
        if not isinstance(dev, dict):
            raise ProfileError("设备 %s 必须是 dict" % name)
        port = dev.get("port")
        protocol = str(dev.get("protocol") or "telnet")
        if protocol not in ("telnet", "ssh", "console_tcp"):
            raise ProfileError("设备 %s protocol 非法：%r" % (name, protocol))
        clean[name] = {
            "port": port,
            "protocol": protocol,
            "ip": str(dev.get("ip") or "127.0.0.1"),
            "username": _resolve_env(dev.get("username") or "")[0],
            "password": _resolve_env(dev.get("password") or "")[0],
        }
    return {"lab_id": lab_id, "devices": clean,
            "path": str(profile_path)}


def resolve_profile(profile, truth):
    """档案设备名与 truth 白名单全量比对 + 端口 fail-closed 校验。

    返回 (ports, errors)：任一缺设备/端口非法/端口冲突 → errors 非空，
    调用方必须拒绝（不回退缺省端口）。
    """
    from core import request_orchestrator as ro
    if not isinstance(profile, dict):
        return {}, {"_profile": "连接档案必须是 dict"}
    devices = profile.get("devices") or {}
    if not devices:
        return {}, {"_profile": "连接档案无设备"}
    truth_names = list((truth or {}).get("whitelist", {})
                       .get("device_names") or [])
    if not truth_names:
        return {}, {"_truth": "truth 白名单缺少 device_names"}
    missing = [n for n in truth_names if n not in devices]
    if missing:
        return {}, {n: "连接档案缺少设备 %s（拒绝猜测）" % n
                   for n in missing}
    port_map = {n: (devices[n].get("port")) for n in truth_names}
    return ro._resolve_port_map(port_map, truth_names)


class ReadonlyConnection:
    """只读连接器边界：仅暴露白名单 display 命令执行 + disconnect。

    - write_channel 累积行缓冲，遇换行即校验整行是否为只读白名单命令，
      非白名单（含任何写命令）一律拒绝；
    - send_command 先校验命令再委托底层连接；
    - 其余属性（write 之外的底层写能力）一律不暴露。
    """

    def __init__(self, connection):
        self._conn = connection
        self._buf = ""

    def _validate(self, command):
        import transport
        ok, _code, _reason = transport.validate_read_only_display(command)
        if not ok:
            raise PermissionError(
                "只读连接器拒绝非白名单命令：%r" % str(command).strip())

    def _check_line(self, line):
        stripped = str(line).strip()
        if stripped:
            self._validate(stripped)

    def write_channel(self, data):
        self._buf += str(data)
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            self._check_line(line)
        # 校验通过后转发到底层连接——否则命令被验证后丢弃，设备收不到。
        self._conn.write_channel(data)

    def send_command(self, command, read_timeout=None, **kwargs):
        self._validate(command)
        fn = getattr(self._conn, "send_command", None)
        if not callable(fn):
            raise RuntimeError("底层连接不支持 send_command")
        return fn(command, read_timeout=read_timeout, **kwargs)

    def read_channel(self):
        return self._conn.read_channel()

    @property
    def console_tcp(self):
        return bool(getattr(self._conn, "console_tcp", False))

    @property
    def base_prompt(self):
        return str(getattr(self._conn, "base_prompt", "") or "")

    def disconnect(self):
        fn = getattr(self._conn, "disconnect", None)
        if callable(fn):
            fn()

    def __getattr__(self, name):
        raise AttributeError("只读连接器不暴露底层属性：%s" % name)


def build_connect_fn(profile, factory=None):
    """构造真实模式 connect_fn（只读边界包装）。

    factory：可选 (params) -> connection 工厂；缺省取
    device_manager.read_only_telnet_factory()（eNSP Console 调优参数）。
    返回的连接器为 ReadonlyConnection，只允许被 read_only_display 消费。
    """
    if factory is None:
        from core import device_manager
        factory = device_manager.read_only_telnet_factory()[0]
    if not callable(factory):
        raise ProfileError("连接工厂必须可调用")

    def connect_fn(params):
        connection = factory(params)
        return ReadonlyConnection(connection)

    return connect_fn


def build_reader_fn():
    """构造分页感知只读读取器（校验命令后委托 device_manager 读取）。"""
    from core import device_manager
    import transport

    def reader(connection, command, timeout=None):
        ok, _code, _reason = transport.validate_read_only_display(command)
        if not ok:
            raise PermissionError(
                "只读读取器拒绝非白名单命令：%r" % str(command).strip())
        return device_manager._read_configuration(connection, command,
                                                  timeout)

    return reader


def profile_to_ctx(profile, truth, truth_path=None, **overrides):
    """连接档案 → 编排器 ctx（显式 connect_fn/reader_fn/port_map）。

    档案校验失败抛 ProfileError，调用方不得回退缺省端口。
    """
    ports, errors = resolve_profile(profile, truth)
    if errors:
        detail = "；".join("%s: %s" % (k, v) for k, v in errors.items())
        raise ProfileError("连接档案校验失败（不猜端口）：%s" % detail)
    ctx = {
        "port_map": ports,
        "connect_fn": build_connect_fn(profile),
        "reader_fn": build_reader_fn(),
    }
    if truth_path:
        ctx["truth_path"] = truth_path
    ctx.update(overrides)
    return ctx
