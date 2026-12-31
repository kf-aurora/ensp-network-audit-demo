# -*- coding: utf-8 -*-
"""设备连接、备份与配置快照读取。

本模块只负责“拿到配置文本”，审计规则全部留给 plugins。
backup_one() 仍由 v1.0_main.py 提供（原始逻辑冻结，一行未改）。

连接模式由设备节点的 protocol 决定：
- 缺省或 protocol=ssh：沿用 v1.0_main.backup_one()，管理 IP 直连；
- protocol=telnet：连接 ip:port（eNSP 本地 Console 映射），
  netmiko device_type="huawei_telnet"，支持空账号/空密码，
  直接取 display current-configuration；
- protocol=console_tcp：eNSP 串口转发 TCP，连上直接进入 CLI，无登录，
  同样走 huawei_telnet，建连成功后自动下发 screen-length 0 temporary。

eNSP 真机有几个与标准 netmiko 假设不一致的地方，本模块已做适配：
1. Console 常常直接给 <Huawei>/[Huawei] 提示符，不出现 Username/Password；
   HuaweiTelnet.telnet_login 会死等登录提示，故改用基类兼容实现并识别 ]。
2. protocol=telnet 下 Console（con 0）不支持 screen-length 0 temporary，
   因此不发送该命令，读取时自动处理 ---- More ---- 翻页；console_tcp 按约定在建连后下发。
3. 分页标记可能与下一页首行粘在同一行，清理时只去标记，不能整行丢弃。
"""
import importlib.util
import inspect
import re
import time
from pathlib import Path

import transport

ROOT = Path(__file__).resolve().parent.parent

TELNET_DEVICE_TYPE = "huawei_telnet"
TELNET_COMMAND = "display current-configuration"
TELNET_READ_TIMEOUT = 120

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PROMPT_RE = re.compile(r"^[<\[].*[>\]]$")


def load_v10():
    """v1.0_main.py 文件名带点，import 语句会语法报错，只能按路径加载。"""
    spec = importlib.util.spec_from_file_location("v10_main", ROOT / "v1.0_main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def configure_v10(v10, data):
    """应用 retry 与传输层参数；backup_dir 已废弃，旧字段直接忽略。"""
    if data.get("retry_times") is not None:
        v10.RETRY_TIMES = int(data["retry_times"])
    if data.get("retry_wait") is not None:
        v10.RETRY_WAIT = float(data["retry_wait"])
    transport.configure(data)
    return v10


def latest_snapshot(reports_root, topology, ip):
    """只在本拓扑目录里找最新快照，绝不跨拓扑串号。"""
    base = Path(reports_root) / topology
    if not base.is_dir():
        return None
    files = sorted(base.glob(f"*/{ip}_config_*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0] if files else None


def read_snapshot(path):
    """统一按 utf-8 读快照，编码异常用 replace 兜底（设备回显可能是 GBK）。"""
    return Path(path).read_text(encoding="utf-8", errors="replace")


def read_backup_config(snapshot_path, identity):
    """离线读取：优先同目录 backup/ 下的原始配置，缺失则回退旧根目录快照。"""
    snapshot = Path(snapshot_path)
    backup_file = snapshot.parent / "backup" / f"{identity}_config.txt"
    if backup_file.is_file():
        return read_snapshot(backup_file)
    return read_snapshot(snapshot)


def write_snapshot(out_dir, ip, stamp, text):
    """按现有命名规范写本次快照：{ip}_config_{stamp}.txt。"""
    snapshot = Path(out_dir) / f"{ip}_config_{stamp}.txt"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(text, encoding="utf-8")
    return snapshot


# ---------------------------------------------------------------- 连接模式

def protocol_of(conn):
    """返回规范化后的连接协议：telnet / console_tcp / ssh（缺省 ssh）。"""
    return str(conn.get("protocol") or "ssh").strip().lower()


def is_telnet(conn):
    """是否为 eNSP 本地 Console Telnet 模式（含 console_tcp 直连）。"""
    # eNSP console tcp 直连串口通道，免登录。
    return protocol_of(conn) in ("telnet", "console_tcp")


def connection_id(conn):
    """快照/备份文件的唯一键。

    eNSP 多台设备共用 127.0.0.1，必须带端口，否则文件互相覆盖；
    SSH 模式保持原来的纯 IP 命名，兼容既有快照与 diff。
    """
    if is_telnet(conn):
        return "%s_%s" % (conn["ip"], conn["port"])
    return conn["ip"]


def _telnet_params(conn):
    """把设备节点转换成 netmiko 参数；空账号/空密码按空串处理。"""
    port = conn.get("port")
    if not port:
        raise ValueError("telnet 模式缺少 port（示例：port: 2001）")
    params = {
        "device_type": transport.device_type_for("telnet"),
        "host": conn["ip"],
        "port": int(port),
        "username": conn.get("username") or "",
        "password": conn.get("password") or "",
        "timeout": int(conn.get("timeout") or 20),
        "fast_cli": bool(conn.get("fast_cli", False)),
        "global_delay_factor": float(conn.get("global_delay_factor") or 1.0),
    }
    if protocol_of(conn) == "console_tcp":
        # eNSP console tcp 直连串口通道，免登录。
        params["username"] = ""
        params["password"] = ""
        params["secret"] = ""
    return params


def _connect_telnet(params):
    """建立 eNSP Console Telnet 连接。

    HuaweiTelnet.telnet_login 假定一定先出现 Username/Password，遇到直接给
    <Huawei> 的 Console 会读超时；这里改调基类实现：先识别提示符，只有真的
    出现登录提示时才发送账号密码。
    """
    params = dict(params)
    # _telnet_params 仅为 console_tcp 附加 secret=""；以此区分两种 Console 通道。
    console_tcp = "secret" in params

    from netmiko.base_connection import BaseConnection
    from netmiko.huawei.huawei import HuaweiTelnet

    class HuaweiConsoleTelnet(HuaweiTelnet):
        def telnet_login(self, *args, **kwargs):
            # eNSP Console 停在「press any key to log on」登录页，先回车消费，
            # 否则 netmiko 等提示符超时后内部 quit 退出会话（真机回显实证）。
            try:
                self.write_channel("\r\n")
                time.sleep(1.0)
            except Exception:  # noqa: BLE001
                pass
            # Console 可能停在 <Huawei>（用户视图）或 [Huawei]（system-view），
            # 基类默认只认 # 和 >，这里补上 ]。
            kwargs.setdefault("pri_prompt_terminator", r"[#\]]\s*$")
            kwargs.setdefault("alt_prompt_terminator", r"[>\]]\s*$")
            result = BaseConnection.telnet_login(self, *args, **kwargs)
            return result

        def session_preparation(self):
            # Console（con 0）不是 VTY：screen-length 0 temporary 必然报错。
            # 分页由 _read_configuration 手工消费，无需会话级关分页。
            pass

        def cleanup(self, command="quit"):
            # Console：quit 会退出 Console 会话（不是回到用户视图），
            # 采集结束后不应发送；直接关闭 TCP 连接即可。
            pass

    def factory(**kwargs):
        connection = HuaweiConsoleTelnet(**kwargs)
        if console_tcp:
            # eNSP console tcp 直连串口通道，免登录。
            connection.console_tcp = True
            # 会话可能残留上次视图，先强制回退顶层：return ×2 + Ctrl+C 兜底，
            # 再关分页；return 在 VRP 用户视图下幂等，不需要先判断提示符。
            send_timing = getattr(connection, "send_command_timing", None)
            if callable(send_timing):
                send_timing("return", delay_factor=0.3)
                send_timing("return", delay_factor=0.3)
                send_timing("\x03", delay_factor=0.2)
            try:
                connection.send_command("screen-length 0 temporary")
            except Exception as error:
                # Console（con 0）不是 VTY：该命令必然不支持，静默降级为手工翻页。
                message = str(error).lower()
                if "must be vty" in message or "unrecognized command" in message:
                    pass
                else:
                    raise
        return connection

    # 连接建立阶段委托 transport（重试/超时/分类日志集中管理）；
    # 保留本函数作为 mock.patch 打点入口，存量测试无需修改。
    return transport.connect(
        params, connect_factory=factory,
        name=str(params.get("host", "unknown")),
        protocol="telnet")


def read_only_telnet_factory():
    """ WP1：eNSP Console 只读采集工厂。

    返回 (connect_fn, reader_fn)：
    - connect_fn(params)：按 eNSP 节奏调优（fast_cli + gdf=1.0）建立
      Console Telnet 连接；连接对象由 core.entry_profile.ReadonlyConnection
      包装，只暴露只读命令执行，不绕过  只读边界；
    - reader_fn(connection, command, timeout)：分页感知读取器。
    """
    def _connect(params):
        tuned = dict(params)
        tuned["fast_cli"] = True
        tuned["global_delay_factor"] = 1.0
        return _connect_telnet(tuned)

    return _connect, _read_configuration


def _strip_ansi(text):
    """去掉 eNSP 控制台的 ANSI 光标序列与退格。"""
    return ANSI_RE.sub("", text).replace("\x08", "")


def _clean_config(text, command=TELNET_COMMAND):
    """去掉命令回显、分页残留行和尾部提示符，返回纯配置文本。"""
    text = _strip_ansi(text)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    for index, line in enumerate(lines[:6]):
        if line.strip().endswith(command):
            lines = lines[index + 1:]
            break

    # 分页标记可能和下一页首行粘在同一行（eNSP 常见），只去掉标记本身，
    # 保留标记前后的缩进与内容，不能整行丢弃。
    lines = [re.sub(r"^(\s*)---- More ----\s*", r"\1", line).rstrip() for line in lines]
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and PROMPT_RE.match(lines[-1].strip()):
        lines.pop()
    while lines and not lines[0].strip():
        lines.pop(0)
    return "\n".join(lines).rstrip("\n") + "\n"


def _drain_console_buffer(connection, seconds=0.5):
    """Console TCP 专用：读取并丢弃缓冲区残留，最多等待 seconds 秒。"""
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            chunk = connection.read_channel()
        except Exception:
            break
        if chunk:
            continue
        time.sleep(0.05)


def _is_console_command_error(text):
    """Console TCP 命令被拒绝/未识别的文本特征。"""
    if not isinstance(text, str) or not text:
        return False
    return "unrecognized command" in text.lower() or "Error:" in text


def _read_configuration(connection, command=TELNET_COMMAND, timeout=TELNET_READ_TIMEOUT):
    """读取完整配置；遇到 ---- More ---- 自动翻页，直到提示符出现。

    部分 eNSP 交换机拒绝 screen-length 0 temporary，必须能自行翻页；
    console_tcp 先清残留、再尝试带显式提示符的 send_command，失败/分页再手工翻页。
    """
    console_tcp = bool(getattr(connection, "console_tcp", False))
    if console_tcp:
        # Console 口不支持关分页，配置输出可能很长：抬高读超时，放慢翻页间隔。
        timeout = max(timeout, 180)
        page_sleep = 0.30

        # 预处理：连发两次回车，等待并丢弃 TCP 残留（脏回显、半包首字母）。
        connection.write_channel("\r\n")
        connection.write_channel("\r\n")
        time.sleep(0.5)
        _drain_console_buffer(connection)

        send_command = getattr(connection, "send_command", None)
        if callable(send_command):
            try:
                text = send_command(
                    command,
                    expect_string=r"[<>]",
                    strip_prompt=True,
                    strip_command=True,
                )
                if (isinstance(text, str) and text.strip()
                        and "---- More ----" not in text
                        and not _is_console_command_error(text)):
                    cleaned = _clean_config(text, command)
                    if cleaned.strip():
                        return cleaned
            except Exception:
                # 超时/不支持/命中分页都退回下面的手工翻页，不阻塞本机采集。
                pass

        text = ""
        for attempt in range(2):  # 首次 + 最多重试 1 次
            _drain_console_buffer(connection)
            # 逐字符发送，降低 eNSP TCP 粘包 / 丢首字母概率。
            for char in command + "\r\n":
                connection.write_channel(char)
                time.sleep(0.01)

            buffer = ""
            deadline = time.time() + timeout
            base_prompt = str(getattr(connection, "base_prompt", "") or "")
            while time.time() < deadline:
                chunk = connection.read_channel()
                if chunk:
                    buffer += chunk
                    if "---- More ----" in chunk:
                        connection.write_channel(" ")
                        time.sleep(0.10)
                else:
                    time.sleep(page_sleep)

                clean = _strip_ansi(buffer)
                last = clean.rstrip().splitlines()[-1].strip() if clean.strip() else ""
                if PROMPT_RE.match(last) and (not base_prompt or base_prompt in last):
                    text = _clean_config(buffer, command)
                    if not text.strip():
                        raise ValueError("设备返回的配置为空")
                    break
            else:
                raise TimeoutError("等待配置输出结束超时（%s 秒）" % timeout)

            if not _is_console_command_error(text):
                return text
            if attempt == 0:
                # 识别为命令未识别/设备报错：清缓冲后再试一次。
                _drain_console_buffer(connection)
        return text

    # VTY telnet / SSH 原有发送方式与节奏完全不变。
    connection.write_channel(command + "\r\n")
    buffer = ""
    deadline = time.time() + timeout
    base_prompt = str(getattr(connection, "base_prompt", "") or "")

    while time.time() < deadline:
        chunk = connection.read_channel()
        if chunk:
            buffer += chunk
            if "---- More ----" in chunk:
                connection.write_channel(" ")
        else:
            time.sleep(0.15)

        clean = _strip_ansi(buffer)
        last = clean.rstrip().splitlines()[-1].strip() if clean.strip() else ""
        # 要求 buffer 已包含命令回显才接受提示符匹配——
        # 否则残留提示符（<ARx>）会被误认为输出结束。
        cmd_echoed = command.split()[0] in clean if command else False
        if (cmd_echoed and PROMPT_RE.match(last)
                and (not base_prompt or base_prompt in last)):
            text = _clean_config(buffer, command)
            if not text.strip():
                raise ValueError("设备返回的配置为空")
            return text

    raise TimeoutError("等待配置输出结束超时（%s 秒）" % timeout)


def collect_telnet(item, read_timeout=TELNET_READ_TIMEOUT):
    """采集配置短会话：连接 → 取配置 → 立即关闭。

    保留本函数与 `_connect_telnet` 作为 mock.patch 打点入口，存量测试无需修改。
    返回 (text, error)；成功时 error 为 None。
    """
    name = item.get("name", "unknown")
    try:
        params = _telnet_params(item["conn"])
        outputs = transport.run_short_session(
            item,
            [TELNET_COMMAND],
            protocol="telnet",
            connect_fn=_connect_telnet,
            reader=_read_configuration,
            params=params,
            command_timeout=read_timeout,
        )
        return outputs[TELNET_COMMAND], None
    except Exception as error:
        transport.log_transport_error(
            name, "telnet", transport.classify_exception(error),
            "采集失败：%s: %s" % (type(error).__name__, error))
        return None, "Telnet 采集失败：%s: %s" % (type(error).__name__, error)


def _ssh_item(item):
    """剥离 protocol 字段，避免传给 netmiko 的 ConnectHandler。"""
    conn = {key: value for key, value in item["conn"].items() if key != "protocol"}
    return {"name": item["name"], "conn": conn}


def _call_backup_one(backup_one, item, backup_root):
    """兼容新旧 backup_one：支持 backup_dir 参数时重定向，否则保持旧调用。"""
    try:
        parameters = inspect.signature(backup_one).parameters
        supports_kw = ("backup_dir" in parameters
                       or any(param.kind == inspect.Parameter.VAR_KEYWORD
                              for param in parameters.values()))
    except (TypeError, ValueError):
        supports_kw = False
    if supports_kw:
        return backup_one(item, backup_dir=str(backup_root))
    return backup_one(item)


def collect_online(v10, item, out_dir, stamp, backup_dir=None):
    """在线采集：先校验协议，再按 protocol 路由到 Telnet 或 SSH 采集。

    backup_dir 由 run.py 重定向到 reports/{topo}/{stamp}/backup；
    未显式传入时保持 v10.BACKUP_DIR，兼容存量测试与旧调用。
    """
    conn = item["conn"]
    name = item.get("name", "unknown")
    try:
        protocol = transport.normalize_protocol(conn.get("protocol"))
    except transport.InvalidProtocolError as error:
        transport.log_transport_error(
            name, str(conn.get("protocol") or "ssh"), "协议非法", str(error))
        return None, None, "协议非法：%s" % error

    backup_root = Path(backup_dir) if backup_dir is not None else Path(v10.BACKUP_DIR)
    backup_root.mkdir(parents=True, exist_ok=True)

    if protocol == "telnet":
        text, error = collect_telnet(item)
        if error:
            return None, None, error
        identity = connection_id(conn)
        backup = backup_root / f"{identity}_config.txt"
        backup.write_text(text, encoding="utf-8")
        return text, write_snapshot(out_dir, identity, stamp, text), None

    ip = conn["ip"]
    if not _call_backup_one(v10.backup_one, _ssh_item(item), backup_root):
        return None, None, "备份失败"
    backup = backup_root / f"{ip}_config.txt"
    if not backup.exists():
        return None, None, "备份文件缺失"
    text = read_snapshot(backup)
    return text, write_snapshot(out_dir, ip, stamp, text), None


def reuse_snapshot(source, out_dir, ip, stamp):
    """离线复用：把源快照按本次 stamp 复制一份到本次目录。

    v1.2.3 之前 offline 不落快照，导致 diff 把全部设备判成"已移除设备"。
    """
    return write_snapshot(out_dir, ip, stamp, read_snapshot(source))


# ---------------------------------------------------------------- WP-SESSION 主链

# 只读命令白名单（巡检链路不得下发配置——AGENTS.md 硬约束 1）
CONSOLE_READONLY_PREFIXES = ("display", "ping", "tracert", "screen-length")


def _load_console_session():
    """加载 lab6_tools/console_session（WP-SESSION 只读桥）。

    隔离边界：core/ 的源码不出现 interactive_cmd 的 import 语句
    （save 等写能力工具留在 lab6_tools），主链逻辑在
    lab6_tools/console_session.py（只读白名单 + 跨进程文件锁
    + 六类结构化错误），核心链经本委托入口接入。
    """
    import sys
    lab6 = str(Path(__file__).resolve().parent.parent / "lab6_tools")
    if lab6 not in sys.path:
        sys.path.insert(0, lab6)
    import console_session
    return console_session


def console_lock_root(reports_root):
    """跨进程设备锁根目录（委托 console_session，锁名=连接键 ip_port）。"""
    return _load_console_session().console_lock_root(reports_root)


def collect_console(conn, commands, reports_root="reports",
                    timeout=30.0, lock_wait=30.0):
    """WP-SESSION 主链入口：eNSP Console Telnet 只读交互会话。

    委托 lab6_tools/console_session.collect_session（机制参照 ENSP-MCP
    console 方案，独立实现：标准库 socket + 纯 CR + 提示符状态机）；
    跨进程文件锁防多进程撞同一 Console 端口；连接失败产出结构化错误
    （端口拒绝 / 登录失败 / 提示符超时 / 会话断开），不静默失败。

    返回 (text, error)：成功时 error 为 None，text 为全部命令回显拼接。
    """
    session = _load_console_session()
    return session.collect_session(
        conn, commands, reports_root=reports_root,
        timeout=timeout, lock_wait=lock_wait)


def save_console(conn, reports_root="reports", timeout=60.0,
                 lock_wait=30.0):
    """WP-SESSION save 主链（ B：save busy 全链路不崩）。

    委托 lab6_tools/console_session.save_session（save_config 状态机：
    纯 CR / 逐轮 recv / 双确认 / busy 零 y 零重试结构化停报）；
    返回 {"ok", "status", "transcript"}。SAVE_BUSY 沿本入口 →
    executor.save_with_confirm → auto_dispatch/workflow 全链路传播，
    不误标成功、不误回滚；SAVE_VIA_GUI_REQUIRED 降级按批准口径处理。
    """
    session = _load_console_session()
    return session.save_session(
        conn, reports_root=reports_root, timeout=timeout,
        lock_wait=lock_wait)
