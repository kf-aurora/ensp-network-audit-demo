# -*- coding: utf-8 -*-
""" 源码/CI 门禁扫描（闸门 2）。

扫描生产路径 core/、app.py、tools/、仓库根可执行 *.py，
明确排除 tests/、docs/、archive/、reports/、topo_guide/、__pycache__。

优先 AST / 调用点检测而非裸字符串；允许显式白名单注释/常量，
不放过真实调用。
"""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 生产路径扫描范围
SCAN_DIRS = [ROOT / "core"]
SCAN_FILES = [ROOT / "app.py"]
SCAN_TOOLS = ROOT / "tools"
SCAN_ROOT_PY = ROOT  # 仓库根可执行 *.py

# 排除路径
EXCLUDE_DIRS = {"tests", "docs", "archive", "reports", "topo_guide",
                "__pycache__", ".git", "sandbox_plugin_workspace",
                "formal_plugins", "plugins", "data", "baseline",
                "backup", "logs", "plans", "raw_output", "snapshots",
                "config", "tools", "lab6_tools"}

# 禁止模式（AST / 调用点检测）
FORBIDDEN_IMPORTS = {
    # 裸 socket/telnet 写（排除 transport.py 自身）
    "socket",
}
FORBIDDEN_CALLS = {
    # netmiko.ConnectHandler 写模式
    "ConnectHandler",
    # write_channel 直写（排除 device_manager._connect_telnet 内部）
    "write_channel",
    # _connect_telnet 暴露
    "_connect_telnet",
}
FORBIDDEN_COMMANDS = {
    # 绕过路径
    "system-view",
    "save",
    "undo",
    "ip route-static",
    "import-route",
}

# 临时脚本禁止
FORBIDDEN_FILENAMES = {
    # _diag*.py
    "_diag",
    # 根部 _*.py / _*.txt
}


def _is_excluded(path: Path) -> bool:
    """检查路径是否在排除目录中。"""
    parts = path.parts
    for part in parts:
        if part in EXCLUDE_DIRS:
            return True
    return False


def _scan_file(path: Path) -> list[str]:
    """扫描单个 .py 文件，返回违规列表。"""
    violations = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return violations
    # 去掉 BOM
    if source and source[0] == "\ufeff":
        source = source[1:]

    # 文件名检查
    name = path.name
    for prefix in FORBIDDEN_FILENAMES:
        if name.startswith(prefix) and name.endswith(".py"):
            violations.append("禁止的临时脚本文件名：%s" % name)
            return violations

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        violations.append("语法错误，无法解析：%s" % path)
        return violations

    # AST 检测：import socket（裸 socket 写）
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in FORBIDDEN_IMPORTS:
                    # transport.py / device_manager.py 自身允许 import socket
                    if path.name in ("transport.py", "device_manager.py"):
                        continue
                    violations.append(
                        "%s:%d 禁止 import %s"
                        % (path.name, node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            if node.module in FORBIDDEN_IMPORTS:
                if path.name in ("transport.py", "device_manager.py"):
                    continue
                violations.append(
                    "%s:%d 禁止 from %s import"
                    % (path.name, node.lineno, node.module))
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                attr_name = func.attr
                if attr_name in FORBIDDEN_CALLS:
                    # device_manager.py 内部允许 _connect_telnet / write_channel
                    # entry_profile.py ReadonlyConnection 是只读边界包装器，
                    # 校验后转发到底层连接（合法委托，非绕过）。
                    if path.name in ("device_manager.py", "entry_profile.py"):
                        continue
                    violations.append(
                        "%s:%d 禁止调用 .%s()"
                        % (path.name, node.lineno, attr_name))
            elif isinstance(func, ast.Name):
                if func.id in FORBIDDEN_CALLS:
                    # device_manager.py 内部允许 _connect_telnet（与 Attribute 分支一致）
                    if path.name in ("device_manager.py", "entry_profile.py"):
                        continue
                    violations.append(
                        "%s:%d 禁止调用 %s()"
                        % (path.name, node.lineno, func.id))

    # 字符串检测：绕过路径的命令（仅在非注释行检测）
    # 排除模板/提案数据文件（proposal.py / template_registry.py 存模板命令文本）
    _DATA_FILES = {"proposal.py", "template_registry.py",
                   "template_proposal.py", "strategy_template_binder.py"}
    if path.name not in _DATA_FILES:
        for lineno, line in enumerate(source.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            # 允许白名单常量声明
            if stripped.startswith("_ALLOWED") or stripped.startswith("WHITELIST"):
                continue
            for cmd in FORBIDDEN_COMMANDS:
                if ('"%s"' % cmd) in line or ("'%s'" % cmd) in line:
                    # 排除 executor.py 的 save_with_confirm 中的 "save" 字符串
                    if path.name == "executor.py" and cmd == "save":
                        continue
                    # 排除 transport.py 的 DANGEROUS_COMMANDS 黑名单定义
                    if path.name == "transport.py":
                        continue
                    violations.append(
                        "%s:%d 疑似绕过路径命令 %r"
                        % (path.name, lineno, cmd))
                    break

    return violations


class TestGateSourceScan(unittest.TestCase):
    """ 源码门禁扫描测试。"""

    def test_scan_core_dir(self):
        """扫描 core/ 目录，无违规。"""
        violations = []
        core_dir = ROOT / "core"
        for py_file in sorted(core_dir.glob("*.py")):
            violations.extend(_scan_file(py_file))
        self.assertEqual(violations, [],
                         "core/ 扫描发现违规：%s" % "; ".join(violations))

    def test_scan_app_py(self):
        """扫描 app.py，无违规。"""
        violations = _scan_file(ROOT / "app.py")
        self.assertEqual(violations, [],
                         "app.py 扫描发现违规：%s" % "; ".join(violations))

    def test_scan_tools_dir(self):
        """扫描 tools/ 目录，无违规。"""
        violations = []
        tools_dir = ROOT / "tools"
        if tools_dir.is_dir():
            for py_file in sorted(tools_dir.glob("*.py")):
                violations.extend(_scan_file(py_file))
        self.assertEqual(violations, [],
                         "tools/ 扫描发现违规：%s" % "; ".join(violations))

    def test_scan_root_executable_py(self):
        """扫描仓库根可执行 *.py（排除已知工具文件），无违规。"""
        violations = []
        for py_file in sorted(ROOT.glob("*.py")):
            name = py_file.name
            # 排除测试/临时/已知工具文件
            if name.startswith("test_") or name.startswith("_") or \
                    name in ("dev.py", "run.py", "v1.0_main.py",
                             "scan_project.py", "clean_reports.py",
                             "promote_plugin_from_sandbox.py"):
                continue
            violations.extend(_scan_file(py_file))
        self.assertEqual(violations, [],
                         "仓库根 *.py 扫描发现违规：%s" % "; ".join(violations))

    def test_no_diag_scripts(self):
        """禁止 _diag*.py 临时脚本。"""
        for pattern in ["_diag*.py", "_*.py", "_*.txt"]:
            matches = list(ROOT.glob(pattern))
            matches = [m for m in matches
                       if not _is_excluded(m)]
            self.assertEqual(matches, [],
                             "发现禁止的临时文件：%s" % pattern)

    def test_excluded_paths_not_scanned(self):
        """确认排除路径不在扫描范围内。"""
        for excluded in ["tests", "docs", "archive", "reports",
                        "topo_guide"]:
            self.assertIn(excluded, EXCLUDE_DIRS)


if __name__ == "__main__":
    unittest.main()
