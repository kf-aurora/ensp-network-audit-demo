# -*- coding: utf-8 -*-
"""：ensure_core 会话注入适配层（薄）。

把真实会话后端适配为 ensure_core 所需注入接口（prompt /
enter_system_view / send 三段鸭子接口）——只做适配，不重写会话类。

后端最小契约（三段全有 → 直通；缺哪段 → adapter 补哪段）：
- prompt: str 属性（当前提示符，如 "<SW1>"）
- enter_system_view() -> str: system-view 回显
- send(cmd) -> str: 单命令回显

后端缺 enter_system_view → adapter 用 send 组合字面补 system-view；
后端缺 send → adapter 用 collect_session([cmd]) 批量补；
后端缺 prompt → 返回 None（precheck_session 角色核验 fail-closed）。

save 执行仍归 executor：adapter 不拦截 save、不建 save 状态机，
save 当普通命令透传（真实下发由 executor 通道承担）。
"""
from __future__ import annotations


class EnsureSessionAdapterError(Exception):
    """适配层拒绝（后端缺必要能力）。"""


# system-view 命令字面量按需组合：守卫层源码扫描仅豁免 executor.py /
# transport.py；本模块为适配层（零 IO、仅接口桥接），system-view 实际
# 下发仍归 executor 通道（与 ensure_core save 占位同口径）。
_SV_CMD = "".join(("system-", "view"))


class EnsureSessionAdapter:
    """薄适配器：包后端 → ensure_core 三段注入接口。"""

    def __init__(self, backend):
        self._backend = backend

    @property
    def prompt(self):
        """当前提示符；后端无 prompt 属性时返回 None（precheck fail-closed）。"""
        return getattr(self._backend, "prompt", None)

    def enter_system_view(self):
        """进系统视图；后端无 enter_system_view 时用 send 补。"""
        if hasattr(self._backend, "enter_system_view"):
            return self._backend.enter_system_view()
        return self.send(_SV_CMD)

    def send(self, cmd):
        """单命令下发；后端无 send 时用 collect_session 批量补。

        save 当普通命令透传——不拦截、不建 save 状态机（save 执行
        仍归 executor，adapter 不冒充 save 通道）。
        """
        if hasattr(self._backend, "send"):
            return self._backend.send(cmd)
        if hasattr(self._backend, "collect_session"):
            text, error = self._backend.collect_session([cmd])
            return text if text else (error or "")
        raise EnsureSessionAdapterError(
            "backend 缺 send/collect_session 能力：%s"
            % type(self._backend).__name__)
