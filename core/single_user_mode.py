# -*- coding: utf-8 -*-
"""单用户调试模式开关（ADR：见 project_A_enhance/DECISIONS.md）。

环境变量 ENSP_SINGLE_USER_MODE（默认关闭）：
- 关闭：严格 creator != approver，create_approval 强制拒绝自批；
- 开启：允许同一物理账号承担 creator / approver 两个逻辑角色，
  每条**新**审计记录 payload 写入 single_user_mode: true
  （不改历史记录；链式摘要口径在写入与重算两侧同条件加键，保持一致）。

生产多用户环境必须保持关闭。审计证据完整保留，不篡改历史记录。
"""
import os

ENV_NAME = "ENSP_SINGLE_USER_MODE"
TRUTHY = ("1", "true", "yes", "on")


def is_single_user_mode():
    """读取开关；缺省关闭（fail-closed）。"""
    return str(os.environ.get(ENV_NAME, "")).strip().lower() in TRUTHY


def single_user_payload():
    """新审计记录附加标记（仅当开关开启时由调用方合并）。"""
    return {"single_user_mode": True}
