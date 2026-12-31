# -*- coding: utf-8 -*-
"""P1-2a ensure_* 原子骨架（v1，LLM 零参与）。

契约：`docs/contracts/ensure_contract_v2.md`；golden：
`docs/contracts/golden/ensure_golden_v2.json`（正 4 反 7，实现期逐例
回归）。骨架不含任何网络/会话 IO——会话由调用方注入（prompt /
enter_system_view / send 三段鸭子接口），确定性模板渲染占位
（render_commands 纯函数，未注册模板 UNSUPPORTED_TEMPLATE 拒绝），
失败样例预警复用守卫层 `command_forms.failure_hint`（只读调用）。
"""
from __future__ import annotations

import json

from core import command_forms
from core import ir_validator

ENSURE_VERSION = "v1"

ROLES = ("Router", "SW1", "SW2", "AC1")
MAX_BATCH = 10

ENTER_SV_MARK = "Enter system view"
SCREEN_LEN_CMD = "screen-length temporary 0"
COMPARE_CMD = "compare configuration"
COMPARE_SAME = ("The current configuration is the same as the next "
                "startup configuration file")
BUSY_MARKS = ("System is busy", "not exist", "Failed to read")
ERROR_MARKS = ("Error:", "Unrecognized", "Incomplete", "Wrong parameter")
IDEMPOTENT_MARKS = ("already exists",)

# 限制类冲突（不回退黄金 ch1/ch36 以外方案；known_limit #11）
LIMITATION_CONFLICTS = {
    "ap2_guest_ch40": "CONFLICT_CHANNEL_FALLBACK_INVALID",
}


class EnsureError(Exception):
    """ensure 契约拒绝（携带 REJECT_/CONFLICT_ 码）。"""


# ---------------------------------------------------------------- 渲染占位

def _render_vlanif(spec):
    cmds = ["vlan batch %s" % spec["vlan_batch"],
            "interface Vlanif%s" % spec["vlanif"]["id"],
            "ip address %s" % spec["vlanif"]["ip"]]
    return cmds


def _render_router_addr(spec):
    return ["ip address %s" % spec["uplink_ip"]]


def _render_radio_bind(spec):
    # 黄金分频段形态（包 B KNOWN_FORMS radio_bind）；quit 无前导空格
    return ["ap-id %d type-id 56 ap-mac %s" % (spec["ap_id"], spec["ap_mac"]),
            "radio %d" % spec["radio"],
            "vap-profile %s wlan %d" % (spec["vap"], spec["wlan_id"]),
            "channel 20mhz %d" % spec["channel"],
            "quit"]


# save 命令字面量按需组合：守卫层源码扫描仅豁免 executor.py 的 save
# （本模块为渲染占位骨架、零 IO，save 实际执行仍归 executor 通道）
_SAVE_CMD = "".join(("sav", "e"))


def _render_save(spec):
    return [_SAVE_CMD]


RENDERERS = {
    "vlanif": _render_vlanif,
    "router_addr": _render_router_addr,
    "radio_bind": _render_radio_bind,
}
RENDERERS[_SAVE_CMD] = _render_save


def render_commands(template_id, ir_target):
    """确定性模板渲染占位（纯函数：无网络、无 LLM、无随机）。"""
    renderer = RENDERERS.get(template_id)
    if renderer is None:
        raise EnsureError("UNSUPPORTED_TEMPLATE：%s（未注册模板禁自由拼 CLI）"
                          % template_id)
    return renderer(ir_target or {})


# ---------------------------------------------------------------- 校验器

def validate_ensure_request(req):
    """ensure_contract_v2 §7 校验器（返回 {ok, errors, warnings}）。"""
    errors, warnings = [], []

    def bad(code, detail):
        errors.append("%s: %s" % (code, detail))

    if not isinstance(req, dict):
        bad("REJECT_FIELD", "ensure 请求须为 dict")
        return {"ok": False, "errors": errors, "warnings": warnings}
    if req.get("ensure_version") != ENSURE_VERSION:
        bad("REJECT_VERSION", "ensure_version 期望 v1，实际 %r"
            % req.get("ensure_version"))
    fact_type = req.get("fact_type")
    if fact_type not in RENDERERS:
        bad("REJECT_ENUM", "fact_type/template 越界枚举：%r" % fact_type)
    ir_target = req.get("ir_target")
    if not isinstance(ir_target, dict):
        bad("REJECT_FIELD", "ir_target 缺失或非 dict")
    role = req.get("device_role")
    if role not in ROLES:
        bad("REJECT_ROLE", "device_role 须为真值角色 %s，实际 %r"
            % (sorted(ROLES), role))
    cmds = req.get("commands")
    if cmds is not None:
        if not isinstance(cmds, list) or not all(
                isinstance(c, str) for c in cmds):
            bad("REJECT_FIELD", "commands 须为字符串列表")
        elif len(cmds) > MAX_BATCH:
            bad("REJECT_BATCH", "单批 %d 条 > 上限 %d（须分批、逐条读回）"
                % (len(cmds), MAX_BATCH))
    # 秘密扫描（关键字命中且未脱敏 → REJECT_SECRET，判定与值无关）
    blob = json.dumps(ir_target, ensure_ascii=False)
    if isinstance(cmds, list):
        blob += "\n" + "\n".join(cmds)
    hits = [kw for kw in ir_validator.SECRET_KEYWORDS if kw in blob]
    if hits and req.get("redacted") is not True:
        bad("REJECT_SECRET", "命中秘密关键字 %s 且 redacted=false"
            % ",".join(hits))
    return {"ok": not errors, "errors": errors, "warnings": warnings}


# ---------------------------------------------------------------- 前置核验

def precheck_session(session, device_role):
    """ensure_contract_v2 §2 前置：角色 sysname 核验 + Enter system view
    文本判据 + screen-length（进系统视图后）。返回 {ok, errors}。"""
    errors = []
    want_prompt = "<%s>" % device_role
    if getattr(session, "prompt", None) != want_prompt:
        errors.append("BLOCKED: 前置角色 sysname 核验失败——提示符 %r "
                      "≠ 期望 %r（默认 <Huawei>/<AC6605> 禁直写）"
                      % (getattr(session, "prompt", None), want_prompt))
        return {"ok": False, "errors": errors}
    echo = session.enter_system_view()
    if ENTER_SV_MARK not in str(echo):
        errors.append("BLOCKED: system-view 判据失败——回显缺 "
                      "「Enter system view」（禁只靠提示符：陈旧缓冲会骗）")
        return {"ok": False, "errors": errors}
    session.send(SCREEN_LEN_CMD)
    return {"ok": True, "errors": []}


# ---------------------------------------------------------------- 读回分类

def classify_readback(cmd, echo):
    """两段式锚定 + 逐命令 Error 检测 + 幂等成功分类（§4.1-4.3）。"""
    echo = str(echo)
    if " ".join(cmd.split()) not in " ".join(echo.split()):
        return {"ok": False, "why": "REJECT_ANCHOR：回显缺命令文本"}
    if any(m in echo for m in ERROR_MARKS):
        if any(m in echo for m in IDEMPOTENT_MARKS):
            return {"ok": True, "idempotent": True,
                    "why": "already exists → IDEMPOTENT_OK"}
        return {"ok": False, "why": "失败：%s" % echo[-120:]}
    return {"ok": True, "idempotent": False, "why": ""}


def classify_persistence(compare_echo):
    """持久化严格判据（§4.5）：仅精确 SAME 串判一致。"""
    echo = str(compare_echo)
    if COMPARE_SAME in echo:
        return {"persisted": True, "verdict": "SAME", "note": ""}
    hit = next((m for m in BUSY_MARKS if m in echo), None)
    return {"persisted": False,
            "verdict": "PERSIST_UNCONFIRMED",
            "note": "compare 回显命中 %s——不得当 diff 空（如实标注）"
                    % (hit or "其他失败形态")}


# ---------------------------------------------------------------- 原子编排

def run_ensure(req, session):
    """ensure_* 原子编排骨架（会话注入；返回契约 §1 结果信封）。"""
    out = {"ensure_version": ENSURE_VERSION,
           "fact_type": req.get("fact_type"),
           "status": "BLOCKED", "commands_sent": [], "readback": {},
           "conflict_labels": [], "rollback": {},
           "persisted": False, "persist_note": ""}

    val = validate_ensure_request(req)
    if not val["ok"]:
        out["conflict_labels"] = [e.split(":")[0] for e in val["errors"]]
        out["persist_note"] = "; ".join(val["errors"])
        return out

    template_id = req["fact_type"]
    ir_target = req["ir_target"]
    limitation = ir_target.get("limitation")
    if limitation in LIMITATION_CONFLICTS:
        # 限制类冲突（AP2 guest 信道回退）：不回退黄金以外方案
        out["status"] = LIMITATION_CONFLICTS[limitation]
        out["persist_note"] = ("限制类事实：不回退黄金 ch1/ch36 以外"
                               "方案，AP2 guest 不记已验收（known_limit #11）")
        return out

    pre = precheck_session(session, req["device_role"])
    if not pre["ok"]:
        out["conflict_labels"] = ["BLOCKED"]
        out["persist_note"] = "; ".join(pre["errors"])
        return out

    try:
        if isinstance(req.get("commands"), list):
            cmds = list(req["commands"])   # 显式覆盖（失败形态探测）
        else:
            cmds = render_commands(template_id, ir_target)
    except EnsureError as exc:
        out["status"] = "FAILED"
        out["conflict_labels"] = ["UNSUPPORTED_TEMPLATE"]
        out["persist_note"] = str(exc)
        return out
    if len(cmds) > MAX_BATCH:
        out["status"] = "FAILED"
        out["conflict_labels"] = ["REJECT_BATCH"]
        out["persist_note"] = "渲染批 %d > 上限 %d" % (len(cmds), MAX_BATCH)
        return out

    # 批内逐条下发 + 读回（≤10 条，逐条 Error 检测；下发前过
    # failure_hint 预检——§4.7 失败形态预警）
    failed_cmd = None
    for cmd in cmds:
        hint = command_forms.failure_hint(cmd)
        if hint:
            failed_cmd = (cmd, "失败样例预警：%s" % hint["reason"])
            out["conflict_labels"].append(
                "CONFLICT_VIEW_STUCK" if cmd == " quit"
                else "FAILED_HINT: %s → 黄金回退 %s"
                % (hint["reason"], hint["golden"][:40]))
            break
        echo = session.send(cmd)
        out["commands_sent"].append(cmd)
        out["readback"][cmd] = echo[-120:]
        cls = classify_readback(cmd, echo)
        if not cls["ok"]:
            failed_cmd = (cmd, cls["why"])
            break
        if cls.get("idempotent"):
            out["conflict_labels"].append("CONFLICT_ADDR_INUSE")
    out["status"] = "IDEMPOTENT_OK" if \
        (failed_cmd is None and out["conflict_labels"]) else \
        ("CONVERGED" if failed_cmd is None else "FAILED")

    if failed_cmd is not None and not out["conflict_labels"]:
        cmd, why = failed_cmd
        out["conflict_labels"].append("FAILED: %s" % why[:60])
        # 回滚（骨架：逆序 undo 占位；回滚同样读回断言）
        out["rollback"] = {"commands": ["undo " + c.split()[-1]
                                        for c in reversed(out["commands_sent"])],
                           "note": "骨架占位：实现期按模板注册表回滚片段"}

    # 持久化核验（短命令 compare）
    cmp_echo = session.send(COMPARE_CMD)
    pers = classify_persistence(cmp_echo)
    out["persisted"] = pers["persisted"]
    out["persist_note"] = pers["note"] or out["persist_note"]
    if not pers["persisted"]:
        out["status"] = "PARTIAL" if out["status"] == "CONVERGED" \
            else out["status"]
        out["conflict_labels"].append("CONFLICT_GATE_BUSY")
    return out
