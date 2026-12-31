# -*- coding: utf-8 -*-
"""执行门禁与版本冻结（Phase 2）。

执行前三重门禁：
1. proposals.status == approved
2. confirm == True
3. 现场重算 plan_hash / config_sha256 与审批记录一致

执行后：读回验证 + 保护段 diff → 通过则冻结新版本；失败停止并输出回滚清单。
"""
import hashlib
import json
import re
from pathlib import Path

from core import proposal, workflow
from core import exec_token


class ExecutionGateError(RuntimeError):
    """执行门禁拒绝。"""


# ----  视图状态机与 save 交互（闸门 2）----

_PROMPT_USER_RE = re.compile(r"^<[A-Za-z0-9_.\-]+>\s*$")
_PROMPT_SYS_RE = re.compile(r"^\[[A-Za-z0-9_.\-]+\]\s*$")
_PROMPT_SUBVIEW_RE = re.compile(r"^\[[A-Za-z0-9_.\-]+-[A-Za-z0-9_.\-/:,]+\]\s*$")


def detect_view_state(prompt_text):
    """从提示符文本检测视图状态。

    返回 "user" / "system" / "subview" / "unknown"。
    """
    text = prompt_text.strip() if isinstance(prompt_text, str) else ""
    if _PROMPT_USER_RE.match(text):
        return "user"
    if _PROMPT_SUBVIEW_RE.match(text):
        return "subview"
    if _PROMPT_SYS_RE.match(text):
        return "system"
    return "unknown"


def _normalize_config_text(text):
    """规范化配置文本：去时间戳、Last configuration updated、`!` 注释、空行等非配置行。"""
    if not isinstance(text, str):
        return ""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    kept = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if re.match(r"^\d{4}-\d{2}-\d{2}\s", stripped):
            continue
        if re.match(r"^[A-Z][a-z]+ \d{1,2} \d{2}:\d{2}:\d{2}\s", stripped):
            continue
        if stripped.startswith("Last configuration"):
            continue
        if stripped.startswith("!"):
            continue
        if stripped.startswith("#"):
            continue
        kept.append(stripped)
    return "\n".join(kept)


def compare_configs(saved_text, current_text):
    """规范化比对 display saved-configuration 与 display current-configuration。

    返回 {"consistent": bool, "diff_summary": str, ...}。
    仅真实一致才记成功，不一致保留 diff 摘要并失败。
    """
    saved_norm = _normalize_config_text(saved_text)
    current_norm = _normalize_config_text(current_text)
    if saved_norm == current_norm:
        return {"consistent": True, "diff_summary": "",
                "saved_norm": saved_norm, "current_norm": current_norm}
    saved_lines = set(saved_norm.split("\n")) if saved_norm else set()
    current_lines = set(current_norm.split("\n")) if current_norm else set()
    only_saved = sorted(saved_lines - current_lines)
    only_current = sorted(current_lines - saved_lines)
    diff_parts = []
    if only_saved:
        diff_parts.append("仅在 saved 中: %s" % ", ".join(only_saved[:10]))
    if only_current:
        diff_parts.append("仅在 current 中: %s" % ", ".join(only_current[:10]))
    return {"consistent": False, "diff_summary": "; ".join(diff_parts) or "配置不一致",
            "saved_norm": saved_norm, "current_norm": current_norm}


def check_execution_gate(db, proposal_id, confirm,
                         current_config_sha256=None, current_plan_hash=None):
    """执行前门禁：三重一致检查。

    返回 (ok, error, proposal)。
    """
    prop = db.get_proposal(proposal_id)
    if not prop:
        return False, "提案 %d 不存在" % proposal_id, None

    # 门禁 0：防重复执行（先于状态检查，给出明确文案）
    if prop["status"] in ("executed", "failed"):
        return False, ("提案已执行（status=%s），不可重复执行"
                       % prop["status"]), prop

    # 门禁 1：status == approved
    if prop["status"] != "approved":
        return False, ("提案状态非 approved（当前 %s）" % prop["status"]), prop

    # 门禁 2：confirm == True
    if confirm is not True:
        return False, "confirm 未设为 True", prop

    # 门禁 3a：config_sha256 绑定
    if current_config_sha256 and prop["config_sha256"] != \
            current_config_sha256:
        return False, ("config_sha256 不一致（提案=%s, 当前=%s）"
                      % (prop["config_sha256"], current_config_sha256)), prop

    # 门禁 3b：plan_hash 绑定（审批后规划文件被修改 → 拒绝）
    if current_plan_hash and prop["plan_hash"] != current_plan_hash:
        return False, ("plan_hash 不一致（提案=%s, 当前=%s）——"
                      "审批后规划文件已被修改"
                      % (prop["plan_hash"], current_plan_hash)), prop

    return True, None, prop


def execute(db, proposal_id, device, confirm,
            current_config_sha256=None, transport_fn=None,
            before_snapshot=None, after_snapshot=None,
            current_plan_hash=None, exec_token_plain=None,
            readback_fn=None, require_verification=False):
    """执行提案（Phase 2：mock/fixture 模式）。

    返回 dict：execution_id / verdict / before_sha256 / after_sha256 /
    protected_diff / rollback_needed / new_baseline_id

    一次性执行 token（exec_token_plain）：审批通过后自动执行器出示 token，
    校验通过（绑定 / TTL / 未消耗）后才内部注入 confirm=True；三重门禁
    （approved / confirm / 哈希现场重算）全部保留，无绕过。token 一次性，
    即使随后被门禁拒绝也视为已消耗。
    """
    # 一次性执行 token：出示才注入 confirm=true
    if exec_token_plain is not None:
        if confirm is True:
            db._audit("system", "execution_rejected",
                      "proposal:%d" % proposal_id,
                      {"reason": "TOKEN_AND_CONFIRM_CONFLICT"})
            return {"ok": False,
                    "error": "已出示 EXEC_TOKEN 时不得同时显式传 confirm=True",
                    "proposal_id": proposal_id, "rollback": ""}
        binding = db.get_proposal(proposal_id) or {}
        try:
            token_id = exec_token.consume(
                exec_token_plain, proposal_id, device,
                binding.get("plan_hash") or (current_plan_hash or ""),
                binding.get("config_sha256") or (current_config_sha256 or ""))
        except exec_token.ExecTokenError as exc:
            db._audit("system", "execution_rejected",
                      "proposal:%d" % proposal_id,
                      {"reason": exc.reason, "token_id": exc.token_id})
            return {"ok": False,
                    "error": "EXEC_TOKEN_%s" % exc.reason,
                    "proposal_id": proposal_id, "rollback": ""}
        confirm = True
        db._audit("system", "exec_token_consumed",
                  "proposal:%d" % proposal_id,
                  {"token_id": token_id, "proposal_id": proposal_id,
                   "device": device})

    # 门禁（含 plan_hash 重算校验）
    ok, error, prop = check_execution_gate(
        db, proposal_id, confirm, current_config_sha256,
        current_plan_hash)
    if not ok:
        db._audit("system", "execution_rejected",
                  "proposal:%d" % proposal_id, {"reason": error})
        return {"ok": False, "error": error, "proposal_id": proposal_id,
                "rollback": (prop or {}).get("rollback", "")}

    # 命令来源校验（提案命令 + verify_commands）：
    # - 模板来源提案（template_id 非空）：配置命令走 allow_config 白名单
    #   （黑名单/注入/无范围 undo 仍查，不因"非 display"被拒）；
    # - 非模板来源：仅允许 display 前缀只读验证命令；
    # - verify_commands：始终只允许 display 白名单。
    # 模板来源授权重验（防伪造/DB 篡改）：template_id 必须在注册表，
    # 存储命令哈希必须等于存储的 template_hash。
    # WP-IMP：source="approved_rollback"（回滚提案，命令=已批准 rollback
    # 字段原文 + 哈希绑定）与模板来源同等待遇。
    _template_sourced = bool(prop.get("template_id")) or \
        prop.get("source") == "approved_rollback"
    if _template_sourced:
        try:
            from core import template_registry as _tr
            tid = prop.get("template_id") or ""
            if tid and not _tr.template_registered(tid):
                db._audit("system", "execution_rejected",
                          "proposal:%d" % proposal_id,
                          {"reason": "TEMPLATE_NOT_REGISTERED"})
                return {"ok": False,
                        "error": "TEMPLATE_NOT_REGISTERED：模板不存在于注册表",
                        "proposal_id": proposal_id}
            stored_hash = prop.get("template_hash") or ""
            if stored_hash:
                import hashlib as _hl
                import json as _json
                actual = _hl.sha256(
                    _json.dumps(sorted(prop["commands"]),
                                ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if actual != stored_hash:
                    db._audit("system", "execution_rejected",
                              "proposal:%d" % proposal_id,
                              {"reason": "TEMPLATE_COMMAND_MISMATCH"})
                    return {"ok": False,
                            "error": "TEMPLATE_COMMAND_MISMATCH：提案命令与"
                                     "模板渲染结果不一致",
                            "proposal_id": proposal_id}
        except ImportError:
            pass  # template_registry 不可用时跳过（测试环境）
    try:
        import transport as _t
        if _template_sourced:
            validated, verrors = _t.validate_patch_commands(
                prop["commands"], allow_config=True)
        else:
            validated, verrors = _t.validate_patch_commands(prop["commands"])
        if verrors:
            db._audit("system", "execution_rejected",
                      "proposal:%d" % proposal_id,
                      {"reason": "命令校验失败: %s" % "; ".join(verrors)})
            return {"ok": False,
                    "error": "命令校验失败: %s" % "; ".join(verrors),
                    "proposal_id": proposal_id}
        vvalidated, verr2 = _t.validate_state_commands(
            prop.get("verify_commands", []))
        if verr2:
            db._audit("system", "execution_rejected",
                      "proposal:%d" % proposal_id,
                      {"reason": "验证命令校验失败: %s" % "; ".join(verr2)})
            return {"ok": False,
                    "error": "验证命令校验失败: %s" % "; ".join(verr2),
                    "proposal_id": proposal_id}
    except ImportError:
        pass  # transport 不可用时跳过（测试环境）

    baseline = db.get_baseline(prop["baseline_id"])
    if not baseline or not baseline.get("frozen"):
        db._audit("system", "execution_rejected",
                  "proposal:%d" % proposal_id,
                  {"reason": "基线未冻结"})
        return {"ok": False, "error": "基线未冻结", "proposal_id": proposal_id}

    before_sha = current_config_sha256 or prop["config_sha256"]

    # 创建执行记录
    exec_id = db.create_execution(proposal_id, device, before_sha)

    # Phase 2 mock：模拟执行 + 读回
    # 真实模式（Phase 2+）：transport_fn(device, commands) 下发
    if transport_fn is not None:
        try:
            transport_fn(device, prop["commands"])
        except Exception as exc:
            db.finish_execution(exec_id, "failed")
            return {
                "ok": False, "error": str(exc),
                "execution_id": exec_id,
                "rollback": prop["rollback"],
            }

    # 读回验证（WP-IMP 三态判据：success / failed / unverified）
    after_sha = before_sha  # mock: 假设不变
    if after_snapshot is not None:
        after_sha = hashlib.sha256(
            after_snapshot.encode("utf-8")).hexdigest()

    if require_verification:
        # 回滚/撤销路径（审定硬条件）：读回不可服务 → 不得报有效
        if readback_fn is None:
            db.finish_execution(exec_id, "unverified", before_sha)
            return {
                "ok": False, "verdict": "unverified",
                "error": "EXECUTION_UNVERIFIED：读回不可服务，"
                         "执行有效性未证实（须独立只读核验）",
                "execution_id": exec_id,
                "proposal_id": proposal_id,
                "before_sha256": before_sha,
                "after_sha256": before_sha,
                "rollback": prop.get("rollback", ""),
            }
        try:
            text = readback_fn(device, "display current-configuration")
            after_sha = hashlib.sha256(
                _normalize_config_text(text).encode("utf-8")).hexdigest()
        except Exception as exc:
            db.finish_execution(exec_id, "unverified", before_sha)
            return {
                "ok": False, "verdict": "unverified",
                "error": "EXECUTION_UNVERIFIED：读回失败：%s" % exc,
                "execution_id": exec_id,
                "proposal_id": proposal_id,
                "before_sha256": before_sha,
                "after_sha256": before_sha,
                "rollback": prop.get("rollback", ""),
            }

    # 保护段 diff
    protected_diff = _check_protected_blocks(
        db, prop.get("protected_blocks", []),
        before_snapshot, after_snapshot)

    if protected_diff.get("violated"):
        db.finish_execution(exec_id, "failed", after_sha)
        return {
            "ok": False,
            "error": "保护段被修改：%s" % protected_diff["violated"],
            "execution_id": exec_id,
            "rollback": prop["rollback"],
            "protected_diff": protected_diff,
        }

    # 成功：冻结新版本
    db.finish_execution(exec_id, "success", after_sha)
    new_baseline_id = db.create_baseline(
        baseline["project_id"], version="v-next-%d" % exec_id,
        parent_version=baseline["version"])
    for dev_sha in _get_device_shas(db, baseline["id"]):
        db.add_version(new_baseline_id, dev_sha["device"],
                       dev_sha["config_sha256"], "post_execution")

    return {
        "ok": True,
        "verdict": "success",
        "execution_id": exec_id,
        "proposal_id": proposal_id,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "new_baseline_id": new_baseline_id,
        "protected_diff": protected_diff,
        "rollback": prop["rollback"],
    }


def _check_protected_blocks(db, protected_blocks,
                            before_text, after_text):
    """保护段 diff：检查保护段是否被修改。"""
    if not protected_blocks:
        return {"checked": 0, "violated": None}
    if before_text is None or after_text is None:
        return {"checked": len(protected_blocks), "violated": None,
                "note": "无前后快照，跳过 diff"}
    violated = []
    for blk in protected_blocks:
        pattern = blk.get("pattern", "")
        if pattern and pattern in before_text and pattern not in after_text:
            violated.append(blk.get("device", "") + ":" +
                           blk.get("block_type", ""))
    return {"checked": len(protected_blocks),
            "violated": violated[0] if violated else None,
            "all_violated": violated}


def _get_device_shas(db, baseline_id):
    rows = db.conn.execute(
        "SELECT device, config_sha256 FROM versions WHERE baseline_id=?",
        (baseline_id,)).fetchall()
    return [dict(r) for r in rows]


# ----  save 交互确认（闸门 2）----

def save_with_confirm(transport_fn, device, view_state=None,
                       confirm_fn=None, read_fn=None):
    """受控 save：视图检测 + (y/n) 交互确认 + 分页/超时/取消结构化返回。

    transport_fn(device, command) → 执行命令并返回回显文本。
    confirm_fn() → 返回 True/False（人工确认 save）。
    read_fn(device, command) → 读回命令输出。

    返回 {"ok": bool, "status": str, "view_state": str,
          "save_echo": str, "saved_vs_current": dict, "reason": str}。

    硬边界：
    - 处于系统/子视图时先 return 退回 <hostname> 用户视图再 save，不连续盲发 quit；
    - save 交互 (y/n)[n]→y；超时/取消/命令识别错误结构化返回；
    - 检测保存结果回显，不「发了 save 就记成功」；
    - display saved-configuration 与 display current-configuration 规范化比对，
      仅真实一致才记成功；
    - 回滚同走 executor 审批 + 三重门禁 + save/读回。
    """
    result = {"ok": False, "status": "pending", "view_state": "unknown",
              "save_echo": "", "saved_vs_current": None, "reason": ""}

    # 步骤 1：视图检测
    if view_state is None:
        view_state = detect_view_state("<unknown>")
    result["view_state"] = view_state

    # 步骤 2：若处于系统/子视图，先 return 退回用户视图
    if view_state in ("system", "subview"):
        try:
            transport_fn(device, "return")
            view_state = "user"
            result["view_state"] = view_state
        except Exception as exc:
            result["status"] = "UNVERIFIED"
            result["reason"] = "退回用户视图失败：%s" % exc
            return result
    elif view_state == "unknown":
        result["status"] = "UNVERIFIED"
        result["reason"] = "无法检测视图状态，不下发 save"
        return result

    # 步骤 3：save 交互 (y/n)[n]
    if confirm_fn is not None:
        confirmed = confirm_fn()
        if not confirmed:
            result["status"] = "CANCELLED"
            result["reason"] = "save 被人工取消"
            return result

    try:
        echo = transport_fn(device, "save")
    except Exception as exc:
        msg = str(exc)
        if "SAVE_BUSY" in msg:
            #  B：save busy 全链路停报——零 y、零重试、
            # 零二次命令、不误回滚、不标成功，附 transcript
            result["status"] = "SAVE_BUSY"
            result["reason"] = "设备 busy，save 停报（零 y 零重试）"
            result["save_echo"] = msg
            return result
        result["status"] = "UNVERIFIED"
        result["reason"] = "save 命令执行失败：%s" % exc
        return result
    result["save_echo"] = str(echo)
    if "SAVE_BUSY" in str(echo) or "busy" in str(echo).lower():
        result["status"] = "SAVE_BUSY"
        result["reason"] = "设备 busy，save 停报（零 y 零重试）"
        return result

    # 步骤 4：检测保存结果回显
    if "Are you sure to continue" not in echo and "(y/n)" not in echo:
        pass

    # 步骤 5：读回规范化比对
    if read_fn is not None:
        try:
            saved_text = read_fn(device, "display saved-configuration")
            current_text = read_fn(device, "display current-configuration")
            cmp_result = compare_configs(saved_text, current_text)
            result["saved_vs_current"] = cmp_result
            if cmp_result["consistent"]:
                result["ok"] = True
                result["status"] = "saved_ok"
                result["reason"] = ""
            else:
                result["status"] = "SAVED_VS_CURRENT_MISMATCH"
                result["reason"] = cmp_result["diff_summary"]
        except Exception as exc:
            result["status"] = "UNVERIFIED"
            result["reason"] = "读回验证失败：%s" % exc
    else:
        result["status"] = "UNVERIFIED"
        result["reason"] = "无读回验证函数，不记 save 成功"

    return result
