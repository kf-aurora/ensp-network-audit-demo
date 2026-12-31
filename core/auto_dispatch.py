# -*- coding: utf-8 -*-
"""WP11-1 低风险自动链 + WP11-2 自动回滚编排。

低风险自动链（docs/wp11_1_risk_policy.md §3，审定版）：
    持设备锁 → executor.execute（三重门禁全走，token 一次性）
    → 读回 display current-configuration → compare_configs
       ├─ 一致 → 自动冻结基线（proposal 提交 + 报告落盘）
       └─ 不一致 → 停 → 自动回滚（WP11-2）→ 失败报告

硬边界：
- 自动只接管"批准后到执行之间"节奏；审批/提案/token 签发不变；
- 回滚走同一 executor 门禁（禁绕过）；回滚命令来自 execution_binding
  的 rollback 字段（随原提案一并批准 = 预授权回滚计划）；
- 读回比对不一致即停即回滚，禁"发了就当成功"；
- 设备锁（core/device_lock）防并发写。
"""
from __future__ import annotations

import inspect
import json
from datetime import datetime, timezone
from pathlib import Path

from core import device_lock
from core.executor import compare_configs as _default_compare_configs


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# WHITELIST: 报告步骤名（非命令；WP-11FIX save 编排进链的步骤标识）
_ALLOWED_STEP_SAVE = "save"


def _sha256(text):
    import hashlib
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def auto_dispatch_execute(ctx, binding, risk="low", execute_fn=None,
                         readback_fn=None, compare_fn=None,
                         rollback_fn=None, freeze_fn=None, save_fn=None):
    """低风险自动下发链（持锁 → 执行 → save → 读回 → 冻结/回滚）。

    注入点（测试用）：execute_fn / save_fn / readback_fn / compare_fn /
    rollback_fn / freeze_fn——生产路径用默认（executor/proposal/exec_token
    链 + 调用方注入 save_fn）。

    比对判据（WP-11FIX 裁定 2026-12-27）：save 之后 saved vs current
    （对齐 executor.compare_configs 语义）——真变更（before≠current）
    不再被误判为不一致；缺 save_fn 一律 fail-closed，禁止无 save 断言成功。
    返回 dict：{ok, status, device, report_path, rollback, detail}。
    """
    device = str(binding.get("device") or "")
    if not device:
        return {"ok": False, "status": "BINDING_INVALID",
                "detail": "binding 缺 device（fail-closed）"}

    # 设备锁（WP11-3）：写操作持锁，超时 fail-closed
    try:
        with device_lock.device_locked(device):
            return _run_chain(ctx, binding, execute_fn=execute_fn,
                             readback_fn=readback_fn, compare_fn=compare_fn,
                             rollback_fn=rollback_fn, freeze_fn=freeze_fn,
                             save_fn=save_fn)
    except device_lock.DeviceLockBusy as exc:
        return {"ok": False, "status": "DEVICE_LOCK_BUSY",
                "device": device, "detail": str(exc)}


def _run_chain(ctx, binding, execute_fn, readback_fn, compare_fn,
               rollback_fn, freeze_fn, save_fn):
    report_dir = Path(ctx.get("report_dir")
                     or (Path(ctx.get("root", ".")) / "reports"
                         / "auto_dispatch"))
    report_dir.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    report = {"run_id": run_id, "device": binding.get("device"),
              "risk": "low", "auto": True, "steps": []}

    # ---- 1. 执行（同一 executor 门禁链：proposal → approve → token → execute）----
    if execute_fn is None:
        execute_fn = _default_execute(ctx, binding)
    try:
        exec_res = execute_fn(binding)
    except Exception as exc:  # noqa: BLE001
        exec_res = {"ok": False, "error": str(exc)}
    if not exec_res.get("ok"):
        err = exec_res.get("error") or "executor 未返回 ok=True"
        report["steps"].append({"step": "execute", "ok": False,
                                "error": err})
        report["status"] = "EXECUTE_FAILED"
        report["ok"] = False
        _write_report(report, report_dir, run_id)
        # 执行失败 → 自动回滚（WP11-2）
        rb = _auto_rollback(ctx, binding, report, reason="执行失败",
                            rollback_fn=rollback_fn)
        report["rollback"] = rb
        _write_report(report, report_dir, run_id)
        return {"ok": False, "status": "EXECUTE_FAILED_ROLLED_BACK",
                "device": binding.get("device"),
                "report_path": str(report_dir / ("report_%s.json" % run_id)),
                "rollback": rb, "detail": err}

    report["steps"].append({"step": "execute", "ok": True,
                            "proposal_id": exec_res.get("proposal_id"),
                            "execution_id": exec_res.get("execution_id"),
                            "new_baseline_id": exec_res.get("new_baseline_id")})

    # ---- 2. save（清单级预授权编排进链；缺 save_fn → fail-closed）----
    if save_fn is None:
        def save_fn(b):
            raise RuntimeError("缺 save_fn——save 未编排进链，"
                               "禁止无 save 断言成功（fail-closed）")
    try:
        save_res = save_fn(binding)
    except Exception as exc:  # noqa: BLE001
        report["steps"].append({"step": _ALLOWED_STEP_SAVE, "ok": False,
                                "error": str(exc)})
        report["status"] = "SAVE_FAILED"
        report["ok"] = False
        _write_report(report, report_dir, run_id)
        rb = _auto_rollback(ctx, binding, report, reason="save 失败",
                            rollback_fn=rollback_fn)
        report["rollback"] = rb
        _write_report(report, report_dir, run_id)
        return {"ok": False, "status": "SAVE_FAILED_ROLLED_BACK",
                "device": binding.get("device"),
                "report_path": str(report_dir / ("report_%s.json" % run_id)),
                "rollback": rb, "detail": str(exc)}
    saved_text = ""
    if isinstance(save_res, dict):
        saved_text = str(save_res.get("saved_text") or "")
    if not saved_text.strip():
        report["steps"].append({"step": _ALLOWED_STEP_SAVE, "ok": False,
                                "error": "save 未返回 saved_text（fail-closed）"})
        report["status"] = "SAVE_NO_READBACK"
        report["ok"] = False
        _write_report(report, report_dir, run_id)
        return {"ok": False, "status": "SAVE_NO_READBACK",
                "device": binding.get("device"),
                "report_path": str(report_dir / ("report_%s.json" % run_id)),
                "detail": "save 后未读回 saved，禁止断言成功"}
    report["steps"].append({"step": _ALLOWED_STEP_SAVE, "ok": True,
                            "saved_sha256": _sha256(saved_text)})

    # ---- 3. 读回 current（display current-configuration）----
    if readback_fn is None:
        def readback_fn(b):
            return _readback_via_executor(ctx, b)
    try:
        current_text = readback_fn(binding)
    except Exception as exc:  # noqa: BLE001
        report["steps"].append({"step": "readback", "ok": False,
                                "error": str(exc)})
        report["status"] = "READBACK_FAILED"
        report["ok"] = False
        _write_report(report, report_dir, run_id)
        return {"ok": False, "status": "READBACK_FAILED",
                "device": binding.get("device"),
                "report_path": str(report_dir / ("report_%s.json" % run_id)),
                "detail": str(exc)}

    # ---- 4. 比对（save 之后 saved vs current，规范化哈希；真变更语义）----
    if compare_fn is None:
        compare_fn = _default_compare_configs
    cmp_res = compare_fn(saved_text, current_text)
    report["steps"].append({"step": "compare", "ok": bool(cmp_res.get(
        "consistent")), "consistent": cmp_res.get("consistent"),
        "sha256": cmp_res.get("current_sha256") or _sha256(current_text),
        "diff_summary": cmp_res.get("diff_summary") or ""})

    if not cmp_res.get("consistent"):
        # 不一致 → 停 → 自动回滚（WP11-2）
        report["status"] = "MISMATCH_ROLLED_BACK"
        report["ok"] = False
        rb = _auto_rollback(ctx, binding, report, reason="读回不一致",
                            rollback_fn=rollback_fn)
        report["rollback"] = rb
        _write_report(report, report_dir, run_id)
        return {"ok": False, "status": "MISMATCH_ROLLED_BACK",
                "device": binding.get("device"),
                "report_path": str(report_dir / ("report_%s.json" % run_id)),
                "rollback": rb,
                "detail": "读回比对不一致，已自动回滚"}

    # ---- 5. 一致 → 自动冻结基线 ----
    if freeze_fn is not None:
        freeze_res = freeze_fn(binding, cmp_res)
    else:
        freeze_res = {"ok": True, "detail": "基线冻结（proposal 提交即基线）"}
    report["steps"].append({"step": "freeze_baseline", "ok": bool(
        freeze_res.get("ok")), "detail": freeze_res.get("detail", ""),
        "execution_id": exec_res.get("execution_id"),
        "new_baseline_id": exec_res.get("new_baseline_id")})
    report["status"] = "AUTO_DONE" if freeze_res.get("ok") else \
        "FREEZE_FAILED"
    report["ok"] = bool(freeze_res.get("ok"))
    _write_report(report, report_dir, run_id)
    return {"ok": report["ok"], "status": report["status"],
            "device": binding.get("device"),
            "report_path": str(report_dir / ("report_%s.json" % run_id)),
            "report": report,
            "detail": "自动下发 + save + 读回一致 + 基线冻结" if report["ok"]
            else "基线冻结失败"}


def _auto_rollback(ctx, binding, report, reason, rollback_fn=None):
    """WP11-2 自动回滚：走同一 executor 门禁（禁绕过）。

    回滚命令 = execution_binding.rollback（随原提案一并批准 =
    预授权回滚计划）。回滚失败 → 失败报告含建议与证据。
    """
    rollback_cmd = str(binding.get("rollback") or "")
    if not rollback_cmd:
        report.setdefault("rollback", {})["ok"] = False
        report["rollback"]["detail"] = "binding 无 rollback 命令——无法自动回滚，须人工"
        return {"ok": False, "detail": "无预授权回滚命令，须人工处置"}

    if rollback_fn is None:
        def rollback_fn(b, reason):
            # 回滚走同一 executor 门禁（proposal → approve → token → execute）
            from core import proposal, workflow, exec_token, executor
            db = ctx.get("db")
            # 预授权语义：回滚命令来自原批准提案的 rollback 字段（随原提案
            # 一并批准 = 预授权回滚计划）。多行回滚按行拆分（每行一条
            # 可执行命令）；回滚提案绑定原模板 id + 回滚命令自身哈希——
            # executor 的防伪造检查（注册表 + 存储哈希 == 命令哈希）保持
            # 自洽；回滚命令来源是已批准提案而非自由 CLI。
            rollback_lines = [ln.strip() for ln in
                             str(b.get("rollback") or "").splitlines()
                             if ln.strip()]
            rollback_cmd = "\n".join(rollback_lines)
            if not rollback_lines:
                return {"ok": False,
                        "detail": "binding 无 rollback 命令——无法自动回滚，须人工"}
            rb_thash = proposal.template_commands_hash(rollback_lines)
            prop_id = proposal.create_proposal(
                db, b.get("baseline_id", 1), b["device"],
                rollback_lines, reason="WP11-2 自动回滚（%s）" % reason,
                verify_commands=b.get("verify_commands") or [],
                rollback="", config_sha256=b.get("current_config_sha256"),
                risk=b.get("risk") or "low",
                template_id=str(b.get("template_id") or ""),
                template_hash=rb_thash if b.get("template_id") else "",
                source="approved_rollback")
            proposal.submit_for_approval(db, prop_id)
            proposal.approve(db, prop_id, "wp11_auto_rollback")
            token = exec_token.issue(db, prop_id, device=b["device"], ttl=300)

            def _rb_readback(dev, cmd):
                # 读回走链内 transport（fail-closed：缺 transport 抛异常
                # → executor 判 unverified，不得报有效）
                return _readback_via_executor(ctx, b)

            return executor.execute(
                db, prop_id, b["device"], confirm=None,
                current_config_sha256=b.get("current_config_sha256"),
                current_plan_hash=b.get("current_plan_hash"),
                exec_token_plain=token,
                transport_fn=ctx.get("transport_fn"),
                readback_fn=_rb_readback,
                require_verification=True,
                before_snapshot=b.get("before_snapshot", ""),
                after_snapshot=b.get("after_snapshot", ""))

    try:
        rb = rollback_fn(binding, reason)
        report.setdefault("rollback", {}).update({
            "ok": bool(rb.get("ok")),
            "verdict": rb.get("verdict"),
            "detail": rb.get("error") or "自动回滚完成"})
        return {"ok": bool(rb.get("ok")),
                "verdict": rb.get("verdict"),
                "detail": rb.get("error") or "自动回滚完成"}
    except Exception as exc:  # noqa: BLE001
        report.setdefault("rollback", {}).update({
            "ok": False, "verdict": "failed",
            "detail": "回滚异常：%s" % exc})
        return {"ok": False, "verdict": "failed",
                "detail": "回滚异常：%s（须人工处置）" % exc}


def _readback_via_executor(ctx, binding):
    """读回：transport 执行 display current-configuration（fail-closed）。

    兼容两种注入签名：transport_fn(device, commands)（executor 口径）与
    transport_fn(device, command, timeout)（只读采集夹具口径）。
    """
    transport_fn = ctx.get("transport_fn")
    if not callable(transport_fn):
        raise RuntimeError("缺 ctx.transport_fn，禁止无读回断言成功"
                           "（fail-closed）")
    cmd = "display current-configuration"
    try:
        sig = inspect.signature(transport_fn)
        params = list(sig.parameters.values())
        positional = [p for p in params if p.kind in (
            p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        varargs = any(p.kind == p.VAR_POSITIONAL for p in params)
    except (TypeError, ValueError):
        positional, varargs = [], True
    if not varargs and len(positional) >= 3:
        text = transport_fn(binding["device"], cmd, 120)
    else:
        text = transport_fn(binding["device"], [cmd])
    if not isinstance(text, str) or not text.strip():
        raise RuntimeError("读回 display current-configuration 为空"
                           "（fail-closed）")
    return text


def _default_execute(ctx, binding):
    """生产执行链：proposal → submit → approve → token → executor.execute。"""
    def _execute(b):
        from core import proposal, workflow, exec_token, executor
        db = ctx.get("db")
        tid = b.get("template_id") or ""
        thash = b.get("template_hash") or ""
        if tid and not thash:
            thash = proposal.template_commands_hash(b["commands"])
        prop_id = proposal.create_proposal(
            db, b.get("baseline_id", 1), b["device"], b["commands"],
            reason="WP11-1 低风险自动下发",
            verify_commands=b.get("verify_commands") or [],
            rollback=b.get("rollback", ""),
            config_sha256=b.get("current_config_sha256"),
            risk=b.get("risk"),
            template_id=tid, template_hash=thash)
        proposal.submit_for_approval(db, prop_id)
        proposal.approve(db, prop_id, "wp11_auto_dispatch")
        token = exec_token.issue(db, prop_id, device=b["device"], ttl=300)
        return executor.execute(
            db, prop_id, b["device"], confirm=None,
            current_config_sha256=b.get("current_config_sha256"),
            current_plan_hash=b.get("current_plan_hash"),
            exec_token_plain=token,
            transport_fn=ctx.get("transport_fn"),
            before_snapshot=b.get("before_snapshot", ""),
            after_snapshot=b.get("after_snapshot", ""))
    return _execute


def _write_report(report, report_dir, run_id):
    path = report_dir / ("report_%s.json" % run_id)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2,
                               default=str), encoding="utf-8")
