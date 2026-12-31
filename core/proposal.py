# -*- coding: utf-8 -*-
"""提案生成与审批（Phase 2）。

生成最小增量提案；审批单导出 Markdown/JSON。
提案命令只允许来自模板渲染或人工显式命令，禁止整段覆盖。
"""
import hashlib
import json
from pathlib import Path

from core import workflow
from core import template_registry


def generate_plan_hash(commands, reason, verify_commands, rollback,
                      config_sha256):
    """计算 plan_hash：命令+理由+验证+回滚+配置哈希 的确定性哈希。"""
    payload = json.dumps({
        "commands": sorted(commands),
        "reason": reason,
        "verify_commands": sorted(verify_commands),
        "rollback": rollback,
        "config_sha256": config_sha256,
    }, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def template_commands_hash(commands):
    """模板渲染命令的确定性哈希（sorted JSON + sha256）。

    template_id + template_hash 绑定：提案命令必须等于
    render_template(template_id, params) 的渲染结果，防伪造来源标记。
    """
    payload = json.dumps(sorted(commands), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def create_proposal(db, baseline_id, device, commands, reason,
                    verify_commands, rollback, config_sha256,
                    risk=None, protected_blocks=None, actor="system",
                    template_id="", template_hash="",
                    source="template_render"):
    """创建提案（status=draft）。

    template_id：模板来源提案（命令来自模板渲染，执行时走配置命令白名单）；
    空表示非模板来源（命令仍受 display 前缀限制）。
    template_hash：render_template(template_id, params) 渲染命令哈希；
    非空 template_id 时必填且必须匹配 commands 哈希（防伪造）。
    source（WP-IMP provenance）：'template_render'（默认，命令=模板渲染
    结果）或 'approved_rollback'（命令=已批准提案 rollback 字段原文 +
    template_commands_hash 绑定；template_id 属语义复用——绑定原模板 id
    仅为通过注册表检查，非渲染结果来源）。

    返回 proposal_id。
    """
    # 校验命令：禁止整段覆盖、无范围 undo
    for cmd in commands:
        lower = cmd.strip().lower()
        if lower.startswith("replace ") or lower.startswith("overwrite "):
            raise ValueError("禁止整段覆盖命令：%r" % cmd)
        if lower == "undo" or (lower.startswith("undo") and
                               cmd[5:].strip() == ""):
            raise ValueError("禁止无范围 undo：%r" % cmd)

    # 模板来源授权校验（防伪造 template_id / 篡改命令）
    if template_id and not template_registry.template_registered(
            template_id):
        raise ValueError("TEMPLATE_NOT_REGISTERED：模板不存在于注册表：%s"
                         % template_id)
    if template_id and not template_hash:
        raise ValueError("TEMPLATE_HASH_MISSING：模板提案必须携带 "
                         "template_hash（渲染命令哈希）")
    if template_hash and not template_id:
        raise ValueError("TEMPLATE_HASH_WITHOUT_ID：template_hash 必须 "
                         "绑定 template_id")
    if template_hash and template_commands_hash(commands) != \
            template_hash:
        raise ValueError("TEMPLATE_COMMAND_MISMATCH：提案命令与 "
                         "render_template(%s) 渲染结果不一致" % template_id)

    plan_hash = generate_plan_hash(commands, reason, verify_commands,
                                   rollback, config_sha256)
    pid = db.create_proposal(
        baseline_id=baseline_id,
        commands=commands,
        reason=reason,
        verify_commands=verify_commands,
        rollback=rollback,
        plan_hash=plan_hash,
        config_sha256=config_sha256,
        risk=risk,
        protected_blocks=protected_blocks or [],
        template_id=template_id,
        template_hash=template_hash,
        source=source,
    )
    db._audit(actor, "create_proposal", "proposal:%d" % pid,
              {"device": device, "commands": len(commands)})
    return pid


def submit_for_approval(db, proposal_id, actor="system"):
    """draft → pending。"""
    return db.transition_proposal(proposal_id, "pending", actor=actor)


def approve(db, proposal_id, approver, note=None):
    """pending → approved。"""
    return db.create_approval(proposal_id, "approved", approver, note)


def reject(db, proposal_id, approver, note=None):
    """pending → rejected。"""
    return db.create_approval(proposal_id, "rejected", approver, note)


def export_proposal_markdown(db, proposal_id, output_path):
    """导出提案 Markdown。"""
    prop = db.get_proposal(proposal_id)
    if not prop:
        raise ValueError("proposal %d 不存在" % proposal_id)
    approvals = db.get_approvals(proposal_id)
    lines = [
        "# 变更提案 #%d" % proposal_id,
        "",
        "- **状态**：%s" % prop["status"],
        "- **基线 ID**：%d" % prop["baseline_id"],
        "- **创建时间**：%s" % prop["created_at"],
        "",
        "## 命令",
        "```",
    ]
    for cmd in prop["commands"]:
        lines.append(cmd)
    lines += ["```", "", "## 理由", prop["reason"], ""]
    if prop.get("risk"):
        lines += ["## 风险", prop["risk"], ""]
    lines += ["## 验证命令", "```"]
    for cmd in prop["verify_commands"]:
        lines.append(cmd)
    lines += ["```", "", "## 回滚", prop["rollback"], ""]
    lines += ["## 哈希", "- plan_hash: `%s`" % prop["plan_hash"],
              "- config_sha256: `%s`" % prop["config_sha256"], ""]
    if prop.get("protected_blocks"):
        lines += ["## 保护段"]
        for blk in prop["protected_blocks"]:
            lines.append("- %s: %s" % (blk.get("device", ""),
                                       blk.get("block_type", "")))
        lines.append("")
    if approvals:
        lines += ["## 审批记录"]
        for a in approvals:
            lines.append("- %s: %s (%s)" % (a["approver"], a["decision"],
                                            a["decided_at"]))
        lines.append("")

    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines), encoding="utf-8")
    return str(p)


def export_proposal_json(db, proposal_id, output_path):
    """导出提案 JSON。"""
    prop = db.get_proposal(proposal_id)
    if not prop:
        raise ValueError("proposal %d 不存在" % proposal_id)
    approvals = db.get_approvals(proposal_id)
    data = dict(prop)
    data["approvals"] = approvals
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2,
                            default=str), encoding="utf-8")
    return str(p)
