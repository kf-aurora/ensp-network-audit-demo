# -*- coding: utf-8 -*-
"""模板 → 提案（Phase 4）。

模板渲染结果进入 proposal（draft → pending），不直接执行。
审批门禁不变（executor.check_execution_gate）。
"""
from core import proposal as prop_mod
from core import template_registry


def create_proposal_from_template(db, baseline_id, device, template_id,
                                  params, reason, config_sha256,
                                  actor="system", risk=None,
                                  protected_blocks=None):
    """从模板创建提案。

    返回 proposal_id 或 raise UnsupportedTemplateError。
    """
    rendered = template_registry.render_template(template_id, params)
    template_hash = prop_mod.template_commands_hash(rendered["commands"])
    pid = prop_mod.create_proposal(
        db, baseline_id, device,
        commands=rendered["commands"],
        reason=reason,
        verify_commands=rendered["verify_commands"],
        rollback=rendered["rollback"],
        config_sha256=config_sha256,
        risk=risk,
        protected_blocks=protected_blocks or [],
        actor=actor,
        template_id=template_id,
        template_hash=template_hash,
    )
    return pid


def preview_template(template_id, params):
    """预览模板渲染结果（不创建提案）。"""
    rendered = template_registry.render_template(template_id, params)
    return {
        "commands": rendered["commands"],
        "verify_commands": rendered["verify_commands"],
        "rollback": rendered["rollback"],
        "expected_results": rendered["expected_results"],
        "template_id": template_id,
    }
