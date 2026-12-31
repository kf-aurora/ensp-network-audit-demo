# -*- coding: utf-8 -*-
"""：采集链路 IR 校验门（secret 防线前移，fail-closed）。

接入点：`inspection_batch._evidence_for`（全部证据包必经生产者）。
- 采集产出过 `ir_validator.validate_ir`（纯函数直调，零重写）；
- 失败即 fail-closed：记 ParseReport（原因分类 REJECT_* /
  IR_FACT_TYPE_UNMAPPED），证据包**照常入库但显式打标**——
  禁止静默通过、禁止静默丢弃；
- secret 防线前移：原始回显先以 redacted=False 校验（命中
  pass-phrase 等关键字即 REJECT_SECRET，与值无关）→ 双层脱敏（调用方
  redact_fn + gate 内置关键字兜底）→ redacted=True 复检通过后才产出
  可入库 envelope（envelope 与 snippet 均零明文秘密）。
"""
from __future__ import annotations

import re

from core import ir_validator

# IR 短命令白名单 → fact_type（ir_contract_v2 §2 单一口径）
COMMAND_FACT_TYPES = {
    "display ap all": "ap_state",
    "display vap all": "vap_state",
    "display station all": "station_table",
    "display ip pool": "ip_pool_stat",
    "display ip interface brief": "interface_brief",
    "display ip routing-table": "routing_table",
    "display vlan": "vlan_table",
    "display ssid-profile all": "ssid_profiles",
    "display vap-profile all": "vap_profiles",
    "display startup": "startup_config",
    "compare configuration": "compare_result",
}


def _keyword_redact(text):
    """gate 内置关键字值脱敏（兜底层）：keyword + 值整体 → keyword ***。

    既有 drift_check._redact 口径不含 pass-phrase（wlan PSK 形态），
    secret 防线前移不得依赖调用方脱敏口径完整——gate 自身按
    ir_validator.SECRET_KEYWORDS 兜底，保证明文秘密绝不入库。
    """
    out = str(text)
    for kw in ir_validator.SECRET_KEYWORDS:
        out = re.sub(r"(%s)\s+\S+" % re.escape(kw), r"\1 ***", out,
                     flags=re.I)
    return out


def _envelope(fact_type, device_role, commands, snippet, captured_at,
              redacted):
    """按 ir_contract_v2 §1 装配信封（raw_evidence = 命令回显 + 回显体）。"""
    source_command = commands[0]
    return {
        "ir_version": ir_validator.IR_VERSION,
        "fact_type": fact_type,
        "device_role": str(device_role or ""),
        "source_command": source_command,
        "raw_evidence": "%s\r\n%s" % (source_command, snippet),
        "normalized": {},          # 采集链路只校验信封壳；normalized 由解析器产出
        "captured_at": captured_at,
        "redacted": redacted,
        "parser_backend": "parser_%s_v1" % fact_type,
        "parse_status": "OK",
    }


def gate_evidence(device_role, commands, raw_snippet, captured_at,
                 redact_fn=None):
    """采集证据过 IR 门。返回 {"envelope": env|None, "parse_report": {...},
    "snippet_redacted": 脱敏后回显}。

    parse_report（ParseReport 口径）：{parse_status: OK|FAILED,
    failure_reason: REJECT_*|IR_FACT_TYPE_UNMAPPED, secret_caught: bool,
    recheck: 复检结果}——失败不静默：调用方把 parse_report 打进证据包。
    redact_fn 默认 gate 内置 _keyword_redact（双层脱敏兜底）。
    """
    redact_fn = redact_fn or _keyword_redact
    cmds = [str(c).strip() for c in (commands or []) if str(c).strip()]
    report = {"parse_status": "OK", "failure_reason": None,
              "secret_caught": False, "recheck": None}

    if not cmds or cmds[0] not in COMMAND_FACT_TYPES:
        report["parse_status"] = "FAILED"
        report["failure_reason"] = "IR_FACT_TYPE_UNMAPPED"
        report["detail"] = ("采集命令 %r 不在 IR 短命令白名单"
                            "（非 v1 证据口径）"
                            % (cmds[0] if cmds else None,))
        return {"envelope": None, "parse_report": report,
                "snippet_redacted": _keyword_redact(
                    redact_fn(str(raw_snippet)))}

    fact_type = COMMAND_FACT_TYPES[cmds[0]]
    # 双层脱敏：调用方 redact_fn（drift_check 口径）+ gate 内置
    # 关键字兜底——明文秘密绝不入库（不依赖调用方口径完整）
    redacted_snippet = _keyword_redact(redact_fn(str(raw_snippet)))

    # pass 1：原始回显 redacted=False（secret 防线前移：明文秘密
    # 入库前即被 REJECT_SECRET 拦下，判定与值无关）
    env = _envelope(fact_type, device_role, cmds, str(raw_snippet),
                    captured_at, redacted=False)
    out = ir_validator.validate_ir(env)
    if out["ok"]:
        env = _envelope(fact_type, device_role, cmds, redacted_snippet,
                        captured_at, redacted=True)
        return {"envelope": env, "parse_report": report,
                "snippet_redacted": redacted_snippet}

    if out["verdict"] == "REJECT_SECRET":
        # 明文秘密拦下 → 脱敏（双层）→ redacted=True 复检
        report["secret_caught"] = True
        report["failure_reason"] = "REJECT_SECRET"
        env2 = _envelope(fact_type, device_role, cmds, redacted_snippet,
                         captured_at, redacted=True)
        out2 = ir_validator.validate_ir(env2)
        report["recheck"] = {"ok": out2["ok"], "verdict": out2["verdict"]}
        if out2["ok"]:
            return {"envelope": env2, "parse_report": report,
                    "snippet_redacted": redacted_snippet}
        report["parse_status"] = "FAILED"
        report["failure_reason"] = out2["verdict"]
        return {"envelope": None, "parse_report": report,
                "snippet_redacted": redacted_snippet}

    # 其余失败（字段/锚定/分页等）：fail-closed 打标，证据照常入库
    report["parse_status"] = "FAILED"
    report["failure_reason"] = out["verdict"]
    report["detail"] = "; ".join(out["errors"])
    return {"envelope": None, "parse_report": report,
            "snippet_redacted": redacted_snippet}
