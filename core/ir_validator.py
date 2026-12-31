# -*- coding: utf-8 -*-
"""P1-1a 结构化 IR 校验器（v1，确定性，LLM 零参与）。

契约：`docs/contracts/ir_contract_v2.md`；golden：
`docs/contracts/golden/ir_golden_v2.json`（正 8 反 6，实现期逐例回归）。
失败分类复用包 B `FAILURE_FORMS` 匹配分级思路（exact/normalized/
regex/substring）；REJECT_SECRET 按「秘密关键字命中 + redacted=false」
判定，**与样例值无关**（样例值一律 `***` 占位）。
"""
from __future__ import annotations

import json
import re

IR_VERSION = "v1"

FACT_TYPES = {
    "ap_state", "vap_state", "station_table", "ip_pool_stat",
    "interface_brief", "routing_table", "vlan_table", "ssid_profiles",
    "vap_profiles", "startup_config", "compare_result", "sysname_prompt",
}

PARSE_STATUSES = {"OK", "STATIC_ONLY", "FAILED"}

REQUIRED_FIELDS = ("ir_version", "fact_type", "device_role", "source_command",
                   "raw_evidence", "normalized", "captured_at", "redacted",
                   "parser_backend", "parse_status")

# 秘密关键字（命中 + redacted=false → REJECT_SECRET；判定与值无关）
SECRET_KEYWORDS = ("pass-phrase", "community", "key-string",
                   "pre-shared-key", "md5")

_ISO_TZ_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_PAGING_MARK = "---- More ----"
_PROMPT_RE = re.compile(r"<[^>\s]+>")


def _norm(text):
    """压缩空白归一（normalized 匹配分级）。"""
    return " ".join(str(text).split())


def validate_ir(ir):
    """校验一份 IR 信封（dict），返回统一结果信封。

    返回 {ok, verdict, errors, warnings, persistence, transient_suspect}：
    - ok=False + errors 首码 REJECT_*（REJECT_VERSION/FIELD/TZ/ENUM/
      ANCHOR/SECRET/PAGING）；
    - ok=True 时 verdict 可为 PASS / DEGRADED_STATIC_ONLY（分页降级）；
    - persistence：compare_result 专用（SAME / PERSIST_UNCONFIRMED）；
    - transient_suspect：ap fault 态须多源交叉的强制复核标记。
    纯函数：无网络、无 LLM、无随机、无副作用。
    """
    result = {"ok": True, "verdict": "PASS", "errors": [], "warnings": [],
             "persistence": None, "transient_suspect": False}

    def reject(code, detail):
        result["ok"] = False
        result["verdict"] = code
        result["errors"].append("%s: %s" % (code, detail))

    if not isinstance(ir, dict):
        reject("REJECT_FIELD", "IR 须为 dict 信封")
        return result

    # 1. 版本（v1，禁混用旧口径）
    if ir.get("ir_version") != IR_VERSION:
        reject("REJECT_VERSION", "ir_version 期望 v1，实际 %r"
              % ir.get("ir_version"))
        return result

    # 2. 必填字段（缺失列出，禁静默补默认）
    missing = [f for f in REQUIRED_FIELDS if ir.get(f) in (None, "")]
    if missing:
        reject("REJECT_FIELD", "缺失必填字段：%s" % ", ".join(missing))
        return result

    # 3. 时间戳带时区（禁 naive）
    if not _ISO_TZ_RE.match(str(ir["captured_at"])):
        reject("REJECT_TZ", "captured_at 须 ISO8601 带时区（禁 naive）：%r"
              % ir["captured_at"])
        return result

    # 4. parse_status 枚举
    if ir["parse_status"] not in PARSE_STATUSES:
        reject("REJECT_ENUM", "parse_status 越界枚举：%r" % ir["parse_status"])
        return result

    # 5. fact_type 枚举（12 类，单一口径）
    if ir["fact_type"] not in FACT_TYPES:
        reject("REJECT_ENUM", "fact_type 越界枚举：%r" % ir["fact_type"])
        return result

    # 6. 秘密扫描（关键字 + redacted=false 判定，与样例值无关）
    blob = str(ir["raw_evidence"]) + "\n" + \
        json.dumps(ir["normalized"], ensure_ascii=False)
    hits = [kw for kw in SECRET_KEYWORDS if kw in blob]
    if hits and ir["redacted"] is not True:
        reject("REJECT_SECRET", "命中秘密关键字 %s 且 redacted=false"
              "（先脱敏再入库，判定与样例值无关）" % ",".join(hits))
        return result

    # 7. 回显锚定（两段式读回纪律；sysname_prompt 特例按提示符形态）
    if ir["fact_type"] == "sysname_prompt":
        if not _PROMPT_RE.search(str(ir["raw_evidence"])):
            reject("REJECT_ANCHOR", "sysname_prompt 回显缺 <角色> 提示符")
            return result
    elif _norm(ir["source_command"]) not in _norm(ir["raw_evidence"]):
        reject("REJECT_ANCHOR", "raw_evidence 缺命令回显文本 %r"
              % ir["source_command"])
        return result

    # 8. 分页截断（大命令禁入 normalized 证据，降级 STATIC_ONLY）
    if _PAGING_MARK in str(ir["raw_evidence"]):
        if ir["normalized"] not in ({}, None):
            reject("REJECT_PAGING", "分页截断证据禁入 normalized")
            return result
        result["verdict"] = "DEGRADED_STATIC_ONLY"
        result["warnings"].append("PAGING_TRUNCATED：降级 STATIC_ONLY")
        if ir["parse_status"] == "OK":
            result["warnings"].append(
                "parse_status=OK 与分页截断并存，应降 STATIC_ONLY")

    # 9. compare_result 持久化严格判据（仅 SAME 判一致）
    if ir["fact_type"] == "compare_result":
        verdict = str(ir["normalized"].get("verdict", "")).upper()
        if verdict == "SAME":
            result["persistence"] = "SAME"
        else:
            result["persistence"] = "PERSIST_UNCONFIRMED"
            result["warnings"].append(
                "compare verdict=%s 不得当 diff 空"
                "（PERSIST_UNCONFIRMED 如实标注）" % verdict)

    # 10. ap fault 态 → transient_suspect（多源交叉，瞬态判定）
    if ir["fact_type"] == "ap_state":
        states = ir["normalized"].get("states")
        if isinstance(states, dict) and states.get("fault"):
            result["transient_suspect"] = True
            result["warnings"].append(
                "ap fault 态：须 vap_state/station_table 同批复核"
                "（ap-reset 后采集过早瞬态）")

    return result
