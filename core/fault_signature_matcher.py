# -*- coding: utf-8 -*-
""" 故障特征签名匹配器（确定性、毫秒级、无检索/LLM/网络）。

契约：docs/fault_signature_contract.md（冻结口径）。

- load_kb(path)：schema v1.1 校验；兼容旧条目（id 归一为 fault_id；
  无 symptom_signature 的条目计入 legacy_entries，不参与签名匹配）；
- match(evidence)：声明式断言（field/op/value，op 白名单 eq/ne/in/
  contains/gte/lte），字段缺失判不命中；多条命中全部返回（severity 排序）；
  未命中返回 NO_SIGNATURE_MATCH；禁止 eval/exec；
- 候选策略仅作文字参考：不生成命令、不进入提案链路（template_tags 仅登记）。
"""
import re
import time
from pathlib import Path

import yaml

KB_VERSION = "1.1"
ALLOWED_OPS = ("eq", "ne", "in", "contains", "gte", "lte")
NO_SIGNATURE_MATCH = "NO_SIGNATURE_MATCH"
REQUIRED_FIELDS = ("title", "category", "severity")
REQUIRED_SIGNATURE_FIELDS = ("field", "op", "value")
STRATEGY_FIELDS = ("strategy_id", "name", "template_tags", "applicability",
                   "risk")


class FaultSignatureError(ValueError):
    """知识库或证据结构非法。"""


def _resolve(evidence, field):
    """按点分路径取值；任一层缺失/非 dict → None（判不命中，不抛异常）。"""
    cur = evidence
    for part in str(field).split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _compare(actual, op, value):
    if op == "eq":
        return actual == value
    if op == "ne":
        return actual != value
    if op == "in":
        return isinstance(actual, (list, tuple, set)) and value in actual
    if op == "contains":
        if isinstance(actual, (list, tuple, set)):
            return value in actual
        return value in str(actual)
    if op == "gte":
        try:
            return float(actual) >= float(value)
        except (TypeError, ValueError):
            return False
    if op == "lte":
        try:
            return float(actual) <= float(value)
        except (TypeError, ValueError):
            return False
    return False


def _validate_signature(sig):
    """校验 symptom_signature 结构；非法抛 FaultSignatureError。"""
    if not isinstance(sig, dict):
        raise FaultSignatureError("symptom_signature 必须是 dict")
    assertions = sig.get("assertions")
    if not isinstance(assertions, list) or not assertions:
        raise FaultSignatureError("symptom_signature.assertions 必须是非空列表")
    for idx, a in enumerate(assertions):
        if not isinstance(a, dict):
            raise FaultSignatureError("断言 %d 必须是 dict" % idx)
        for f in REQUIRED_SIGNATURE_FIELDS:
            if f not in a:
                raise FaultSignatureError("断言 %d 缺字段 %s" % (idx, f))
        if a["op"] not in ALLOWED_OPS:
            raise FaultSignatureError(
                "断言 %d op=%r 非法（仅允许 %s）" % (idx, a["op"],
                                              "/".join(ALLOWED_OPS)))
        if not isinstance(a["field"], str) or not a["field"]:
            raise FaultSignatureError("断言 %d field 必须是非空字符串" % idx)
        if "value" not in a:
            raise FaultSignatureError("断言 %d 缺 value" % idx)
        # 安全护栏：禁止任何代码字符串（eval/exec/import/dunder 一律拒绝）
        blob = "%s %s %s" % (a["field"], a["op"], repr(a["value"]))
        if re.search(r"\b(eval|exec|import)\b|__", blob):
            raise FaultSignatureError(
                "断言 %d 含禁止的代码字符串" % idx)


def load_kb(path):
    """读取并校验 v1.1 知识库；返回 (entries, meta)。

    entries：[{fault_id, title, ..., symptom_signature, candidate_strategies,
    diagnosis_commands}]；旧条目归一 fault_id 后原样保留。
    """
    p = Path(path)
    if not p.is_file():
        raise FaultSignatureError("知识库文件不存在：%s" % path)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    version = str(data.get("kb_version", ""))
    if version != KB_VERSION:
        raise FaultSignatureError(
            "kb_version=%r 非法（本匹配器要求 %s）" % (version, KB_VERSION))
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise FaultSignatureError("entries 必须是非空列表")

    entries = []
    legacy = []
    seen = set()
    for e in raw_entries:
        if not isinstance(e, dict):
            raise FaultSignatureError("条目必须是 dict")
        for f in REQUIRED_FIELDS:
            if f not in e:
                raise FaultSignatureError("条目缺字段 %s：%r" % (f, e))
        fid = str(e.get("fault_id") or e.get("id") or "")
        if not fid:
            raise FaultSignatureError("条目缺 fault_id/id")
        if fid in seen:
            raise FaultSignatureError("fault_id 重复：%s" % fid)
        seen.add(fid)
        entry = dict(e)
        entry["fault_id"] = fid
        sig = entry.get("symptom_signature")
        if sig is not None:
            _validate_signature(sig)
        else:
            legacy.append(fid)
        strategies = entry.get("candidate_strategies")
        if strategies is not None:
            if not isinstance(strategies, list):
                raise FaultSignatureError("candidate_strategies 必须是列表")
            for s in strategies:
                if not isinstance(s, dict):
                    raise FaultSignatureError("策略必须是 dict")
                for f in STRATEGY_FIELDS:
                    if f not in s:
                        raise FaultSignatureError(
                            "策略 %r 缺字段 %s" % (s.get("strategy_id"), f))
        commands = entry.get("diagnosis_commands")
        if commands is not None and not isinstance(commands, list):
            raise FaultSignatureError("diagnosis_commands 必须是列表")
        entries.append(entry)

    meta = {
        "kb_version": version,
        "total_entries": len(entries),
        "signature_entries": len(entries) - len(legacy),
        "legacy_entries": sorted(legacy),
    }
    return entries, meta


def match(evidence, entries=None, kb_path=None):
    """对 evidence 做确定性特征匹配。

    返回 {matched, fault_ids, matches[...], elapsed_ms} 或
    {matched: False, reason: NO_SIGNATURE_MATCH}。
    matches 按 severity（high→low）排序；每条含 fault_id /
    matched_assertions / evidence_refs / candidate_strategies /
    diagnosis_commands。
    """
    if not isinstance(evidence, dict):
        raise FaultSignatureError("evidence 必须是 dict（结构化事实）")
    if entries is None:
        if kb_path is None:
            raise FaultSignatureError("需要 entries 或 kb_path")
        entries, _meta = load_kb(kb_path)

    started = time.perf_counter()
    matches = []
    for entry in entries:
        sig = entry.get("symptom_signature")
        if sig is None:
            continue  # 旧条目无签名，如实跳过（不参与签名匹配）
        assertions = sig.get("assertions") or []
        hit_assertions = []
        for a in assertions:
            actual = _resolve(evidence, a["field"])
            if actual is None:
                continue  # 字段缺失：该断言不计入命中
            if _compare(actual, a["op"], a["value"]):
                hit_assertions.append({
                    "field": a["field"], "op": a["op"],
                    "value": a["value"], "actual": actual,
                })
        if hit_assertions and len(hit_assertions) == len(assertions):
            matches.append({
                "fault_id": entry["fault_id"],
                "title": entry.get("title", ""),
                "severity": entry.get("severity", ""),
                "matched_assertions": hit_assertions,
                "evidence_refs": [
                    "%s=%r" % (a["field"], a["actual"])
                    for a in hit_assertions],
                "candidate_strategies": entry.get("candidate_strategies")
                                       or [],
                "diagnosis_commands": entry.get("diagnosis_commands") or [],
            })

    if not matches:
        return {"matched": False, "reason": NO_SIGNATURE_MATCH,
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 3)}

    sev_rank = {"high": 0, "medium": 1, "low": 2}
    matches.sort(key=lambda m: sev_rank.get(m["severity"], 9))
    return {
        "matched": True,
        "fault_ids": [m["fault_id"] for m in matches],
        "matches": matches,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }
