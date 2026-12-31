# -*- coding: utf-8 -*-
""" 知识自增长（人工确认后沉淀为确定性规则）。

契约：docs/phase10d_llm_diagnosis_contract.md §4。

硬边界：
- confirmed=False 或缺失一律拒绝（Agent 不得自批自沉淀）；
- 仅追加到工作台 data/fault_kb_v11.yaml（不改引擎仓 fault_kb.yaml）；
- 新条目 fault_id 从 F034 起；必须具备 symptom_signature /
  candidate_strategies / diagnosis_commands / 正反样例；
- op 白名单（禁 eval/exec）；正反样例经 fault_signature_matcher 验证；
- 既有 33 条零回归（meta + 逐条签名探测回放一致）；
- 写 promote_log/ 审计记录（证据哈希、approved_by、时间 ISO 8601）；
- 沉淀后同类故障走  毫秒级规则匹配（本模块即其数据源）。
"""
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB_PATH = ROOT / "data" / "fault_kb_v11.yaml"
LOG_DIR = ROOT / "promote_log"

NEXT_FAULT_ID = "F034"
MIN_EXISTING_ENTRIES = 33  # 沉淀前既有条目数（33 条零回归基线）


class PromotionError(RuntimeError):
    """沉淀输入非法（fail-closed，不静默当成功）。"""


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_hash(obj):
    blob = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _assertion_evidence(assertion):
    """由断言构造探测证据（dotted field 逐层写入 value）。"""
    evidence = {}
    cur = evidence
    parts = str(assertion["field"]).split(".")
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = assertion.get("value")
    return evidence


def _probe_battery(entries):
    """既有条目的签名探测电池：每条首断言构造证据，回放 match。"""
    from core import fault_signature_matcher
    battery = []
    for e in entries:
        sig = e.get("symptom_signature")
        if not sig:
            continue
        first = (sig.get("assertions") or [{}])[0]
        battery.append(_assertion_evidence(first))
    return battery


def _replay(entries, battery):
    """回放 match：返回 {(fault_id or NO_MATCH): count} 指纹。"""
    from core import fault_signature_matcher
    fingerprint = {}
    for ev in battery:
        res = fault_signature_matcher.match(ev, entries=entries)
        if res.get("matched"):
            for m in res["matches"]:
                fingerprint[m["fault_id"]] = \
                    fingerprint.get(m["fault_id"], 0) + 1
        else:
            key = "NO_SIGNATURE_MATCH"
            fingerprint[key] = fingerprint.get(key, 0) + 1
    return fingerprint


def _validate_entry(entry, existing_ids):
    """schema v1.1 结构校验；非法抛 PromotionError。"""
    if not isinstance(entry, dict):
        raise PromotionError("candidate_entry 必须是 dict")
    for f in ("title", "category", "severity", "fault_id",
              "symptom_signature", "candidate_strategies",
              "diagnosis_commands"):
        if f not in entry:
            raise PromotionError("缺字段 %s" % f)
    fid = str(entry["fault_id"])
    if not re.fullmatch(r"F\d{3,}", fid):
        raise PromotionError("fault_id 格式非法：%r" % fid)
    if int(fid[1:]) < int(NEXT_FAULT_ID[1:]):
        raise PromotionError("fault_id 必须从 %s 起（不得回填旧号）"
                             % NEXT_FAULT_ID)
    if fid in existing_ids:
        raise PromotionError("fault_id 重复：%s" % fid)
    from core import fault_signature_matcher
    try:
        fault_signature_matcher._validate_signature(
            entry["symptom_signature"])
    except fault_signature_matcher.FaultSignatureError as exc:
        raise PromotionError("signature 非法：%s" % exc)
    strategies = entry["candidate_strategies"]
    if not isinstance(strategies, list) or not strategies:
        raise PromotionError("candidate_strategies 必须是非空列表")
    for s in strategies:
        if not isinstance(s, dict):
            raise PromotionError("策略必须是 dict")
        for f in fault_signature_matcher.STRATEGY_FIELDS:
            if f not in s:
                raise PromotionError("策略 %r 缺字段 %s"
                                     % (s.get("strategy_id"), f))
    cmds = entry["diagnosis_commands"]
    if not isinstance(cmds, list) or not cmds:
        raise PromotionError("diagnosis_commands 必须是非空列表")
    for c in cmds:
        if not isinstance(c, str) or not c:
            raise PromotionError("diagnosis_commands 含非法项")
        # 禁整机 dis cu（定向命令）
        if re.search(r"display\s+current-configuration\b", c, re.I) \
                and "section" not in c.lower():
            raise PromotionError("diagnosis_commands 含整机 dis cu（须定向）")


def promote_rule(candidate_entry, samples=None, confirmed=False,
                 approved_by="human", kb_path=None, log_dir=None):
    """人工确认后沉淀新规则（仅追加，不改既有条目）。

    返回 {"ok": True, "fault_id", "meta_before", "meta_after", "audit_path"}
    或 {"ok": False, "reason"}（confirmed=False / 校验失败 / 样例不通过 /
    零回归失败）。不抛未捕获异常（结构非法抛 PromotionError 由调用方兜底）。
    """
    if not confirmed:
        return {"ok": False,
                "reason": "NOT_CONFIRMED：知识沉淀必须人工确认"
                          "（confirmed=True），Agent 不得自批自沉淀"}
    kb_path = Path(kb_path) if kb_path else KB_PATH
    log_dir = Path(log_dir) if log_dir else LOG_DIR
    from core import fault_signature_matcher
    import yaml
    raw = yaml.safe_load(kb_path.read_text(encoding="utf-8")) or {}
    existing = raw.get("entries") or []
    existing_ids = {str(e.get("fault_id") or e.get("id")) for e in existing}
    if len(existing) < MIN_EXISTING_ENTRIES:
        return {"ok": False,
                "reason": "BASELINE_DRIFT：既有条目 %d < %d，"
                          "零回归基线不满足"
                          % (len(existing), MIN_EXISTING_ENTRIES)}

    # ---- 结构校验 ----
    try:
        _validate_entry(candidate_entry, existing_ids)
    except PromotionError as exc:
        return {"ok": False, "reason": "SCHEMA_INVALID：%s" % exc}

    # ---- 正反样例验证 ----
    samples = samples or {}
    positives = samples.get("positive") or []
    negatives = samples.get("negative") or []
    if not positives or not negatives:
        return {"ok": False,
                "reason": "SAMPLES_MISSING：需 1 份命中样例 + "
                          "1 份不命中样例"}
    temp_entry = dict(candidate_entry)
    temp_entry["fault_id"] = str(candidate_entry["fault_id"])
    all_entries = existing + [temp_entry]
    for ev in positives:
        if not isinstance(ev, dict):
            return {"ok": False, "reason": "SAMPLES_INVALID：正样例须 dict"}
        res = fault_signature_matcher.match(ev, entries=all_entries)
        if not res.get("matched") or \
                temp_entry["fault_id"] not in res.get("fault_ids", []):
            return {"ok": False,
                    "reason": "SAMPLE_POSITIVE_FAIL：正样例未命中新条目"}
    for ev in negatives:
        if not isinstance(ev, dict):
            return {"ok": False, "reason": "SAMPLES_INVALID：反样例须 dict"}
        res = fault_signature_matcher.match(ev, entries=all_entries)
        if temp_entry["fault_id"] in res.get("fault_ids", []):
            return {"ok": False,
                    "reason": "SAMPLE_NEGATIVE_FAIL：反样例误命中新条目"}

    # ---- 零回归：既有条目指纹回放一致 ----
    before_fp = _replay(existing, _probe_battery(existing))
    after_fp = _replay(all_entries, _probe_battery(existing))
    if before_fp != after_fp:
        return {"ok": False,
                "reason": "REGRESSION：既有条目匹配行为漂移，已拒绝沉淀"}

    # ---- 追加写入（仅追加，不改既有条目） ----
    meta_before = {"total": len(existing)}
    new_entry = dict(candidate_entry)
    new_entry["fault_id"] = str(candidate_entry["fault_id"])
    new_entry["promoted_at"] = _now_iso()
    new_entry["approved_by"] = str(approved_by) or "human"
    raw.setdefault("entries", []).append(new_entry)
    kb_path.write_text(
        yaml.safe_dump(raw, allow_unicode=True, sort_keys=True,
                       default_flow_style=False),
        encoding="utf-8")

    # ---- 审计记录 ----
    meta_after = {"total": len(raw["entries"])}
    audit = {
        "event": "knowledge_promotion",
        "fault_id": new_entry["fault_id"],
        "confirmed": True,
        "approved_by": str(approved_by) or "human",
        "promoted_at": _now_iso(),
        "evidence_hash": _canonical_hash(
            {"entry": new_entry, "samples": samples}),
        "meta_before": meta_before,
        "meta_after": meta_after,
        "kb_path": str(kb_path),
        "regression_check": "PASS",
    }
    log_dir.mkdir(parents=True, exist_ok=True)
    audit_path = log_dir / ("promote_%s.json"
                            % time.strftime("%Y%m%dT%H%M%SZ",
                                            time.gmtime()))
    audit_path.write_text(json.dumps(audit, ensure_ascii=False,
                                     indent=2, sort_keys=True),
                          encoding="utf-8")
    return {"ok": True, "fault_id": new_entry["fault_id"],
            "meta_before": meta_before, "meta_after": meta_after,
            "audit_path": str(audit_path)}
