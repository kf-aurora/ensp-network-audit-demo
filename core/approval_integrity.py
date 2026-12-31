# -*- coding: utf-8 -*-
"""审批完整性（）。

基于现有 audit_logs.payload_hash 做链式摘要校验（顺序 / 篡改 / 删除 /
重排），角色分离（creator ≠ approver）从 audit_logs 的 create_proposal
事件推导 creator（不新增字段）；可选 HMAC 签名——仅当环境变量
ENSP_AUDIT_HMAC_KEY 存在时对 chain_digest 签名，无 key 时 signed=false
并如实记录（known_limit #2）。

本模块全部为只读纯函数：不写库、不改 SQLite schema（audit_logs 9 列
不动）、不调用 LLM、不阻断既有审批 / 执行流程。
"""
import hashlib
import hmac
import json
import os
import re

from core import workflow
from core import single_user_mode

HMAC_ENV = "ENSP_AUDIT_HMAC_KEY"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.I)


def _hash_payload(payload):
    """与 workflow._hash_payload 完全一致的口径（复用，不复制）。"""
    return workflow._hash_payload(payload)


def _load_rows(db, proposal_id=None):
    """按 id ASC 读取 audit_logs；proposal_id 非 None 时只取该提案相关行。"""
    if proposal_id is None:
        rows = db.conn.execute(
            "SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]
    rows = [dict(r) for r in db.conn.execute(
        "SELECT * FROM audit_logs WHERE target=? ORDER BY id ASC",
        ("proposal:%d" % proposal_id,)).fetchall()]
    related = set()
    for table in ("approvals", "executions"):
        for r in db.conn.execute(
                "SELECT id FROM %s WHERE proposal_id=?" % table,
                (proposal_id,)).fetchall():
            related.add(r["id"])
    if related:
        terms = []
        params = []
        for num in sorted(related):
            terms.append("target=?")
            params.append("approval:%d" % num)
            terms.append("target=?")
            params.append("execution:%d" % num)
        extra = db.conn.execute(
            "SELECT * FROM audit_logs WHERE %s ORDER BY id ASC"
            % " OR ".join(terms), params).fetchall()
        rows.extend(dict(r) for r in extra)
    rows.sort(key=lambda r: r["id"])
    return rows


def _recompute_payload(db, row):
    """重算可重算事件的 payload 并返回 (kind, expected_hash, reason)。

    kind: True=可重算且行存在；False=可重算但比对失败 / 业务行缺失；
          None=该事件类型不可重算（仅结构校验）。
    """
    action = row["action"]
    try:
        num = int(str(row["target"]).split(":")[1])
    except (IndexError, ValueError):
        return False, None, "target 无法解析：%r" % row["target"]
    if action == "create_proposal":
        p = db.conn.execute(
            "SELECT * FROM proposals WHERE id=?", (num,)).fetchone()
        if p is None:
            return False, None, "proposals 行缺失（事件悬空）"
        payload = {"baseline_id": p["baseline_id"],
                   "commands": len(json.loads(p["commands"]))}
    elif action == "create_approval":
        a = db.conn.execute(
            "SELECT * FROM approvals WHERE id=?", (num,)).fetchone()
        if a is None:
            return False, None, "approvals 行缺失（事件悬空）"
        payload = {"proposal_id": a["proposal_id"],
                   "decision": a["decision"]}
    elif action == "finish_execution":
        e = db.conn.execute(
            "SELECT * FROM executions WHERE id=?", (num,)).fetchone()
        if e is None:
            return False, None, "executions 行缺失（事件悬空）"
        payload = {"result": e["result"]}
    else:
        return None, None, "不可重算（%s 历史不落业务表）" % action
    if single_user_mode.is_single_user_mode():
        # 与 workflow._audit 写入侧同条件加键：链摘要在单用户模式下保持一致
        payload["single_user_mode"] = True
    return True, _hash_payload(payload), None


def _structural_checks(rows):
    """结构校验：id 连续（无删除空洞）+ created_at 非递减（重排即破坏）
    + payload_hash 64 位 hex。返回 [(row_id, reason), ...]。"""
    failures = []
    ids = [r["id"] for r in rows]
    if ids != list(range(ids[0], ids[0] + len(ids))):
        failures.append((-1, "id 序列不连续（存在删除空洞）"))
    previous = None
    for r in rows:
        if not HEX64_RE.match(str(r["payload_hash"] or "")):
            failures.append((r["id"], "payload_hash 非 64 位 hex"))
        if previous is not None and str(r["created_at"]) < previous:
            failures.append((r["id"], "created_at 顺序破坏（疑似重排）"))
        previous = str(r["created_at"])
    return failures


def check_role_separation(db, proposal_id=None):
    """角色分离：creator（create_proposal 事件 actor）≠ approver
    （approved 审批的 approver）。从 audit_logs + approvals 推导，
    不新增字段。无审批事件的提案不算违规（未审批 ≠ 违规）。"""
    creator_rows = db.conn.execute(
        "SELECT target, actor FROM audit_logs "
        "WHERE action='create_proposal'").fetchall()
    creators = {}
    for r in creator_rows:
        try:
            pid = int(str(r["target"]).split(":")[1])
        except (IndexError, ValueError):
            continue
        creators[pid] = r["actor"]
    approver_rows = db.conn.execute(
        "SELECT proposal_id, approver FROM approvals "
        "WHERE decision='approved'").fetchall()
    approvers = {}
    for r in approver_rows:
        approvers.setdefault(r["proposal_id"], set()).add(r["approver"])
    violations = []
    for pid in sorted(set(creators) | set(approvers)):
        if proposal_id is not None and pid != proposal_id:
            continue
        creator = creators.get(pid)
        for approver in approvers.get(pid, ()):
            if creator is not None and creator == approver:
                violations.append({"proposal_id": pid, "creator": creator,
                                   "approver": approver})
    return {"violations": violations,
            "role_separation_violation": bool(violations)}


def verify_audit_chain(db, proposal_id=None):
    """审计链校验（只读）。输出字段（契约冻结）：

    proposal_id / chain_digest / signed / chain_valid /
    tampered_event_count / role_separation_violation / details
    """
    rows = _load_rows(db, proposal_id)
    chain = "GENESIS"
    tampered = []
    details = {"tampered_rows": [], "non_recomputable": [],
               "structural": []}
    for row in rows:
        chain = hashlib.sha256(
            (chain + "|" + str(row["id"]) + "|" + str(row["actor"])
             + "|" + str(row["action"]) + "|" + str(row["target"])
             + "|" + str(row["payload_hash"]) + "|"
             + str(row["created_at"])).encode("utf-8")).hexdigest()
        kind, expected, reason = _recompute_payload(db, row)
        if kind is True:
            if expected != str(row["payload_hash"]):
                tampered.append(row["id"])
                details["tampered_rows"].append(
                    {"id": row["id"], "action": row["action"],
                     "reason": "payload_hash 与业务表重算不一致"})
        elif kind is False:
            tampered.append(row["id"])
            details["tampered_rows"].append(
                {"id": row["id"], "action": row["action"],
                 "reason": reason})
        else:
            details["non_recomputable"].append(
                {"id": row["id"], "action": row["action"], "note": reason})
    structural = _structural_checks(rows)
    structural_ids = {row_id for row_id, _ in structural if row_id is not None}
    details["structural"] = [
        {"id": row_id, "reason": reason} for row_id, reason in structural]
    # 结构破坏同样计篡改（id 去重）
    tampered = sorted(set(tampered) | structural_ids)

    key = os.environ.get(HMAC_ENV, "")
    signed = bool(key)
    hmac_value = None
    if signed:
        hmac_value = hmac.new(key.encode("utf-8"), chain.encode("utf-8"),
                              hashlib.sha256).hexdigest()

    sep = check_role_separation(db, proposal_id)
    details["hmac"] = {
        "signed": signed,
        "note": ("已按 ENSP_AUDIT_HMAC_KEY 对 chain_digest 做 HMAC-SHA256"
                 if signed else
                 "未配置 ENSP_AUDIT_HMAC_KEY，签名不可用（known_limit #2）"),
    }
    details["role_separation_violations"] = sep["violations"]
    return {
        "proposal_id": proposal_id,
        "chain_digest": chain,
        "signed": signed,
        "hmac": hmac_value,
        "chain_valid": not tampered,
        "tampered_event_count": len(tampered),
        "role_separation_violation": sep["role_separation_violation"],
        "details": details,
    }
