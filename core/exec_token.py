# -*- coding: utf-8 -*-
"""审批后自动下发的一次性执行 token（ADR：见 project_A_enhance/DECISIONS.md）。

设计要点：
- 审批通过（status=approved）时签发，绑定 proposal_id / device /
  plan_hash / config_sha256 / TTL；
- 自动执行器出示 token 才内部注入 confirm=true；三重门禁
  （approved / confirm / 哈希现场重算）全部保留，无绕过；
- token 一次性：出示即消耗，复用 / 过期 / 绑定不符 / 伪造一律拒绝；
- 明文 token 只返回给签发方一次；审计日志与 payload 只记
  token_id / token_hash / 绑定元数据 / 使用结果，禁止明文；
- 内存态存储（进程内 dict），不跨重启持久化——重启即失效
  （fail-closed 默认）：未执行提案重启后需重新签发 / 重新审批。

零 schema 变更：token 事件写入既有 audit_logs（payload JSON 内），
链式摘要自动覆盖。
"""
import hashlib
import secrets
import time

DEFAULT_TTL_SECONDS = 900
_TOKEN_ID_LEN = 16

# token_id -> 记录（进程内存；重启即清空）
STORE = {}


class ExecTokenError(Exception):
    """token 校验失败。reason 为稳定错误码，token_id 用于审计。"""

    def __init__(self, reason, token_id=""):
        super().__init__(reason)
        self.reason = reason
        self.token_id = token_id


def _hash_secret(secret):
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def issue(db, proposal_id, actor="system", device=None,
          ttl=None):
    """审批通过时签发一次性 token，返回明文 token（仅此一次）。

    同一提案重新签发会使旧未消耗 token 失效（superseded）。
    审计只记 token_id / token_hash / 绑定元数据，不记明文。
    """
    if ttl is None:
        ttl = DEFAULT_TTL_SECONDS
    prop = db.get_proposal(proposal_id)
    if not prop:
        raise ExecTokenError("PROPOSAL_NOT_FOUND")
    secret = secrets.token_urlsafe(32)
    full = _hash_secret(secret)
    token_id = full[:_TOKEN_ID_LEN]
    record = {
        "token_id": token_id,
        "token_hash": full,
        "proposal_id": proposal_id,
        "device": device,
        "plan_hash": prop.get("plan_hash") or "",
        "config_sha256": prop.get("config_sha256") or "",
        "ttl": int(ttl),
        "issued_at": time.time(),
        "used": False,
    }
    # 同一提案旧未消耗 token 一并作废（重新审批场景）
    for old_id in [tid for tid, rec in STORE.items()
                   if rec["proposal_id"] == proposal_id and not rec["used"]]:
        STORE.pop(old_id, None)
    STORE[token_id] = record
    db._audit(actor, "exec_token_issued", "proposal:%d" % proposal_id, {
        "token_id": token_id, "token_hash": full,
        "proposal_id": proposal_id, "device": device,
        "plan_hash": record["plan_hash"], "config_sha256": record["config_sha256"],
        "ttl": record["ttl"],
    })
    return secret


def consume(secret, proposal_id, device, plan_hash, config_sha256):
    """出示 token：校验绑定 / TTL / 未消耗，通过则消耗并返回 token_id。

    任何失败抛 ExecTokenError（reason 稳定错误码，可直接入审计）。
    """
    if not isinstance(secret, str) or not secret:
        raise ExecTokenError("TOKEN_INVALID")
    full = _hash_secret(secret)
    token_id = full[:_TOKEN_ID_LEN]
    record = STORE.get(token_id)
    if record is None or record["token_hash"] != full:
        raise ExecTokenError("TOKEN_INVALID", token_id)
    if record["used"]:
        raise ExecTokenError("TOKEN_CONSUMED", token_id)
    if time.time() >= record["issued_at"] + record["ttl"]:
        raise ExecTokenError("TOKEN_EXPIRED", token_id)
    if record["proposal_id"] != proposal_id \
            or record["plan_hash"] != (plan_hash or "") \
            or record["config_sha256"] != (config_sha256 or ""):
        raise ExecTokenError("TOKEN_BINDING_MISMATCH", token_id)
    if record["device"] is None:
        record["device"] = device  # 首次出示时绑定设备
    elif record["device"] != device:
        raise ExecTokenError("TOKEN_BINDING_MISMATCH", token_id)
    record["used"] = True
    return token_id


def clear_store():
    """清空内存 token 仓（测试 / 重启语义演示）。"""
    STORE.clear()
