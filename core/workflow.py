# -*- coding: utf-8 -*-
"""SQLite 工作流库（Phase 2）。

按 docs/schemas/workflow.schema.yaml 建立 9 张表：
projects / baselines / versions / proposals / approvals / executions /
inspections / protected_blocks / audit_logs。

proposals 状态机：draft → pending → approved / rejected → executed / failed。
每次状态迁移写 audit_logs。
"""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from core import exec_token, single_user_mode

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    version TEXT NOT NULL,
    parent_version TEXT,
    frozen INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_id INTEGER NOT NULL REFERENCES baselines(id),
    device TEXT NOT NULL,
    config_sha256 TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_id INTEGER NOT NULL REFERENCES baselines(id),
    status TEXT NOT NULL DEFAULT 'draft',
    commands TEXT NOT NULL,
    reason TEXT NOT NULL,
    risk TEXT,
    verify_commands TEXT NOT NULL,
    rollback TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    config_sha256 TEXT NOT NULL,
    protected_blocks TEXT,
    template_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'template_render',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER NOT NULL REFERENCES proposals(id),
    decision TEXT NOT NULL,
    approver TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    note TEXT
);

CREATE TABLE IF NOT EXISTS executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER NOT NULL REFERENCES proposals(id),
    device TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result TEXT NOT NULL,
    log_path TEXT,
    before_sha256 TEXT NOT NULL,
    after_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS inspections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_id INTEGER NOT NULL REFERENCES baselines(id),
    matrix_item TEXT NOT NULL,
    expected TEXT NOT NULL,
    actual TEXT,
    verdict TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT NOT NULL,
    block_type TEXT NOT NULL,
    snippet TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

VALID_STATUSES = ("draft", "pending", "approved", "rejected", "executed", "failed")
TRANSITIONS = {
    "draft": ("pending",),
    "pending": ("approved", "rejected"),
    "approved": ("executed", "failed"),
    "rejected": (),
    "executed": (),
    "failed": (),
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_payload(payload):
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False,
                   default=str).encode("utf-8")).hexdigest()


class WorkflowDB:
    """SQLite 工作流库封装。"""

    def __init__(self, db_path):
        self.path = str(db_path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        self.conn.executescript(SCHEMA_SQL)
        # 存量库迁移：proposals.template_id / template_hash / source
        # （Phase 5 白名单分离 + 模板来源授权防伪造 + WP-IMP provenance）
        for col in ("template_id", "template_hash"):
            try:
                self.conn.execute(
                    "ALTER TABLE proposals ADD COLUMN %s "
                    "TEXT NOT NULL DEFAULT ''" % col)
            except sqlite3.OperationalError:
                pass  # 列已存在
        try:
            self.conn.execute(
                "ALTER TABLE proposals ADD COLUMN source "
                "TEXT NOT NULL DEFAULT 'template_render'")
        except sqlite3.OperationalError:
            pass  # 列已存在
        self.conn.commit()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # ---- projects ----
    def create_project(self, name, path):
        cur = self.conn.execute(
            "INSERT INTO projects(name, path, created_at) VALUES(?,?,?)",
            (name, path, _now()))
        self.conn.commit()
        return cur.lastrowid

    def get_project(self, project_id):
        row = self.conn.execute(
            "SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        return dict(row) if row else None

    # ---- baselines ----
    def create_baseline(self, project_id, version, parent_version=None):
        cur = self.conn.execute(
            "INSERT INTO baselines(project_id, version, parent_version, "
            "frozen, created_at) VALUES(?,?,?,1,?)",
            (project_id, version, parent_version, _now()))
        self.conn.commit()
        return cur.lastrowid

    def get_baseline(self, baseline_id):
        row = self.conn.execute(
            "SELECT * FROM baselines WHERE id=?", (baseline_id,)).fetchone()
        return dict(row) if row else None

    def add_version(self, baseline_id, device, config_sha256, source):
        cur = self.conn.execute(
            "INSERT INTO versions(baseline_id, device, config_sha256, "
            "captured_at, source) VALUES(?,?,?,?,?)",
            (baseline_id, device, config_sha256, _now(), source))
        self.conn.commit()
        return cur.lastrowid

    def get_versions(self, baseline_id):
        rows = self.conn.execute(
            "SELECT * FROM versions WHERE baseline_id=? ORDER BY device",
            (baseline_id,)).fetchall()
        return [dict(r) for r in rows]

    # ---- proposals ----
    def create_proposal(self, baseline_id, commands, reason,
                        verify_commands, rollback, plan_hash,
                        config_sha256, risk=None, protected_blocks=None,
                        template_id="", template_hash="", actor="system",
                        source="template_render"):
        cur = self.conn.execute(
            "INSERT INTO proposals(baseline_id, status, commands, reason, "
            "risk, verify_commands, rollback, plan_hash, config_sha256, "
            "protected_blocks, template_id, template_hash, source, "
            "created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (baseline_id, "draft", json.dumps(commands, ensure_ascii=False),
             reason, risk or "",
             json.dumps(verify_commands, ensure_ascii=False),
             rollback, plan_hash, config_sha256,
             json.dumps(protected_blocks or [], ensure_ascii=False),
             template_id or "", template_hash or "",
             source or "template_render", _now()))
        self.conn.commit()
        pid = cur.lastrowid
        self._audit(actor, "create_proposal", "proposal:%d" % pid,
                    {"baseline_id": baseline_id, "commands": len(commands)})
        return pid

    def get_proposal(self, proposal_id):
        row = self.conn.execute(
            "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["commands"] = json.loads(d["commands"])
        d["verify_commands"] = json.loads(d["verify_commands"])
        d["protected_blocks"] = json.loads(d.get("protected_blocks") or "[]")
        return d

    def transition_proposal(self, proposal_id, new_status, actor="system"):
        """状态机迁移：检查合法转换，写 audit_logs。"""
        prop = self.get_proposal(proposal_id)
        if not prop:
            raise ValueError("proposal_id=%d 不存在" % proposal_id)
        old = prop["status"]
        if new_status not in TRANSITIONS.get(old, ()):
            raise ValueError(
                "非法状态迁移：%s -> %s（proposal %d）" % (old, new_status,
                                                          proposal_id))
        self.conn.execute(
            "UPDATE proposals SET status=? WHERE id=?", (new_status,
                                                         proposal_id))
        self.conn.commit()
        self._audit(actor, "transition_proposal",
                    "proposal:%d" % proposal_id,
                    {"from": old, "to": new_status})
        return {"proposal_id": proposal_id, "from": old, "to": new_status}

    def _creator_of(self, proposal_id):
        """从 audit_logs 的 create_proposal 事件推导 creator（与  同口径）。"""
        row = self.conn.execute(
            "SELECT actor FROM audit_logs "
            "WHERE action='create_proposal' AND target=? "
            "ORDER BY id LIMIT 1",
            ("proposal:%d" % proposal_id,)).fetchone()
        return row["actor"] if row else None

    # ---- approvals ----
    def create_approval(self, proposal_id, decision, approver, note=None,
                        return_token=False):
        if decision not in ("approved", "rejected"):
            raise ValueError("decision 必须为 approved / rejected")
        if not single_user_mode.is_single_user_mode():
            creator = self._creator_of(proposal_id)
            if creator is not None and creator == approver:
                raise ValueError(
                    "角色分离：creator（%s）不得自批 proposal %d"
                    % (creator, proposal_id))
        cur = self.conn.execute(
            "INSERT INTO approvals(proposal_id, decision, approver, "
            "decided_at, note) VALUES(?,?,?,?,?)",
            (proposal_id, decision, approver, _now(), note))
        self.conn.commit()
        aid = cur.lastrowid
        token_plain = None
        # 自动迁移 proposal 状态
        if decision == "approved":
            self.transition_proposal(proposal_id, "approved", actor=approver)
            # 审批通过即签发一次性执行 token（内存态，重启即失效）
            token_plain = exec_token.issue(self, proposal_id, actor=approver)
        else:
            self.transition_proposal(proposal_id, "rejected", actor=approver)
        self._audit(approver, "create_approval",
                    "approval:%d" % aid,
                    {"proposal_id": proposal_id, "decision": decision})
        if decision == "approved" and return_token and token_plain is not None:
            # 明文 token 仅此一次返回给调用方（自动执行器）；不落库
            return {"approval_id": aid, "exec_token": token_plain}
        return aid

    def get_approvals(self, proposal_id):
        rows = self.conn.execute(
            "SELECT * FROM approvals WHERE proposal_id=? ORDER BY id",
            (proposal_id,)).fetchall()
        return [dict(r) for r in rows]

    def get_approval(self, proposal_id):
        """获取最新审批记录。"""
        row = self.conn.execute(
            "SELECT * FROM approvals WHERE proposal_id=? "
            "ORDER BY id DESC LIMIT 1", (proposal_id,)).fetchone()
        return dict(row) if row else None

    # ---- executions ----
    def create_execution(self, proposal_id, device, before_sha256):
        cur = self.conn.execute(
            "INSERT INTO executions(proposal_id, device, started_at, "
            "result, before_sha256) VALUES(?,?,?,?,?)",
            (proposal_id, device, _now(), "running", before_sha256))
        self.conn.commit()
        return cur.lastrowid

    def finish_execution(self, execution_id, result, after_sha256=None,
                         log_path=None):
        self.conn.execute(
            "UPDATE executions SET finished_at=?, result=?, after_sha256=?, "
            "log_path=? WHERE id=?",
            (_now(), result, after_sha256, log_path, execution_id))
        self.conn.commit()
        # 同步 proposal 状态
        row = self.conn.execute(
            "SELECT proposal_id FROM executions WHERE id=?",
            (execution_id,)).fetchone()
        if row:
            new_status = "executed" if result == "success" else "failed"
            self.transition_proposal(row["proposal_id"], new_status)
        self._audit("system", "finish_execution", "execution:%d" % execution_id,
                    {"result": result})

    def get_execution(self, execution_id):
        row = self.conn.execute(
            "SELECT * FROM executions WHERE id=?", (execution_id,)).fetchone()
        return dict(row) if row else None

    # ---- inspections ----
    def add_inspection(self, baseline_id, matrix_item, expected, actual,
                       verdict):
        cur = self.conn.execute(
            "INSERT INTO inspections(baseline_id, matrix_item, expected, "
            "actual, verdict, captured_at) VALUES(?,?,?,?,?,?)",
            (baseline_id, matrix_item, expected, actual, verdict, _now()))
        self.conn.commit()
        return cur.lastrowid

    def get_inspections(self, baseline_id):
        rows = self.conn.execute(
            "SELECT * FROM inspections WHERE baseline_id=? ORDER BY id",
            (baseline_id,)).fetchall()
        return [dict(r) for r in rows]

    # ---- protected_blocks ----
    def add_protected_block(self, device, block_type, snippet, sha256):
        cur = self.conn.execute(
            "INSERT INTO protected_blocks(device, block_type, snippet, "
            "sha256, registered_at) VALUES(?,?,?,?,?)",
            (device, block_type, snippet, sha256, _now()))
        self.conn.commit()
        return cur.lastrowid

    def get_protected_blocks(self, device=None):
        if device:
            rows = self.conn.execute(
                "SELECT * FROM protected_blocks WHERE device=? ORDER BY id",
                (device,)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM protected_blocks ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    # ---- audit_logs ----
    def _audit(self, actor, action, target, payload):
        if isinstance(payload, dict) and single_user_mode.is_single_user_mode():
            # 单用户模式：每条新审计记录打标记（不改历史、不破坏链摘要——
            # 重算侧 approval_integrity._recompute_payload 同条件加键）
            payload = dict(payload)
            payload.setdefault("single_user_mode", True)
        self.conn.execute(
            "INSERT INTO audit_logs(actor, action, target, payload_hash, "
            "created_at) VALUES(?,?,?,?,?)",
            (actor, action, target, _hash_payload(payload), _now()))
        self.conn.commit()

    def get_audit_logs(self, limit=100):
        rows = self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
