# -*- coding: utf-8 -*-
"""Phase 9 巡检批次：定时/手动调度 + 批次落库 + MCP 批量只读策略门禁。

契约：docs/phase9_inspection_batch_contract.md（冻结口径）。

- run_batch：复用 inspector.run_inspection（矩阵六态）+ drift_check.check_drift
  （五态漂移）；矩阵条目级结果落既有 inspections 表（零改动），批次汇总落
  inspection_batches；证据包落 evidence 目录（脱敏后）。
- schedule_batch：标准库 threading.Timer 可停止调度器；进程级、非高可用。
- MCP 策略：ENSP_MCP_BULK_READ_POLICY 默认 deny；批量链路禁止 import 任何
  MCP 工具（源码扫描断言见 tests/test_mcp_bulk_read_policy.py）。
- 注入式 connect_fn：离线 mock 不依赖 eNSP 在线；真实采集走 transport 白名单。
  在线模式下对每台设备做连接预检，异常按 transport.classify_exception 四分类
  （端口拒绝/认证失败/提示符超时/会话断开）写入批次报告，禁止静默 PASS。
"""
import hashlib
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_PROFILE = {
    "manifest_path": ROOT / "baseline" / "shixun" / "manifest.json",
    "matrix_path": ROOT / "data" / "acceptance_matrix.yaml",
    "protected_blocks_path": ROOT / "data" / "protected_blocks.yaml",
    "db_path": ROOT / "data" / "workflow.sqlite",
}

MCP_BULK_POLICY_ENV = "ENSP_MCP_BULK_READ_POLICY"
DEFAULT_POLICY = "deny"
VALID_POLICIES = ("deny", "allow")

VERDICT_STATES = ("PASS", "FAIL", "UNIMPLEMENTED", "BLOCKED", "ERROR",
                  "UNFROZEN")

CONNECT_FAILURE_LABELS = {
    "目标不可达": "端口拒绝",
    "认证失败": "登录失败",
    "连接超时": "提示符超时",
    "连接失败": "会话断开",
}

BATCHES_DDL = """
CREATE TABLE IF NOT EXISTS inspection_batches (
    batch_id TEXT PRIMARY KEY,
    triggered_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    device_set TEXT NOT NULL,
    command_set TEXT NOT NULL,
    verdict_counts TEXT NOT NULL,
    drift_verdict TEXT NOT NULL,
    config_hashes TEXT,
    evidence_dir TEXT,
    report_path TEXT,
    stale INTEGER NOT NULL DEFAULT 0,
    scheduler_meta TEXT,
    mcp_bulk_read_policy TEXT
);
"""

REPORTS_DDL = """
CREATE TABLE IF NOT EXISTS inspection_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    report_format TEXT NOT NULL,
    report_path TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
"""


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value):
    try:
        return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def mcp_bulk_read_policy(env=None):
    """读取 MCP 批量只读策略；默认 deny，异常值 fail-closed 回 deny。"""
    name = MCP_BULK_POLICY_ENV if env is None else env
    raw = os.environ.get(name, DEFAULT_POLICY)
    policy = str(raw).strip().lower()
    if policy not in VALID_POLICIES:
        return {"policy": DEFAULT_POLICY, "env": name,
                "reason": "策略值 %r 非法，fail-closed 回 deny" % raw}
    return {"policy": policy, "env": name, "reason": None}


def assert_no_mcp_imports(source_paths):
    """批量链路源码扫描：import/from 行不得出现 MCP 调用面。"""
    pattern = re.compile(
        r"^\s*(?:import|from)\s+.*(?:external_mcp_server|ensp_mcp|mcp)\b",
        re.I | re.M)
    hits = []
    for p in source_paths:
        p = Path(p)
        if not p.is_file():
            continue
        for i, line in enumerate(p.read_text(encoding="utf-8",
                                              errors="replace").splitlines(), 1):
            if pattern.search(line):
                hits.append("%s:%d" % (p.name, i))
    return {"ok": not hits, "hits": hits}


def _redact(text):
    """脱敏（复用 drift_check 口径，避免双份正则漂移）。"""
    from core import drift_check
    return drift_check._redact(str(text if text is not None else ""))


def _sha256(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _open_db(db_path):
    """打开批次库；新表幂等建表，同时幂等补齐 workflow 九表（IF NOT EXISTS）。"""
    from core import workflow
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(BATCHES_DDL)
    conn.executescript(REPORTS_DDL)
    conn.executescript(workflow.SCHEMA_SQL)
    return conn


def _batch_id(started_at, replay):
    stamp = started_at.replace("-", "").replace(":", "").replace("T", "") \
        .replace("Z", "")
    suffix = "r%d" % replay if replay else "s"
    return "batch-%s-%s" % (stamp, suffix)


def _select_items(items, device_subset):
    if not device_subset:
        return items
    names = {str(d) for d in device_subset}
    return [it for it in items if str(it.get("device", "")) in names]


def _drift_aggregate(drift_result):
    """漂移五态聚合：任一 DRIFT→DRIFT；全 NO_DRIFT→NO_DRIFT；未运行→NOT_RUN。"""
    if not drift_result:
        return "NOT_RUN"
    summary = drift_result.get("summary") or {}
    if summary.get("DRIFT"):
        return "DRIFT"
    if summary.get("UNFROZEN"):
        return "UNFROZEN"
    if summary.get("BLOCKED"):
        return "BLOCKED"
    if summary.get("ERROR"):
        return "ERROR"
    return "NO_DRIFT"


def _evidence_for(snippet, captured_at, batch_stale, commands=None,
                  device_role=None):
    """单条 finding 的证据包：命令片段 + 脱敏回显 + 哈希 + 采集时间。

    ：采集产出过 ir_flow.gate_evidence（IR 校验门）——
    失败 fail-closed 记 parse_report（证据包照常入库但显式打标，
    禁止静默通过/丢弃）；secret 防线前移（明文秘密入库前 REJECT_SECRET
    拦下，脱敏后 redacted=True 复检才产出 envelope）。
    """
    from core import ir_flow
    raw = str(snippet if snippet is not None else "")
    gate = ir_flow.gate_evidence(device_role, commands, raw,
                                 captured_at or now_iso(), redact_fn=_redact)
    # snippet 取 gate 双层脱敏结果（明文秘密绝不入库）
    snippet = gate["snippet_redacted"][:2000]
    pack = {
        "evidence_commands": list(commands or []),
        "evidence_snippet": snippet,
        "evidence_sha256": _sha256(snippet),
        "captured_at": captured_at or now_iso(),
        "stale": 1 if batch_stale else 0,
        "parse_report": gate["parse_report"],
        "ir": gate["envelope"],
    }
    return pack


def _connect_preflight(devices, connect_fn):
    """在线连接预检：异常按 transport.classify_exception 四分类。

    返回 findings（verdict=BLOCKED）与 connect_failures 计数；禁止静默 PASS。
    """
    findings = []
    failures = 0
    for device in devices:
        try:
            connect_fn(device)
        except Exception as exc:
            failures += 1
            import transport
            category = transport.classify_exception(exc, phase="connect")
            findings.append({
                "device": str(device),
                "matrix_item": "connect:%s" % device,
                "verdict": "BLOCKED",
                "severity": "error",
                "error_category": category,
                "failure_label": CONNECT_FAILURE_LABELS.get(category,
                                                            category),
                "missing": "连接预检失败（%s）：%s" % (
                    CONNECT_FAILURE_LABELS.get(category, category), exc),
                "suggestion": "人工检查设备可达性与登录凭据；本批次不自动重试",
                "command": "",
                "evidence": _evidence_for(
                    "连接预检异常：%s: %s" % (type(exc).__name__, exc),
                    now_iso(), False, device_role=str(device)),
            })
    return findings, failures


def run_batch(profile=None, triggered_by="manual", connect_fn=None,
             snapshot_dir=None, db_path=None, evidence_root=None,
             device_subset=None, stale_threshold_seconds=86400,
             baseline_dir=None, current_dir=None, drift_enabled=True,
             topo_ref=None):
    """执行一次巡检批次（手动或定时）。

    topo_ref：拓扑引用（批次元数据）。新批次证据目录落
    {evidence_root}/{topo_ref}/{batch_id}；缺失（历史批次口径）回退旧
    扁平路径 {evidence_root}/{batch_id}，历史路径不迁移。
    返回批次 dict（含 batch_id / verdict_counts / findings / evidence_dir /
    report_path / stale / mcp_bulk_read_policy / idempotent_replay /
    topo_ref）。
    """
    if triggered_by not in ("manual", "schedule"):
        raise ValueError("triggered_by 必须是 manual 或 schedule")
    cfg = dict(DEFAULT_PROFILE)
    if profile:
        cfg.update({k: v for k, v in profile.items() if v is not None})

    from core import drift_check, inspector

    db_path = db_path or cfg["db_path"]
    evidence_root = Path(evidence_root) if evidence_root else \
        ROOT / "reports" / "inspection_batches"
    conn = _open_db(db_path)
    try:
        started_at = now_iso()

        policy = mcp_bulk_read_policy()

        # ---- 矩阵巡检（inspector 六态） ----
        inspection = inspector.run_inspection(
            cfg["matrix_path"], cfg["protected_blocks_path"],
            cfg["manifest_path"], snapshot_dir=snapshot_dir,
            connect_fn=connect_fn)
        items = _select_items(inspection.get("items") or [], device_subset)
        devices_in_batch = sorted({str(i.get("device", "")) for i in items})

        # ---- 在线连接预检（四分类，禁止静默 PASS） ----
        connect_findings = []
        connect_failures = 0
        if connect_fn is not None:
            connect_findings, connect_failures = _connect_preflight(
                devices_in_batch, connect_fn)

        # ---- 漂移巡检（drift_check 五态） ----
        drift_result = None
        if drift_enabled and baseline_dir and current_dir:
            drift_result = drift_check.check_drift(
                cfg["manifest_path"], baseline_dir, current_dir)
        drift_verdict = _drift_aggregate(drift_result)

        # ---- 证据包与 finding 聚合 ----
        drift_records = []
        config_hashes = {}
        if drift_result:
            for dev in drift_result.get("devices") or []:
                if dev.get("new_sha256"):
                    config_hashes[dev.get("device")] = dev.get("new_sha256")
                drift_records.extend(dev.get("records") or [])

        findings = list(connect_findings)
        for item in items:
            verdict = item.get("verdict")
            # UNIMPLEMENTED/UNFROZEN 不算异常 finding（口径如实）：仅
            # FAIL/ERROR/BLOCKED 计入异常清单，UNFROZEN/UNIMPLEMENTED 留在
            # verdict_counts 与报告统计中，不静默。
            if verdict in ("PASS", "UNIMPLEMENTED", "UNFROZEN"):
                continue
            snippet = item.get("actual") or item.get("error") or ""
            findings.append({
                "device": item.get("device", ""),
                "matrix_item": item.get("id", ""),
                "verdict": verdict,
                "severity": "error" if verdict in ("FAIL", "ERROR")
                            else "warning",
                "missing": item.get("error") or
                           ("矩阵条目 %s 判定 %s" % (item.get("id", ""),
                                                    verdict)),
                "suggestion": "人工核对（定向状态命令见证据包）；不自动生成 CLI",
                "command": item.get("command", ""),
                "evidence": _evidence_for(
                    snippet, item.get("captured_at"), False,
                    commands=[str(item["command"])] if item.get("command")
                    else None,
                    device_role=item.get("device", "")),
            })

        drift_findings = []
        for rec in drift_records:
            snippet = "%s -> %s" % (rec.get("old"), rec.get("new"))
            drift_findings.append({
                "device": rec.get("device", ""),
                "matrix_item": "drift:%s" % rec.get("field", ""),
                "verdict": "FAIL",
                "severity": "error" if rec.get("field") in
                            ("config_line_removed",) else "warning",
                "missing": "配置行 %s：%s -> %s" % (
                    rec.get("field", ""), rec.get("old"), rec.get("new")),
                "suggestion": rec.get("suggestion") or
                              "人工评估是否需要新建提案；不自动生成 CLI",
                "command": "display current-configuration",
                "evidence": _evidence_for(
                    snippet, rec.get("detected_at"), False,
                    commands=["display current-configuration"],
                    device_role=rec.get("device")),
            })
        findings.extend(drift_findings)

        # ---- stale 判定（证据采集时间距批次结束超阈值） ----
        ended_at = now_iso()
        ended_dt = datetime.now(timezone.utc)
        stale = 0
        for f in findings:
            cap = _parse_iso(f["evidence"].get("captured_at"))
            if cap and (ended_dt - cap).total_seconds() > \
                    stale_threshold_seconds:
                stale = 1
                f["evidence"]["stale"] = 1

        # ---- 幂等重放：同触发方式 + 设备集 + 秒级窗口 ----
        device_set = json.dumps(devices_in_batch, ensure_ascii=False)
        replay_row = conn.execute(
            "SELECT * FROM inspection_batches "
            "WHERE triggered_by=? AND device_set=? AND started_at=?",
            (triggered_by, device_set, started_at)).fetchone()
        if replay_row:
            batch_id = replay_row["batch_id"]
            idempotent_replay = True
        else:
            replay = 0
            batch_id = _batch_id(started_at, replay)
            while conn.execute(
                    "SELECT 1 FROM inspection_batches WHERE batch_id=?",
                    (batch_id,)).fetchone():
                replay += 1
                batch_id = _batch_id(started_at, replay)
            idempotent_replay = False

        command_set = json.dumps(sorted({
            str(i.get("command", "")) for i in items if i.get("command")}
            | {"display current-configuration"}), ensure_ascii=False)

        counts = {v: 0 for v in VERDICT_STATES}
        for item in items:
            v = item.get("verdict")
            if v in counts:
                counts[v] += 1

        # topo_ref 缺失（历史批次）→ 旧扁平路径，不迁移
        evidence_dir_path = (evidence_root / topo_ref / batch_id
                             if topo_ref else evidence_root / batch_id)
        evidence_dir_path.mkdir(parents=True, exist_ok=True)

        from core import inspection_report
        report_paths = inspection_report.write_report(
            {
                "batch_id": batch_id, "triggered_by": triggered_by,
                "topo_ref": topo_ref,
                "started_at": started_at, "ended_at": ended_at,
                "device_set": devices_in_batch,
                "command_set": json.loads(command_set),
                "verdict_counts": counts, "drift_verdict": drift_verdict,
                "config_hashes": config_hashes,
                "stale": stale, "mcp_bulk_read_policy": policy,
                "connect_failures": connect_failures,
                "profile": {k: str(v) for k, v in cfg.items()
                           if k in ("manifest_path", "matrix_path")},
            },
            findings, str(evidence_dir_path))

        report_path = report_paths.get("markdown") or report_paths.get("json")

        if not idempotent_replay:
            conn.execute(
                "INSERT INTO inspection_batches(batch_id, triggered_by, "
                "started_at, ended_at, device_set, command_set, "
                "verdict_counts, drift_verdict, config_hashes, evidence_dir, "
                "report_path, stale, scheduler_meta, mcp_bulk_read_policy) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (batch_id, triggered_by, started_at, ended_at, device_set,
                 command_set, json.dumps(counts, ensure_ascii=False),
                 drift_verdict, json.dumps(config_hashes, ensure_ascii=False),
                 str(evidence_dir_path), report_path, stale,
                 json.dumps({"interval_seconds": None}),
                 json.dumps(policy)))
            for fmt, path in report_paths.items():
                conn.execute(
                    "INSERT INTO inspection_reports(batch_id, report_format, "
                    "report_path, generated_at) VALUES(?,?,?,?)",
                    (batch_id, fmt, path, now_iso()))
        # 矩阵条目级结果落既有 inspections 表（零改动；占位 baseline_id=0）
        # 幂等重放不重复写入既有表
        persist_errors = 0
        if not idempotent_replay:
            for item in items:
                try:
                    conn.execute(
                        "INSERT INTO inspections(baseline_id, matrix_item, "
                        "expected, actual, verdict, captured_at) "
                        "VALUES(0,?,?,?,?,?)",
                        (str(item.get("id", "")),
                         str(item.get("expected", "")),
                         str(item.get("actual") or "")[:4000],
                         item.get("verdict", ""),
                         item.get("captured_at", started_at)))
                except sqlite3.Error:
                    persist_errors += 1  # 既有表写入失败如实计数，不静默

        conn.commit()
        return {
            "batch_id": batch_id,
            "triggered_by": triggered_by,
            "topo_ref": topo_ref,
            "started_at": started_at,
            "ended_at": ended_at,
            "device_set": devices_in_batch,
            "verdict_counts": counts,
            "drift_verdict": drift_verdict,
            "config_hashes": config_hashes,
            "evidence_dir": str(evidence_dir_path),
            "report_path": report_path,
            "stale": stale,
            "findings": findings,
            "mcp_bulk_read_policy": policy,
            "idempotent_replay": idempotent_replay,
            "connect_failures": connect_failures,
            "inspection_persist_errors": persist_errors,
            "inspection_summary": inspection.get("summary", {}),
        }
    finally:
        conn.close()


class InspectionScheduler:
    """标准库 threading.Timer 可停止调度器（进程级，非高可用）。"""

    def __init__(self, interval_seconds, run_fn=None, **kwargs):
        if interval_seconds is None or interval_seconds <= 0:
            raise ValueError("interval_seconds 必须为正数")
        self.interval_seconds = float(interval_seconds)
        self._kwargs = kwargs
        self._run_fn = run_fn or run_batch
        self._stop_event = threading.Event()
        self._timer = None
        self._lock = threading.Lock()
        self.run_count = 0
        self.last_error = None
        self.next_run_at = None

    def _tick(self):
        if self._stop_event.is_set():
            return
        try:
            self._run_fn(triggered_by="schedule", **self._kwargs)
            self.last_error = None
        except Exception as exc:  # 调度异常不中断线程，如实记录
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
        self.run_count += 1
        self.next_run_at = now_iso()
        if not self._stop_event.is_set():
            self._schedule()

    def _schedule(self):
        self._timer = threading.Timer(self.interval_seconds, self._tick)
        self._timer.daemon = True
        self._timer.start()

    def start(self):
        with self._lock:
            if self._timer is not None:
                return self
            self._schedule()
            return self

    def stop(self):
        """幂等停止；停止后不再触发。"""
        with self._lock:
            self._stop_event.set()
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
        return self

    def is_running(self):
        return not self._stop_event.is_set()


def schedule_batch(interval_seconds, profile=None, connect_fn=None,
                  snapshot_dir=None, db_path=None, evidence_root=None,
                  device_subset=None, baseline_dir=None, current_dir=None,
                  drift_enabled=True, topo_ref=None):
    """定时巡检调度句柄：start() 触发，stop() 幂等停止。"""
    scheduler = InspectionScheduler(
        interval_seconds,
        run_batch,
        profile=profile, connect_fn=connect_fn, snapshot_dir=snapshot_dir,
        db_path=db_path, evidence_root=evidence_root,
        device_subset=device_subset, baseline_dir=baseline_dir,
        current_dir=current_dir, drift_enabled=drift_enabled,
        topo_ref=topo_ref)
    scheduler.start()
    return scheduler
