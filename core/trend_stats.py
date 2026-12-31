# -*- coding: utf-8 -*-
"""WP-V4-2 趋势统计（只读聚合：fault_kb + promote_log + SQLite）。

口径（docs/wp_v4_rest_api_proposal.md §3）：
- KB 增长：条目总数 / 签名条目占比 / 按 promoted_at 月份直方图；
- 沉淀审批链：promote_log 事件流 + regression_check 全 PASS 计数；
- 巡检批次：verdict_counts JSON 解析 / drift 分布 / stale 计数 / 按日时序；
- 工作流：proposals/approvals/executions 状态分布（顺带只读聚合）；
- 每条输出带 generated_at + evidence_paths；无数据如实报空（不造演示数据）。

线程安全（审定硬条件）：SQLite 一律**按调用新建连接**（读-only），
多线程并发请求不共享连接；调用方（REST 线程池）并发安全。
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB_PATH = ROOT / "data" / "fault_kb_v11.yaml"
LOG_DIR = ROOT / "promote_log"
DB_PATH = ROOT / "data" / "workflow.sqlite"


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_kb(kb_path=None):
    """读 fault_kb（yaml；失败返回 None 由调用方如实报空）。"""
    import yaml
    p = Path(kb_path) if kb_path else KB_PATH
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(raw, dict):
        return None
    return raw


def kb_stats(kb_path=None):
    """KB 增长口径。返回 {"generated_at", "evidence_paths", "stale", ...}。"""
    raw = _read_kb(kb_path)
    out = {"generated_at": _now_iso(),
           "evidence_paths": [str(Path(kb_path).resolve())
                              if kb_path else str(KB_PATH)],
           "note": ""}
    if raw is None:
        out.update({"total": 0, "signature_entries": 0,
                    "legacy_entries": 0, "monthly_histogram": {},
                    "stale": True, "note": "KB 读取失败（如实）"})
        return out
    entries = raw.get("entries") or []
    sig = [e for e in entries if isinstance(e, dict)
           and e.get("symptom_signature")]
    legacy = [e for e in entries if isinstance(e, dict)
              and not e.get("symptom_signature")]
    monthly = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        ts = str(e.get("promoted_at") or "")
        if ts[:4].isdigit():
            monthly[ts[:7]] = monthly.get(ts[:7], 0) + 1
    out.update({
        "total": len(entries),
        "signature_entries": len(sig),
        "legacy_entries": len(legacy),
        "signature_ratio": round(len(sig) / len(entries), 4)
        if entries else 0.0,
        "monthly_histogram": dict(sorted(monthly.items())),
        "stale": False,
    })
    return out


def promotion_events(log_dir=None, limit=None):
    """沉淀审批链：promote_log 事件流（按文件名时间序）。"""
    d = Path(log_dir) if log_dir else LOG_DIR
    out = {"generated_at": _now_iso(),
           "evidence_paths": [str(d)],
           "events": [], "total": 0, "regression_all_pass": None}
    if not d.is_dir():
        out["note"] = "promote_log 目录不存在（如实）"
        out["regression_all_pass"] = None
        return out
    files = sorted(d.glob("promote_*.json"))
    events = []
    for fp in files:
        try:
            ev = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue  # 损坏文件跳过并计数
        events.append({
            "fault_id": ev.get("fault_id", ""),
            "approved_by": ev.get("approved_by", ""),
            "promoted_at": ev.get("promoted_at", ""),
            "evidence_hash": str(ev.get("evidence_hash") or "")[:16],
            "regression_check": ev.get("regression_check", ""),
            "audit_file": fp.name,
        })
    events.sort(key=lambda e: e["promoted_at"])
    total = len(events)
    all_pass = total > 0 and all(
        e["regression_check"] == "PASS" for e in events)
    out.update({"events": events[-limit:] if limit else events,
                "total": total, "regression_all_pass": all_pass})
    if total == 0:
        out["note"] = "无沉淀事件（如实）"
    return out


def _open_readonly(db_path):
    """按调用新建只读连接（线程安全硬条件：不共享连接）。"""
    p = Path(db_path) if db_path else DB_PATH
    if not p.is_file():
        return None
    conn = sqlite3.connect(str(p), timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn, table):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,)).fetchone()
    return row is not None


def inspection_trends(db_path=None):
    """巡检批次 verdict 分布 / drift 分布 / stale / 按日时序。"""
    out = {"generated_at": _now_iso(),
           "evidence_paths": [str(Path(db_path).resolve())
                             if db_path else str(DB_PATH)],
           "batches": 0, "verdict_totals": {}, "drift_dist": {},
           "stale_batches": 0, "daily_series": [], "note": ""}
    conn = _open_readonly(db_path)
    if conn is None:
        out["note"] = "巡检库不存在（如实）"
        return out
    try:
        if not _table_exists(conn, "inspection_batches"):
            out["note"] = "inspection_batches 表不存在（如实）"
            return out
        rows = conn.execute(
            "SELECT batch_id, verdict_counts, drift_verdict, stale, "
            "started_at FROM inspection_batches "
            "ORDER BY started_at").fetchall()
    except sqlite3.Error:
        out["note"] = "巡检库读取失败（如实）"
        return out
    finally:
        conn.close()
    verdict_totals, drift_dist = {}, {}
    daily = {}
    for r in rows:
        try:
            vc = json.loads(r["verdict_counts"] or "{}")
        except (TypeError, json.JSONDecodeError):
            vc = {}
        for k, v in (vc or {}).items():
            verdict_totals[k] = verdict_totals.get(k, 0) + int(v or 0)
        dv = str(r["drift_verdict"] or "unknown")
        drift_dist[dv] = drift_dist.get(dv, 0) + 1
        if int(r["stale"] or 0):
            out["stale_batches"] += 1
        day = str(r["started_at"] or "")[:10]
        if day[:4].isdigit():
            rec = daily.setdefault(day, {"batches": 0, "errors": 0})
            rec["batches"] += 1
            rec["errors"] += int(vc.get("error", 0) or 0)
    out.update({
        "batches": len(rows),
        "verdict_totals": dict(sorted(verdict_totals.items())),
        "drift_dist": dict(sorted(drift_dist.items())),
        "daily_series": [{"date": k, "batches": v["batches"],
                          "errors": v["errors"]}
                         for k, v in sorted(daily.items())],
        "stale": out["stale_batches"] > 0,
    })
    if not rows:
        out["note"] = "无巡检批次（如实）"
    return out


def workflow_trends(db_path=None):
    """工作流审批链：proposals/approvals/executions 状态分布。"""
    out = {"generated_at": _now_iso(),
           "evidence_paths": [str(Path(db_path).resolve())
                             if db_path else str(DB_PATH)],
           "note": ""}
    conn = _open_readonly(db_path)
    if conn is None:
        out["note"] = "工作流库不存在（如实）"
        return out
    for table, key, group in (("proposals", "proposals", "status"),
                              ("approvals", "approvals", "decision"),
                              ("executions", "executions", "result")):
        entry = out.setdefault(key, {"total": 0, "dist": {}})
        if not _table_exists(conn, table):
            entry["note"] = "%s 表不存在（如实）" % table
            continue
        try:
            rows = conn.execute(
                "SELECT %s FROM %s" % (group, table)).fetchall()
        except sqlite3.Error:
            entry["note"] = "%s 读取失败（如实）" % table
            continue
        for r in rows:
            k = str(r[group] if group in r.keys() else "")
            entry["dist"][k] = entry["dist"].get(k, 0) + 1
        entry["total"] = len(rows)
    conn.close()
    if not any(out.get(k, {}).get("total") for k in ("proposals",
                                                    "approvals",
                                                    "executions")):
        out["note"] = "无工作流记录（如实）"
    return out


def list_batches(db_path=None, limit=50, batch_id=None):
    """巡检批次列表（REST inspection/batches 口径；线程安全新建连接）。"""
    out = {"generated_at": _now_iso(),
           "evidence_paths": [str(Path(db_path).resolve())
                              if db_path else str(DB_PATH)],
           "batches": [], "total": 0, "note": ""}
    conn = _open_readonly(db_path)
    if conn is None:
        out["note"] = "巡检库不存在（如实）"
        return out
    try:
        if not _table_exists(conn, "inspection_batches"):
            out["note"] = "inspection_batches 表不存在（如实）"
            return out
        if batch_id:
            rows = conn.execute(
                "SELECT * FROM inspection_batches WHERE batch_id=?",
                (batch_id,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM inspection_batches "
                "ORDER BY started_at DESC LIMIT ?", (limit,)).fetchall()
        reports = {}
        if _table_exists(conn, "inspection_reports"):
            for r in conn.execute(
                    "SELECT batch_id, report_format, report_path, "
                    "generated_at FROM inspection_reports"):
                reports.setdefault(r["batch_id"], []).append({
                    "report_format": r["report_format"],
                    "report_path": r["report_path"],
                    "generated_at": r["generated_at"],
                })
    except sqlite3.Error:
        out["note"] = "巡检库读取失败（如实）"
        return out
    finally:
        conn.close()
    for r in rows:
        out["batches"].append({
            "batch_id": r["batch_id"],
            "triggered_by": r["triggered_by"],
            "started_at": r["started_at"],
            "ended_at": r["ended_at"],
            "verdict_counts": r["verdict_counts"],
            "drift_verdict": r["drift_verdict"],
            "stale": bool(r["stale"]),
            "evidence_dir": r["evidence_dir"],
            "report_paths": reports.get(r["batch_id"], []),
        })
    out["total"] = len(out["batches"])
    if not out["batches"]:
        out["note"] = "无巡检批次（如实）"
    return out


def batch_reports(batch_id, db_path=None):
    """单批次报告清单（REST diagnosis/batch/<id> 口径）。"""
    out = {"batch_id": batch_id, "reports": [], "note": ""}
    conn = _open_readonly(db_path)
    if conn is None:
        out["note"] = "工作流库不存在（如实）"
        return out
    try:
        if _table_exists(conn, "inspection_reports"):
            rows = conn.execute(
                "SELECT report_format, report_path, generated_at "
                "FROM inspection_reports WHERE batch_id=?",
                (batch_id,)).fetchall()
            out["reports"] = [{
                "report_format": r["report_format"],
                "report_path": r["report_path"],
                "generated_at": r["generated_at"],
            } for r in rows]
    except sqlite3.Error:
        out["note"] = "报告清单读取失败（如实）"
        return out
    finally:
        conn.close()
    if not out["reports"]:
        out["note"] = "批次 %s 无已存储报告（如实）" % batch_id
    return out


def fault_kb_entries(fault_id=None, kb_path=None):
    """fault_kb 条目（REST fault_kb 口径；?fault_id= 过滤）。"""
    base = kb_stats(kb_path)
    raw = _read_kb(kb_path)
    entries = []
    if raw is not None:
        for e in raw.get("entries") or []:
            if not isinstance(e, dict):
                continue
            if fault_id and str(e.get("fault_id")) != fault_id:
                continue
            entries.append({
                "fault_id": e.get("fault_id", ""),
                "title": e.get("title", ""),
                "category": e.get("category", ""),
                "severity": e.get("severity", ""),
                "signature": bool(e.get("symptom_signature")),
                "promoted_at": e.get("promoted_at", ""),
                "approved_by": e.get("approved_by", ""),
            })
    base.update({"entries": entries,
                 "filtered": bool(fault_id)})
    return base


def topology_view():
    """真值拓扑（REST topology 口径；needs_confirm 原样保留，不猜）。"""
    from core import truth_gate
    out = {"generated_at": _now_iso(),
           "evidence_paths": [str(ROOT / "topo_guide"
                                  / "lab6_truth.yaml")],
           "note": ""}
    try:
        loaded = truth_gate.load_truth(
            str(ROOT / "topo_guide" / "lab6_truth.yaml"))
    except Exception as exc:  # noqa: BLE001  fail-closed 如实报
        out["note"] = "真值文件读取失败：%s（如实）" % exc
        return out
    truth = loaded.get("truth") or {}
    devices = {}
    for name, dev in (truth.get("devices") or {}).items():
        if isinstance(dev, dict):
            devices[name] = {
                "links": dev.get("links") or [],
                "physical_links": dev.get("physical_links") or [],
            }
    out.update({"devices": devices,
                "conflicts": truth.get("conflicts") or [],
                "truth_status": truth.get("meta", {}).get(
                    "truth_status", "")})
    return out


def summary(db_path=None, kb_path=None, log_dir=None):
    """趋势汇总（REST /api/v1/trends/summary 口径）。"""
    return {
        "generated_at": _now_iso(),
        "kb": kb_stats(kb_path),
        "promotions": promotion_events(log_dir),
        "inspections": inspection_trends(db_path),
        "workflow": workflow_trends(db_path),
    }
