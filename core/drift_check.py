# -*- coding: utf-8 -*-
""" 漂移巡检 + 巡检时间线（只读）。

漂移巡检：
- 当前配置 vs 冻结基线的行级变化检测；verdict 五态
  （NO_DRIFT / DRIFT / UNFROZEN / BLOCKED / ERROR），
  与验收矩阵 PASS/FAIL 口径区分；
- 不调用 inspector.run_inspection、不重复跑验收矩阵、
  不做 expected 符合性判定；
- 不自动生成提案、不下发配置；suggestion 仅提示"是否建议新建提案"；
- 快照目录由调用方显式传入（manifest 无 path 字段，插件不硬编码
  绝对路径）；在线模式走 transport.collect_state 白名单；
- 报告中的秘密字段脱敏。

巡检时间线：
- build_timeline(db_path)：只读 SELECT 9 张表（projects / baselines /
  versions / proposals / approvals / executions / inspections /
  protected_blocks / audit_logs）→ 统一事件流；
- render_timeline_html(events)：HTML 报告；
- 不 DDL、不 DML（连接以 mode=ro 打开）。
"""
import difflib
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import transport

SECRET_RE = re.compile(
    r"(password|key-string|community|simple|cipher)\s+\S+", re.I)
CIPHER_TOKEN_RE = re.compile(r"%\$%\$?\S+")
# 关键字链：password/key-string/community + 可选 simple/cipher/md5 + 值
# （明文或 %$%$ 密文 token）整体替换，防止只抹关键字留下明文值
# （如 "local-user admin password simple admin" 只抹 "password simple"
# 会把值 admin 留在报告里）。
SECRET_CHAIN_RE = re.compile(
    r"\b(password|key-string|community)\s+"
    r"(?:simple|cipher|md5|sha256)?\s*"
    r"(%\$%\$?\S*|\S+)",
    re.I)
SUGGESTION = "检测到相对冻结基线的变化；建议人工评估是否需要新建提案"
VERDICTS = ("NO_DRIFT", "DRIFT", "UNFROZEN", "BLOCKED", "ERROR")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact(text):
    """脱敏（幂等，最多 3 轮）：
    1. 关键字链整体替换（password/key-string/community + 可选模式词 + 值）；
    2. 独立关键字值对（simple VALUE / cipher VALUE 等无 password 前缀形态）；
    3. 裸 %$%$ 密文 token 兜底。
    脱敏只作用于报告展示与 evidence 落盘，不参与漂移比对。
    """
    for _ in range(3):
        prev = text
        text = SECRET_CHAIN_RE.sub(lambda m: "%s <redacted>" % m.group(1),
                                  text)
        text = SECRET_RE.sub(lambda m: "%s <redacted>" % m.group(1), text)
        text = CIPHER_TOKEN_RE.sub("<redacted>", text)
        if text == prev:
            break
    return text

SNAPSHOT_SUFFIXES = (".txt", "_config.txt")


def _read_text(path):
    """读取快照文本；解码失败抛 UnicodeDecodeError（上层判 ERROR）。"""
    return Path(path).read_text(encoding="utf-8")


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _snapshot_path(directory, name):
    """快照文件约定：<name>.txt 或 <name>_config.txt。"""
    directory = Path(directory)
    for suffix in SNAPSHOT_SUFFIXES:
        candidate = directory / ("%s%s" % (name, suffix))
        if candidate.is_file():
            return candidate
    return None


def _diff_lines(baseline_text, current_text):
    """行级 diff，返回 [{field, old, new}]（脱敏后）。"""
    old_lines = baseline_text.splitlines()
    new_lines = current_text.splitlines()
    records = []
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines,
                                     autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if tag in ("delete", "replace"):
            for line in old_lines[i1:i2]:
                records.append({"field": "config_line_removed",
                                "old": _redact(line), "new": None,
                                "suggestion": SUGGESTION})
        if tag in ("insert", "replace"):
            for line in new_lines[j1:j2]:
                records.append({"field": "config_line_added",
                                "old": None, "new": _redact(line),
                                "suggestion": SUGGESTION})
        if tag == "replace":
            # 逐行配对剩余修改：old/new 同位置
            pairs = list(zip(old_lines[i1:i2], new_lines[j1:j2]))
            for old_line, new_line in pairs:
                records.append({"field": "config_line_modified",
                                "old": _redact(old_line),
                                "new": _redact(new_line),
                                "suggestion": SUGGESTION})
    return records


def check_device_drift(entry, baseline_text, current_text,
                      baseline_version="v1.0", source="offline",
                      detected_at=None):
    """单设备漂移判定：冻结基线 vs 当前配置。"""
    device = str(entry.get("name") or "")
    old_sha = entry.get("sha256") or ""
    new_sha = _sha256(current_text or "")
    records = _diff_lines(baseline_text or "", current_text or "")
    if records:
        verdict = "DRIFT"
    else:
        verdict = "NO_DRIFT"
    return {
        "device": device,
        "verdict": verdict,
        "baseline_version": baseline_version,
        "old_sha256": old_sha,
        "new_sha256": new_sha,
        "detected_at": detected_at or _now(),
        "source": source,
        "records": records,
    }


def check_drift(manifest_path, baseline_dir, current_dir, online=False,
               collect_fn=None, runtime_commands=None,
               baseline_version="v1.0"):
    """漂移巡检主入口（离线优先）。

    manifest_path：baseline/shixun/manifest.json；
    baseline_dir / current_dir：调用方传入的快照目录（插件不硬编码路径）。
    online=True 时对每台设备走 collect_state 白名单命令采集当前配置。
    """
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    frozen = bool(manifest.get("frozen", False))
    devices_out, summary = [], {v: 0 for v in VERDICTS}
    commands = runtime_commands or ["display current-configuration"]

    for entry in manifest.get("devices") or []:
        name = str(entry.get("name") or "")
        record = {"device": name, "verdict": None, "records": []}
        sha = str(entry.get("sha256") or "")
        if not frozen or "pending" in sha.lower():
            record["verdict"] = "UNFROZEN"
            record["reason"] = ("manifest 未冻结" if not frozen
                                else "设备 sha256 为 pending 占位")
            devices_out.append(record)
            summary["UNFROZEN"] += 1
            continue

        baseline_path = _snapshot_path(baseline_dir, name)
        if baseline_path is None:
            record["verdict"] = "BLOCKED"
            record["reason"] = "基线快照缺失（无法比对）"
            devices_out.append(record)
            summary["BLOCKED"] += 1
            continue
        try:
            baseline_text = _read_text(baseline_path)
        except (UnicodeDecodeError, OSError) as exc:
            record["verdict"] = "ERROR"
            record["reason"] = "基线快照读取异常：%s" % exc
            devices_out.append(record)
            summary["ERROR"] += 1
            continue

        if online:
            current_text = ""
            try:
                outputs = (collect_fn or transport.collect_state)(
                    {"name": name, "conn": {"ip": "127.0.0.1",
                                            "port": 0,
                                            "username": "",
                                            "password": "",
                                            "protocol": "telnet"}},
                    commands)
                current_text = str((outputs or {}).get(
                    commands[0], "") or "")
            except Exception as exc:
                record["verdict"] = "ERROR"
                record["reason"] = "在线采集失败：%s: %s" % (
                    type(exc).__name__, exc)
                devices_out.append(record)
                summary["ERROR"] += 1
                continue
            source = "online"
        else:
            current_path = _snapshot_path(current_dir, name)
            if current_path is None:
                record["verdict"] = "BLOCKED"
                record["reason"] = "当前快照缺失（未采集）"
                devices_out.append(record)
                summary["BLOCKED"] += 1
                continue
            try:
                current_text = _read_text(current_path)
            except UnicodeDecodeError as exc:
                record["verdict"] = "ERROR"
                record["reason"] = "当前快照解析异常：%s" % exc
                devices_out.append(record)
                summary["ERROR"] += 1
                continue
            source = "offline"

        detail = check_device_drift(entry, baseline_text, current_text,
                                    baseline_version=baseline_version,
                                    source=source)
        record.update(detail)
        # 报告字段补全：每条变化记录携带设备级字段（任务书 §4.2）
        for rec in record.get("records") or []:
            for key in ("device", "verdict", "baseline_version",
                        "old_sha256", "new_sha256", "detected_at", "source"):
                rec.setdefault(key, record[key])
        devices_out.append(record)
        summary[record["verdict"]] += 1

    return {
        "manifest": Path(manifest_path).name,
        "frozen": frozen,
        "detected_at": _now(),
        "summary": summary,
        "devices": devices_out,
    }


def _table_events(conn, table, at_column="created_at",
                  actor_column=None):
    """单表 → 统一事件（只读 SELECT）。"""
    try:
        rows = conn.execute(
            "SELECT * FROM %s ORDER BY %s" % (table, at_column)).fetchall()
    except sqlite3.Error:
        return []
    events = []
    for row in rows:
        row = dict(row)
        actor = row.get(actor_column) or row.get("actor") or ""
        events.append({
            "at": row.get(at_column) or "",
            "source_table": table,
            "actor": str(actor),
            "action": row.get("action") or row.get("status")
                      or row.get("verdict") or row.get("result") or "",
            "detail": json.dumps({k: v for k, v in row.items()
                                  if k not in ("id", at_column)},
                                 ensure_ascii=False,
                                 default=str)[:500],
        })
    return events


def build_timeline(db_path):
    """巡检时间线：9 张表只读查询 → 按时间排序的统一事件流。"""
    path = Path(db_path)
    if not path.is_file():
        return []
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        events = []
        events += _table_events(conn, "projects", at_column="created_at")
        events += _table_events(conn, "baselines", at_column="created_at")
        events += _table_events(conn, "versions", at_column="captured_at")
        events += _table_events(conn, "proposals", at_column="created_at")
        events += _table_events(conn, "approvals", at_column="decided_at",
                                actor_column="approver")
        events += _table_events(conn, "executions", at_column="started_at")
        events += _table_events(conn, "inspections", at_column="captured_at")
        events += _table_events(conn, "protected_blocks",
                                at_column="registered_at")
        events += _table_events(conn, "audit_logs", at_column="created_at",
                                actor_column="actor")
    finally:
        conn.close()
    events.sort(key=lambda item: item["at"])
    return events


def render_timeline_html(events):
    """时间线 HTML 报告（只读渲染）。"""
    rows = []
    for item in events:
        rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td></tr>" % (
                item["at"], item["source_table"], item["actor"],
                item["action"], item["detail"]))
    return "\n".join([
        "<h1>巡检时间线（，只读）</h1>",
        "<table border=1><tr><th>时间</th><th>来源表</th><th>主体</th>"
        "<th>动作</th><th>详情</th></tr>",
        *rows,
        "</table>",
    ])
