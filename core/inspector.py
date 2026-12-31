# -*- coding: utf-8 -*-
"""巡检器（Phase 1）。

读取 acceptance_matrix.yaml，按矩阵条目执行只读巡检，输出 verdict：
PASS / FAIL / UNIMPLEMENTED / BLOCKED / ERROR / UNFROZEN。

支持离线模式：从现有快照/fixture 读取回显做判定，保证单测不依赖 eNSP 在线。
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

import transport


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_acceptance_matrix(path):
    """读取 acceptance_matrix.yaml，返回 items 列表。"""
    p = Path(path)
    if not p.is_file():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return data.get("items", [])


def load_protected_blocks(path):
    """读取 protected_blocks.yaml，返回 items 列表。"""
    p = Path(path)
    if not p.is_file():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return data.get("items", [])


def load_manifest(path):
    """读取 manifest.json，返回 dict。"""
    p = Path(path)
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def _is_frozen(manifest):
    """基线是否已冻结：frozen == true 且无 pending_freeze。"""
    if not isinstance(manifest, dict):
        return False
    if not manifest.get("frozen"):
        return False
    for dev in manifest.get("devices", []):
        sha = dev.get("sha256", "")
        if not sha or "pending" in str(sha).lower():
            return False
    return True


def _check_protected_blocks_frozen(blocks):
    """保护段是否全部已冻结（无 pending_freeze）。"""
    for blk in blocks:
        sha = blk.get("sha256", "")
        if not sha or "pending" in str(sha).lower():
            return False
    return True


def _offline_snapshot_lookup(device_name, snapshot_dir):
    """离线模式：从 snapshot 目录查找设备回显文件。

    返回 {command: output} 或 None（未找到）。
    若 command 不在 dict 中，调用方应使用 __full__ 作为回退全文。
    """
    if not snapshot_dir:
        return None
    sd = Path(snapshot_dir)
    if not sd.is_dir():
        return None
    for suffix in (".txt", ".cfg", ".log"):
        candidate = sd / (device_name + suffix)
        if candidate.is_file():
            content = candidate.read_text(encoding="utf-8", errors="replace")
            return {"__full__": content}
    return None


def _judge_verdict(item, actual_output, expected, frozen):
    """判定单条 verdict。

    - implemented:false -> UNIMPLEMENTED
    - 基线未冻结 -> UNFROZEN
    - 有回显且符合预期 -> PASS
    - 有回显但不符 -> FAIL
    - 无回显（设备不可达/超时）-> BLOCKED
    """
    if not item.get("implemented", False):
        return "UNIMPLEMENTED"
    if not frozen:
        return "UNFROZEN"
    if actual_output is None:
        return "BLOCKED"
    # 简单判定：expected 为字符串包含匹配
    exp = str(item.get("expected", ""))
    if exp and exp.lower() in str(actual_output).lower():
        return "PASS"
    return "FAIL"


def inspect_item(item, snapshot_dir=None, connect_fn=None, reader=None,
                 protocol="ssh", frozen=True):
    """巡检单条矩阵条目。

    返回 dict：
    id / device / check_type / command / expected / actual / verdict /
    captured_at / snapshot_sha256 / error
    """
    result = {
        "id": item.get("id", ""),
        "device": item.get("device", ""),
        "check_type": item.get("check_type", ""),
        "command": item.get("command", ""),
        "expected": item.get("expected", ""),
        "actual": None,
        "verdict": None,
        "captured_at": _now_iso(),
        "snapshot_sha256": None,
        "error": None,
    }

    # implemented:false 直接判 UNIMPLEMENTED
    if not item.get("implemented", False):
        result["verdict"] = "UNIMPLEMENTED"
        return result

    # 离线模式
    if snapshot_dir:
        snap = _offline_snapshot_lookup(item.get("device", ""), snapshot_dir)
        if snap is not None:
            cmd = item.get("command", "")
            actual = snap.get(cmd) or snap.get("__full__", "")
            result["actual"] = actual
            result["snapshot_sha256"] = "offline"
            result["verdict"] = _judge_verdict(
                item, actual, item.get("expected", ""), True)
            return result

    # 在线模式（Phase 1 骨架：调用 collect_state）
    # 基线未冻结 -> UNFROZEN（不混成 BLOCKED/FAIL）
    if not frozen and item.get("implemented", False):
        result["verdict"] = "UNFROZEN"
        result["error"] = "基线未冻结（manifest.frozen=false 或 sha256=pending_freeze）"
        return result
    try:
        import transport as _t
        validated, errors = _t.validate_state_commands(
            [item.get("command", "")])
        if errors:
            result["error"] = "; ".join(errors)
            result["verdict"] = "ERROR"
            return result
        if not validated:
            result["verdict"] = "ERROR"
            result["error"] = "无合法命令"
            return result
        # 尝试连接设备（Phase 1：模拟，不实际连接）
        result["verdict"] = "BLOCKED"
        result["error"] = "设备不可达（Phase 1 骨架，未连接真实设备）"
        return result
    except Exception as exc:
        result["verdict"] = "ERROR"
        result["error"] = str(exc)
        return result


def run_inspection(matrix_path, protected_blocks_path, manifest_path,
                   snapshot_dir=None, connect_fn=None, reader=None,
                   protocol="ssh"):
    """执行全矩阵巡检。

    返回 dict：
    summary / items / frozen / protected_blocks_frozen
    """
    items = load_acceptance_matrix(matrix_path)
    blocks = load_protected_blocks(protected_blocks_path)
    manifest = load_manifest(manifest_path)

    frozen = _is_frozen(manifest)
    blocks_frozen = _check_protected_blocks_frozen(blocks)

    results = []
    counts = {"PASS": 0, "FAIL": 0, "UNIMPLEMENTED": 0,
               "BLOCKED": 0, "ERROR": 0, "UNFROZEN": 0}
    for item in items:
        r = inspect_item(item, snapshot_dir=snapshot_dir,
                         connect_fn=connect_fn, reader=reader,
                         protocol=protocol, frozen=frozen)
        results.append(r)
        v = r["verdict"]
        counts[v] = counts.get(v, 0) + 1

    return {
        "summary": {
            "total": len(results),
            "PASS": counts["PASS"],
            "FAIL": counts["FAIL"],
            "UNIMPLEMENTED": counts["UNIMPLEMENTED"],
            "BLOCKED": counts["BLOCKED"],
            "ERROR": counts["ERROR"],
            "UNFROZEN": counts["UNFROZEN"],
            "frozen": frozen,
            "protected_blocks_frozen": blocks_frozen,
        },
        "items": results,
        "frozen": frozen,
        "protected_blocks_frozen": blocks_frozen,
    }


def generate_json_report(result, output_path):
    """生成 JSON 巡检报告。"""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                 encoding="utf-8")
    return str(p)


def generate_html_report(result, output_path):
    """生成 HTML 巡检报告（不含明文秘密）。"""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)

    s = result["summary"]
    rows = []
    for item in result["items"]:
        verdict = item.get("verdict", "")
        color = {"PASS": "#4caf50", "FAIL": "#f44336",
                 "UNIMPLEMENTED": "#ff9800", "BLOCKED": "#9e9e9e",
                 "ERROR": "#f44336", "UNFROZEN": "#ff9800"}.get(verdict, "#333")
        rows.append(
            "<tr>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td style=\"color:%s;font-weight:bold\">%s</td>"
            "<td>%s</td></tr>" % (
                item.get("id", ""), item.get("device", ""),
                item.get("check_type", ""), item.get("command", ""),
                item.get("expected", "")[:40],
                color, verdict,
                item.get("error") or (item.get("actual") or "")[:40]))
    html = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Inspection Report</title>
<style>
body{font-family:sans-serif;margin:20px}
table{border-collapse:collapse;width:100%%}
th,td{border:1px solid #ddd;padding:6px;font-size:13px}
th{background:#f5f5f5}
.summary{display:flex;gap:20px;margin-bottom:20px}
.card{padding:15px;border-radius:8px;background:#f9f9f9}
</style></head><body>
<h1>Inspection Report</h1>
<div class="summary">
<div class="card">Total: %d</div>
<div class="card" style="color:#4caf50">PASS: %d</div>
<div class="card" style="color:#f44336">FAIL: %d</div>
<div class="card" style="color:#ff9800">UNIMPLEMENTED: %d</div>
<div class="card" style="color:#9e9e9e">BLOCKED: %d</div>
<div class="card" style="color:#f44336">ERROR: %d</div>
<div class="card" style="color:#ff9800">UNFROZEN: %d</div>
<div class="card">Frozen: %s</div>
<div class="card">Protected Blocks Frozen: %s</div>
</div>
<table><tr><th>ID</th><th>Device</th><th>Check</th><th>Command</th>
<th>Expected</th><th>Verdict</th><th>Actual/Error</th></tr>
%s</table>
</body></html>""" % (
        s["total"], s["PASS"], s["FAIL"], s["UNIMPLEMENTED"],
        s["BLOCKED"], s["ERROR"], s["UNFROZEN"],
        "YES" if s["frozen"] else "NO",
        "YES" if s["protected_blocks_frozen"] else "NO",
        "\n".join(rows))
    p.write_text(html, encoding="utf-8")
    return str(p)
