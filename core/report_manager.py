# -*- coding: utf-8 -*-
"""报告写入、stamp 管理、基线指针（.baseline.json）与报告清理。

结构约定（v1.2 起冻结，不得改变）：
    reports/{topology}/{YYYYMMDD-HHMMSS}/
    reports/{topology}/.baseline.json      # 上一次成功运行的指针（v1.2.2）
"""
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from plugins.vlan_audit import to_findings

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
REPORT_DIR = REPORTS  # 旧 clean_reports.py 的命名，保持兼容
BACKUP_DIR = Path(r"D:\eNSP_Backup")  # 只用于清理安全校验，绝不写入
DIFF_FILE = "config_diff.md"
BASELINE_FILE = ".baseline.json"
STAMP_DIR_RE = re.compile(r"^\d{8}-\d{6}(?:-\d+)?$")
CONFIG_FILE_RE = re.compile(r"^(?P<ip>100\.100\.20\.\d+)_config(?:_\d{8}-\d{6}(?:-\d+)?)?\.txt$")

# 清理逻辑沿用的命名（旧 clean_reports.py 的公开接口，保持不变）
STAMP_DIR = STAMP_DIR_RE
LEGACY_FILE = re.compile(r"^.+_(?P<stamp>\d{8}-\d{6})\.(?:md|json)$")
LEGACY_TOPOLOGY = "_legacy"
DEFAULT_KEEP = 5
SKIP_PREFIXES = ("~$", ".")  # Word 锁文件、隐藏文件


# ---------------------------------------------------------------- 报告与 stamp

def report_file_name(topology, name, ip, stamp, ext):
    """{topo}_{设备名}_{IP}_{时间戳}.{ext}；设备名等于 IP 时省掉重复段。"""
    parts = [topology]
    if name and name != ip:
        parts.append(name)
    parts.extend([ip, stamp])
    return "_".join(parts) + "." + ext


def unique_run_dir(reports_root, topology, stamp):
    """同一秒内重复运行不能让目录撞车（否则 audit_result.json 被覆盖）。"""
    base = Path(reports_root) / topology / stamp
    if not base.exists():
        return base, stamp
    index = 2
    while True:
        candidate_stamp = f"{stamp}-{index}"
        candidate = Path(reports_root) / topology / candidate_stamp
        if not candidate.exists():
            return candidate, candidate_stamp
        index += 1


def write_device_report(out_dir, topology, name, ip, source, text, findings, stamp,
                        title="VLAN 审计报告"):
    """每设备一份 JSON + Markdown，字段与 v1.1 完全一致（未新增字段）。

    title 只影响 Markdown 一级标题；默认值保持 v1.2 的「VLAN 审计报告」，
    旧调用方与旧用例不受影响（v1.3.0）。
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "device": name,
        "ip": ip,
        "source": str(source),
        "config_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16],
        "total": len(findings),
        "findings": findings,
    }
    json_path = out_dir / report_file_name(topology, name, ip, stamp, "json")
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# {title} · {name}（{ip}）",
        "",
        f"- 生成时间：{payload['generated_at']}",
        f"- 配置来源：`{source}`",
        f"- 配置指纹：`{payload['config_sha256']}`",
        f"- 命中问题：{len(findings)} 项",
        "",
    ]
    if findings:
        lines += ["| 现象 | 定位 | 修复建议 |", "| --- | --- | --- |"]
        lines += [f"| {row['现象']} | {row['定位']} | {row['修复建议']} |" for row in to_findings(findings)]
    else:
        lines.append("未发现违规，审计通过。")
    md_path = out_dir / report_file_name(topology, name, ip, stamp, "md")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path, payload


def write_audit_result(out_dir, topology, description, payloads, failed, device_count,
                       baseline_diff=None):
    """本次运行的汇总文件，新增 topology_name / description 两个字段。"""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    document = {
        "topology_name": topology,
        "description": description,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "device_count": device_count,
        "succeeded": len(payloads),
        "total_findings": sum(item["total"] for item in payloads),
        "failed": failed,
        "devices": payloads,
    }
    if baseline_diff is not None:
        document["baseline_diff"] = baseline_diff
    path = out_dir / "audit_result.json"
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


# ---------------------------------------------------------------- 基线指针（v1.2.2）

class BaselineError(Exception):
    """--strict-baseline 打开时没有可用基线指针。"""


def read_baseline(topology_dir):
    path = Path(topology_dir) / BASELINE_FILE
    if not path.is_file():
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def write_baseline(topology_dir, document):
    """原子写：先写 .tmp 再 replace，避免半截 JSON。"""
    path = Path(topology_dir) / BASELINE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(BASELINE_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8", errors="replace") as handle:
        json.dump(document, handle, ensure_ascii=False, indent=2)
    tmp.replace(path)
    return path


def record_baseline(topology_dir, run_dir, topology, stamp, device_count=0,
                    succeeded=0, failed_count=0, tasks=()):
    """把本次成功运行记为基线；本次没有任何配置快照时不动指针。"""
    configs = collect_configs(run_dir)
    if not configs:
        return None
    document = {
        "topology_name": topology,
        "stamp": stamp,
        "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "device_count": device_count,
        "succeeded": succeeded,
        "failed": failed_count,
        "tasks": list(tasks),
        "config_sha256": {
            ip: hashlib.sha256(read_text(path).encode("utf-8")).hexdigest()[:16]
            for ip, path in sorted(configs.items())
        },
    }
    return write_baseline(topology_dir, document)


# ---------------------------------------------------------------- 配置 diff

def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def collect_configs(run_dir):
    """{ip: 路径}；只认 100.100.20.x 的 config 文件，全量收录，不做接口过滤。"""
    configs = {}
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        return configs
    for path in sorted(run_dir.iterdir()):
        if not path.is_file():
            continue
        matched = CONFIG_FILE_RE.match(path.name)
        if matched:
            configs[matched.group("ip")] = path
    return configs


def stamp_sort_key(name):
    """20261125-100000-2 要排在 20261125-100000 之后，且 -10 排在 -2 之后。"""
    matched = re.match(r"^(\d{8}-\d{6})(?:-(\d+))?$", name)
    if not matched:
        return (0, name)
    return (1, matched.group(1), int(matched.group(2) or 1))


def find_baseline_dir(topology_dir, current_stamp, strict=False):
    """优先用 .baseline.json 指针；指针缺失或失效时回退目录扫描（兼容旧报告）。

    strict=True（--strict-baseline）时不再回退，直接抛 BaselineError。
    """
    topology_dir = Path(topology_dir)
    if not topology_dir.is_dir():
        if strict:
            raise BaselineError(
                f"未找到基线指针，且启用了强制模式（--strict-baseline）：拓扑目录不存在 {topology_dir}"
            )
        return None

    pointer = read_baseline(topology_dir) or {}
    stamp = str(pointer.get("stamp") or "")
    if stamp and stamp != current_stamp:
        candidate = topology_dir / stamp
        if candidate.is_dir() and collect_configs(candidate):
            return candidate
        problem = f"指针指向的目录不存在或没有配置快照：{stamp}"
    elif stamp == current_stamp:
        problem = f"指针指向本次运行本身（{stamp}），没有更早的基线"
    else:
        problem = "缺少 .baseline.json 或其中没有 stamp"

    if strict:
        raise BaselineError(
            f"未找到基线指针，且启用了强制模式（--strict-baseline）：{problem}"
        )

    candidates = [
        path for path in topology_dir.iterdir()
        if path.is_dir() and path.name != current_stamp and STAMP_DIR_RE.match(path.name)
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda path: stamp_sort_key(path.name))


def ensure_baseline(topology_dir, current_stamp, strict=False):
    """预检：强制模式下尽早失败，避免采完配置才报错。返回基线目录或 None。"""
    return find_baseline_dir(topology_dir, current_stamp, strict=strict)


def read_description(run_dir):
    """描述取自本次运行的 audit_result.json；缺失时留空，不引入新依赖。"""
    path = Path(run_dir) / "audit_result.json"
    if not path.is_file():
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return str(json.load(handle).get("description") or "")
    except (OSError, ValueError):
        return ""


def ip_sort_key(ip):
    parts = []
    for piece in ip.split("."):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts)


def build_config_diff(topology_name, current_stamp, reports_root=None, plugin=None, strict=False):
    """本次快照 vs 同拓扑上一份快照，全量逐行比对，输出 config_diff.md。"""
    if plugin is None:
        from plugins.config_diff import ConfigDiffPlugin
        plugin = ConfigDiffPlugin()

    reports_root = Path(REPORTS) if reports_root is None else Path(reports_root)
    topology_dir = reports_root / topology_name
    run_dir = topology_dir / current_stamp
    diff_path = run_dir / DIFF_FILE
    run_dir.mkdir(parents=True, exist_ok=True)

    description = read_description(run_dir)
    baseline = find_baseline_dir(topology_dir, current_stamp, strict=strict)
    current_configs = collect_configs(run_dir)

    lines = [
        f"# 配置差异 · {topology_name}",
        "",
        f"- 拓扑：{topology_name}",
        f"- 描述：{description or '（未填写）'}",
        f"- 本次备份：{current_stamp}",
        f"- 基线备份：{baseline.name if baseline else '（无）'}",
        "",
    ]

    if baseline is None:
        lines += ["无基线可比（首次运行）", ""]
        with open(diff_path, "w", encoding="utf-8", errors="replace") as handle:
            handle.write("\n".join(lines))
        print("[diff] 无基线可比（首次运行），已写入 config_diff.md")
        return diff_path

    baseline_configs = collect_configs(baseline)
    for ip in sorted(set(current_configs) | set(baseline_configs), key=ip_sort_key):
        lines.append(f"## {ip}")
        lines.append("")
        if ip not in baseline_configs:
            lines += ["【新增设备】", ""]
            continue
        if ip not in current_configs:
            lines += ["【已移除设备】", ""]
            continue

        old_text = read_text(baseline_configs[ip])
        new_text = read_text(current_configs[ip])
        changed = plugin.execute(
            new_text, old_text,
            fromfile=f"{ip}（基线 {baseline.name}）",
            tofile=f"{ip}（本次 {current_stamp}）",
        )
        if not changed:
            lines += ["无差异", ""]
            continue

        lines.append("```diff")
        lines.extend(changed)
        lines.append("```")
        lines.append("")

    with open(diff_path, "w", encoding="utf-8", errors="replace") as handle:
        handle.write("\n".join(lines))
    print(f"[diff] 基线 {baseline.name} → config_diff.md")
    return diff_path


# ---------------------------------------------------------------- 报告清理

def _is_skipped(path):
    return path.name.startswith(SKIP_PREFIXES)


def scan(report_dir):
    """返回 ({(topology, stamp): [files]}, skipped)。只认约定结构，不误删。"""
    report_dir = Path(report_dir)
    groups, skipped = {}, []
    if not report_dir.is_dir():
        return groups, skipped

    for entry in sorted(report_dir.iterdir()):
        if _is_skipped(entry):
            skipped.append(entry)
            continue

        if entry.is_file():
            match = LEGACY_FILE.match(entry.name)
            if match:
                groups.setdefault((LEGACY_TOPOLOGY, match.group("stamp")), []).append(entry)
            continue

        if not entry.is_dir():
            continue

        topology = entry.name
        for sub in sorted(entry.iterdir()):
            if not sub.is_dir() or not STAMP_DIR.match(sub.name):
                if sub.is_file() and not _is_skipped(sub):
                    skipped.append(sub)
                continue
            files = [path for path in sorted(sub.iterdir()) if path.is_file() and not _is_skipped(path)]
            skipped_text = [path for path in sorted(sub.iterdir()) if path.is_file() and _is_skipped(path)]
            skipped.extend(skipped_text)
            if files:
                groups[(topology, sub.name)] = files
    return groups, skipped


def plan(report_dir, keep, only_topology=None):
    """每个拓扑保留最近 keep 组；待删清单按拓扑名、时间从旧到新排列。"""
    groups, skipped = scan(report_dir)
    kept, dropped = [], []
    for topology in sorted({key[0] for key in groups}):
        if only_topology and topology != only_topology:
            kept.extend(key for key in groups if key[0] == topology)
            continue
        stamps = sorted((key[1] for key in groups if key[0] == topology), reverse=True)
        kept.extend((topology, stamp) for stamp in stamps[:keep])
        dropped.extend((topology, stamp) for stamp in reversed(stamps[keep:]))
    return groups, kept, dropped, skipped


def remove(paths, apply=False):
    """apply=False 时只统计；返回 (候选数, 已删数, 因占用跳过的文件)。"""
    candidates = [path for path in paths if path.is_file()]
    if not apply:
        return len(candidates), 0, []
    removed, failed = 0, []
    for path in candidates:
        try:
            path.unlink()
            removed += 1
        except OSError:
            failed.append(path)
    return len(candidates), removed, failed


def check_safety(report_dir):
    """兜底：目标目录必须叫 reports，且不能与备份目录互相包含。"""
    target = Path(report_dir).resolve()
    if target.name != "reports":
        raise SystemExit(f"拒绝执行：目标目录不是 reports（{target}）")
    backup = BACKUP_DIR.resolve()
    if target == backup or backup in target.parents or target in backup.parents:
        raise SystemExit("拒绝执行：reports 与备份目录存在包含关系，请检查配置")


def clean_cli(report_dir=None, keep=DEFAULT_KEEP, apply=False, only_topology=None):
    """CLI 版清理入口（run.py --clean / clean_reports.py 共用）。"""
    root = Path(report_dir) if report_dir else REPORT_DIR
    if keep < 1:
        raise SystemExit("--keep 必须 ≥ 1，否则会删光全部报告")

    if not root.exists():
        print(f"目录不存在，无需清理：{root}")
        return 0

    check_safety(root)
    groups, kept, dropped, skipped = plan(root, keep, only_topology)
    if not groups:
        print(f"未发现报告文件：{root}")
        return 0

    print(f"目录：{root}")
    topologies = sorted({key[0] for key in groups})
    print(f"共 {len(topologies)} 个拓扑 / {len(groups)} 组报告，每个拓扑保留最近 {keep} 组：")
    for topology in topologies:
        stamps = sorted((key[1] for key in kept if key[0] == topology), reverse=True)
        print(f"  [{topology}] 保留 {len(stamps)} 组：{', '.join(stamps) or '-'}")

    if skipped:
        print(f"跳过 {len(skipped)} 个非报告文件（Word 锁文件/隐藏文件/未知结构）：")
        for path in skipped:
            print(f"  跳过 {path.name}")

    if not dropped:
        print("没有需要清理的历史报告。")
        return 0

    drop_files = [path for key in dropped for path in groups[key]]
    print(f"待清理 {len(dropped)} 组 / {len(drop_files)} 个文件：")
    for key in dropped:
        print(f"  {'删除' if apply else '将删除'} [{key[0]}] {key[1]}/（{len(groups[key])} 个文件）")

    total, removed, failed = remove(drop_files, apply)
    if apply:
        print(f"已删除 {removed} 个文件，保留 {len(kept)} 组。")
        for path in failed:
            print(f"  删除失败（文件被占用？）：{path.name}")
    else:
        print(f"预演结束，未删除任何文件。确认无误后加 --apply 执行（将删除 {total} 个）。")
    return 0


def main(argv=None):
    """clean_reports.py 的旧 CLI 兼容入口（参数解析方式保持不变）。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    apply = "--apply" in argv
    keep = DEFAULT_KEEP
    only_topology = None
    if "--keep" in argv:
        try:
            keep = int(argv[argv.index("--keep") + 1])
        except (IndexError, ValueError):
            raise SystemExit("--keep 后面必须跟正整数")
    if "--topo" in argv:
        try:
            only_topology = argv[argv.index("--topo") + 1]
        except IndexError:
            raise SystemExit("--topo 后面必须跟拓扑名")
    return clean_cli(REPORT_DIR, keep, apply, only_topology)
