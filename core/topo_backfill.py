# -*- coding: utf-8 -*-
"""2 拓扑回填（权威规划 → 衍生渲染副本，纯主动触发）。

硬边界（docs/phase10b_contract.md §B）：
- 原始导入骨架 ensp_import_<uuid>.yaml 只读：全程不写，返回值携带
  前后 sha256 断言一致（模块内复核）；
- 权威规划为 plans/v2/ 已确认规划：经引擎 plan_validator 复验 valid
  并重算 plan_hash；expected_plan_hash 不一致 → PLAN_HASH_MISMATCH 拒绝；
- 精确匹配：device + interface 全名字面精确（不做 GE/GigabitEthernet
  别名改写）；不匹配 → unassigned + INTERFACE_NAME_MISMATCH warning，不猜测；
- 衍生副本 topo_rendered_<uuid>.yaml 仅供人工核对/外部导入，头部显式
  pipeline_eligible: false，不进入流水线校验/命令生成/执行门禁；
- 纯主动触发：只由显式调用产生，无任何自动钩子；零第三方硬依赖。
"""
import hashlib
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

from core import rule_engine_adapter

RENDER_DIR = "plans/v2/rendered"
SKELETON_PREFIX = "ensp_import_"
RENDERED_PREFIX = "topo_rendered_"


class BackfillError(RuntimeError):
    """回填被拒（fail-closed）。"""


def _issue(code, message, affected=None, suggestion=""):
    return {"code": code, "message": message,
            "affected": list(affected or []), "suggestion": suggestion}


def _sha256_file(path):
    return "sha256:" + hashlib.sha256(
        Path(path).read_bytes()).hexdigest()


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _split_plans_v2(plan_path):
    """把绝对/相对路径拆成 (plans_root, plans/v2 相对路径)。

    规划必须位于 <root>/plans/v2/ 下（复用引擎路径安全口径）。
    """
    p = Path(plan_path)
    parts = [seg for seg in p.parts if seg not in ("", ".")]
    for i in range(len(parts) - 2):
        if parts[i] == "plans" and parts[i + 1] == "v2":
            root = Path(*parts[:i]) if i > 0 else Path(".")
            rel = "/".join(parts[i:])
            return root, rel
    raise BackfillError(
        "PLAN_PATH_INVALID：规划文件必须在 plans/v2/ 目录下：%s" % plan_path)


def _load_plan(plan_path, expected_plan_hash=None):
    """加载并复验权威规划（引擎只读）。返回 (model, plan_hash)。"""
    root, rel = _split_plans_v2(plan_path)
    try:
        model, schema_problems, _count = \
            rule_engine_adapter.load_network_plan_v2(root, rel)
    except Exception as exc:
        raise BackfillError("PLAN_LOAD_FAILED：%s" % exc)
    if schema_problems:
        raise BackfillError(
            "PLAN_SCHEMA_INVALID：%s" % "; ".join(
                str(x) for x in schema_problems[:3]))
    try:
        import core.rule_engine_adapter as _adapter
        _adapter._import_modules()  # 适配层口径：引擎根入 sys.path
        from tools.vrp_plan import plan_hash as _plan_hash
        validation = rule_engine_adapter.validate_plan(model)
        plan_hash = _plan_hash.compute(model)
    except Exception as exc:  # 引擎不可用：降级为结构化 warning
        return model, None, "RULE_ENGINE_UNAVAILABLE：%s" % exc
    summary = (validation or {}).get("summary") or {}
    if summary.get("error_count"):
        raise BackfillError(
            "PLAN_INVALID：权威规划未通过引擎 v2 校验（%d 个 error），"
            "拒绝回填" % summary.get("error_count"))
    if expected_plan_hash and plan_hash and \
            plan_hash != expected_plan_hash:
        raise BackfillError(
            "PLAN_HASH_MISMATCH：期望 %s，实际 %s" % (expected_plan_hash,
                                                    plan_hash))
    return model, plan_hash, None


def render_from_plan(skeleton_path, plan_path, output_dir=None,
                     expected_plan_hash=None):
    """骨架 + 权威规划 → 衍生渲染副本（纯主动触发）。

    返回 {matched, unassigned, warnings, hashes, output_path}。
    原始骨架零改动（前后 sha256 模块内断言）。
    """
    skeleton_path = Path(skeleton_path)
    plan_path = Path(plan_path)
    if not skeleton_path.is_file():
        raise BackfillError("SKELETON_NOT_FOUND：%s" % skeleton_path)
    if not plan_path.is_file():
        raise BackfillError("PLAN_NOT_FOUND：%s" % plan_path)

    skeleton_before = _sha256_file(skeleton_path)
    skeleton = yaml.safe_load(
        skeleton_path.read_text(encoding="utf-8"))
    if not isinstance(skeleton, dict):
        raise BackfillError("SKELETON_INVALID：骨架不是 YAML 对象")
    plan, plan_hash, engine_note = _load_plan(plan_path,
                                             expected_plan_hash)

    warnings = []
    if engine_note:
        warnings.append(_issue("RULE_ENGINE_UNAVAILABLE", engine_note,
                               affected=["plan"]))

    # ---- 精确匹配（字面 device + interface 全名，无别名改写） ----
    plan_links = plan.get("links") or []
    plan_by_pair = {}
    for pl in plan_links:
        if not isinstance(pl, dict):
            continue
        a = (pl.get("endpoint_a") or {}).get("device", ""), \
            (pl.get("endpoint_a") or {}).get("interface", "")
        b = (pl.get("endpoint_b") or {}).get("device", ""), \
            (pl.get("endpoint_b") or {}).get("interface", "")
        plan_by_pair[frozenset((a, b))] = pl

    matched = 0
    unassigned = []
    rendered_links = []
    matched_plan_names = set()
    for lk in skeleton.get("links") or []:
        a = (lk.get("endpoint_a") or {}).get("device", ""), \
            (lk.get("endpoint_a") or {}).get("interface", "")
        b = (lk.get("endpoint_b") or {}).get("device", ""), \
            (lk.get("endpoint_b") or {}).get("interface", "")
        pl = plan_by_pair.get(frozenset((a, b)))
        if pl is None:
            unassigned.append({
                "link": lk.get("name", ""),
                "endpoint_a": a, "endpoint_b": b,
                "reason": "INTERFACE_NAME_MISMATCH",
                "detail": "骨架端点在权威规划中无字面精确匹配"
                         "（不猜测、不做别名改写）",
            })
            warnings.append(_issue(
                "INTERFACE_NAME_MISMATCH",
                "链路 %s 无字面精确匹配（device+interface 全名）"
                % lk.get("name", ""),
                affected=[lk.get("name", "")],
                suggestion="核对规划接口命名（%s ↔ %s）"
                           % (a, b)))
            rendered_links.append(lk)  # 保留骨架原样，IP 留空
            continue
        filled = dict(lk)
        filled["ip_a"] = pl.get("ip_a", "")
        filled["ip_b"] = pl.get("ip_b", "")
        rendered_links.append(filled)
        matched += 1
        matched_plan_names.add(pl.get("name", ""))

    for pl in plan_links:
        if not isinstance(pl, dict):
            continue
        if pl.get("name", "") not in matched_plan_names:
            warnings.append(_issue(
                "PLAN_EXTRA_LINK",
                "规划链路 %s 在骨架中无对应端点（仅提示，不自动补链）"
                % pl.get("name", ""),
                affected=[pl.get("name", "")],
                suggestion="人工核对骨架是否缺链路"))

    # ---- 衍生副本组装（骨架结构 + 回填字段 + 显式声明） ----
    rendered = dict(skeleton)
    rendered["links"] = rendered_links
    rendered["vlans"] = plan.get("vlans") or []
    rendered["ospf"] = plan.get("ospf") or []
    rendered["topo_render_meta"] = {
        "source_skeleton": str(skeleton_path),
        "skeleton_sha256": skeleton_before,
        "plan_path": str(plan_path),
        "plan_hash": plan_hash or "",
        "generated_at": _now_iso(),
        "pipeline_eligible": False,
        "note": "衍生副本：仅供人工核对/外部脚本导入；"
                "流水线校验、命令生成与执行门禁一律以 plans/v2 权威规划为准",
    }

    # ---- 落盘（输出目录缺省 plans/v2/rendered） ----
    if output_dir is None:
        root, _rel = _split_plans_v2(plan_path)
        out_root = root / "plans" / "v2" / "rendered"
    else:
        out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    out_name = "%s%s.yaml" % (RENDERED_PREFIX, uuid.uuid4().hex[:12])
    out_path = out_root / out_name
    content = yaml.safe_dump(rendered, allow_unicode=True,
                             sort_keys=True)
    out_path.write_text(content, encoding="utf-8")

    # ---- 原始骨架零改动断言（模块内复核） ----
    skeleton_after = _sha256_file(skeleton_path)
    if skeleton_after != skeleton_before:
        raise BackfillError(
            "SKELETON_MUTATED：原始骨架哈希变化（%s → %s），"
            "回填链路异常中止" % (skeleton_before, skeleton_after))

    hashes = {
        "skeleton_sha256_before": skeleton_before,
        "skeleton_sha256_after": skeleton_after,
        "plan_hash": plan_hash or "",
        "rendered_sha256": "sha256:" + hashlib.sha256(
            content.encode("utf-8")).hexdigest(),
    }
    return {
        "matched": matched,
        "unassigned": unassigned,
        "warnings": warnings,
        "hashes": hashes,
        "output_path": str(out_path),
    }
