# -*- coding: utf-8 -*-
"""通用规则：同 OSPF 域内 area ID 冲突（Phase 4 修正）。

修正（Phase 3 遗留）：
- area 0 多设备使用不报（骨干区域天然共享）；
- 仅当同一 OSPF domain 下非 0 area ID 被不同站点/ABR 重复使用时报 warning；
- 同站点多 ABR 共享叶子区域不报（需站点上下文，当前简化为：非 0 area 被多设备使用且非同站点 → warning）。
"""
from core.finding_adapter import adapt_rule_issue


def check_ospf_area_conflict(parsed_configs, site_map=None):
    """检查 OSPF area ID 冲突。

    输入:
      parsed_configs = [{"device": "R1", "site": "HQ",
                         "ospf": [{"process": "1",
                                   "areas": [{"area_id": "0"},
                                             {"area_id": "1"}]}]}]
      site_map = {"R1": "HQ", "R2": "HQ", "R3": "BR"} 或 None

    返回: list of unified findings (warning)。
    """
    findings = []
    if site_map is None:
        site_map = {}

    # 按 domain (process) 聚合非 0 area ID
    domain_areas = {}  # (process, area_id) -> [{"device":..., "site":...}]
    for cfg in parsed_configs:
        device = cfg.get("device", "")
        site = cfg.get("site") or site_map.get(device, "")
        for ospf in cfg.get("ospf", []):
            process = ospf.get("process", "")
            for area in ospf.get("areas", []):
                area_id = str(area.get("area_id", ""))
                # area 0 不报（骨干区域天然共享）
                if area_id == "0":
                    continue
                key = (process, area_id)
                if key not in domain_areas:
                    domain_areas[key] = []
                entry = {"device": device, "site": site}
                if entry not in domain_areas[key]:
                    domain_areas[key].append(entry)

    # 检测：非 0 area 被多设备使用且来自不同站点
    for (process, area_id), entries in domain_areas.items():
        if len(entries) < 2:
            continue
        sites = set(e["site"] for e in entries if e["site"])
        # 同站点多 ABR 共享叶子区域 → 不报
        if len(sites) <= 1:
            continue
        # 不同站点重复使用非 0 area → warning
        devices = [e["device"] for e in entries]
        findings.append(adapt_rule_issue({
            "code": "OSPF_AREA_ID_CONFLICT",
            "level": "warning",
            "message": "OSPF 进程 %s 的 area %s 被不同站点重复使用（%s）" % (
                process, area_id, ", ".join(devices)),
            "device": devices[0],
            "field": "ospf.%s.areas.%s" % (process, area_id),
            "expected": "非 0 area ID 在跨站点时应唯一",
            "actual": "多站点共享: %s" % ", ".join(devices),
            "suggestion": "确认 area 重复是否为设计意图；"
                          "非预期时修正 area ID 分配",
        }))
    return findings
