# -*- coding: utf-8 -*-
"""通用规则：default-route-advertise 出口不可达/cost 优先级冲突（Phase 4 修正）。

修正（Phase 3 遗留）：
- DEFAULT_ROUTE_COST_CONFLICT 收窄：只在存在主备/浮动路由意图或出口可达性冲突时提示；
- 否则改 info/仅说明，避免正常配置误报。
"""
from core.finding_adapter import adapt_rule_issue


def check_default_route_advertise(parsed_configs, reachability=None,
                                  route_intent=None):
    """检查 default-route-advertise 出口可达性与 cost 冲突。

    输入:
      parsed_configs = [{"device": "R1", "ospf": [{"process": "1",
        "default_route_advertise": {"enabled": True, "cost": 100,
                                     "always": False}}]}]
      reachability = {"R1": {"reachable": True}} 或 None
      route_intent = {"R1": {"has_backup_route": True}} 或 None
        （标记是否存在主备/浮动路由意图）

    返回: list of unified findings (warning/info)。
    """
    findings = []

    for cfg in parsed_configs:
        device = cfg.get("device", "")
        for ospf in cfg.get("ospf", []):
            dr = ospf.get("default_route_advertise")
            if not dr or not dr.get("enabled"):
                continue
            cost = dr.get("cost", 0)
            always = dr.get("always", False)

            # 检查出口可达性
            if reachability is not None:
                dev_reach = reachability.get(device, {})
                reachable = dev_reach.get("reachable", True)
                if not reachable:
                    findings.append(adapt_rule_issue({
                        "code": "DEFAULT_ROUTE_UNREACHABLE",
                        "level": "warning",
                        "message": "%s 发布默认路由但出口路径不可达" % device,
                        "device": device,
                        "field": "ospf.%s.default_route_advertise" % (
                            ospf.get("process", "")),
                        "expected": "出口路径可达",
                        "actual": "出口不可达",
                        "suggestion": "检查出口路由与默认路由发布配置",
                    }))
                    continue

            # 检查 cost 优先级冲突（收窄）：
            # 仅当存在主备/浮动路由意图时 cost=0 才提示
            if cost == 0 and not always:
                intent = None
                if route_intent is not None:
                    intent = route_intent.get(device, {})
                has_backup = intent.get("has_backup_route", False) \
                    if intent else False
                if has_backup:
                    findings.append(adapt_rule_issue({
                        "code": "DEFAULT_ROUTE_COST_CONFLICT",
                        "level": "warning",
                        "message": "%s default-route-advertise cost=0 "
                                   "且存在主备意图，可能导致路由冲突" % device,
                        "device": device,
                        "field": "ospf.%s.default_route_advertise.cost" % (
                            ospf.get("process", "")),
                        "expected": "主备场景下 cost > 0 或 always=True",
                        "actual": "cost=0, always=%s, has_backup=%s" % (
                            always, has_backup),
                        "suggestion": "确认 cost 值与主备意图是否一致；"
                                      "如需无条件发布设 always=True",
                    }))
                else:
                    # 无主备意图 → info 级别，不误报
                    findings.append(adapt_rule_issue({
                        "code": "DEFAULT_ROUTE_COST_INFO",
                        "level": "warning",
                        "message": "%s default-route-advertise cost=0 "
                                   "（无主备意图，仅说明）" % device,
                        "device": device,
                        "field": "ospf.%s.default_route_advertise.cost" % (
                            ospf.get("process", "")),
                        "expected": "cost > 0（非必须）",
                        "actual": "cost=0",
                        "suggestion": "确认 cost=0 是否为设计意图",
                    }))

    return findings
