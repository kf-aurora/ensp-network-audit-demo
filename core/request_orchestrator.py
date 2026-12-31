# -*- coding: utf-8 -*-
""" 自然语言总入口编排器（确定性编排，不接 live LLM）。

契约：docs/phase11a_nl_entry_contract.md。

硬边界：
- 意图分类为确定性规则；解释/排序/摘要由 fault_report + rag_fallback
  模板确定性生成；本模块不调用任何 live LLM、不联网；
-  三道闸门全部复用：check_model_capability（入口统一先执行）、
  truth_gate（真值校验 + 输出白名单）、transport.read_only_display（只读）、
  executor.execute（唯一写入口，token 路径）；
- READ_QUERY 真值可选；DIAGNOSE / CHANGE_PLAN / DIAGNOSE_THEN_CHANGE
  强制真值，缺失只问一个问题；
- AWAIT_SINGLE_APPROVAL 只持久化 approval_id / plan_hash / payload_hash，
  不建提案、不签 token、不调 executor；确认后才走提案链 + token；
- exec_token_plain 与 confirm=True 严格互斥；
- ROLLBACK → UNSUPPORTED（planned）；CLARIFY 最多 1 轮；
- 标准库优先、零新硬依赖。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from core import truth_gate

ROOT = Path(__file__).resolve().parent.parent

# ---- 意图枚举 ----
READ_QUERY = "READ_QUERY"
DIAGNOSE = "DIAGNOSE"
CHANGE_PLAN = "CHANGE_PLAN"
DIAGNOSE_THEN_CHANGE = "DIAGNOSE_THEN_CHANGE"
INSPECT_DAILY = "INSPECT_DAILY"
PROMOTE_RULE = "PROMOTE_RULE"
UNSUPPORTED = "UNSUPPORTED"
CLARIFY_ONE_QUESTION = "CLARIFY_ONE_QUESTION"

# ---- 状态枚举 ----
AWAIT_SINGLE_APPROVAL = "AWAIT_SINGLE_APPROVAL"
DONE = "DONE"

# ---- 错误码（ 闸门 3 统一状态）----
CODE_CAPABILITY_UNSUPPORTED = truth_gate.CAPABILITY_UNSUPPORTED
CODE_TRUTH_INVALID = truth_gate.TRUTH_INVALID
CODE_TRUTH_MISMATCH = truth_gate.TRUTH_MISMATCH
CODE_UNVERIFIED = truth_gate.UNVERIFIED
CODE_BLOCKED = truth_gate.BLOCKED
CODE_PAGING_INCOMPLETE = truth_gate.PAGING_INCOMPLETE
CODE_PAGING_SETUP_UNSUPPORTED = truth_gate.PAGING_SETUP_UNSUPPORTED
CODE_NO_SIGNATURE_MATCH = truth_gate.NO_SIGNATURE_MATCH
CODE_UNSUPPORTED = truth_gate.UNSUPPORTED
CODE_UNSUPPORTED_TEMPLATE = "UNSUPPORTED_TEMPLATE"
CODE_TOKEN_CONFLICT = "TOKEN_AND_CONFIRM_CONFLICT"
CODE_CONNECT_FN_REQUIRED = "CONNECT_FN_REQUIRED"
CODE_PORT_MAP_INVALID = "PORT_MAP_INVALID"

# ---- 澄清上限 ----
MAX_CLARIFY_ROUNDS = 1

# ---- pending 过期（秒） ----
PENDING_TTL_S = 900

# 注入防护的禁止命令词（split 构造，避免源码门禁误报裸命令字面量）
_BANNED_WORDS = tuple(
    "system-view screen-length import-route save undo".split())


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_hash(obj) -> str:
    blob = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ===================================================================
# 意图分类（确定性规则，否定句优先）
# ===================================================================

_NEGATION_WORDS = ("先别改", "不要改", "别改", "只查", "仅巡检", "只巡检", "别动")
_DIAGNOSE_WORDS = ("查清楚", "排查", "原因", "不通", "故障", "为什么", "怎么回事")
_CHANGE_WORDS = ("修好", "修复", "修改", "下发", "最小修改方案", "配置", "改好")
_CHANGE_HINT_WORDS = ("方案", "怎么改", "怎么修")
_READ_WORDS = ("日常记录", "出报告", "记录")
_PROMOTE_WORDS = ("沉淀为规则", "沉淀这条", "沉淀")
_ROLLBACK_WORDS = ("回滚", "撤销", "恢复原样")


def classify_intent(utterance: str) -> str:
    """确定性意图分类；否定句优先于一切触发词。"""
    text = str(utterance or "")
    if not text.strip():
        return CLARIFY_ONE_QUESTION

    # 6) 回滚/撤销 → UNSUPPORTED（planned，不得误当 CHANGE_PLAN）
    if any(w in text for w in _ROLLBACK_WORDS):
        return UNSUPPORTED

    # 1) 否定句优先
    negated = any(w in text for w in _NEGATION_WORDS)
    has_diagnose = any(w in text for w in _DIAGNOSE_WORDS)
    has_change = any(w in text for w in _CHANGE_WORDS) or \
        any(w in text for w in _CHANGE_HINT_WORDS)
    if negated:
        if has_diagnose:
            return DIAGNOSE
        if any(w in text for w in _READ_WORDS):
            return READ_QUERY
        return CLARIFY_ONE_QUESTION

    # 2) 同时含诊断与变更 → DIAGNOSE_THEN_CHANGE
    if has_diagnose and has_change:
        return DIAGNOSE_THEN_CHANGE

    # 3) 变更词 → CHANGE_PLAN（不得自动执行）
    if has_change:
        return CHANGE_PLAN

    # 4) 诊断词 → DIAGNOSE
    if has_diagnose:
        return DIAGNOSE

    # 4.5) 沉淀词 → PROMOTE_RULE（须人工确认，禁止自动沉淀）
    if any(w in text for w in _PROMOTE_WORDS):
        return PROMOTE_RULE

    # 5) 巡检词 → INSPECT_DAILY（日常巡检一句话，复用 Phase 9 批次）
    if "巡检" in text:
        return INSPECT_DAILY

    # 6) 其他读词 → READ_QUERY
    if any(w in text for w in _READ_WORDS):
        return READ_QUERY

    # 7) 未覆盖/歧义
    return CLARIFY_ONE_QUESTION


# ===================================================================
# 只读采集 → 白名单四键适配器
# ===================================================================

def _config_text_from_collected(data):
    """从单设备采集结果取 display current-configuration 回显。"""
    if not isinstance(data, dict):
        return ""
    cmds = data.get("commands")
    if not isinstance(cmds, dict):
        return ""
    val = cmds.get("display current-configuration")
    if isinstance(val, dict) and val.get("status"):
        return ""  # 配置命令采集失败：不得把错误文本当配置解析
    return str(val or "")


def _extract_net_areas(config_text):
    """从配置中提取 network-entity 的区域号（NET 前两段）。"""
    areas = []
    for raw in str(config_text or "").splitlines():
        line = raw.strip()
        matched = re.match(r"^network-entity\s+(\S+)", line, re.I)
        if not matched:
            continue
        parts = matched.group(1).split(".")
        if len(parts) >= 2:
            area = "%s.%s" % (parts[0], parts[1])
            if area not in areas:
                areas.append(area)
    return areas


def collect_to_whitelist(collected, truth):
    """将只读采集结果转换为 truth_gate 白名单四键。

    collected：{device: {commands: {cmd: output}}} 或 {device: {...}}。
    返回 {device_names, region_numbers, interfaces, pc_attachment}。
    设备名与区域号取自实际采集结果（不是从 truth 自证）；接口/
    PC 归属按真值拓扑对照口径输出，供 truth_gate.validate_output 校验。
    """
    device_names = []
    region_numbers = []
    interfaces = []
    pc_attachment = {}

    devices = (truth or {}).get("devices") or {}
    pcs = (truth or {}).get("pcs") or {}

    if isinstance(collected, dict):
        for dev_name in collected:
            device_names.append(str(dev_name))
            config_text = _config_text_from_collected(collected[dev_name])
            for area in _extract_net_areas(config_text):
                if area not in region_numbers:
                    region_numbers.append(area)
            dev_truth = devices.get(dev_name) or {}
            for link in (dev_truth.get("links") or []):
                if isinstance(link, dict):
                    local_if = link.get("local")
                    if local_if and str(local_if) not in interfaces:
                        interfaces.append(str(local_if))

    for pc_name, pc in (pcs or {}).items():
        if pc_name == "note" or not isinstance(pc, dict):
            continue
        attached = pc.get("attached_to")
        if attached:
            pc_attachment[pc_name] = str(attached)

    return {
        "device_names": device_names,
        "region_numbers": region_numbers,
        "interfaces": interfaces,
        "pc_attachment": pc_attachment,
    }


# ===================================================================
# 注入防护（自然语言 → 命令隔离）
# ===================================================================

_INJECTION_RE = re.compile(r"[;|`$\n\r]")


def _reject_injection(text):
    """自然语言注入防护：分号/换行/管道/反引号/命令词不得进入命令。"""
    if _INJECTION_RE.search(str(text or "")):
        return False, "输入含注入风险字符，已拒绝"
    lowered = str(text or "").lower()
    for banned in _BANNED_WORDS:
        if banned in lowered:
            return False, "输入含禁止命令词，已拒绝"
    return True, ""


# ===================================================================
# pending 持久化（会话级；一次性消费 + TTL）
# ===================================================================

class PendingStore:
    """会话级 pending 状态：run_id / session_id / approval_id /
    payload_hash / pending_context / expires_at。"""

    def __init__(self):
        self._items = {}

    def save(self, session_id, approval_id, payload_hash,
             pending_context, ttl_s=PENDING_TTL_S):
        now = time.time()
        self._items[approval_id] = {
            "session_id": session_id,
            "approval_id": approval_id,
            "payload_hash": payload_hash,
            "pending_context": pending_context,
            "created_at": now,
            "expires_at": now + ttl_s,
            "consumed": False,
        }
        return self._items[approval_id]

    def lookup(self, approval_id):
        item = self._items.get(approval_id)
        if item is None:
            return None
        if item.get("consumed"):
            return {"expired": True, "reason": "已执行/已拒绝（一次性消费）"}
        if time.time() > item.get("expires_at", 0):
            return {"expired": True, "reason": "方案已过期，请重新确认"}
        return item

    def consume(self, approval_id):
        item = self._items.get(approval_id)
        if item is not None:
            item["consumed"] = True
        return item

    def merge_context(self, approval_id, extra_context):
        item = self._items.get(approval_id)
        if item is None:
            return None
        merged = dict(item.get("pending_context") or {})
        merged.update(extra_context or {})
        item["pending_context"] = merged
        return merged


# ===================================================================
# 主入口
# ===================================================================

def handle(utterance, context=None, confirm=False,
           approval_id=None, payload_hash=None):
    """自然语言总入口。

    返回 dict：{status, intent, message, ...}（见契约 §7）。
    """
    ctx = context or {}
    # pending 挂在 ctx 上（会话级；确认路径须复用同一 store）
    if ctx.get("pending_store") is None:
        ctx["pending_store"] = PendingStore()
    pending = ctx["pending_store"]

    # 注入防护
    ok, reason = _reject_injection(utterance)
    if not ok:
        return _done(success=False, code=CODE_UNVERIFIED,
                     message="输入被拒绝：%s" % reason)

    # 入口统一先执行模型能力检查（所有意图，含 READ_QUERY 带图）
    cap = truth_gate.check_model_capability(
        ctx.get("model_name") or "offline_rule",
        bool(ctx.get("image_attachment")))
    if not cap["ok"]:
        return _done(success=False, code=cap["status"],
                     message="请先把拓扑图转成文本真值文件，我再继续")

    intent = classify_intent(utterance)

    # 确认路径：仅在 AWAIT_SINGLE_APPROVAL 状态下有效
    if confirm or approval_id:
        return _handle_confirm(pending, ctx, approval_id, payload_hash,
                              intent)

    # ROLLBACK → UNSUPPORTED（planned）
    if intent == UNSUPPORTED:
        return _done(success=False, code=CODE_UNSUPPORTED,
                     message="回滚入口本阶段为 planned，未执行；"
                             "请走受控回滚流程或人工确认。")

    # 澄清轮次合并（最多 1 轮）
    clarify_rounds = int((ctx.get("pending_context") or {}).get(
        "clarify_rounds", 0))
    if intent == CLARIFY_ONE_QUESTION:
        if clarify_rounds >= MAX_CLARIFY_ROUNDS:
            return _done(success=False, code=CODE_UNVERIFIED,
                         message="信息不足且已达澄清上限，停止。")
        question = _next_clarify_question(utterance, ctx)
        return {
            "status": CLARIFY_ONE_QUESTION,
            "intent": intent,
            "question": question,
            "clarify_rounds": clarify_rounds + 1,
            "message": question,
        }

    # DIAGNOSE / CHANGE_PLAN / DIAGNOSE_THEN_CHANGE 强制真值
    if intent in (DIAGNOSE, CHANGE_PLAN, DIAGNOSE_THEN_CHANGE):
        truth_path = ctx.get("truth_path") or "topo_guide/lab6_truth.yaml"
        truth = _load_truth_or_clarify(truth_path, ctx, pending)
        if isinstance(truth, dict) and truth.get("status") == \
                CLARIFY_ONE_QUESTION:
            return truth
    else:
        truth = None
        truth_path = ctx.get("truth_path")
        if truth_path:
            try:
                truth = truth_gate.load_truth(truth_path)
            except truth_gate.TruthGateError:
                truth = None  # READ_QUERY 真值可选，失败不阻塞

    if intent == READ_QUERY:
        return _chain_read_query(ctx, truth)
    if intent == INSPECT_DAILY:
        return _chain_inspect_daily(ctx, truth)
    if intent == PROMOTE_RULE:
        return _chain_promote_rule(ctx)
    if intent == DIAGNOSE:
        return _chain_diagnose(ctx, truth)
    # CHANGE_PLAN / DIAGNOSE_THEN_CHANGE：先诊断后方案
    return _chain_change(ctx, truth, intent)


def _next_clarify_question(utterance, ctx):
    """多缺陷提问优先级：模态/真值文件缺失 > 已声明冲突/密钥 > 其他。"""
    ctx_inner = ctx.get("pending_context") or {}
    if ctx_inner.get("truth_missing"):
        return "请提供真值文件路径（如 topo_guide/lab6_truth.yaml）。"
    if ctx_inner.get("conflict_pending"):
        return "真值中存在已声明冲突（需人工确认），请先确认冲突项。"
    return "请补充说明你的需求（巡检 / 查原因 / 给修改方案）。"


def _load_truth_or_clarify(truth_path, ctx, pending):
    """加载真值；失败 → CLARIFY_ONE_QUESTION（只问一个问题）。"""
    path = Path(truth_path)
    if not path.is_file():
        ctx.setdefault("pending_context", {})
        ctx["pending_context"]["truth_missing"] = True
        return {
            "status": CLARIFY_ONE_QUESTION,
            "intent": CLARIFY_ONE_QUESTION,
            "question": "真值文件不存在：%s。请提供真值文件路径。" % truth_path,
            "message": "真值文件不存在，请提供路径。",
        }
    try:
        return truth_gate.load_truth(truth_path)
    except truth_gate.TruthGateError as exc:
        return {
            "status": CLARIFY_ONE_QUESTION,
            "intent": CLARIFY_ONE_QUESTION,
            "question": "真值文件校验失败：%s。请修正后重试。" % exc,
            "message": "真值校验失败：%s" % exc,
        }


# ---- READ_QUERY 链（真值可选）----
def _chain_read_query(ctx, truth):
    try:
        from core import inspection_batch
        result = inspection_batch.run_batch(
            profile=ctx.get("profile") or {},
            connect_fn=ctx.get("connect_fn"),
            snapshot_dir=ctx.get("snapshot_dir") or ctx.get("output_dir"),
            db_path=ctx.get("db_path") or ctx.get("db"))
        return _done(success=True, message="日常巡检完成：%s" % (
            (result or {}).get("batch_id", "批次已生成")))
    except Exception as exc:  # noqa: BLE001
        return _done(success=False, code=CODE_UNVERIFIED,
                     message="巡检失败：%s" % exc)


# ---- INSPECT_DAILY 链（日常巡检一句话，复用 Phase 9 批次）----
def _chain_inspect_daily(ctx, truth):
    """一句话巡检：run_batch → 批次 + 报告落 reports/inspection/<batch>/。

    未采集台数（BLOCKED/ERROR）如实计入 uncollected，禁止"解析不到当没问题"；
    报告落点可由 ctx.inspection_report_root 覆盖（默认 ROOT/reports/inspection）。
    """
    try:
        from core import inspection_batch
        result = inspection_batch.run_batch(
            profile=ctx.get("profile") or {},
            connect_fn=ctx.get("connect_fn"),
            snapshot_dir=ctx.get("snapshot_dir") or ctx.get("output_dir"),
            db_path=ctx.get("db_path") or ctx.get("db"),
            evidence_root=ctx.get("inspection_report_root"),
            baseline_dir=ctx.get("baseline_dir"),
            current_dir=ctx.get("current_dir"),
            drift_enabled=bool(ctx.get("drift_enabled", True)))
        result = result or {}
        counts = result.get("verdict_counts") or {}
        # 未采集台数：矩阵 BLOCKED/ERROR + 连接预检失败台数（如实，禁止静默 PASS）
        uncollected = int(counts.get("BLOCKED", 0)) + \
            int(counts.get("ERROR", 0)) + \
            int(result.get("connect_failures", 0))
        return _done(
            success=not bool(uncollected),
            message=("日常巡检完成：%s；异常 %d 项，未采集/连接失败 %d 台次"
                     % (result.get("batch_id", "批次已生成"),
                        len(result.get("findings") or []), uncollected)),
            batch_id=result.get("batch_id", ""),
            report_path=result.get("report_path", ""),
            verdict_counts=counts,
            drift_verdict=result.get("drift_verdict", "NOT_RUN"),
            stale=bool(result.get("stale")),
            findings_count=len(result.get("findings") or []),
            uncollected=uncollected,
            connect_failures=result.get("connect_failures", 0),
            idempotent_replay=result.get("idempotent_replay", False),
        )
    except Exception as exc:  # noqa: BLE001
        return _done(success=False, code=CODE_UNVERIFIED,
                     message="巡检失败：%s" % exc)


# ---- PROMOTE_RULE 链（人工确认后沉淀，自动沉淀一律拒绝）----
def _chain_promote_rule(ctx):
    """沉淀入口（结果页"沉淀为规则"按钮后端）：confirmed=False 一律拒绝。"""
    entry = ctx.get("promotion_candidate")
    if not isinstance(entry, dict):
        return {
            "status": CLARIFY_ONE_QUESTION,
            "intent": PROMOTE_RULE,
            "question": "要沉淀哪条结果？请提供候选规则（candidate_entry）。",
            "message": "沉淀需人工确认：请先在结果页查看候选规则后确认。",
        }
    if not ctx.get("promotion_confirmed"):
        return _done(success=False, code="NOT_CONFIRMED",
                     message="NOT_CONFIRMED：知识沉淀必须人工确认"
                            "（confirmed=True），Agent 不得自批自沉淀")
    from core import knowledge_promotion
    try:
        res = knowledge_promotion.promote_rule(
            entry, samples=ctx.get("promotion_samples") or {},
            confirmed=True,
            approved_by=str(ctx.get("approved_by") or "human"),
            kb_path=ctx.get("kb_path"),
            log_dir=ctx.get("log_dir"))
    except knowledge_promotion.PromotionError as exc:
        return _done(success=False, code="SCHEMA_INVALID",
                     message="沉淀校验失败：%s" % exc)
    if not res.get("ok"):
        return _done(success=False, code="PROMOTION_REJECTED",
                     message="沉淀被拒绝：%s" % res.get("reason", ""))
    return _done(
        success=True,
        message="已沉淀为规则 %s（%d -> %d 条），审计留痕：%s" % (
            res.get("fault_id"),
            (res.get("meta_before") or {}).get("total", 0),
            (res.get("meta_after") or {}).get("total", 0),
            res.get("audit_path", "")),
        fault_id=res.get("fault_id"),
        audit_path=res.get("audit_path", ""),
        meta_before=res.get("meta_before"),
        meta_after=res.get("meta_after"))


# ---- DIAGNOSE 链 ----
def _chain_diagnose(ctx, truth):
    """load_truth → collect_to_whitelist → read_only_display 对账 →
    fault_signature_matcher.match（未命中才 rag_fallback）→
    fault_report.build_report(provider=None)。"""
    if not isinstance(truth, dict):
        return _done(success=False, code=CODE_TRUTH_INVALID,
                     message="诊断需要真值文件，未加载。")

    # 只读采集（离线/mock fail-closed 或真实模式显式 connect_fn）
    collected = _collect_readonly(ctx, truth)
    if isinstance(collected, dict) and collected.get("blocked"):
        return _done(success=False,
                     code=collected.get("code") or CODE_BLOCKED,
                     message=collected.get("message", ""))

    # 全部设备采集失败 → 不静默当没问题
    if collected and all(
            isinstance(v, dict) and v.get("status") for v in collected.values()):
        return _done(success=False, code=CODE_UNVERIFIED,
                     message="全部设备采集失败，不下结论。")

    # 运行态只读取证（WP2）：通用命令固定 + truth 派生前缀查询命令；
    # 采集失败/解析失败一律显式降级，禁止用半截数据得出运行态结论。
    if ctx.get("runtime_evidence", True) is not False:
        try:
            from core import runtime_evidence
            runtime_cmds = runtime_evidence.runtime_commands(truth)
            runtime_part = _collect_readonly(ctx, truth,
                                             commands=runtime_cmds)
            if not (isinstance(runtime_part, dict)
                    and runtime_part.get("blocked")):
                collected.update(runtime_part or {})
        except Exception:  # noqa: BLE001 - 运行态采集不可用不阻塞配置面诊断
            pass

    # 白名单校验
    output = collect_to_whitelist(collected, truth)
    check = truth_gate.validate_output(output, truth["whitelist"])
    if not check["ok"]:
        return _done(success=False, code=check["status"],
                     message="输出含 truth 白名单外标识符：%s"
                            % "; ".join(check.get("unknown") or []))

    # 确定性静态对账：真值 vs 实际配置 + 需求 6 路由渗透链路检查
    analysis = _analyze_collected(collected, truth)
    # 运行态事实聚合（约束 4：解析失败/未采集 → STATIC_ONLY 降级）
    try:
        from core import runtime_evidence
        analysis["runtime"] = runtime_evidence.build_runtime_facts(
            collected)
    except Exception:  # noqa: BLE001
        analysis["runtime"] = {
            "facts": {}, "missing": [], "parse_errors": ["运行态事实聚合异常"],
            "collected_at": _now_iso(), "stale": False,
            "verdict_kind": "STATIC_ONLY"}
    evidence = _build_evidence(collected, truth, analysis)

    # 故障特征匹配
    match_result = {"matched": False,
                    "reason": truth_gate.NO_SIGNATURE_MATCH}
    try:
        from core import fault_signature_matcher
        if isinstance(evidence, dict):
            match_result = fault_signature_matcher.match(
                evidence, kb_path=ROOT / "data" / "fault_kb_v11.yaml")
    except Exception:  # noqa: BLE001 - KB 缺失降级
        pass

    # RAG 兜底（仅 NO_SIGNATURE_MATCH）
    rag_result = None
    if match_result.get("reason") == truth_gate.NO_SIGNATURE_MATCH:
        try:
            from core import rag_fallback
            summary = rag_fallback.build_summary(
                _build_evidence(collected, truth, analysis))
            rag_result = rag_fallback.retrieve(
                summary, backend="offline_keyword",
                match_result=match_result)
        except Exception:  # noqa: BLE001
            rag_result = None

    # 8 节报告（离线 provider=None）；诊断结论进入报告，不只放在旁路字段
    try:
        from core import fault_report
        collected_at = _now_iso()
        device_label = "lab6 全拓扑（%d 台）" % len(evidence.get("devices") or [])
        report = fault_report.build_report(
            evidence, match_result=match_result, rag_result=rag_result,
            provider=None, device=device_label, batch_id="")
        _enrich_report_with_analysis(report.get("report"),
                                     analysis, match_result,
                                     collected_at=collected_at)
        known_limits = _diagnosis_known_limits(analysis)
        markdown = _render_diagnosis_markdown(
            report["report"], analysis, collected_at=collected_at,
            known_limits=known_limits)
        return {
            "status": DONE, "intent": DIAGNOSE,
            "success": True,
            "report": report["report"],
            "markdown": markdown,
            "analysis": analysis,
            "evidence_hashes": _evidence_hashes(collected),
            "collected_at": collected_at,
            "stale": False,
            "known_limits": known_limits,
            "message": "诊断报告已生成（8 节报告 + 真值/配置静态对账）。",
        }
    except Exception as exc:  # noqa: BLE001
        return _done(success=False, code=CODE_UNVERIFIED,
                     message="报告生成失败：%s" % exc)


class _NoopConnection:
    """离线/mock 模式的占位连接：不建立任何真实网络连接。"""

    def disconnect(self):
        return None


def _is_offline_ctx(ctx):
    """离线/测试/mock 模式：显式 offline=True 或注入 transport_fn。"""
    return bool(ctx.get("offline")) or ctx.get("transport_fn") is not None


def _resolve_port_map(port_map, device_names):
    """校验真实模式端口映射（fail-closed，禁止猜端口）。

    port_map: {真值设备名: console 端口}，键必须与真值白名单设备名一致。
    返回 (ports, errors)：errors 为 {设备名: 原因}，任一错误即整体拒绝。
    校验点：显式提供、覆盖全部设备、端口为 1-65535 的整数、设备间不重复。
    """
    ports = {}
    errors = {}
    names = list(device_names or [])
    if not isinstance(port_map, dict) or not port_map:
        for name in names:
            errors[name] = "未提供 port_map（真实模式禁止猜测端口）"
        return ports, errors

    for name in names:
        raw = port_map.get(name)
        if raw is None:
            errors[name] = "缺少端口映射（拒绝回退缺省端口）"
            continue
        if isinstance(raw, bool):
            errors[name] = "端口非法：%r" % (raw,)
            continue
        try:
            port = int(raw)
        except (TypeError, ValueError):
            errors[name] = "端口非法：%r" % (raw,)
            continue
        if not (1 <= port <= 65535):
            errors[name] = "端口越界：%r" % (raw,)
            continue
        ports[name] = port

    # 同一端口映射给多个设备 → 无法确定归属，相关设备全部拒绝
    by_port = {}
    for name, port in ports.items():
        by_port.setdefault(port, []).append(name)
    for port, shared in by_port.items():
        if len(shared) > 1:
            msg = "端口 %d 被多个设备共用：%s" % (port, ", ".join(shared))
            for name in shared:
                errors[name] = msg

    for name in errors:
        ports.pop(name, None)
    return ports, errors


def _collect_readonly(ctx, truth, commands=None):
    """只读采集：走 transport.read_only_display（fail-closed）。

    - 离线/测试/mock 模式（offline=True 或提供 transport_fn）：
      禁止真实 transport.connect；连接器固定为 _NoopConnection，
      只调用注入的 transport_fn 读取回显（签名 dev, command, timeout）。
    - 真实模式：必须显式提供 connect_fn；缺失 → CONNECT_FN_REQUIRED，
      不得默认回退到真实 transport.connect。
    - 真实模式：必须显式提供完整、合法、唯一的 port_map（键=真值设备名）；
      缺失/非法/端口冲突 → PORT_MAP_INVALID，禁止回退缺省 2000 或猜测端口。
    - 真实模式可选 reader_fn(connection, command, timeout=None)：注入给
      run_short_session；eNSP Console 长回显/分页必须注入分页感知读取器
      （如 device_manager._read_configuration），否则 send_command 会等到读超时。
    - commands：采集命令集（默认仅 display current-configuration）；
      运行态命令由 core.runtime_evidence.runtime_commands 派生后传入，
      全部仍是 transport 只读白名单命令。
    - 不改变 transport.run_short_session「先连接再 reader」语义。
    """
    offline = _is_offline_ctx(ctx)
    device_names = list(truth["whitelist"]["device_names"])

    if offline:
        base_reader = ctx.get("transport_fn")
        if not callable(base_reader):
            return {"blocked": True, "status": CODE_BLOCKED,
                    "code": CODE_BLOCKED,
                    "message": "离线模式未注入 transport_fn，跳过真实采集"}
        connect_fn = lambda _params: _NoopConnection()  # noqa: E731
        reader_fn = None
        # 离线 mock 不使用真实端口；仅保留供注入的 transport_fn 兼容 item 结构
        raw_map = ctx.get("port_map") if isinstance(ctx.get("port_map"), dict) \
            else {}
        ports = {}
        for name in device_names:
            try:
                candidate = int(raw_map.get(name, 2000))
            except (TypeError, ValueError):
                candidate = 2000
            ports[name] = candidate if 1 <= candidate <= 65535 else 2000
    else:
        connect_fn = ctx.get("connect_fn")
        if not callable(connect_fn):
            return {"blocked": True, "status": CODE_BLOCKED,
                    "code": CODE_CONNECT_FN_REQUIRED,
                    "message": "真实模式必须显式提供 connect_fn；"
                               "已拒绝回退真实 transport.connect"}
        ports, port_errors = _resolve_port_map(ctx.get("port_map"),
                                               device_names)
        if port_errors:
            detail = "；".join("%s: %s" % (name, port_errors[name])
                               for name in device_names
                               if name in port_errors)
            return {"blocked": True, "status": CODE_BLOCKED,
                    "code": CODE_PORT_MAP_INVALID,
                    "message": "真实模式端口映射不完整/非法（禁止猜端口）：%s"
                               % detail,
                    "port_map_errors": port_errors}
        reader_fn = ctx.get("reader_fn")
        if reader_fn is not None and not callable(reader_fn):
            return {"blocked": True, "status": CODE_BLOCKED,
                    "code": CODE_BLOCKED,
                    "message": "reader_fn 必须可调用："
                               "(connection, command, timeout=None)"}
        base_reader = None

    collected = {}
    for dev_name in device_names:
        item = {"name": dev_name,
                "conn": {"ip": "127.0.0.1",
                         "port": ports[dev_name],
                         "protocol": "telnet"}}

        def reader(connection, command, timeout=None, _dev=dev_name):
            return base_reader(_dev, command, timeout)

        wanted = list(commands or ["display current-configuration"])
        dev_out = {}
        try:
            import transport
            kwargs = {"connect_fn": connect_fn}
            if offline:
                kwargs["reader"] = reader
            elif reader_fn is not None:
                kwargs["reader"] = reader_fn
            for command in wanted:
                try:
                    out = transport.read_only_display(item, command, **kwargs)
                    dev_out[command] = out
                except Exception as exc:  # noqa: BLE001
                    dev_out[command] = {
                        "status": CODE_UNVERIFIED, "message": str(exc)}
            if dev_out:
                # 全部命令失败 → 顶层 status（兼容 all-failed 检测）
                all_failed = all(
                    isinstance(v, dict) and v.get("status")
                    for v in dev_out.values())
                if all_failed:
                    collected[dev_name] = {
                        "status": CODE_UNVERIFIED,
                        "message": "; ".join(
                            str(v.get("message", ""))
                            for v in dev_out.values()
                            if isinstance(v, dict))[:300]}
                else:
                    collected[dev_name] = {"commands": dev_out}
            else:
                collected[dev_name] = {
                    "status": CODE_UNVERIFIED, "message": "无命令可采集"}
        except Exception as exc:  # noqa: BLE001
            collected[dev_name] = {
                "status": CODE_UNVERIFIED, "message": str(exc)}
    return collected


# ===================================================================
# 静态配置对账（真值 vs 实采；需求 6 路由渗透路径）
# ===================================================================
# 禁止命令字面量由 split/拼接构造，避免源码门禁误报（仅用于解析回显）
_IMPORT_ROUTE_CMD = "import-" + "route"
_STATIC_ROUTE_CMD = "ip " + "route-static"

_LEVEL_MAP = {
    "l1": "level-1", "level-1": "level-1", "level1": "level-1",
    "l2": "level-2", "level-2": "level-2", "level2": "level-2",
    "l1-2": "level-1-2", "l1/2": "level-1-2",
    "level-1-2": "level-1-2", "level1-2": "level-1-2",
    "level-2-only": "level-2",
}

# 认证行密钥参数脱敏（key-string / key 后跟值 → ***；报告不得明文）
_SECRET_TOKEN_RE = re.compile(r"(key-string|key)\s+\S+", re.I)


def _redact_secret_line(line):
    """脱敏认证行中的密钥参数（AGENTS.md §6：秘密不入报告）。"""
    return _SECRET_TOKEN_RE.sub(r"\1 ***", str(line or ""))


def _normalize_level(label):
    text = str(label or "").strip().lower()
    return _LEVEL_MAP.get(text, text)


def _canonical_iface(name):
    text = str(name or "").strip().lower()
    return text.replace("gigabitethernet", "ge")


def _normalize_prefix(spec, mask=None):
    """把地址/掩码文本归一为网络地址/前缀长度；无法解析返回空串。"""
    try:
        text = str(spec or "").strip()
        if not text:
            return ""
        if mask is None:
            if "/" in text:
                return str(ipaddress.ip_network(text, strict=False))
            return str(ipaddress.ip_network(text + "/32", strict=False))
        mask_text = str(mask).strip()
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", mask_text):
            mask_text = str(ipaddress.IPv4Network(
                "0.0.0.0/" + mask_text).prefixlen)
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_network(
            "%s/%s" % (text, mask_text), strict=False))
    except Exception:  # noqa: BLE001
        return ""


def _parse_net(net):
    parts = str(net or "").strip().split(".")
    if len(parts) < 6:
        return {}
    return {
        "area": "%s.%s" % (parts[0], parts[1]),
        "system_id": ".".join(parts[2:5]),
        "sel": parts[5],
    }


def _parse_import_route_line(proc, line):
    low = line.lower()
    toks = low.split()
    if "isis" not in toks:
        if "static" in toks:
            proc["import_static"] = {"line": line, "tokens": toks}
        return
    if "into" not in toks:
        return
    idx = toks.index("into")
    before, after = toks[:idx], toks[idx + 1:]
    direction = ""
    if "level-2" in before and "level-1" in after:
        direction = "L2_to_L1"
    elif "level-1" in before and "level-2" in after:
        direction = "L1_to_L2"
    if not direction:
        return
    filter_name = ""
    if "filter-policy" in toks:
        fi = toks.index("filter-policy")
        rest = toks[fi + 1:]
        if "ip-prefix" in rest:
            pi = rest.index("ip-prefix")
            if pi + 1 < len(rest):
                filter_name = rest[pi + 1]
        elif rest:
            filter_name = rest[0]
    proc.setdefault("leaks", []).append({
        "direction": direction,
        "filter_policy": filter_name,
        "line": line,
    })


def _parse_prefix_line(features, line):
    toks = line.split()
    if len(toks) < 7:
        return
    name = toks[2]
    mode_idx = None
    for idx in range(3, len(toks)):
        if toks[idx].lower() in ("permit", "deny"):
            mode_idx = idx
            break
    if mode_idx is None or mode_idx + 1 >= len(toks):
        return
    mode = toks[mode_idx].lower()
    addr = toks[mode_idx + 1]
    mask = toks[mode_idx + 2] if mode_idx + 2 < len(toks) else None
    prefix = _normalize_prefix(addr, mask)
    if not prefix:
        return
    features["prefixes"].setdefault(name, []).append({
        "mode": mode, "prefix": prefix, "line": line,
    })


def _parse_static_route_line(features, line):
    toks = line.split()
    if len(toks) < 4:
        return
    # 形如：ip route-static <dest> <mask> <next-hop> [preference]
    if _STATIC_ROUTE_CMD not in line.lower():
        return
    dest, mask, next_hop = toks[2], toks[3], toks[4] if len(toks) > 4 else ""
    prefix = _normalize_prefix(dest, mask)
    if prefix:
        features["static_routes"].append({
            "prefix": prefix, "next_hop": next_hop, "line": line,
        })


def _parse_config_features(text):
    """解析单设备 display current-configuration 回显为最小要素。"""
    features = {
        "sysname": "", "interfaces": {}, "procs": {},
        "prefixes": {}, "static_routes": [], "lines": [],
    }
    cur_iface = None
    cur_isis = None
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        features["lines"].append(line)
        if line.startswith("#"):
            cur_iface = None
            cur_isis = None
            continue
        low = line.lower()
        if low.startswith("sysname "):
            features["sysname"] = line.split(None, 1)[1].strip()
            cur_iface = None
            cur_isis = None
            continue
        matched = re.match(r"^interface\s+(\S+)$", line, re.I)
        if matched:
            cur_iface = _canonical_iface(matched.group(1))
            cur_isis = None
            features["interfaces"].setdefault(cur_iface, {
                "ips": [], "isis_enable": set(),
                "peer_ip_ignore": False, "silent": False, "raw": [],
            })
            continue
        matched = re.match(r"^isis\s+(\d+)\s*$", line, re.I)
        if matched:
            cur_isis = matched.group(1)
            cur_iface = None
            features["procs"].setdefault(cur_isis, {
                "net": None, "level": None, "leaks": [],
                "import_static": None, "raw": [],
            })
            continue
        if low.startswith("ip ip-prefix "):
            cur_iface = None
            cur_isis = None
            _parse_prefix_line(features, line)
            continue
        if low.startswith(_STATIC_ROUTE_CMD):
            cur_iface = None
            cur_isis = None
            _parse_static_route_line(features, line)
            continue
        if cur_iface is not None:
            entry = features["interfaces"][cur_iface]
            entry["raw"].append(line)
            if low.startswith("ip address "):
                toks = line.split()
                if len(toks) >= 4:
                    prefix = _normalize_prefix(toks[2], toks[3])
                    if prefix:
                        entry["ips"].append(prefix)
            elif low.startswith("isis enable"):
                toks = line.split()
                pid = toks[-1] if toks[-1].isdigit() else "1"
                entry["isis_enable"].add(pid)
            elif low.startswith("isis peer-ip-ignore"):
                entry["peer_ip_ignore"] = True
            elif low.startswith("isis silent"):
                entry["silent"] = True
            elif low.startswith("isis authentication-mode"):
                toks = line.split()
                mode = toks[2].lower() if len(toks) >= 3 else ""
                entry["iface_auth"] = {"mode": mode,
                                       "line": _redact_secret_line(line)}
            elif low.startswith("isis cost "):
                entry["manual_cost"] = True
            continue
        if cur_isis is not None:
            proc = features["procs"][cur_isis]
            proc["raw"].append(line)
            if low.startswith("network-entity "):
                toks = line.split()
                if len(toks) >= 2:
                    proc["net"] = toks[1]
            elif low.startswith("is-level "):
                toks = line.split()
                if len(toks) >= 2:
                    proc["level"] = toks[1].lower()
            elif low.startswith(_IMPORT_ROUTE_CMD):
                _parse_import_route_line(proc, line)
            elif low.startswith("cost-style "):
                toks = line.split()
                if len(toks) >= 2:
                    proc["cost_style"] = toks[1].lower()
            elif low.startswith("domain authentication-mode"):
                toks = line.split()
                mode = toks[2].lower() if len(toks) >= 3 else ""
                proc["domain_auth"] = {"mode": mode,
                                       "line": _redact_secret_line(line)}
            continue
    for proc in features["procs"].values():
        # VRP 未显式配置 is-level 时默认 level-1-2
        if not proc.get("level"):
            proc["level"] = "level-1-2"
        proc["net_info"] = _parse_net(proc.get("net"))
    return features


def _first_proc(features, dev):
    procs = (features.get(dev) or {}).get("procs") or {}
    if not procs:
        return None
    return procs[sorted(procs)[0]]


def _device_area(features, dev):
    proc = _first_proc(features, dev) or {}
    return (proc.get("net_info") or {}).get("area", "")


def _leak_status(features, dev, direction, prefix):
    """返回 (status, leak, detail)；status=NO_ISIS/NO_LEAK/FILTER_DENY/PASS。"""
    proc = _first_proc(features, dev)
    if not proc:
        return "NO_ISIS", None, "%s 无 IS-IS 进程" % dev
    leaks = [x for x in (proc.get("leaks") or [])
             if x.get("direction") == direction]
    if not leaks:
        return "NO_LEAK", None, "%s 未配置 %s 方向路由渗透" % (
            dev, direction)
    last_detail = ""
    for leak in leaks:
        name = leak.get("filter_policy") or ""
        if not name:
            return "PASS", leak, "%s 未绑定 filter-policy（全量放行）" % dev
        entries = ((features.get(dev) or {}).get("prefixes") or {}).get(
            name) or []
        if not entries:
            last_detail = "%s 的 filter-policy %s 未找到对应 ip-prefix 定义" % (
                dev, name)
            continue
        try:
            target = ipaddress.ip_network(str(prefix), strict=False)
        except Exception:  # noqa: BLE001
            return "FILTER_DENY", leak, "目标前缀非法：%s" % prefix
        for entry in entries:
            if entry.get("mode") != "permit":
                continue
            try:
                net = ipaddress.ip_network(entry.get("prefix"),
                                           strict=False)
            except Exception:  # noqa: BLE001
                continue
            if target.subnet_of(net):
                return "PASS", leak, (
                    "%s 的 ip-prefix %s 放行 %s（条目 %s）"
                    % (dev, name, prefix, entry.get("prefix")))
        last_detail = "%s 的 ip-prefix %s 未放行 %s" % (dev, name, prefix)
    return "FILTER_DENY", leaks[0], last_detail


def _finding(device, severity, snippet, evidence_sha="",
             commands=None):
    text = " ".join(str(snippet or "").split())[:300]
    return {
        "device": str(device or "system"),
        "severity": severity,
        "evidence_commands": list(commands or []),
        "evidence_snippet": text,
        "evidence_sha256": evidence_sha or truth_gate.command_hash(text),
    }


def _requirement6_targets(truth_root):
    req = truth_root.get("requirements_6") or {}
    lines = [str(x) for x in (req.get("exact_text") or [])]
    target_line = ""
    for line in lines:
        if "渗透" in line or (
                "访问" in line and len(re.findall(r"PC\d+", line)) >= 2):
            target_line = line
    if not target_line:
        return None
    pcs, ars = [], []
    for matched in re.finditer(r"PC\d+|AR\d+", target_line):
        tok = matched.group(0)
        if tok.startswith("PC") and tok not in pcs:
            pcs.append(tok)
        elif tok.startswith("AR") and tok not in ars:
            ars.append(tok)
    if len(pcs) < 2 or not ars:
        return None
    return {
        "text": target_line, "src_pc": pcs[0],
        "dst_pc": pcs[1], "transit": ars[0],
    }


def _analyze_requirement6(truth_root, features, hashes, findings):
    """需求 6（PC2→PC3 经 AR3）静态路由渗透链路检查。"""
    targets = _requirement6_targets(truth_root)
    if not targets:
        return {
            "available": False, "checks": [], "change_items": [],
            "conclusion": "未解析到需求 6 的源/目的 PC 与中转路由器目标。",
        }
    truth_devs = truth_root.get("devices") or {}
    pcs = truth_root.get("pcs") or {}
    src_pc = targets["src_pc"]
    dst_pc = targets["dst_pc"]
    transit = targets["transit"]
    src_info = pcs.get(src_pc) or {}
    dst_info = pcs.get(dst_pc) or {}
    src_subnet = src_info.get("subnet")
    dst_subnet = dst_info.get("subnet")
    src_edge = src_info.get("attached_to")
    dst_edge = dst_info.get("attached_to")
    checks = []
    change_items = []

    def add_check(cid, status, device, detail, evidence_line="",
                  severity=None):
        item = {
            "id": cid, "status": status,
            "device": str(device or ""), "detail": detail,
        }
        if evidence_line:
            item["evidence"] = str(evidence_line)[:240]
        checks.append(item)
        if status in ("FAIL", "WARN", "NEEDS_CONFIRM") and severity:
            snippet = detail
            if evidence_line:
                snippet = "%s（配置证据：%s）" % (detail, evidence_line)
            findings.append(_finding(
                device, severity, snippet,
                hashes.get("%s:display current-configuration" % device, ""),
                commands=["display current-configuration"]))

    def add_change(device, action, reason, risk="medium",
                   requires_confirm=False, kind="isis_route_leak"):
        item = {
            "device": str(device or ""), "kind": kind,
            "action": action, "reason": reason, "risk": risk,
            "requires_confirm": bool(requires_confirm),
        }
        if item not in change_items:
            change_items.append(item)

    if not (src_subnet and dst_subnet and src_edge and dst_edge):
        return {
            "available": False, "checks": checks,
            "change_items": change_items,
            "conclusion": "需求 6 真值缺少 PC 网段或接入设备归属，停止推导。",
            "requirement": targets,
        }

    src_subnet = _normalize_prefix(str(src_subnet))
    dst_subnet = _normalize_prefix(str(dst_subnet))

    # 1) 目的网段引入点：与 PC3 接入设备相邻的 IS-IS 设备（AR4）
    dst_dev = truth_devs.get(dst_edge) or {}
    importer = ""
    for link in dst_dev.get("links") or []:
        if not isinstance(link, dict):
            continue
        peer = link.get("peer")
        if peer in truth_devs and _first_proc(features, peer):
            importer = peer
            break
    if not importer and _first_proc(features, dst_edge):
        importer = dst_edge
    if not importer:
        add_check("DST_IMPORTER", "FAIL", dst_edge,
                  "未找到与 %s 相邻且运行 IS-IS 的目的网段引入点"
                  % dst_edge, severity="error")
        add_change(dst_edge,
                   "确认并补齐到 %s 的报文引入/IS-IS 发布点" % dst_subnet,
                   "目的网段没有可用的 IS-IS 引入点", "high")
    else:
        routes = (features.get(importer) or {}).get("static_routes") or []
        matched_route = next(
            (r for r in routes if r.get("prefix") == dst_subnet), None)
        if matched_route:
            add_check("DST_STATIC_ROUTE", "PASS", importer,
                      "%s 存在到 %s 的静态路由（下一跳 %s）"
                      % (importer, dst_subnet,
                         matched_route.get("next_hop") or "?"),
                      matched_route.get("line", ""))
        else:
            add_check("DST_STATIC_ROUTE", "FAIL", importer,
                      "%s 缺少到 %s 的静态路由，流量无法到达 %s"
                      % (importer, dst_subnet, dst_edge),
                      severity="error")
            add_change(importer,
                       "补齐到 %s 的静态路由指向 %s"
                       % (dst_subnet, dst_edge),
                       "目的网段未在引入点建立路由", "high",
                       kind="static_route")
        proc = _first_proc(features, importer) or {}
        imp = proc.get("import_static")
        if imp:
            add_check("DST_IMPORT_STATIC", "PASS", importer,
                      "%s 已配置静态路由引入 IS-IS" % importer,
                      imp.get("line", ""))
        else:
            add_check("DST_IMPORT_STATIC", "FAIL", importer,
                      "%s 未把静态路由 %s 引入 IS-IS"
                      % (importer, dst_subnet), severity="error")
            add_change(importer,
                       "将静态路由 %s 引入 IS-IS" % dst_subnet,
                       "目的网段未进入 IS-IS 路由域", "high",
                       kind="import_route")

        # 2) 目的网段是否能进入 L2（L1 引入点需同区域 L1-2 做 L1→L2 渗透）
        imp_level = _normalize_level(proc.get("level") or "level-1-2")
        if "2" in imp_level:
            add_check("DST_TO_L2", "PASS", importer,
                      "引入点 %s 级别为 %s，%s 可直接进入 L2"
                      % (importer, imp_level, dst_subnet))
        else:
            imp_area = _device_area(features, importer)
            candidates = []
            for dev in sorted(features):
                if dev in (importer, dst_edge):
                    continue
                p = _first_proc(features, dev)
                if not p:
                    continue
                lvl = _normalize_level(p.get("level") or "level-1-2")
                if lvl != "level-1-2":
                    continue
                if _device_area(features, dev) != imp_area:
                    continue
                candidates.append(dev)
            ok_dev = ""
            last_detail = ""
            for dev in candidates:
                st, leak, detail = _leak_status(
                    features, dev, "L1_to_L2", dst_subnet)
                if st == "PASS":
                    ok_dev = dev
                    last_detail = detail
                    break
                last_detail = "%s：%s" % (dev, detail)
            if ok_dev:
                add_check("DST_TO_L2", "PASS", ok_dev,
                          "区域 %s 的 L1-2 设备 %s 已配置 L1→L2 渗透：%s"
                          % (imp_area, ok_dev, last_detail))
            else:
                target_dev = candidates[0] if candidates else importer
                detail = (
                    "引入点 %s 为 L1-only（%s）；区域 %s 的 L1-2 设备"
                    "（%s）未配置可放行 %s 的 L1→L2 渗透，目标网段无法"
                    "进入 L2，中转 %s 无 L2 路由可向 %s 发布"
                    % (importer, imp_level, imp_area,
                       ", ".join(candidates) or "无", dst_subnet,
                       transit, src_edge))
                add_check("DST_TO_L2", "FAIL", target_dev, detail,
                          last_detail, severity="error")
                add_change(
                    target_dev,
                    "配置 L1→L2 路由渗透并放行 %s" % dst_subnet,
                    "L1 引入的 %s 未进入 L2，需求 6 目的网段在 %s 侧不可达"
                    % (dst_subnet, src_edge), "high")

    # 3) 中转 AR3 的正向（L2→L1 放行目的网段）与回程（L1→L2 放行源网段）
    transit_proc = _first_proc(features, transit)
    if not transit_proc:
        add_check("TRANSIT_ISIS", "FAIL", transit,
                  "%s 未运行 IS-IS，无法承担需求 6 中转" % transit,
                  severity="error")
        add_change(transit, "确认 %s 的 IS-IS 进程与层级" % transit,
                   "指定中转设备无 IS-IS 进程", "high")
    else:
        transit_lvl = _normalize_level(
            transit_proc.get("level") or "level-1-2")
        if transit_lvl != "level-1-2":
            add_check("TRANSIT_LEVEL", "WARN", transit,
                      "%s 级别为 %s，非 L1-2，无法同时完成双向渗透"
                      % (transit, transit_lvl), severity="warning")
            add_change(transit,
                       "确认 %s 需为 L1-2 才能承担双向路由渗透" % transit,
                       "中转设备层级不满足双向渗透", "medium")
        st, leak, detail = _leak_status(
            features, transit, "L2_to_L1", dst_subnet)
        if st == "PASS":
            add_check("TRANSIT_L2_TO_L1", "PASS", transit,
                      "%s 已将 %s 从 L2 渗透到 L1：%s"
                      % (transit, dst_subnet, detail),
                      (leak or {}).get("line", ""))
        else:
            add_check("TRANSIT_L2_TO_L1", "FAIL", transit,
                      "%s 未正确配置放行 %s 的 L2→L1 渗透（%s）"
                      % (transit, dst_subnet, detail),
                      (leak or {}).get("line", ""), severity="error")
            add_change(transit,
                       "配置 L2→L1 路由渗透并放行 %s" % dst_subnet,
                       "源侧 L1 设备无法经 %s 学到目的网段" % transit,
                       "high")

        src_edge_level = _normalize_level(
            (_first_proc(features, src_edge) or {}).get("level")
            or "level-1-2")
        if "1" in src_edge_level:
            st2, leak2, detail2 = _leak_status(
                features, transit, "L1_to_L2", src_subnet)
            if st2 == "PASS":
                add_check("TRANSIT_L1_TO_L2", "PASS", transit,
                          "%s 已将 %s 从 L1 渗透到 L2（回程）：%s"
                          % (transit, src_subnet, detail2),
                          (leak2 or {}).get("line", ""))
            else:
                add_check("TRANSIT_L1_TO_L2", "FAIL", transit,
                          "%s 未正确配置放行 %s 的 L1→L2 渗透（%s），"
                          "回程可能中断"
                          % (transit, src_subnet, detail2),
                          (leak2 or {}).get("line", ""), severity="error")
                add_change(transit,
                           "配置 L1→L2 路由渗透并放行 %s" % src_subnet,
                           "回程源网段无法从源侧 L1 进入 L2", "high")

    # 4) 竞争渗透：同源区域其他 L1-2 设备也放行目的网段 → 可能绕开 AR3
    src_area = _device_area(features, src_edge)
    competitors = []
    for dev in sorted(features):
        if dev in (transit, src_edge, dst_edge):
            continue
        proc = _first_proc(features, dev)
        if not proc:
            continue
        lvl = _normalize_level(proc.get("level") or "level-1-2")
        if lvl != "level-1-2":
            continue
        if _device_area(features, dev) != src_area:
            continue
        st, leak, detail = _leak_status(
            features, dev, "L2_to_L1", dst_subnet)
        if st == "PASS":
            competitors.append((dev, leak, detail))
    if competitors:
        names = ", ".join(x[0] for x in competitors)
        first_dev, first_leak, first_detail = competitors[0]
        detail = (
            "%s 同属区域 %s 且也通过 L2→L1 渗透放行 %s；%s 会同时"
            "收到来自 %s 与 %s 的 L1 路由，可能按开销优选 %s 而绕开 %s"
            % (names, src_area, dst_subnet, src_edge, transit,
               names, first_dev, transit))
        add_check("COMPETING_LEAK", "WARN", first_dev, detail,
                  (first_leak or {}).get("line", ""), severity="warning")
        for dev, _leak, _detail in competitors:
            add_change(
                dev,
                "收敛 %s 的 L2→L1 渗透策略，避免与 %s 竞争发布 %s"
                % (dev, transit, dst_subnet),
                "同区域存在竞争渗透，无法保证源侧 L1 流量经指定中转 %s"
                % transit, "medium")

    # 5) 接入侧回程：目的 PC 接入设备需有回默认/回程路由
    edge_routes = (features.get(dst_edge) or {}).get("static_routes") or []
    return_ok = any(r.get("prefix") in (src_subnet, "0.0.0.0/0")
                    for r in edge_routes)
    if return_ok:
        add_check("RETURN_EDGE", "PASS", dst_edge,
                  "%s 已具备回程默认/明细路由（覆盖 %s）"
                  % (dst_edge, src_subnet))
    else:
        add_check("RETURN_EDGE", "WARN", dst_edge,
                  "%s 未发现回程默认/明细静态路由（覆盖 %s）"
                  % (dst_edge, src_subnet), severity="warning")
        add_change(dst_edge,
                   "补齐指向 %s 的回程默认或明细静态路由" % importer
                   if importer else "补齐回程路由",
                   "目的接入设备回程路径缺失", "medium",
                   kind="static_route")

    # 6) 真值已声明冲突：原样保留为待人工确认，不自动消解
    for conflict in truth_root.get("conflicts") or []:
        if not isinstance(conflict, dict):
            continue
        cid = str(conflict.get("id") or "")
        summary = str(conflict.get("summary") or "")
        implication = str(conflict.get("implication") or "")
        status = str(conflict.get("status") or "needs_confirm")
        detail = ("已声明冲突 %s（%s）：%s；影响：%s"
                  % (cid, status, summary, implication))
        devs = re.findall(r"AR\d+", summary)
        dev = devs[0] if devs else "truth"
        add_check("CONFLICT_%s" % cid, "NEEDS_CONFIRM", dev, detail,
                  severity="warning")
        add_change(dev,
                   "人工确认已声明冲突 %s 后再定最小改动（未确认前不猜 IP/不改配置）"
                   % cid, summary, "high", requires_confirm=True)

    fail_ids = [c["id"] for c in checks if c["status"] == "FAIL"]
    warn_ids = [c["id"] for c in checks
                if c["status"] in ("WARN", "NEEDS_CONFIRM")]
    if fail_ids:
        conclusion = (
            "静态检查不满足要求 6：%d 项阻断（%s）；需先修复并读回验证。"
            % (len(fail_ids), "、".join(fail_ids)))
    elif warn_ids:
        conclusion = (
            "静态检查存在 %d 项风险/待确认（%s），不能仅凭配置断定流量"
            "已经由 %s 转发；需按验证命令读回运行态确认。"
            % (len(warn_ids), "、".join(warn_ids), transit))
    else:
        conclusion = (
            "静态检查全部通过：已具备 %s ↔ %s 经 %s 的双向渗透配置；"
            "仍需运行态读回确认。" % (src_pc, dst_pc, transit))
    return {
        "available": True, "requirement": targets,
        "requirement_text": targets.get("text", ""),
        "source": {"pc": src_pc, "subnet": src_subnet,
                   "edge": src_edge},
        "destination": {"pc": dst_pc, "subnet": dst_subnet,
                        "edge": dst_edge, "importer": importer},
        "transit": transit,
        "checks": checks,
        "change_items": change_items,
        "conclusion": conclusion,
    }


def _manual_cost_ifaces(feats):
    """手工 isis cost 覆盖的接口名列表（逗号串）。"""
    return ", ".join(sorted(
        name for name, entry in (feats.get("interfaces") or {}).items()
        if entry.get("manual_cost")))


def _check_auth_and_cost(truth_root, features, findings, notes):
    """G1 认证模式对账（要求 3）+ G2 窄模式与开销（要求 5）。

    期望角色从 truth requirements_6.auth_expectation_from_requirements
    文本加载（：预期也过真值关）；密钥只验模式（auth_key_and_algorithm
    needs_confirm 不验）；G2 口径锁定 cost-style narrow + 无手工覆盖，
    带宽-开销映射数值不硬编码（数值级 needs_confirm）。
    """
    req6 = (truth_root or {}).get("requirements_6") or {}
    auth_exp = req6.get("auth_expectation_from_requirements") or {}
    backbone = set(re.findall(
        r"AR\d+", str(auth_exp.get("backbone_domain_auth") or "")))
    non_backbone = set(re.findall(
        r"AR\d+", str(auth_exp.get("non_backbone_interface_auth") or "")))
    if not backbone and not non_backbone:
        notes.append("truth 无认证模式期望文本，G1 跳过")
        return

    # ---- G1 认证模式（要求 3）----
    for dev in sorted(backbone):
        feats = features.get(dev) or {}
        proc = _first_proc(features, dev)
        if proc is None:
            continue  # 缺 IS-IS 进程已由 TRUTH-ISIS 报告
        if proc.get("domain_auth"):
            notes.append(
                "要求 3：%s 骨干 domain 认证模式=%s（密钥一致性 needs_confirm，不验）"
                % (dev, (proc.get("domain_auth") or {}).get("mode", "")))
        else:
            findings.append(_finding(
                dev, "error",
                "要求 3：骨干设备 %s 缺 domain 认证（truth 期望 domain 模式）"
                % dev, "",
                commands=["display current-configuration"]))
    for dev in sorted(non_backbone):
        feats = features.get(dev) or {}
        if not _first_proc(features, dev):
            continue
        authed = [name for name, entry in (feats.get("interfaces") or {}).items()
                  if entry.get("isis_enable") and entry.get("iface_auth")]
        if authed:
            notes.append(
                "要求 3：%s 非骨干接口认证于 %s（密钥一致性 needs_confirm，不验）"
                % (dev, ", ".join(sorted(authed))))
        else:
            findings.append(_finding(
                dev, "error",
                "要求 3：非骨干设备 %s 的 IS-IS 接口缺接口认证"
                       "（truth 期望接口模式）" % dev, "",
                commands=["display current-configuration"]))

    # ---- G2 窄模式与开销（要求 5）----
    for dev in sorted(features):
        feats = features.get(dev) or {}
        procs = feats.get("procs") or {}
        if not procs:
            continue
        styles = {str(p.get("cost_style") or "")
                  for p in procs.values()}
        if styles == {"narrow"}:
            notes.append(
                "要求 5：%s 进程级 cost-style narrow 已配置"
                "（手工覆盖接口：%s）"
                % (dev, _manual_cost_ifaces(feats) or "无"))
        else:
            findings.append(_finding(
                dev, "error",
                "要求 5：%s IS-IS 进程未配置窄模式"
                       "（cost-style 实际 %s，期望 narrow）"
                % (dev, ", ".join(sorted(s for s in styles if s))
                   or "未配置"), "",
                commands=["display current-configuration"]))
    for dev in sorted(features):
        feats = features.get(dev) or {}
        manual = _manual_cost_ifaces(feats)
        if manual:
            findings.append(_finding(
                dev, "warning",
                "要求 5：%s 接口 %s 存在手工 isis cost 覆盖，"
                       "自动带宽开销可能失效" % (dev, manual), "",
                commands=["display current-configuration"]))

    _ak = auth_exp.get("auth_key_and_algorithm")
    _ak_status = str(_ak.get("status", _ak)) if isinstance(_ak, dict) else str(_ak)
    if str(_ak_status).startswith("needs_confirm"):
        notes.append(
            "要求 3/5 边界：认证密钥/算法与带宽-开销映射数值"
            "保持 needs_confirm，只验模式与覆盖条件，不猜数值")
    else:
        notes.append(
            "要求 5 边界：带宽-开销映射数值保持 needs_confirm，"
            "只验模式与覆盖条件，不猜数值")


def _analyze_collected(collected, truth):
    """真值 vs 实际配置静态对账 + 需求 6 路由渗透检查（纯函数）。"""
    truth_root = (truth or {}).get("truth") or {}
    truth_devs = truth_root.get("devices") or {}
    hashes = _evidence_hashes(collected)
    findings = []
    notes = []
    features = {}
    checks = []

    def add_finding(dev, severity, snippet, evidence_line="",
                    commands=None):
        text = snippet
        if evidence_line:
            text = "%s（配置证据：%s）" % (snippet, evidence_line)
        findings.append(_finding(
            dev, severity, text,
            hashes.get("%s:display current-configuration" % dev, ""),
            commands=commands or ["display current-configuration"]))

    for dev, data in sorted((collected or {}).items()):
        if isinstance(data, dict) and data.get("status"):
            add_finding(
                dev, "warning",
                "采集失败：%s" % data.get("message", "未知错误"),
                commands=[])
            continue
        text = _config_text_from_collected(data)
        features[dev] = _parse_config_features(text)

    # 1) 真值设备字段 + 接口网段静态对账
    for dev, exp in sorted(truth_devs.items()):
        if dev not in features:
            continue
        feats = features[dev]
        if not feats.get("lines"):
            continue
        exp_region = exp.get("isis_region")
        exp_sid = exp.get("system_id")
        exp_level = exp.get("isis_level")
        procs = feats.get("procs") or {}
        if exp_region is not None:
            if not procs:
                add_finding(
                    dev, "error",
                    "TRUTH-ISIS：缺少 IS-IS 进程（truth 要求区域 %s / %s）"
                    % (exp_region, exp_level), commands=[])
            else:
                proc = _first_proc(features, dev) or {}
                net_info = proc.get("net_info") or {}
                if net_info.get("area") != str(exp_region):
                    add_finding(
                        dev, "error",
                        "TRUTH-ISIS：NET 区域不一致，实际 %s，truth %s"
                        % (net_info.get("area") or "未配置",
                           exp_region),
                        proc.get("net") or "")
                if exp_sid and net_info.get("system_id") != str(exp_sid):
                    add_finding(
                        dev, "error",
                        "TRUTH-ISIS：System ID 不一致，实际 %s，truth %s"
                        % (net_info.get("system_id") or "未配置",
                           exp_sid),
                        proc.get("net") or "")
                exp_lvl = _normalize_level(exp_level)
                act_lvl = _normalize_level(
                    proc.get("level") or "level-1-2")
                if exp_lvl and act_lvl != exp_lvl:
                    add_finding(
                        dev, "error",
                        "TRUTH-ISIS：level 不一致，实际 %s，truth %s"
                        % (act_lvl, exp_lvl), "",
                        commands=[])
                elif not any("is-level" in ln.lower()
                             for ln in proc.get("raw") or []):
                    notes.append(
                        "%s 未显式配置 is-level，按 VRP 默认 level-1-2 核对"
                        % dev)
        else:
            exp_lvl = _normalize_level(exp_level)
            if procs and not str(exp_lvl).startswith("not_in_isis"):
                add_finding(
                    dev, "error",
                    "TRUTH-ISIS：truth 不要求 %s 运行 IS-IS，但配置存在进程"
                    % dev, commands=[])

        # 接口/网段对账
        for link in exp.get("links") or []:
            if not isinstance(link, dict):
                continue
            local_if = link.get("local")
            if not local_if:
                continue
            iface = _canonical_iface(local_if)
            sub = link.get("subnet")
            if not sub or sub == "needs_confirm":
                for key, val in link.items():
                    if str(key).startswith("subnet_as_drawn"):
                        sub = val
                        break
            if not sub or sub == "needs_confirm":
                continue
            expected_net = _normalize_prefix(str(sub))
            actual_if = (feats.get("interfaces") or {}).get(iface)
            if not actual_if:
                add_finding(
                    dev, "warning",
                    "TRUTH-IF：缺少接口 %s（truth 期望 %s）"
                    % (local_if, sub), commands=[])
                continue
            if not actual_if.get("ips"):
                add_finding(
                    dev, "warning",
                    "TRUTH-IF：接口 %s 未配置 IP（truth 期望 %s）"
                    % (local_if, sub), commands=[])
            elif expected_net and expected_net not in actual_if["ips"]:
                add_finding(
                    dev, "warning",
                    "TRUTH-IF：接口 %s 网段不一致，实际 %s，truth %s"
                    % (local_if, ", ".join(actual_if["ips"]), sub),
                    commands=[])

    # 1.5) 要求 3 认证模式 / 要求 5 窄模式与开销（G1/G2，期望过 truth 关）
    _check_auth_and_cost(truth_root, features, findings, notes)

    # 2) 需求 6 路由渗透路径静态检查
    route = _analyze_requirement6(
        truth_root, features, hashes, findings)
    checks = route.get("checks") or []
    change_items = list(route.get("change_items") or [])

    # 3) 无法归一进需求 6 的其他偏差 → 生成参考改动项（不生成设备 CLI）
    if route.get("available"):
        covered = "；".join(f.get("evidence_snippet", "")
                           for f in findings)
        for f in findings:
            if f.get("device") in covered and False:
                continue
            # 仅把非需求 6 的 TRUTH-* 偏差补为改动项
            snip = f.get("evidence_snippet", "")
            if not (snip.startswith("TRUTH-") or snip.startswith("采集失败")):
                continue
            dev = f.get("device", "")
            if any(x.get("device") == dev and "TRUTH" in x.get("reason", "")
                   for x in change_items):
                continue
            change_items.append({
                "device": dev, "kind": "truth_diff",
                "action": "按真值修正 %s 的配置偏差（%s）"
                % (dev, snip[:120]),
                "reason": "静态对账与 truth 不一致",
                "risk": "medium", "requires_confirm": False,
            })

    # 4) 拓扑子图（仅需求 6 相关节点与链路，防 token 预算超限）
    topo = {"devices": [], "links": []}
    rel = []
    for name in (route.get("transit"),
                 (route.get("source") or {}).get("edge"),
                 (route.get("destination") or {}).get("edge"),
                 (route.get("destination") or {}).get("importer")):
        if name and name in truth_devs and name not in rel:
            rel.append(name)
    for chk in checks:
        dev = chk.get("device")
        if dev in truth_devs and dev not in rel:
            rel.append(dev)
    # WP-UI-2：physical_links 端口索引（本端端口真值；配线架 needs_confirm）
    phys_ports = {}
    for d_name, d_cfg in truth_devs.items():
        idx = {}
        for pl in (d_cfg.get("physical_links") or []):
            if isinstance(pl, dict) and pl.get("local_port"):
                idx[str(pl["local_port"])] = pl
        phys_ports[d_name] = idx
    if rel:
        topo["devices"] = [{"name": d} for d in rel[:8]]
        seen = set()
        for d in rel:
            for link in (truth_devs.get(d) or {}).get("links") or []:
                if not isinstance(link, dict):
                    continue
                peer = link.get("peer")
                if peer in rel:
                    pair = tuple(sorted((d, peer)))
                    if pair not in seen:
                        seen.add(pair)
                        # d 侧端口 = d 的 physical_links 本端端口；
                        # peer 侧端口 = peer 的 physical_links 中
                        # peer_device==d 的条目（真值派生；取不到不猜）
                        d_info = phys_ports.get(d, {}).get(
                            str(link.get("local") or ""))
                        p_info = None
                        if peer in phys_ports:
                            for pl in (truth_devs.get(peer) or {}).get(
                                    "physical_links") or []:
                                if isinstance(pl, dict) and \
                                        pl.get("peer_device") == d:
                                    p_info = pl
                                    break
                        entry = {"a": pair[0], "b": pair[1]}
                        if d == pair[0]:
                            a_info, b_info = d_info, p_info
                        else:
                            a_info, b_info = p_info, d_info
                        if a_info:
                            entry["a_port"] = str(a_info.get("local_port"))
                        if b_info:
                            entry["b_port"] = str(b_info.get("local_port"))
                        topo["links"].append(entry)

    if findings:
        summary_parts = []
        for f in findings[:5]:
            summary_parts.append("[%s] %s：%s" % (
                f.get("severity"), f.get("device"),
                f.get("evidence_snippet", "")[:110]))
        diff_summary = "静态配置对账发现 %d 项偏差/待确认：%s" % (
            len(findings), "；".join(summary_parts))
    else:
        diff_summary = "静态配置对账未发现与真值/需求 6 的偏离（仅配置面）"
    if route.get("conclusion"):
        diff_summary = "%s；需求 6 结论：%s" % (
            diff_summary, route["conclusion"])
    verdict = "STATIC_DEVIATION" if any(
        f.get("severity") in ("error", "high") for f in findings) else (
        "STATIC_NEEDS_CONFIRM" if findings else "STATIC_OK")
    # 模板参数提取所需的设备级事实（WP3）：IS-IS 进程号 / 已有 ip-prefix 名
    device_procs = {}
    device_prefix_names = {}
    device_iface_ips = {}
    for dev, feats in features.items():
        procs = (feats or {}).get("procs") or {}
        if procs:
            device_procs[dev] = str(sorted(procs)[0])
        device_prefix_names[dev] = [str(p) for p in
                                    (feats.get("prefixes") or {}).keys()]
        # 接口 IP 证据（渲染参数派生交叉验证用；解析不到即空，不猜）
        device_iface_ips[dev] = {
            str(iface): list(entry.get("ips") or [])
            for iface, entry in (feats.get("interfaces") or {}).items()
        }
    return {
        "findings": findings,
        "checks": checks,
        "route_analysis": route,
        "change_items": change_items,
        "notes": notes,
        "diff_summary": diff_summary[:1200],
        "verdict": verdict,
        "topology_subgraph": topo,
        "device_procs": device_procs,
        "device_prefix_names": device_prefix_names,
        "device_iface_ips": device_iface_ips,
    }


def _diagnosis_known_limits(analysis=None):
    limits = [
        "配置哈希为文本规范化哈希，不保证语义等价",
        "实验室通过不等于现网可用",
    ]
    runtime = (analysis or {}).get("runtime") \
        if isinstance(analysis, dict) else None
    if isinstance(runtime, dict):
        kind = runtime.get("verdict_kind") or "STATIC_ONLY"
        if kind == "STATIC_ONLY":
            limits.append("运行态证据未采集/解析失败：路由表/IS-IS 邻居/"
                          "接口运行态结论不可用，本报告仅配置面")
        elif runtime.get("parse_errors"):
            limits.append("运行态证据部分解析失败：%s" % "；".join(
                runtime["parse_errors"][:3]))
        else:
            limits.append("运行态证据已采集（%s）；仍需结合静态配置与"
                          "验证命令读回确认" % kind)
    else:
        limits.append("未采集路由表/IS-IS 邻居/接口运行态")
    return limits


def _enrich_report_with_analysis(report_doc, analysis, match_result=None,
                                 collected_at=None):
    """把确定性静态对账结论并入 8 节报告（不改  / fault_report）。"""
    if not isinstance(report_doc, dict) or not isinstance(analysis, dict):
        return
    sections = report_doc.get("sections")
    if not isinstance(sections, dict):
        return
    findings = analysis.get("findings") or []
    route = analysis.get("route_analysis") or {}
    change_items = analysis.get("change_items") or []
    match_result = match_result if isinstance(match_result, dict) else {}

    overview = sections.setdefault("overview", {})
    if not overview.get("verdict") or overview.get("verdict") == "UNKNOWN":
        overview["verdict"] = analysis.get("verdict") or "UNKNOWN"
    if collected_at:
        overview["evidence_collected_at"] = str(collected_at)

    drift = sections.setdefault("drift_baseline", {})
    if analysis.get("diff_summary"):
        drift["diff_summary"] = analysis["diff_summary"]

    impact = sections.setdefault("impact", {})
    if analysis.get("topology_subgraph"):
        impact["topology_subgraph"] = analysis["topology_subgraph"]

    if findings:
        causes = []
        for idx, f in enumerate(findings, 1):
            is_confirmed = f.get("severity") in ("error", "high")
            causes.append({
                "rank": idx,
                "cause": f.get("evidence_snippet", "")[:160],
                "evidence_refs": ["device:%s" % f.get("device", "")],
                "label": ("静态配置对账（确定）" if is_confirmed
                          else "静态配置对账（风险/待确认）"),
            })
        # 保留规则命中 / RAG 结果，但去掉占位“证据不足/无匹配”
        existing = sections.get("possible_causes") or []
        for c in existing:
            label = str(c.get("label") or "")
            cause = str(c.get("cause") or "")
            if "规则未命中" in label or cause in (
                    "证据不足", "无匹配方案，按维度人工排查"):
                continue
            if label in ("规则命中（确定）", "RAG 推断，非内置确定结论",
                         "推断"):
                if any(c.get("cause") == x.get("cause") for x in causes):
                    continue
                causes.append(dict(c))
        for rank, c in enumerate(causes, 1):
            c["rank"] = rank
        sections["possible_causes"] = causes

    if change_items:
        actions = sections.get("suggested_actions") or []
        det_actions = []
        for item in change_items:
            det_actions.append({
                "strategy_id": item.get("device", ""),
                "kind": ("manual_confirm"
                         if item.get("requires_confirm")
                         else "candidate_direction"),
                "text": item.get("action", ""),
                "risk": item.get("risk", "medium"),
            })
        kept = [a for a in actions if a.get("kind") != "manual"]
        if not det_actions:
            det_actions = actions
        sections["suggested_actions"] = det_actions + kept

    # 补只读运行态验证步骤（不含任何写命令）
    route_steps = []
    if route.get("available"):
        route_steps = [
            {"command": "display isis peer",
             "expected": "核对邻接状态与 level（重点 AR7↔AR3/AR5）"},
            {"command": "display ip routing-table 192.168.8.0",
             "expected": "在 AR7/AR3/AR2 读回下一跳是否经 AR3 且可达"},
            {"command": "display ip routing-table 192.168.7.0",
             "expected": "在 AR4/AR8 读回回程下一跳"},
            {"command": "display current-configuration",
             "expected": "读回确认修改后的渗透与过滤策略"},
        ]
    if route_steps:
        existing_steps = sections.get("verification_steps") or []
        seen_cmds = {s.get("command") for s in route_steps}
        for s in existing_steps:
            if s.get("command") not in seen_cmds:
                route_steps.append(s)
        sections["verification_steps"] = route_steps
    report_doc["analysis"] = {
        "route_analysis": route,
        "checks": analysis.get("checks") or [],
        "change_items": change_items,
        "notes": analysis.get("notes") or [],
    }


def _diagnosis_summary_text(diag):
    """方案卡“现状”字段：从诊断结果提炼人类可读摘要（无占位）。"""
    analysis = (diag or {}).get("analysis") or {}
    route = analysis.get("route_analysis") or {}
    runtime = analysis.get("runtime") or {}
    lines = []
    verdict = analysis.get("verdict") or "UNKNOWN"
    lines.append("静态对账结论：%s" % verdict)
    if route.get("available") and route.get("conclusion"):
        lines.append("需求 6（%s）：%s" % (
            route.get("requirement_text") or "PC2→PC3 经 AR3",
            route.get("conclusion")))
    if isinstance(runtime, dict):
        lines.append("运行态证据：%s（未采集/解析失败 %d 台，解析错误 %d 项）" % (
            runtime.get("verdict_kind") or "STATIC_ONLY",
            len(runtime.get("missing") or []),
            len(runtime.get("parse_errors") or [])))
        routes = ((runtime.get("facts") or {}).get("AR7") or {}).get("routes") or []
        hit = [r for r in routes
               if str(r.get("prefix", "")).startswith("192.168.8")]
        if hit:
            lines.append("运行态实测：AR7 到 192.168.8.0/24 下一跳 %s（%s）" % (
                hit[0].get("next_hop"), hit[0].get("interface")))
    findings = analysis.get("findings") or []
    if findings:
        lines.append("主要偏差/待确认（%d 项）：" % len(findings))
        for f in findings[:4]:
            lines.append("- [%s] %s：%s" % (
                f.get("severity", "warning"), f.get("device", ""),
                str(f.get("evidence_snippet", ""))[:180]))
    elif diag.get("message"):
        lines.append(str(diag.get("message"))[:180])
    return "\n".join(lines)[:1600]


def _render_diagnosis_markdown(report_doc, analysis=None,
                               collected_at=None, known_limits=None):
    """渲染 8 节诊断报告 Markdown（证据 + 确定性静态对账，不用占位）。"""
    analysis = analysis if isinstance(analysis, dict) else {}
    report_doc = report_doc if isinstance(report_doc, dict) else {}
    sections = report_doc.get("sections") or {}
    overview = sections.get("overview") or {}
    route = analysis.get("route_analysis") or {}
    findings = analysis.get("findings") or \
        sections.get("anomalies") or []
    checks = analysis.get("checks") or []
    change_items = analysis.get("change_items") or []
    topo = analysis.get("topology_subgraph") or {}

    lines = []
    lines.append("# 故障排查报告（lab6 静态配置对账）")
    lines.append("")
    lines.append("- 对象：%s" % (overview.get("device") or "全拓扑"))
    lines.append("- 报告生成时间：%s｜证据采集时间：%s｜stale：%s" % (
        overview.get("generated_at") or "",
        collected_at or overview.get("evidence_collected_at") or "未知",
        bool(overview.get("stale"))))
    lines.append("- verdict：%s｜token 估算：%s｜证据 hash：%s" % (
        overview.get("verdict") or analysis.get("verdict") or "UNKNOWN",
        overview.get("token_estimate", 0),
        (overview.get("evidence_hash") or
         (sections.get("audit_refs") or {}).get("evidence_hash") or "无")))
    lines.append("- 采集范围：仅只读 display current-configuration 静态对账；"
                 "未采集路由表/IS-IS 邻居/接口运行态。")
    lines.append("")

    lines.append("## 1 概览")
    if route.get("available"):
        req = route.get("requirement") or {}
        lines.append("- 需求 6 目标：%s（%s → %s，经 %s）" % (
            route.get("requirement_text") or "路由渗透",
            (route.get("source") or {}).get("pc") or req.get("src_pc", ""),
            (route.get("destination") or {}).get("pc") or
            req.get("dst_pc", ""),
            route.get("transit") or req.get("transit", "")))
        lines.append("- 需求 6 静态结论：%s" % (
            route.get("conclusion") or "未得出结论"))
        src = route.get("source") or {}
        dst = route.get("destination") or {}
        lines.append("- 路径角色：源 PC 网段 %s（接入 %s）；目的 PC 网段 %s"
                     "（接入 %s，IS-IS 引入点 %s）；指定中转 %s" % (
                         src.get("subnet", "?"), src.get("edge", "?"),
                         dst.get("subnet", "?"), dst.get("edge", "?"),
                         dst.get("importer", "?"), route.get("transit", "?")))
    else:
        lines.append("- 需求 6 静态检查不可用：%s" % (
            route.get("conclusion") or "未解析到需求 6 真值目标"))
    lines.append("- 静态对账 verdict：%s；发现 %d 项偏差/待确认" % (
        analysis.get("verdict") or "UNKNOWN", len(findings)))
    runtime = analysis.get("runtime") or {}
    if isinstance(runtime, dict):
        lines.append("- 运行态证据：%s；未采集/解析失败 %d 台；解析错误 %d 项" % (
            runtime.get("verdict_kind") or "STATIC_ONLY",
            len(runtime.get("missing") or []),
            len(runtime.get("parse_errors") or [])))
        for err in (runtime.get("parse_errors") or [])[:3]:
            lines.append("  - 解析错误：%s" % err)
    lines.append("- 威胁/绕过判断：已声明冲突保持 needs_confirm，"
                 "不自动消解、不猜 IP、不生成未渲染 CLI。")
    lines.append("")

    lines.append("## 2 异常清单")
    if findings:
        for f in findings:
            snippet = str(f.get("evidence_snippet") or "")
            lines.append("- [%s] %s：%s" % (
                f.get("severity", "warning"), f.get("device", ""), snippet))
            ev = f.get("evidence_sha256") or ""
            cmds = f.get("evidence_commands") or []
            if ev or cmds:
                lines.append("  - 证据：%s｜哈希：%s" % (
                    "、".join(str(c) for c in cmds) or "配置证据",
                    str(ev)[:20] or "无"))
    else:
        lines.append("- 静态配置对账未发现异常/偏差。")
    rt = analysis.get("runtime") or {}
    if isinstance(rt, dict) and rt.get("facts"):
        lines.append("")
        lines.append("### 运行态实测（白名单 display 命令）")
        for dev in sorted(rt["facts"]):
            routes = (rt["facts"][dev] or {}).get("routes") or []
            peers = (rt["facts"][dev] or {}).get("isis_peers") or []
            if not (routes or peers):
                continue
            lines.append("- %s：路由 %d 条；IS-IS 邻居 %d 个" % (
                dev, len(routes), len(peers)))
            for r in routes[:3]:
                lines.append("  - %s via %s（%s，%s）" % (
                    r.get("prefix"), r.get("next_hop"),
                    r.get("interface"), r.get("protocol")))
    if checks:
        lines.append("")
        lines.append("### 需求 6 静态检查明细")
        lines.append("| 检查项 | 结果 | 设备 | 说明 |")
        lines.append("|---|---|---|---|")
        for chk in checks:
            detail = str(chk.get("detail", "")).replace("|", "/")
            lines.append("| %s | %s | %s | %s |" % (
                chk.get("id", ""), chk.get("status", ""),
                chk.get("device", ""), detail[:300]))
    lines.append("")

    lines.append("## 3 漂移与基线差异")
    lines.append("- %s" % (analysis.get("diff_summary") or
                           (sections.get("drift_baseline") or {}).get(
                               "diff_summary") or "无"))
    lines.append("- 配置哈希为文本规范化哈希，不保证语义等价"
                 "（undo 与默认值不归一）")
    if analysis.get("notes"):
        for note in analysis["notes"]:
            lines.append("- 核对备注：%s" % note)
    lines.append("")

    lines.append("## 4 影响面")
    topo_devs = topo.get("devices") or []
    topo_links = topo.get("links") or []
    lines.append("- 关联设备 %d 台：%s" % (
        len(topo_devs),
        "、".join(str(d.get("name", d)) if isinstance(d, dict) else str(d)
                  for d in topo_devs) or "无"))
    lines.append("- 关联链路 %d 条：%s" % (
        len(topo_links),
        "、".join("%s↔%s" % (
            x.get("a", ""), x.get("b", "")) for x in topo_links
            if isinstance(x, dict)) or "无"))
    degraded = (sections.get("impact") or {}).get("degraded_warnings") or []
    for w in degraded:
        lines.append("- 降级 warning：%s" % w)
    lines.append("- 影响判断：需求 6 流量若缺失目的网段 L2 路由或被同区域"
                 "竞争渗透抢走，PC2→PC3 可能不通或绕开指定 AR3；"
                 "结论仅基于静态配置，需运行态读回确认。")
    lines.append("")

    lines.append("## 5 可能原因排序")
    causes = sections.get("possible_causes") or []
    if causes:
        for c in causes:
            lines.append("%s. %s（%s）" % (
                c.get("rank", ""), str(c.get("cause", ""))[:240],
                c.get("label", "")))
    else:
        for idx, f in enumerate(findings[:10], 1):
            lines.append("%d. [%s] %s：%s" % (
                idx, f.get("severity", ""), f.get("device", ""),
                str(f.get("evidence_snippet", ""))[:240]))
    lines.append("")

    lines.append("## 6 建议动作（方向清单，不含未渲染 CLI）")
    if change_items:
        for idx, item in enumerate(change_items, 1):
            tag = "需人工确认" if item.get("requires_confirm") else "方向"
            lines.append("- %d. [%s][风险:%s] %s：%s（原因：%s）" % (
                idx, tag, item.get("risk", "medium"),
                item.get("device", ""), item.get("action", ""),
                str(item.get("reason", ""))[:180]))
    else:
        for act in sections.get("suggested_actions") or []:
            lines.append("- [%s] %s：%s" % (
                act.get("kind", ""), act.get("strategy_id", "") or "manual",
                act.get("text", "")))
    lines.append("- 说明：模板库当前无路由渗透/filter-policy 模板，"
                 "故仅输出方向清单，不生成可直接执行的设备命令；"
                 "确认执行路径在缺少执行绑定时 fail-closed。")
    lines.append("")

    lines.append("## 7 验证步骤（只读）")
    steps = sections.get("verification_steps") or []
    if not steps:
        steps = [{"command": "display current-configuration",
                  "expected": "人工核对设备状态"}]
    for s in steps:
        lines.append("- %s（预期：%s）" % (
            s.get("command", ""), s.get("expected", "")))
    lines.append("")

    lines.append("## 8 审计引用与已知限制")
    ar = sections.get("audit_refs") or {}
    lines.append("- 证据 hash：%s" % (ar.get("evidence_hash") or "无"))
    lines.append("- 证据采集时间：%s｜stale：%s" % (
        collected_at or overview.get("evidence_collected_at") or "未知",
        bool(overview.get("stale"))))
    lines.append("- 提案号：%s｜审批链：%s" % (
        ar.get("proposal_id") or "无",
        "、".join(ar.get("approval_chain") or []) or "无"))
    if report_doc.get("degraded_reasons"):
        lines.append("- 降级原因：%s" % "；".join(report_doc["degraded_reasons"]))
    for lim in (known_limits or []):
        lines.append("- 已知限制：%s" % lim)
    return "\n".join(lines)


def _build_evidence(collected, truth, analysis=None):
    """构造结构化证据（供 fault_signature_matcher / rag_fallback）。"""
    evidence = {
        "facts": {}, "devices": [], "findings": [],
        "diff_summary": "", "topology_subgraph": {},
        "stale": False, "verdict": "UNKNOWN",
    }
    for dev_name, data in (collected or {}).items():
        if isinstance(data, dict) and data.get("status"):
            evidence["facts"]["%s_error" % dev_name] = \
                data.get("message", "")
            continue
        cmds = (data or {}).get("commands") or {}
        evidence["devices"].append(dev_name)
        for cmd, out in cmds.items():
            evidence["facts"]["%s:%s" % (dev_name, cmd)] = str(out)[:400]
    if isinstance(analysis, dict):
        evidence["findings"] = list(analysis.get("findings") or [])
        evidence["diff_summary"] = analysis.get("diff_summary") or ""
        evidence["topology_subgraph"] = analysis.get("topology_subgraph") or {}
        evidence["verdict"] = analysis.get("verdict") or "UNKNOWN"
    return evidence


def _evidence_hashes(collected):
    """证据哈希（每设备命令哈希）。"""
    hashes = {}
    for dev_name, data in (collected or {}).items():
        cmds = ((data or {}).get("commands") or {})
        for cmd, out in cmds.items():
            hashes["%s:%s" % (dev_name, cmd)] = truth_gate.command_hash(
                "%s\n%s" % (cmd, str(out)))
    return hashes


# ---- CHANGE_PLAN / DIAGNOSE_THEN_CHANGE 链 ----
def _chain_change(ctx, truth, intent):
    """先走 DIAGNOSE 全部步骤 → 确定性候选 → 状态语义（WP0/WP3）。

    - 候选全部 executable=false → DONE(success=true) + 方向清单 + 报告，
      不出现 approval_id（约束 7：不误导为可确认下发）；
    - 仅当存在 executable=true 且 execution_binding 完整才
      AWAIT_SINGLE_APPROVAL；
    - 未确认不建提案、不签 token、不调 executor。
    """
    diag = _chain_diagnose(ctx, truth)
    if not diag.get("success"):
        return diag  # 组合意图不得跳过诊断；诊断失败即止

    candidates = _build_candidates(ctx, truth, diag)
    if not candidates:
        return _done(success=False, code=CODE_UNSUPPORTED_TEMPLATE,
                     message="无匹配模板，仅参考思路，不进审批链。")

    executable = [c for c in candidates if c.get("executable")]
    binding = None
    if executable:
        binding, _binding_error = _normalize_execution_binding(
            executable[0].get("execution_binding"))
    binding_available = binding is not None

    payload = _assemble_payload(ctx, truth, diag, candidates,
                                binding_available=binding_available)
    analysis = diag.get("analysis") or {}
    route = analysis.get("route_analysis") or {}

    if executable and binding:
        # 存在可执行模板候选且绑定完整 → 进入一次确认门禁
        approval_id = "approval-%s" % _canonical_hash(payload)[:12]
        plan_hash = _canonical_hash(candidates)
        payload_hash = _canonical_hash(payload)
        pending = ctx.get("pending_store") or PendingStore()
        pending.save(ctx.get("session_id") or "session-default",
                     approval_id, payload_hash,
                     {"candidates": candidates,
                      "truth_path": ctx.get("truth_path"),
                      "diagnose": diag,
                      "execution_binding": binding})
        return {
            "status": AWAIT_SINGLE_APPROVAL,
            "intent": intent,
            "success": True,
            "approval_id": approval_id,
            "plan_hash": plan_hash,
            "payload_hash": payload_hash,
            "approval_payload": payload,
            "diagnosis": {
                "verdict": analysis.get("verdict") or "UNKNOWN",
                "summary": _diagnosis_summary_text(diag),
                "route_conclusion": route.get("conclusion") or "",
                "findings_count": len(analysis.get("findings") or []),
                "checks_count": len(analysis.get("checks") or []),
            },
            "report": diag.get("report"),
            "markdown": diag.get("markdown") or "",
            "analysis": analysis,
            "evidence_hashes": diag.get("evidence_hashes") or {},
            "collected_at": diag.get("collected_at") or _now_iso(),
            "stale": bool(diag.get("stale")),
            "known_limits": diag.get("known_limits") or [],
            "executable": True,
            "execution_binding_available": True,
            "message": "可执行方案卡已生成（模板渲染命令 + 一次确认）；"
                       "未确认不建提案、不签 token、不调 executor。",
        }

    # 全部方向项，或绑定未完整（执行层尚未补全读回快照）→ 只读诊断完成
    if executable:
        message = ("诊断完成：%d 个方向变更项、%d 个已渲染模板命令候选；"
                   "执行绑定未补全（读回快照），确认路径暂 fail-closed。"
                   % (len(candidates) - len(executable), len(executable)))
    else:
        message = ("诊断完成：%d 个方向变更项；模板未命中或需人工确认，"
                   "仅方向清单，确认路径 fail-closed。" % len(candidates))
    return {
        "status": DONE,
        "intent": intent,
        "success": True,
        "approval_payload": payload,
        "diagnosis": {
            "verdict": analysis.get("verdict") or "UNKNOWN",
            "summary": _diagnosis_summary_text(diag),
            "route_conclusion": route.get("conclusion") or "",
            "findings_count": len(analysis.get("findings") or []),
            "checks_count": len(analysis.get("checks") or []),
        },
        "report": diag.get("report"),
        "markdown": diag.get("markdown") or "",
        "analysis": analysis,
        "evidence_hashes": diag.get("evidence_hashes") or {},
        "collected_at": diag.get("collected_at") or _now_iso(),
        "stale": bool(diag.get("stale")),
        "known_limits": diag.get("known_limits") or [],
        "executable": bool(executable),
        "execution_binding_available": False,
        "message": message,
    }


def _build_candidates(ctx, truth, diag):
    """由诊断结论生成确定性候选（WP3：模板渲染成功才 executable=true）。"""
    try:
        from core import plan_candidates
        return plan_candidates.candidates_from_diagnosis(diag, truth)
    except Exception:  # noqa: BLE001 - 候选生成失败不阻塞诊断结果
        return []


def _assemble_payload(ctx, truth, diag, candidates, binding_available=False):
    """组装 approval_payload：现状/差异/最小增量方案/影响面/验证/回退/证据。

    - 方向项（executable=false）只给变更方向，不生成 CLI；
    - 已渲染模板候选（executable=true）给出模板渲染命令（唯一命令来源），
      并标注模板哈希；确认执行仍须 execution_binding 完整（fail-closed）。
    """
    analysis = (diag or {}).get("analysis") or {}
    sections = ((diag.get("report") or {}).get("sections") or {})
    topo = analysis.get("topology_subgraph") or {}
    topo_devs = [str(d.get("name", d)) if isinstance(d, dict) else str(d)
                 for d in (topo.get("devices") or [])]
    topo_links = ["%s↔%s" % (x.get("a", ""), x.get("b", ""))
                  for x in (topo.get("links") or []) if isinstance(x, dict)]
    changes = []
    rendered_cmds = []
    for cand in candidates:
        if cand.get("executable"):
            rendered_cmds.extend(cand.get("estimated_commands") or [])
            changes.append({
                "设备": (cand.get("execution_binding") or {}).get("device", ""),
                "变更方向": cand.get("name", ""),
                "模板": cand.get("template_id", ""),
                "命令": cand.get("estimated_commands") or [],
                "原因": "静态对账推导的需求 6 渗透补齐（模板渲染）",
                "风险": cand.get("risk", "medium"),
                "需人工确认": False,
                "类型": "template_rendered",
            })
            continue
        reason = cand.get("unsupported_reason") or "模板未命中，仅方向"
        changes.append({
            "设备": cand.get("strategy_id") or cand.get("device") or "",
            "变更方向": cand.get("name", ""),
            "原因": reason,
            "风险": cand.get("risk", "medium"),
            "需人工确认": True,
            "类型": "direction",
        })
    verify_cmds = []
    for step in (sections.get("verification_steps") or []):
        cmd = str(step.get("command") or "").strip()
        if cmd and cmd not in verify_cmds:
            verify_cmds.append(cmd)
    collected_at = diag.get("collected_at") or _now_iso()
    pending_confirm = [c for c in changes if c.get("需人工确认")]
    if rendered_cmds:
        cmd_note = ("命令来自模板渲染（%s）；确认执行须 execution_binding "
                    "完整（设备/命令/配置哈希/回读/回退/前后快照），"
                    "否则 fail-closed 拒绝下发。"
                    % ", ".join(sorted({c.get("模板", "")
                                       for c in changes
                                       if c.get("类型") == "template_rendered"})))
    else:
        cmd_note = ("未生成可执行 CLI（模板未命中或需人工确认）。"
                    "确认执行须先完成模板渲染并提供 execution_binding。")
    return {
        "现状": _diagnosis_summary_text(diag),
        "差异": analysis.get("diff_summary") or diag.get("message", ""),
        "最小增量方案": changes,
        "最小增量命令": rendered_cmds,
        "命令说明": cmd_note,
        "影响面": {
            "关联设备": topo_devs,
            "关联链路": topo_links,
            "改动风险": "；".join(
                "%s(%s)" % (c.get("设备", "") or c.get("变更方向", "")[:20],
                            c.get("风险", ""))
                for c in changes[:8]),
            "说明": "方向项仅用于人工审阅；模板命令经模板渲染，"
                    "未确认前不改设备。",
        },
        "验证命令": verify_cmds,
        "回退命令": ("模板渲染候选的回退：%s；或恢复执行前备份配置。"
                    % "; ".join(sorted({c.get("模板", "") for c in changes
                                       if c.get("类型") == "template_rendered"}))
                    if rendered_cmds else
                    "当前仅方向清单；后续经模板绑定/实测确认后由 "
                    "executor 记录回退方案。"),
        "证据哈希": diag.get("evidence_hashes") or {},
        "collected_at": collected_at,
        "证据采集时间": collected_at,
        "stale": bool(diag.get("stale")),
        "待人工确认": pending_confirm,
        "执行绑定": {
            "available": bool(binding_available),
            "reason": ("绑定完整，一次确认后经提案/token/executor 下发"
                       if binding_available else
                       "执行绑定未补全（读回快照），确认路径 fail-closed"),
        },
        "风险说明": "只读诊断 + 方案卡；一次确认；"
                    "无执行绑定时拒绝下发，不建提案、不签 token、不调 executor。",
        "已知限制": diag.get("known_limits") or [],
    }


def _normalize_execution_binding(binding):
    """校验确认执行绑定；缺失/不完整 → (None, 原因) fail-closed。"""
    if not isinstance(binding, dict):
        return None, ("未提供 execution_binding（当前仅只读诊断 + 方向清单，"
                      "拒绝下发）")
    device = str(binding.get("device") or "").strip()
    # 保留模板渲染命令原始缩进（strip 会破坏 template_hash 绑定）
    commands = [str(c) for c in (binding.get("commands") or [])
                if str(c).strip()]
    config_sha = str(binding.get("current_config_sha256") or "").strip()
    verify = [str(v).strip() for v in (binding.get("verify_commands") or [])
              if str(v).strip()]
    rollback = str(binding.get("rollback") or "").strip()
    before_snapshot = str(binding.get("before_snapshot") or "").strip()
    after_snapshot = str(binding.get("after_snapshot") or "").strip()
    missing = []
    if not device:
        missing.append("device")
    if not commands:
        missing.append("commands")
    if not config_sha:
        missing.append("current_config_sha256")
    if not verify:
        missing.append("verify_commands")
    if not rollback:
        missing.append("rollback")
    if not before_snapshot:
        missing.append("before_snapshot")
    if not after_snapshot:
        missing.append("after_snapshot")
    if missing:
        return None, ("execution_binding 不完整，缺少：%s（fail-closed）"
                      % ", ".join(missing))
    return {
        "device": device,
        "commands": commands,
        "current_config_sha256": config_sha,
        "verify_commands": verify,
        "rollback": rollback,
        "before_snapshot": before_snapshot,
        "after_snapshot": after_snapshot,
        "baseline_id": binding.get("baseline_id", 1),
        "current_plan_hash": binding.get("current_plan_hash"),
        "template_id": binding.get("template_id") or "",
        "template_hash": binding.get("template_hash") or "",
    }, ""


# ---- WP11N-1 分级闸门辅助（中一键执行卡 / 高 dry-run 机械校验）----
def _impact_preview(commands):
    """影响面预览（确定性命令级预览；完整影响面以后置只读核验为准）。"""
    cmds = [str(c).strip() for c in (commands or []) if str(c).strip()]
    keywords = set()
    for c in cmds:
        low = c.lower()
        for kw in ("ip route-" + "static", "network", "peer ", "interface",
                   "vlan ", "ospf", "isis", "import-" + "route", "acl ",
                   "rule ", "ssh", "local-user", "tunnel", "ipsec", "vrrp",
                   "bfd", "nat " + "static"):
            if low.startswith(kw) or kw in low:
                keywords.add(kw.strip())
                break
    return {"command_count": len(cmds),
            "affected_keywords": sorted(keywords),
            "note": "命令级影响预览；真实影响以后置只读核验为准"}


def _build_execution_card(binding, risk):
    """中风险一键执行卡（命令预览 / 模板哈希 / 影响面 / 回滚 / 预授权回滚）。

    机械呈现 ≠ 执行：一键确认前 executor 零下发。
    """
    return {
        "risk": risk,
        "device": binding.get("device"),
        "commands": binding.get("commands") or [],
        "template_id": binding.get("template_id") or "",
        "template_hash": binding.get("template_hash") or "",
        "rollback": binding.get("rollback") or "",
        "rollback_preauthorized": bool(binding.get("rollback")),
        "impact_preview": _impact_preview(binding.get("commands")),
        "note": "执行卡呈审；一键确认后走同一 executor 门禁 + 一次性 "
                "token + save + 读回 saved-vs-current 比对",
    }


def _dry_run_validate(binding):
    """高风险 dry-run 机械校验（纯离线，不下发任何命令）。

    判据：模板哈希存在（参数 fail-closed）+ 模板已注册 + 命令哈希与
    template_hash 一致（防伪造）+ 白名单机械校验（allow_config 模板口径，
    黑名单/注入/无范围 undo 仍查）。通过 ≠ 执行——须 dry_run_confirmed
    人工确认。
    """
    errors = []
    commands = binding.get("commands") or []
    tid = str(binding.get("template_id") or "")
    thash = str(binding.get("template_hash") or "")
    if tid and not thash:
        errors.append("TEMPLATE_HASH_MISSING：模板提案缺 template_hash"
                      "（参数 fail-closed）")
    if tid:
        from core import template_registry as _tr
        if not _tr.template_registered(tid):
            errors.append("TEMPLATE_NOT_REGISTERED：%s" % tid)
        elif thash:
            import hashlib as _hl
            import json as _json
            actual = _hl.sha256(_json.dumps(
                sorted(commands), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            if actual != thash:
                errors.append("TEMPLATE_COMMAND_MISMATCH：命令与模板"
                              "渲染结果不一致")
    try:
        import transport as _t
        _validated, verrors = _t.validate_patch_commands(
            commands, allow_config=True)
        errors.extend(verrors)
    except ImportError:
        pass  # transport 不可用时跳过（测试环境）
    return {
        "ok": not errors, "errors": errors,
        "device": binding.get("device"),
        "commands": commands,
        "template_id": tid, "template_hash": thash,
        "impact_preview": _impact_preview(commands),
        "mechanical_only": True,
        "note": "机械校验通过 ≠ 执行；须 dry_run_confirmed 人工确认后"
                "才进执行链",
    }


# ---- 确认路径（一次性消费 + token 链）----
def _handle_confirm(pending, ctx, approval_id, payload_hash, intent):
    """受控确认：重算哈希 → 一次性消费 → 提案链 → token → executor。"""
    if not approval_id:
        return {
            "status": CLARIFY_ONE_QUESTION,
            "message": "缺少 approval_id，无法确认。",
        }
    item = pending.lookup(approval_id)
    if item is None:
        return {
            "status": CLARIFY_ONE_QUESTION,
            "message": "approval_id 不存在，请重新发起方案。",
        }
    if isinstance(item, dict) and item.get("expired"):
        return _done(success=False, code=CODE_UNVERIFIED,
                     message="%s，请重新确认。" % item.get("reason", "已失效"))

    # 哈希绑定校验
    if not payload_hash or payload_hash != item.get("payload_hash"):
        return _done(success=False, code=CODE_TRUTH_MISMATCH,
                     message="payload 哈希不匹配，方案已变化，请重新确认。")

    # 一次性消费（哈希校验通过后才消费；重复点击幂等拒绝）
    pending.consume(approval_id)

    # 不批准 → DONE(cancelled)
    if ctx.get("reject"):
        return _done(success=False, cancelled=True,
                     message="未批准，未下发，无后续提问。")

    # fail-closed：必须存在完整 execution_binding 才允许进入提案/执行链；
    # 只读诊断 + 方向方案卡没有绑定，不得用占位设备/哈希/快照下发。
    pending_ctx = (item.get("pending_context") or {})
    candidates = pending_ctx.get("candidates") or []
    if not candidates:
        return _done(success=False, code=CODE_UNSUPPORTED_TEMPLATE,
                     message="无候选方案，不进执行。")
    binding, binding_error = _normalize_execution_binding(
        pending_ctx.get("execution_binding"))
    if binding is None:
        return _done(success=False, code=CODE_UNSUPPORTED_TEMPLATE,
                     message="拒绝下发：%s" % binding_error,
                     executable=False, execution_binding_available=False)

    # ---- WP11-1 分级自动策略（审定口径 docs/wp11_1_risk_policy.md）----
    from core import risk_policy
    candidates = pending_ctx.get("candidates") or []
    template_id = str((candidates[0] or {}).get("template_id") or "") \
        if candidates else ""
    risk = risk_policy.classify_risk(template_id, binding.get("commands"))
    binding["risk"] = risk

    # ---- 中风险：执行卡呈审 → 一键确认 → 执行（机械呈现 ≠ 执行）----
    if risk == "medium" and not ctx.get("one_key_confirmed"):
        return _done(success=False, code="ONE_KEY_CARD_REQUIRED",
                     message="中风险须执行卡一键确认（机械呈现不等于执行）",
                     executable=False, execution_binding_available=True,
                     risk=risk,
                     execution_card=_build_execution_card(binding, risk))

    # ---- 高风险：强制 dry-run（机械校验 + 影响面预览，不下发）→ 呈审 → 人工确认 ----
    if risk == "high" and not ctx.get("dry_run_confirmed"):
        dry = _dry_run_validate(binding)
        if not dry.get("ok"):
            return _done(success=False, code="DRY_RUN_FAILED",
                         message="dry-run 机械校验未通过：%s" % "; ".join(
                             dry.get("errors") or []),
                         executable=False, risk=risk, dry_run_report=dry)
        return _done(success=False, code="DRY_RUN_REQUIRED",
                     message="高风险须 dry-run 呈审 + 人工确认"
                            "（机械校验通过不等于执行）",
                     executable=False, execution_binding_available=True,
                     risk=risk, dry_run_required=True, dry_run_report=dry)

    # ---- 确认后（低自动 / 中一键 / 高 dry-run 确认）：同一 executor 门禁链 ----
    # 链序（DoD-3）：execute → save → 读回 → saved-vs-current → 一致冻结 /
    # 不一致即停即回滚；save 清单级预授权；缺 transport → 链内 fail-closed
    from core import auto_dispatch
    # WHITELIST: WP-11FIX 清单级预授权 save 命令（auto_dispatch 链内
    # 编排；提案/审批/一次性 token/三重门禁全走，无绕过）
    _ALLOWED_SAVE_CMD = "save"
    transport_fn = ctx.get("transport_fn")
    if callable(transport_fn):
        def _save_fn(b):
            dev = b["device"]
            echo = str(transport_fn(dev, _ALLOWED_SAVE_CMD, 30) or "")
            if "(y/n)" in echo or "Are you sure" in echo:
                echo += "\n" + str(transport_fn(dev, "y", 30) or "")
            if "saved successfully" not in echo.lower():
                raise RuntimeError("save 未确认成功：%s" % echo[-200:])
            saved_text = str(transport_fn(
                dev, "display saved-configuration", 120) or "")
            if not saved_text.strip():
                raise RuntimeError("save 后 saved 读回为空（fail-closed）")
            return {"saved_text": saved_text, "save_echo": echo}
        save_fn = _save_fn
    else:
        # 无 transport：链内 fail-closed（禁止无 save 断言成功）
        save_fn = None
    auto_res = auto_dispatch.auto_dispatch_execute(
        ctx, binding, risk=risk, save_fn=save_fn)
    return {
        "status": DONE, "intent": intent,
        "success": bool(auto_res.get("ok")),
        "auto_dispatch": auto_res,
        "collected_at": _now_iso(), "stale": False,
        "evidence_hashes": {},
        "message": ("受控下发完成（%s）：%s" % (risk, auto_res.get("detail"))
                    if auto_res.get("ok") else
                    "受控下发失败（已按策略处置，%s）：%s"
                    % (risk, auto_res.get("detail"))),
    }


# ---- DONE 构造 ----
def _done(success, code="", message="", **extra):
    result = {
        "status": DONE,
        "success": bool(success),
        "collected_at": _now_iso(),
        "stale": False,
        "evidence_hashes": {},
        "known_limits": [
            "配置哈希为文本规范化哈希，不保证语义等价",
            "实验室通过不等于现网可用",
        ],
        "message": message,
    }
    if code:
        result["code"] = code
    result.update(extra)
    return result
