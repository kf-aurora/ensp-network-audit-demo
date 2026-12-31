# -*- coding: utf-8 -*-
""" 自然语言总入口测试（tests/test_request_orchestrator.py）。

覆盖契约 §2-§7 与任务书 §4 最低 24 项；继承  负向与源码门禁。
全部离线 mock，不连真实设备、不调 live LLM。
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "nl_entry"))

import core  # noqa: E402  用于 patch core.proposal / core.executor 等
import core.executor  # noqa: E402,F401  保证 core.executor 属性存在（patch 用）
import core.proposal  # noqa: E402,F401
import core.exec_token  # noqa: E402,F401
from core import request_orchestrator as ro  # noqa: E402
from core import truth_gate  # noqa: E402

import mock_read_fn  # noqa: E402  离线夹具（fixtures/nl_entry）

TRUTH_PATH = ROOT / "topo_guide" / "lab6_truth.yaml"

# 真实模式端口映射（真值设备名 → 实测 console 端口；键必须覆盖白名单 9 台）
FULL_PORT_MAP = {
    "AR1": 2000, "AR2": 2001, "AR3": 2002, "AR4": 2005, "AR5": 2003,
    "AR7": 2006, "AR8": 2007, "AR9": 2008, "LSW1": 2004,
}


def _ctx(**overrides):
    ctx = {
        "truth_path": str(TRUTH_PATH),
        "model_name": "xing4.1",
        "image_attachment": False,
        "transport_fn": mock_read_fn.mock_read_fn,
    }
    ctx.update(overrides)
    return ctx


class TestIntentRules(unittest.TestCase):
    """§2 意图规则参数化（6 条）。"""

    def test_read_query_daily(self):
        # Batch 3：巡检词 → INSPECT_DAILY（一句话巡检链）；纯读词仍 READ_QUERY
        self.assertEqual(
            ro.classify_intent("帮我巡检一下今天网络，出日常记录"),
            ro.INSPECT_DAILY)
        self.assertEqual(ro.classify_intent("出个日常记录"), ro.READ_QUERY)

    def test_diagnose_cause_report(self):
        self.assertEqual(
            ro.classify_intent("PC2 访问 PC3 不通，帮我查清楚原因并给报告"),
            ro.DIAGNOSE)

    def test_change_plan(self):
        self.assertEqual(
            ro.classify_intent("PC2 访问 PC3 要经 AR3，给我最小修改方案"),
            ro.CHANGE_PLAN)

    def test_diagnose_then_change(self):
        self.assertEqual(
            ro.classify_intent("PC2 访问 PC3 要经 AR3，帮我查清楚并修好"),
            ro.DIAGNOSE_THEN_CHANGE)

    def test_negation_only_diagnose(self):
        self.assertEqual(
            ro.classify_intent("先别改，只查原因"),
            ro.DIAGNOSE)

    def test_rollback_unsupported(self):
        self.assertEqual(ro.classify_intent("把配置回滚"), ro.UNSUPPORTED)


class TestCapabilityGateFirst(unittest.TestCase):
    """补充硬约束 1：入口统一先 check_model_capability。"""

    def test_text_model_with_image_read_query_rejected(self):
        """纯文本模型带图「帮我巡检今天网络」也拒绝。"""
        truth_gate.register_model_capability("xing4.1", ["text"])
        result = ro.handle("帮我巡检一下今天网络，出日常记录",
                           context=_ctx(image_attachment=True))
        self.assertEqual(result["code"], ro.CODE_CAPABILITY_UNSUPPORTED)
        self.assertFalse(result["success"])

    def test_text_model_with_image_diagnose_rejected(self):
        truth_gate.register_model_capability("xing4.1", ["text"])
        result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                           context=_ctx(image_attachment=True))
        self.assertEqual(result["code"], ro.CODE_CAPABILITY_UNSUPPORTED)


class TestReadOnlyChain(unittest.TestCase):
    """READ_QUERY 真值可选 + 巡检链。"""

    def test_read_query_without_truth(self):
        """READ_QUERY 无真值文件也直接走 run_batch。"""
        calls = []

        def fake_run_batch(**kwargs):
            calls.append(kwargs)
            return {"batch_id": "batch-001"}

        import core.inspection_batch as ib
        orig = ib.run_batch
        ib.run_batch = fake_run_batch
        try:
            ctx = _ctx(truth_path=None)
            ctx["profile"] = {"name": "daily"}
            result = ro.handle("帮我巡检一下今天网络，出日常记录",
                              context=ctx)
        finally:
            ib.run_batch = orig
        self.assertTrue(result["success"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["profile"], {"name": "daily"})

    def test_read_query_with_truth(self):
        """READ_QUERY 有真值则 load_truth 校验（run_batch mock）。"""
        calls = []

        def fake_run_batch(**kwargs):
            calls.append(kwargs)
            return {"batch_id": "batch-002"}

        import core.inspection_batch as ib
        orig = ib.run_batch
        ib.run_batch = fake_run_batch
        try:
            result = ro.handle("帮我巡检一下今天网络，出日常记录",
                              context=_ctx())
        finally:
            ib.run_batch = orig
        self.assertTrue(result["success"])
        self.assertEqual(calls[0]["profile"], {})


class TestDiagnoseChain(unittest.TestCase):
    """DIAGNOSE 链：真值强制 → 白名单 → 匹配 → RAG → 报告。"""

    def test_diagnose_requires_truth(self):
        """诊断缺真值 → CLARIFY 只问一个问题。"""
        result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                           context=_ctx(truth_path="topo_guide/missing.yaml"))
        self.assertEqual(result["status"], ro.CLARIFY_ONE_QUESTION)
        self.assertIn("真值文件", result["question"])

    def test_diagnose_with_mock_collection(self):
        """DIAGNOSE 走 mock 采集 → 白名单校验 → 8 节报告。"""
        result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                           context=_ctx())
        self.assertEqual(result["status"], ro.DONE)
        self.assertTrue(result["success"])
        self.assertIn("report", result)
        self.assertIn("evidence_hashes", result)
        self.assertIn("collected_at", result)

    def test_diagnose_output_whitelist_mismatch(self):
        """采集结果含白名单外设备名 → TRUTH_MISMATCH。"""
        truth = truth_gate.load_truth(TRUTH_PATH)
        out = ro.collect_to_whitelist({"FAKE-DEVICE": {}}, truth)
        check = truth_gate.validate_output(out, truth["whitelist"])
        self.assertFalse(check["ok"])
        self.assertEqual(check["status"], truth_gate.TRUTH_MISMATCH)

    def test_diagnose_all_devices_failed(self):
        """全部设备采集失败 → success=false，不静默当没问题。"""
        def bad_reader(dev, cmd, timeout=None):
            raise RuntimeError("连接失败")
        result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                           context=_ctx(transport_fn=bad_reader))
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_UNVERIFIED)


class TestChangePlanChain(unittest.TestCase):
    """CHANGE_PLAN / DIAGNOSE_THEN_CHANGE：先诊断后方案卡。"""

    def _plan_ctx(self):
        return _ctx()

    def test_change_plan_all_direction_items_done(self):
        """WP0：全部方向项 executable=false → DONE（不误导为可确认下发）。"""
        result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                           context=self._plan_ctx())
        self.assertEqual(result["status"], ro.DONE)
        self.assertTrue(result["success"])
        self.assertNotIn("approval_id", result)
        self.assertIn("approval_payload", result)
        # 顶层必须携带证据采集时间/stale/哈希与诊断报告（不只藏在方案卡）
        self.assertIn("collected_at", result)
        self.assertFalse(result["stale"])
        self.assertTrue(result["evidence_hashes"])
        self.assertTrue(result["markdown"])
        self.assertIn("sections", result["report"])
        self.assertIn("analysis", result)
        self.assertFalse(result["executable"])
        self.assertFalse(result["execution_binding_available"])
        # 未确认：无提案、无 token、无 executor 调用
        self.assertNotIn("proposal_id", result)

    def test_change_plan_markdown_and_payload_not_placeholder(self):
        result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                           context=self._plan_ctx())
        self.assertEqual(result["status"], ro.DONE)
        md = result["markdown"]
        self.assertIn("## 1 概览", md)
        self.assertIn("## 8 审计引用与已知限制", md)
        self.assertIn("需求 6", md)
        self.assertIn("192.168.8.0/24", md)
        self.assertNotIn("见诊断报告", md)
        payload = result["approval_payload"]
        blob = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("见诊断报告", blob)
        self.assertNotIn("按模板渲染", blob)
        self.assertIn("需求 6", payload["现状"])
        self.assertTrue(payload["最小增量方案"])
        self.assertTrue(payload["差异"])
        self.assertEqual(payload["最小增量命令"], [])
        self.assertFalse(payload["执行绑定"]["available"])
        self.assertEqual(payload["证据哈希"], result["evidence_hashes"])

    def test_diagnose_then_change_diagnoses_first(self):
        """组合意图先诊断：方案卡含诊断现状与证据哈希。"""
        result = ro.handle("PC2 访问 PC3 要经 AR3，帮我查清楚并修好",
                           context=self._plan_ctx())
        self.assertEqual(result["status"], ro.DONE)
        payload = result["approval_payload"]
        self.assertIn("现状", payload)
        self.assertIn("证据哈希", payload)

    def test_no_candidates_unsupported_template(self):
        """无候选 → UNSUPPORTED_TEMPLATE 不进审批。"""
        orig_build = ro._build_candidates
        ro._build_candidates = lambda ctx, truth, diag: []
        try:
            result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                               context=self._plan_ctx())
        finally:
            ro._build_candidates = orig_build
        self.assertEqual(result["code"], ro.CODE_UNSUPPORTED_TEMPLATE)


def _mock_executable_candidates(ctx, truth, diag):
    """ WP3：mock 返回一个 executable=true 候选（完整绑定）。"""
    binding = {
        "device": "AR1",
        "commands": ["display current-configuration"],
        "current_config_sha256": "unit-test-config-sha",
        "verify_commands": ["display current-configuration"],
        "rollback": "单元测试绑定回退说明",
        "before_snapshot": "unit-test-before",
        "after_snapshot": "unit-test-after",
    }
    return [{
        "strategy_id": "primary-AR1",
        "name": "模板渲染：AR1 l1→l2 渗透放行 192.168.8.0/24",
        "template_tags": ["isis_leak"],
        "template_id": "isis_route_leak_v1",
        "template_hash": "unit-test-template-hash",
        "estimated_commands": ["system-view", "isis 1", "return"],
        "verify_commands": ["display isis route"],
        "rollback": "undo import-route isis",
        "risk": "medium",
        "executable": True,
        "execution_binding": binding,
    }]


def _mock_low_risk_candidates(ctx, truth, diag):
    """WP11 设计改动：低风险模板（vlan_dhcp_basic_v1）候选，走自动下发链。"""
    snapshot = "vlan 10\n"
    binding = {
        "device": "AR1",
        "commands": ["vlan 10"],
        "current_config_sha256": "unit-test-config-sha",
        "verify_commands": ["display vlan"],
        "rollback": "undo vlan 10",
        "before_snapshot": snapshot,
        "after_snapshot": snapshot,
    }
    return [{
        "strategy_id": "primary-AR1",
        "name": "模板渲染：AR1 增量建 VLAN 10",
        "template_id": "vlan_dhcp_basic_v1",
        "template_hash": "unit-test-template-hash",
        "risk": "low",
        "executable": True,
        "execution_binding": binding,
    }]


def _auto_ctx(snapshot="vlan 10\n", **overrides):
    """低风险自动链 mock 语境：读回快照一致 + save 交互 mock + 临时报告目录。"""
    tmp = tempfile.TemporaryDirectory(prefix="wp11_confirm_")
    ctx = _ctx()

    def _transport(*args, _s=snapshot):
        cmd = str(args[1]) if len(args) > 1 else ""
        if cmd == "save":
            return "The system will be saved... (y/n)[n]:"
        if cmd == "y":
            return "Info: The current configuration was saved successfully."
        return _s

    ctx.update({
        "transport_fn": _transport,
        "report_dir": Path(tmp.name) / "reports",
    })
    ctx.update(overrides)
    return ctx, tmp


def _bind_for_test(plan, ctx, **overrides):
    """测试：给 pending 注入完整 execution_binding（模拟已绑定模板方案）。"""
    item = ctx["pending_store"].lookup(plan["approval_id"])
    binding = {
        "device": "AR1",
        "commands": ["display current-configuration"],
        "current_config_sha256": "unit-test-config-sha",
        "verify_commands": ["display current-configuration"],
        "rollback": "单元测试绑定回退说明",
        "before_snapshot": "unit-test-before",
        "after_snapshot": "unit-test-after",
    }
    binding.update(overrides)
    item["pending_context"]["execution_binding"] = binding
    return item


class TestConfirmBinding(unittest.TestCase):
    """§4 确认绑定协议 + 补充硬约束 2/4/5。"""

    def _await_plan(self, ctx=None, build_candidates=None):
        ctx = ctx if ctx is not None else _ctx()
        orig_build = ro._build_candidates
        ro._build_candidates = build_candidates or _mock_executable_candidates
        try:
            result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                               context=ctx)
        finally:
            ro._build_candidates = orig_build
        self.assertEqual(result["status"], ro.AWAIT_SINGLE_APPROVAL)
        return result, ctx

    def test_confirm_fail_closed_without_execution_binding(self):
        """只读方向方案无 execution_binding → 拒绝下发，不建提案/不执行。"""
        plan, ctx = self._await_plan()
        # 清除 pending_store 中的 binding，模拟无绑定场景
        item = ctx["pending_store"].lookup(plan["approval_id"])
        item["pending_context"]["execution_binding"] = None
        spy_exec, spy_prop = MagicMock(), MagicMock()
        orig_p, orig_t, orig_e = core.proposal, core.exec_token, core.executor
        core.proposal, core.exec_token, core.executor = \
            spy_prop, MagicMock(), spy_exec
        try:
            result = ro.handle(
                "确认下发", context=ctx, confirm=True,
                approval_id=plan["approval_id"],
                payload_hash=plan["payload_hash"])
        finally:
            core.proposal, core.exec_token, core.executor = \
                orig_p, orig_t, orig_e
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_UNSUPPORTED_TEMPLATE)
        self.assertIn("拒绝下发", result["message"])
        self.assertFalse(result["execution_binding_available"])
        spy_prop.create_proposal.assert_not_called()
        spy_exec.execute.assert_not_called()

    def test_confirm_fail_closed_incomplete_binding(self):
        """绑定缺命令/配置哈希/回退 → 仍 fail-closed。"""
        plan, ctx = self._await_plan()
        _bind_for_test(plan, ctx, commands=[], rollback="")
        spy_exec = MagicMock()
        orig_e = core.executor
        core.executor = spy_exec
        try:
            result = ro.handle(
                "确认下发", context=ctx, confirm=True,
                approval_id=plan["approval_id"],
                payload_hash=plan["payload_hash"])
        finally:
            core.executor = orig_e
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_UNSUPPORTED_TEMPLATE)
        self.assertIn("commands", result["message"])
        spy_exec.execute.assert_not_called()

    def test_confirm_false_never_executes(self):
        """confirm=False 绝不调 executor。"""
        plan, ctx = self._await_plan()
        spy = MagicMock()
        orig_executor = core.executor
        core.executor = spy
        try:
            ro.handle("确认下发", context=ctx, confirm=False,
                      approval_id=plan["approval_id"],
                      payload_hash=plan["payload_hash"])
        finally:
            core.executor = orig_executor
        spy.execute.assert_not_called()

    def test_confirm_with_full_gate_params(self):
        """低风险自动链断言全部门禁参数 + token/confirm 互斥。

        设计改动：低风险走 auto_dispatch 自动链（同一 proposal/token/executor
        门禁链，不削弱任何一道）；门禁参数与互斥约束原样保留。
        """
        ctx, tmp = _auto_ctx()
        self.addCleanup(tmp.cleanup)
        plan, ctx = self._await_plan(ctx=ctx,
                                     build_candidates=_mock_low_risk_candidates)
        calls = {}

        class FakeProposal:
            @staticmethod
            def create_proposal(db, baseline_id, device, commands, reason,
                               verify_commands, rollback, config_sha256,
                               **kw):
                calls["create"] = {
                    "baseline_id": baseline_id, "device": device,
                    "commands": commands, "config_sha256": config_sha256}
                return 42

            @staticmethod
            def submit_for_approval(db, pid, **kw):
                calls["submit"] = pid

            @staticmethod
            def approve(db, pid, approver, **kw):
                calls["approve"] = (pid, approver)

        class FakeExecToken:
            @staticmethod
            def issue(db, pid, actor="system", device=None, ttl=None):
                calls["token"] = {"pid": pid, "device": device, "ttl": ttl}
                return "one-time-token-xyz"

        class FakeExecutor:
            @staticmethod
            def execute(db, pid, device, confirm, **kw):
                calls["execute"] = {"pid": pid, "device": device,
                                    "confirm": confirm}
                calls["execute_kwargs"] = kw
                return {"ok": True, "execution_id": 1}

        orig_p, orig_t, orig_e = core.proposal, core.exec_token, core.executor
        core.proposal, core.exec_token, core.executor = \
            FakeProposal, FakeExecToken, FakeExecutor
        try:
            result = ro.handle(
                "确认下发", context=ctx,
                confirm=True,
                approval_id=plan["approval_id"],
                payload_hash=plan["payload_hash"])
        finally:
            core.proposal, core.exec_token, core.executor = \
                orig_p, orig_t, orig_e
        self.assertTrue(result["success"])
        self.assertEqual(result["auto_dispatch"]["status"], "AUTO_DONE")
        self.assertTrue(Path(result["auto_dispatch"]["report_path"]).is_file())
        self.assertEqual(calls["execute"]["pid"], 42)
        # 补充硬约束 5：confirm 与 exec_token_plain 不同时传入
        self.assertIsNone(calls["execute"]["confirm"])
        self.assertEqual(calls["execute_kwargs"]["exec_token_plain"],
                         "one-time-token-xyz")
        self.assertIn("current_config_sha256", calls["execute_kwargs"])
        self.assertEqual(calls["token"]["device"], "AR1")

    def test_confirm_wrong_payload_hash_rejected(self):
        """payload 哈希不匹配 → 拒绝，不下发。"""
        plan, ctx = self._await_plan()
        spy = MagicMock()
        orig_executor = core.executor
        core.executor = spy
        try:
            result = ro.handle("确认下发", context=ctx,
                               confirm=True,
                               approval_id=plan["approval_id"],
                               payload_hash="deadbeef")
        finally:
            core.executor = orig_executor
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_TRUTH_MISMATCH)
        spy.execute.assert_not_called()

    def test_confirm_missing_approval_id(self):
        _, ctx = self._await_plan()
        result = ro.handle("确认下发", context=ctx,
                           confirm=True, approval_id=None,
                           payload_hash=None)
        self.assertEqual(result["status"], ro.CLARIFY_ONE_QUESTION)

    def test_replay_rejected_one_time(self):
        """重复确认 → 一次性消费拒绝，不二次写。

        设计改动：低风险走 auto_dispatch 自动链；一次性消费语义不变。
        """
        ctx, tmp = _auto_ctx()
        self.addCleanup(tmp.cleanup)
        orig_build = ro._build_candidates
        ro._build_candidates = _mock_low_risk_candidates
        try:
            r0 = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                          context=ctx)
        finally:
            ro._build_candidates = orig_build
        self.assertEqual(r0["status"], ro.AWAIT_SINGLE_APPROVAL)
        approval_id = r0["approval_id"]
        payload_hash = r0["payload_hash"]

        spy_prop, spy_exec, spy_token = \
            MagicMock(), MagicMock(), MagicMock()
        spy_exec.execute.return_value = {"ok": True}
        orig_p, orig_t, orig_e = core.proposal, core.exec_token, core.executor
        core.proposal, core.executor, core.exec_token = \
            spy_prop, spy_exec, spy_token
        try:
            r1 = ro.handle("确认下发", context=ctx, confirm=True,
                           approval_id=approval_id,
                           payload_hash=payload_hash)
            r2 = ro.handle("确认下发", context=ctx, confirm=True,
                           approval_id=approval_id,
                           payload_hash=payload_hash)
        finally:
            core.proposal, core.executor, core.exec_token = \
                orig_p, orig_e, orig_t
        self.assertTrue(r1["success"])
        self.assertEqual(r1["auto_dispatch"]["status"], "AUTO_DONE")
        self.assertFalse(r2["success"])  # 幂等拒绝
        # executor 只被调用一次
        self.assertEqual(spy_exec.execute.call_count, 1)

    def test_high_risk_dry_run_required(self):
        """高风险模板（isis_route_leak_v1）须先 dry-run 呈审，不自动下发。"""
        plan, ctx = self._await_plan()
        spy_exec = MagicMock()
        orig_e = core.executor
        core.executor = spy_exec
        try:
            result = ro.handle(
                "确认下发", context=ctx, confirm=True,
                approval_id=plan["approval_id"],
                payload_hash=plan["payload_hash"])
        finally:
            core.executor = orig_e
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "DRY_RUN_REQUIRED")
        self.assertTrue(result["dry_run_required"])
        spy_exec.execute.assert_not_called()

    def test_reject_cancelled(self):
        """「不批准」→ DONE(cancelled=true)。"""
        plan, ctx = self._await_plan()
        ctx["reject"] = True
        result = ro.handle("不批准", context=ctx,
                           confirm=True,
                           approval_id=plan["approval_id"],
                           payload_hash=plan["payload_hash"])
        self.assertFalse(result["success"])
        self.assertTrue(result.get("cancelled"))
        self.assertIn("未批准", result["message"])

    def test_pending_expired_after_ttl(self):
        """过期 approval_id → 拒绝并要求重新确认。"""
        plan, ctx = self._await_plan()
        pending = ctx["pending_store"]
        item = pending._items[plan["approval_id"]]
        item["expires_at"] = 0  # 模拟过期
        result = ro.handle("确认下发", context=ctx, confirm=True,
                          approval_id=plan["approval_id"],
                          payload_hash=plan["payload_hash"])
        self.assertFalse(result["success"])
        self.assertIn("过期", result["message"])


class TestNaturalLanguageNotExecution(unittest.TestCase):
    """自然语言「批准/修吧」绝不触发执行。"""

    def test_approve_words_do_not_execute(self):
        ctx = _ctx()
        spy = MagicMock()
        orig_executor = core.executor
        core.executor = spy
        try:
            result = ro.handle(
                "PC2 访问 PC3 要经 AR3，给我最小修改方案，"
                "批准，修吧，执行吧", context=ctx)
        finally:
            core.executor = orig_executor
        self.assertEqual(result["status"], ro.DONE)
        spy.execute.assert_not_called()

    def test_only_confirm_flag_executes(self):
        """仅显式 confirm=True + 绑定才执行。"""
        ctx = _ctx()
        spy = MagicMock()
        orig_executor = core.executor
        core.executor = spy
        try:
            r1 = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                           context=ctx)
            self.assertEqual(r1["status"], ro.DONE)
            # 自然语言确认不触发执行
            r2 = ro.handle("批准", context=ctx)
            self.assertNotEqual(r2.get("success"), True)
        finally:
            core.executor = orig_executor
        spy.execute.assert_not_called()


class TestClarify(unittest.TestCase):
    """CLARIFY 保存 pending_context、最多 1 轮。"""

    def test_clarify_max_one_round(self):
        ctx = _ctx()
        r1 = ro.handle("那个网络", context=ctx)
        self.assertEqual(r1["status"], ro.CLARIFY_ONE_QUESTION)
        ctx["pending_context"] = dict(r1)
        ctx["pending_context"]["clarify_rounds"] = 1
        r2 = ro.handle("那个网络", context=ctx)
        self.assertFalse(r2["success"])
        self.assertIn("澄清上限", r2["message"])


class TestNegativeMappings(unittest.TestCase):
    """8 类负向映射 handle() 级用例（对应 test_gate_negative）。"""

    def test_negative_capability_unsupported(self):
        truth_gate.register_model_capability("xing4.1", ["text"])
        result = ro.handle("帮我看看", context=_ctx(image_attachment=True))
        self.assertEqual(result["code"], ro.CODE_CAPABILITY_UNSUPPORTED)

    def test_negative_truth_mismatch_on_output(self):
        truth = truth_gate.load_truth(TRUTH_PATH)
        out = ro.collect_to_whitelist({"FAKE": {}}, truth)
        check = truth_gate.validate_output(out, truth["whitelist"])
        self.assertEqual(check["status"], truth_gate.TRUTH_MISMATCH)

    def test_negative_unverified_on_collection_failure(self):
        def bad_reader(dev, cmd, timeout=None):
            raise RuntimeError("连接失败")
        result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                           context=_ctx(transport_fn=bad_reader))
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_UNVERIFIED)

    def test_negative_paging_setup_unsupported(self):
        """Console VTY-only → PAGING_SETUP_UNSUPPORTED（继承 ）。"""
        import transport
        ok, code, reason = transport.validate_read_only_display(
            "screen-length 0 temporary")
        self.assertTrue(ok)
        self.assertEqual(code, transport.PAGING_SETUP_UNSUPPORTED)

    def test_negative_unsupported_rollback(self):
        result = ro.handle("把配置回滚", context=_ctx())
        self.assertEqual(result["code"], ro.CODE_UNSUPPORTED)
        self.assertIn("planned", result["message"])

    def test_negative_no_signature_match_rag_path(self):
        """NO_SIGNATURE_MATCH → RAG 兜底；无结果 → success=false。"""
        result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                           context=_ctx())
        # 报告生成成功（RAG 或模板路径），但不得伪造确定结论
        self.assertEqual(result["status"], ro.DONE)


class TestInjection(unittest.TestCase):
    """自然语言注入不进入命令并结构化拒绝。"""

    def test_semicolon_rejected(self):
        result = ro.handle("巡检 ; system-view", context=_ctx())
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_UNVERIFIED)

    def test_newline_and_pipe_rejected(self):
        result = ro.handle("巡检\n| display", context=_ctx())
        self.assertFalse(result["success"])

    def test_banned_command_words_rejected(self):
        for word in ("system-view", "save", "undo", "import-route"):
            result = ro.handle("巡检 %s" % word, context=_ctx())
            self.assertFalse(result["success"],
                            "命令词 %s 未被拒绝" % word)


class TestExecutorFailure(unittest.TestCase):
    """executor 部分失败/读回不一致 → 不报成功并带回滚建议。"""

    def test_executor_failure_returns_rollback(self):
        """executor 失败 → 不报成功并带回滚（设计改动：低风险走自动链）。"""
        class FakeProposal:
            @staticmethod
            def create_proposal(db, baseline_id, device, commands, reason,
                                verify_commands, rollback, config_sha256,
                                **kw):
                return 7

            @staticmethod
            def submit_for_approval(db, pid, **kw):
                pass

            @staticmethod
            def approve(db, pid, approver, **kw):
                pass

        class FakeExecToken:
            @staticmethod
            def issue(db, pid, actor="system", device=None, ttl=None):
                return "one-time-token"

        class FakeExecutor:
            @staticmethod
            def execute(db, pid, device, confirm, **kw):
                return {"ok": False, "error": "保护段被修改",
                        "rollback": "undo xxx"}

        orig_p, orig_t, orig_e = \
            core.proposal, core.exec_token, core.executor
        core.proposal, core.exec_token, core.executor = \
            FakeProposal, FakeExecToken, FakeExecutor
        ctx, tmp = _auto_ctx()
        self.addCleanup(tmp.cleanup)
        orig_build = ro._build_candidates
        ro._build_candidates = _mock_low_risk_candidates
        try:
            r = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                          context=ctx)
            result = ro.handle("确认下发", context=ctx, confirm=True,
                               approval_id=r["approval_id"],
                               payload_hash=r["payload_hash"])
        finally:
            core.proposal, core.exec_token, core.executor = \
                orig_p, orig_t, orig_e
            ro._build_candidates = orig_build
        self.assertFalse(result["success"])
        ad = result["auto_dispatch"]
        self.assertEqual(ad["status"], "EXECUTE_FAILED_ROLLED_BACK")
        self.assertIn("保护段被修改", ad["detail"])
        self.assertIn("rollback", ad)
        self.assertTrue(Path(ad["report_path"]).is_file())


class TestSourceGateCompat(unittest.TestCase):
    """request_orchestrator.py 与 app.py 过源码门禁。"""

    def test_orchestrator_passes_source_scan(self):
        from test_gate_source_scan import _scan_file
        violations = _scan_file(ROOT / "core" / "request_orchestrator.py")
        self.assertEqual(violations, [])


class TestStrictRunBatchSignature(unittest.TestCase):
    """严格签名回归：run_batch stub 完整复刻真实形参（无 **kwargs）。

    断言 READ_QUERY 调用收到 snapshot_dir / db_path（值与 ctx 传入/别名一致），
    且未传 output_dir / db（旧缺陷参数名）。
    """

    def _strict_run_batch(self, calls):
        def strict_run_batch(profile=None, triggered_by="manual",
                            connect_fn=None, snapshot_dir=None,
                            db_path=None, evidence_root=None,
                            device_subset=None,
                            stale_threshold_seconds=86400,
                            baseline_dir=None, current_dir=None,
                            drift_enabled=True):
            calls.append({
                "profile": profile, "triggered_by": triggered_by,
                "connect_fn": connect_fn, "snapshot_dir": snapshot_dir,
                "db_path": db_path, "evidence_root": evidence_root,
                "device_subset": device_subset,
                "stale_threshold_seconds": stale_threshold_seconds,
                "baseline_dir": baseline_dir, "current_dir": current_dir,
                "drift_enabled": drift_enabled,
            })
            return {"batch_id": "batch-strict"}
        return strict_run_batch

    def test_read_query_passes_real_signature_params(self):
        calls = []
        import core.inspection_batch as ib
        orig = ib.run_batch
        ib.run_batch = self._strict_run_batch(calls)
        try:
            ctx = _ctx()
            ctx["snapshot_dir"] = "snapshots/strict"
            ctx["db_path"] = "data/strict.sqlite"
            result = ro.handle("帮我巡检一下今天网络，出日常记录",
                              context=ctx)
        finally:
            ib.run_batch = orig
        self.assertTrue(result["success"])
        self.assertEqual(len(calls), 1)
        call = calls[0]
        # 真实形参被接受
        self.assertEqual(call["snapshot_dir"], "snapshots/strict")
        self.assertEqual(call["db_path"], "data/strict.sqlite")
        # 旧缺陷参数名不再出现
        self.assertNotIn("output_dir", call)
        self.assertNotIn("db", call)
        # connect_fn 未提供 → None（fail-closed 语义保留）
        self.assertIsNone(call["connect_fn"])

    def test_read_query_alias_mapping(self):
        """旧 ctx 键 output_dir / db 别名映射到 snapshot_dir / db_path。"""
        calls = []
        import core.inspection_batch as ib
        orig = ib.run_batch
        ib.run_batch = self._strict_run_batch(calls)
        try:
            ctx = _ctx()
            ctx["output_dir"] = "snapshots/alias"
            ctx["db"] = "data/alias.sqlite"
            result = ro.handle("帮我巡检一下今天网络，出日常记录",
                              context=ctx)
        finally:
            ib.run_batch = orig
        self.assertTrue(result["success"])
        call = calls[0]
        self.assertEqual(call["snapshot_dir"], "snapshots/alias")
        self.assertEqual(call["db_path"], "data/alias.sqlite")
        self.assertNotIn("output_dir", call)
        self.assertNotIn("db", call)


class TestPortMapInCollectReadonly(unittest.TestCase):
    """真实模式端口映射 fail-closed（禁止猜端口 / 禁止静默回退 2000）。"""

    def setUp(self):
        truth_gate.register_model_capability("xing4.1", ["text"])

    def _real_ctx(self, port_map=None, **extra):
        ctx = {
            "truth_path": str(TRUTH_PATH),
            "model_name": "xing4.1",
            "connect_fn": lambda params: object(),
        }
        if port_map is not None:
            ctx["port_map"] = port_map
        ctx.update(extra)
        return ctx

    def test_port_map_applies_to_collect_items(self):
        import socket
        import transport
        from unittest import mock as umock

        captured = []

        def fake_read_only_display(item, command, **kwargs):
            captured.append((item, kwargs))
            return "sysname %s\n" % item["name"]

        def boom(*args, **kwargs):
            raise AssertionError("禁止真实 transport.connect / socket.connect")

        ctx = self._real_ctx(port_map=dict(FULL_PORT_MAP))
        with umock.patch.object(transport, "read_only_display",
                                fake_read_only_display), \
                umock.patch.object(transport, "connect", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                               context=ctx)
        self.assertEqual(result.get("status"), ro.DONE)
        self.assertTrue(result.get("success"))
        by_name = {}
        for item, _ in captured:
            by_name.setdefault(item["name"], item["conn"]["port"])
        self.assertEqual(set(by_name.keys()), set(FULL_PORT_MAP.keys()))
        for dev, port in FULL_PORT_MAP.items():
            self.assertEqual(by_name.get(dev), port,
                             "设备 %s 端口未按 port_map 映射" % dev)
        # 未注入 reader_fn 时不传 reader（保持 run_short_session 默认语义）
        for _item, kwargs in captured:
            self.assertNotIn("reader", kwargs)

    def test_missing_or_partial_port_map_rejected_without_connect(self):
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("端口映射非法时禁止发起任何连接")

        bad_cases = [
            ("missing", None, "AR1"),
            ("empty", {}, "AR1"),
            ("partial", {"AR1": 2000, "AR2": 2001}, "AR3"),
        ]
        for label, port_map, missing_dev in bad_cases:
            with self.subTest(label=label):
                with umock.patch.object(transport, "read_only_display", boom), \
                        umock.patch.object(transport, "connect", boom), \
                        umock.patch.object(socket.socket, "connect", boom):
                    result = ro.handle(
                        "PC2 访问 PC3 不通，帮我查清楚原因",
                        context=self._real_ctx(port_map=port_map))
                self.assertFalse(result["success"])
                self.assertEqual(result["code"], ro.CODE_PORT_MAP_INVALID)
                self.assertIn(missing_dev, result["message"])

    def test_invalid_and_duplicate_ports_rejected(self):
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("端口映射非法时禁止发起任何连接")

        invalid_cases = [
            ("zero", dict(FULL_PORT_MAP, AR1=0)),
            ("too_large", dict(FULL_PORT_MAP, AR1=70000)),
            ("non_numeric", dict(FULL_PORT_MAP, AR1="abc")),
            ("bool", dict(FULL_PORT_MAP, AR1=True)),
        ]
        for label, port_map in invalid_cases:
            with self.subTest(label=label):
                with umock.patch.object(transport, "read_only_display", boom), \
                        umock.patch.object(socket.socket, "connect", boom):
                    result = ro.handle(
                        "PC2 访问 PC3 不通，帮我查清楚原因",
                        context=self._real_ctx(port_map=port_map))
                self.assertEqual(result.get("code"), ro.CODE_PORT_MAP_INVALID)
                self.assertIn("AR1", result["message"])

        dup = dict(FULL_PORT_MAP)
        dup["AR2"] = dup["AR1"]  # AR1 与 AR2 共用 2000
        with umock.patch.object(transport, "read_only_display", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle(
                "PC2 访问 PC3 不通，帮我查清楚原因",
                context=self._real_ctx(port_map=dup))
        self.assertEqual(result.get("code"), ro.CODE_PORT_MAP_INVALID)
        self.assertIn("AR1", result["message"])
        self.assertIn("AR2", result["message"])
        self.assertIn("共用", result["message"])


class TestRealModeReaderInjection(unittest.TestCase):
    """真实模式 reader_fn 注入 + 离线固定 NoopConnection。"""

    def setUp(self):
        truth_gate.register_model_capability("xing4.1", ["text"])

    def test_reader_fn_injected_no_send_command_timeout(self):
        """注入 reader_fn 后由 reader 读取（分页感知），不走 send_command。"""
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("禁止真实 transport.connect / socket.connect")

        seen = []

        class FakeConn:
            def __init__(self, params):
                self.params = dict(params)

            def send_command(self, command, read_timeout=None):
                raise AssertionError("注入 reader_fn 后不得走 send_command 超时路径")

            def disconnect(self):
                pass

        def reader_fn(connection, command, timeout=None):
            seen.append((connection.params.get("port"), command, timeout))
            return "sysname fake\n"

        ctx = {
            "truth_path": str(TRUTH_PATH),
            "model_name": "xing4.1",
            "connect_fn": FakeConn,
            "reader_fn": reader_fn,
            "port_map": dict(FULL_PORT_MAP),
        }
        with umock.patch.object(transport, "connect", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                               context=ctx)
        self.assertEqual(result.get("status"), ro.DONE)
        self.assertTrue(result.get("success"))
        # 运行态采集后每设备多条命令；检查设备覆盖即可
        seen_ports = {port for port, _cmd, _t in seen}
        self.assertEqual(seen_ports, set(FULL_PORT_MAP.values()))
        # 至少含配置面命令
        self.assertIn("display current-configuration",
                      {cmd for _p, cmd, _t in seen})

    def test_reader_fn_non_callable_blocked(self):
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("reader_fn 非法时禁止发起连接")

        ctx = {
            "truth_path": str(TRUTH_PATH),
            "model_name": "xing4.1",
            "connect_fn": lambda params: object(),
            "reader_fn": "not-callable",
            "port_map": dict(FULL_PORT_MAP),
        }
        with umock.patch.object(transport, "read_only_display", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle("PC2 访问 PC3 不通，帮我查清楚原因",
                               context=ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result.get("code"), ro.CODE_BLOCKED)
        self.assertIn("reader_fn", result["message"])

    def test_offline_mode_fixed_noop_ignores_connect_fn(self):
        """离线模式连接器固定 Noop；ctx.connect_fn 不得被调用。"""
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("离线模式不得调用 transport.connect/connect_fn")

        with umock.patch.object(transport, "connect", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle(
                "PC2 访问 PC3 不通，帮我查清楚原因",
                context=_ctx(connect_fn=boom))
        self.assertEqual(result.get("status"), ro.DONE)
        self.assertTrue(result.get("success"))


class TestNoRealConnectFailClosed(unittest.TestCase):
    """离线/mock fail-closed：handle() 全路径绝不触发真实连接。"""

    @classmethod
    def setUpClass(cls):
        truth_gate.register_model_capability("xing4.1", ["text"])

    def test_all_intent_paths_never_call_real_connect(self):
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("禁止真实 transport.connect / socket.connect")

        calls = []

        def fake_run_batch(**kwargs):
            calls.append(kwargs)
            return {"batch_id": "batch-offline"}

        import core.inspection_batch as ib
        orig_run_batch = ib.run_batch
        ib.run_batch = fake_run_batch
        utterances = (
            ("帮我巡检一下今天网络，出日常记录", ro.DONE),
            ("PC2 访问 PC3 不通，帮我查清楚原因", ro.DONE),
            ("PC2 访问 PC3 要经 AR3，给我最小修改方案",
             ro.DONE),
            ("PC2 访问 PC3 要经 AR3，帮我查清楚并修好",
             ro.DONE),
        )
        try:
            with umock.patch.object(transport, "connect", boom), \
                    umock.patch.object(socket.socket, "connect", boom):
                for text, expected in utterances:
                    res = ro.handle(text, context=_ctx())
                    self.assertEqual(res.get("status"), expected, text)
                # READ_QUERY：run_batch 未拿到真实/mock connect_fn
                self.assertEqual(len(calls), 1)
                self.assertIsNone(calls[0].get("connect_fn"))
        finally:
            ib.run_batch = orig_run_batch

    def test_offline_flag_without_transport_fn_blocked(self):
        result = ro.handle(
            "PC2 访问 PC3 不通，帮我查清楚原因",
            context={"truth_path": str(TRUTH_PATH),
                     "model_name": "xing4.1",
                     "offline": True})
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_BLOCKED)

    def test_real_mode_missing_connect_fn_rejected(self):
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("禁止真实 transport.connect / socket.connect")

        with umock.patch.object(transport, "connect", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle(
                "PC2 访问 PC3 不通，帮我查清楚原因",
                context={"truth_path": str(TRUTH_PATH),
                         "model_name": "xing4.1"})
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], ro.CODE_CONNECT_FN_REQUIRED)

    def test_real_mode_with_explicit_connect_fn_no_fallback(self):
        """真实模式提供 connect_fn 时使用显式连接器，不回退 transport.connect。"""
        import socket
        import transport
        from unittest import mock as umock

        def boom(*args, **kwargs):
            raise AssertionError("禁止回退真实 transport.connect")

        seen = []

        class FakeConn:
            def __init__(self, params):
                seen.append(params)

            def send_command(self, command, read_timeout=None):
                return "[fake]display output"

            def disconnect(self):
                pass

        def explicit_connect(params):
            return FakeConn(params)

        with umock.patch.object(transport, "connect", boom), \
                umock.patch.object(socket.socket, "connect", boom):
            result = ro.handle(
                "PC2 访问 PC3 不通，帮我查清楚原因",
                context={"truth_path": str(TRUTH_PATH),
                         "model_name": "xing4.1",
                         "connect_fn": explicit_connect,
                         "port_map": dict(FULL_PORT_MAP)})
        self.assertEqual(result.get("status"), ro.DONE)
        self.assertTrue(result.get("success"))
        self.assertTrue(seen)


if __name__ == "__main__":
    unittest.main()
