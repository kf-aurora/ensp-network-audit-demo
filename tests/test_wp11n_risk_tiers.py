# -*- coding: utf-8 -*-
"""WP11N-1 分级执行能力补齐单测（零真机写，注入式 mock）。

覆盖：
- 分级判据回归：14 模板映射全覆盖（对账 docs/wp11_1_risk_policy.md §2）、
  未映射默认高、undo 前缀判高、vrrp 仅增量建组为低 / priority 归中；
- 中风险一键执行卡：未一键 → ONE_KEY_CARD_REQUIRED（卡含命令预览/模板哈希/
  影响面/回滚/预授权回滚，executor 零调用）；一键确认 → 同一 executor 门禁链；
- 高风险 dry-run 呈审闸门：机械校验（模板哈希 + 命令哈希一致 + 白名单）通过
  → DRY_RUN_REQUIRED（报告 ok、transport 零调用）；机械不通过 → DRY_RUN_FAILED；
  dry_run_confirmed → 才进执行链；
- DEVICE_LOCK_BUSY 与自动回滚预授权语义：默认回滚走同一 executor 门禁
  （proposal → approve → token → execute），锁内执行。
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "nl_entry"))

from core import risk_policy, request_orchestrator as ro  # noqa: E402
from core import template_registry  # noqa: E402
from core import truth_gate  # noqa: E402
import mock_read_fn  # noqa: E402  离线夹具（fixtures/nl_entry）

truth_gate.register_model_capability("xing4.1", ["text"])


def _ctx(**overrides):
    ctx = {
        "truth_path": str(ROOT / "topo_guide" / "lab6_truth.yaml"),
        "model_name": "xing4.1",
        "image_attachment": False,
        "transport_fn": mock_read_fn.mock_read_fn,
    }
    ctx.update(overrides)
    return ctx


def _binding_cmds(template_id, commands, rollback="undo xxx"):
    from core.proposal import template_commands_hash
    return {
        "device": "AR3", "commands": commands,
        "current_config_sha256": "a" * 64,
        "verify_commands": ["display current-configuration"],
        "rollback": rollback,
        "before_snapshot": "before\n", "after_snapshot": "after\n",
        "template_id": template_id,
        "template_hash": template_commands_hash(commands),
    }


def _save_aware_ctx(**overrides):
    """带 save 交互 mock 的 ctx（save 回显 + saved 读回，供执行链测试）。"""
    ctx = _ctx()
    tmp_dir = tempfile.mkdtemp(prefix="wp11n_")

    def _transport(*args, _s="vlan 10\n"):
        cmd = str(args[1]) if len(args) > 1 else ""
        if cmd == "save":
            return "The system will be saved... (y/n)[n]:"
        if cmd == "y":
            return "Info: The current configuration was saved successfully."
        return _s

    ctx["transport_fn"] = _transport
    ctx["report_dir"] = str(Path(tmp_dir))
    ctx.update(overrides)
    return ctx


def _candidates(template_id, commands, rollback="undo xxx"):
    from core.proposal import template_commands_hash
    return [{
        "strategy_id": "primary-AR3", "name": "模板渲染",
        "template_id": template_id,
        "template_hash": template_commands_hash(commands),
        "risk": risk_policy.classify_risk(template_id, commands),
        "executable": True,
        "execution_binding": _binding_cmds(template_id, commands, rollback),
    }]


def _await_plan(ctx, candidates):
    orig_build = ro._build_candidates
    ro._build_candidates = lambda c, t, d: candidates
    try:
        result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                           context=ctx)
    finally:
        ro._build_candidates = orig_build
    assert result["status"] == ro.AWAIT_SINGLE_APPROVAL, result.get("code")
    return result


def _confirm(ctx, plan, **overrides):
    return ro.handle("确认下发", context=ctx, confirm=True,
                     approval_id=plan["approval_id"],
                     payload_hash=plan["payload_hash"], **overrides)


class _FakeChain:
    """proposal/exec_token/executor 三件套 fake（记录调用，executor 返回成功）。"""

    def __init__(self):
        self.calls = []

    def install(self):
        import core.proposal as p, core.exec_token as t, core.executor as e
        self._orig = (p.create_proposal, p.submit_for_approval, p.approve,
                      t.issue, e.execute)

        def _create(db, baseline_id, device, commands, reason,
                    verify_commands, rollback, config_sha256, **kw):
            self.calls.append(("create_proposal", device, commands))
            return len(self.calls)

        def _submit(db, pid, **kw):
            self.calls.append(("submit", pid))

        def _approve(db, pid, approver, **kw):
            self.calls.append(("approve", pid, approver))

        def _issue(db, pid, actor="system", device=None, ttl=None):
            self.calls.append(("token_issue", pid, device))
            return "one-time-token"

        def _execute(db, pid, device, confirm, **kw):
            self.calls.append(("execute", pid, device, confirm,
                               kw.get("exec_token_plain")))
            return {"ok": True, "execution_id": 1}

        p.create_proposal, p.submit_for_approval, p.approve = \
            _create, _submit, _approve
        t.issue = _issue
        e.execute = _execute
        return self

    def restore(self):
        import core.proposal as p, core.exec_token as t, core.executor as e
        (p.create_proposal, p.submit_for_approval, p.approve,
         t.issue, e.execute) = self._orig


class TestRiskClassifierCoverage(unittest.TestCase):
    """分级判据回归（WP11N-1③）：与审定策略逐项对账。"""

    def test_all_registry_templates_mapped(self):
        """模板映射全覆盖（WP-W2 注册 7 个 WLAN 模板后注册表 23 模板；
        批 4 补批 wlan_ac_uplink_trunk_v1 后 24；未映射默认高不可达）。

        注：审定策略成文时注册表为 14 模板，WP11N prompt 按「14/15」
        口径表述；WP-TMPL 增补 isis_import_static_v1 后为 16，
        WP-W2 增补 7 个 WLAN 模板后为 23，批 4 补批后为 24，
         增补 6 个混合转发模板后为 30，本测试以注册表
        实际为准断言全覆盖。
        """
        ids = [t["template_id"] for t in
               template_registry.TEMPLATE_META.values()]
        self.assertEqual(len(ids), 30)
        for tid in ids:
            self.assertIn(tid, risk_policy.RISK_MAP,
                          "模板 %s 未映射分级（应补映射或显式接受默认高）" % tid)

    def test_doc_anchor_mappings(self):
        """审定版锚点映射：低/中/高分档逐项对账 docs/wp11_1_risk_policy.md §2。"""
        low = ("vlan_dhcp_basic_v1", "static_route_v1", "vrrp_basic_v1",
               "bfd_basic_v1", "nat_static_v1")
        medium = ("ospf_basic_v1", "bgp_basic_v1", "isis_basic_v1")
        high = ("gre_basic_v1", "ipsec_basic_v1", "acl_basic_v1",
                "isis_route_leak_v1", "route_policy_v1",
                "isis_filter_policy_v1", "ssh_local_user_v1")
        for tid in low:
            self.assertEqual(risk_policy.classify_risk(tid), "low", tid)
        for tid in medium:
            self.assertEqual(risk_policy.classify_risk(tid), "medium", tid)
        for tid in high:
            self.assertEqual(risk_policy.classify_risk(tid), "high", tid)

    def test_unmapped_defaults_high(self):
        """未映射模板默认高风险（门槛宁可高、不可漏）。"""
        self.assertEqual(risk_policy.classify_risk("no_such_template_v9"),
                         "high")

    def test_undo_prefix_overrides_to_high(self):
        """undo 前缀判高——凌驾映射表（低模板的 undo 也判高）。"""
        self.assertEqual(
            risk_policy.classify_risk("vlan_dhcp_basic_v1",
                                      ["undo vlan 10"]), "high")
        self.assertEqual(
            risk_policy.classify_risk("static_route_v1",
                                      ["undo ip route-static 1.1.1.0 "
                                       "255.255.255.0 10.10.12.1"]), "high")

    def test_vrrp_incremental_low_priority_medium(self):
        """vrrp 仅增量建组为低、priority 类变更归中（审定修正 d）。"""
        self.assertEqual(
            risk_policy.classify_risk("vrrp_basic_v1",
                                     ["vrrp vrid 10", "interface GE0/0/0"]),
            "low")
        self.assertEqual(
            risk_policy.classify_risk("vrrp_basic_v1",
                                      ["vrrp vrid 10", "priority 120"]),
            "medium")


class TestMediumOneKeyGate(unittest.TestCase):
    """WP11N-1①：中风险一键执行卡（机械呈现 ≠ 执行）。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = _ctx(report_dir=Path(self.tmp.name) / "reports")

    def tearDown(self):
        self.tmp.cleanup()
    def _medium_plan(self):
        cmds = ["ospf 1", "network 10.1.1.0 255.255.255.0"]
        return _await_plan(self.ctx, _candidates("ospf_basic_v1", cmds))

    def test_card_required_without_one_key(self):
        """未一键确认 → ONE_KEY_CARD_REQUIRED：卡含五要素，executor 零调用。"""
        plan = self._medium_plan()
        fake = _FakeChain().install()
        try:
            result = _confirm(self.ctx, plan)
        finally:
            fake.restore()
        self.assertEqual(result["code"], "ONE_KEY_CARD_REQUIRED")
        self.assertFalse(result["success"])
        self.assertFalse(result["executable"])
        card = result["execution_card"]
        self.assertEqual(card["risk"], "medium")
        self.assertEqual(card["device"], "AR3")
        self.assertEqual(card["commands"], ["ospf 1",
                                            "network 10.1.1.0 255.255.255.0"])
        self.assertTrue(card["template_hash"])
        self.assertTrue(card["rollback"])
        self.assertTrue(card["rollback_preauthorized"])
        self.assertIn("impact_preview", card)
        self.assertEqual(
            [c for c in fake.calls if c[0] == "execute"], [],
            "未一键确认不得调用 executor.execute")

    def test_one_key_confirmed_executes_same_gates(self):
        """一键确认 → 同一 executor 门禁链（token/confirm 互斥保持）。"""
        self.ctx = _save_aware_ctx(
            report_dir=Path(self.tmp.name) / "reports2")
        plan = self._medium_plan()
        self.ctx["one_key_confirmed"] = True
        fake = _FakeChain().install()
        try:
            result = _confirm(self.ctx, plan)
        finally:
            fake.restore()
        self.assertTrue(result["success"])
        self.assertEqual(result["auto_dispatch"]["status"], "AUTO_DONE")
        ex = [c for c in fake.calls if c[0] == "execute"]
        self.assertEqual(len(ex), 1)
        self.assertIsNone(ex[0][3])          # confirm=None
        self.assertEqual(ex[0][4], "one-time-token")  # token 出示


class TestHighDryRunGate(unittest.TestCase):
    """WP11N-1②：高风险 dry-run 呈审闸门（机械校验通过 ≠ 执行）。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = _ctx(report_dir=Path(self.tmp.name) / "reports")

    def tearDown(self):
        self.tmp.cleanup()

    def _high_plan(self, commands, template_hash=None):
        from core.proposal import template_commands_hash
        thash = template_hash or template_commands_hash(commands)
        b = _binding_cmds("isis_route_leak_v1", commands)
        b["template_hash"] = thash
        plan = _await_plan(self.ctx, _candidates("isis_route_leak_v1",
                                                 commands))
        return plan, b

    def test_dry_run_required_mechanical_pass(self):
        """机械校验通过 → DRY_RUN_REQUIRED + 报告 ok；transport/executor 零调用。"""
        plan, _ = self._high_plan(["isis 1", "import-route isis level-1"])
        transport_calls = []

        def _transport(*a, **k):
            transport_calls.append(a)
            return "echo"

        self.ctx["transport_fn"] = _transport
        fake = _FakeChain().install()
        try:
            result = _confirm(self.ctx, plan)
        finally:
            fake.restore()
        self.assertEqual(result["code"], "DRY_RUN_REQUIRED")
        self.assertFalse(result["success"])
        self.assertFalse(result["executable"])
        dry = result["dry_run_report"]
        self.assertTrue(dry["ok"], dry["errors"])
        self.assertEqual(dry["template_id"], "isis_route_leak_v1")
        self.assertIn("impact_preview", dry)
        self.assertEqual(transport_calls, [], "dry-run 不得调用 transport")
        self.assertEqual(
            [c for c in fake.calls if c[0] == "execute"], [],
            "dry-run 未人工确认不得调用 executor.execute")

    def test_dry_run_failed_on_tampered_commands(self):
        """命令哈希与模板哈希不一致 → DRY_RUN_FAILED（参数 fail-closed）。"""
        plan, b = self._high_plan(["isis 1", "import-route isis level-1"],
                                  template_hash="f" * 64)
        # 绑定与候选的哈希不一致 → 机械校验拦下
        item = self.ctx["pending_store"].lookup(plan["approval_id"])
        item["pending_context"]["execution_binding"] = b
        fake = _FakeChain().install()
        try:
            result = _confirm(self.ctx, plan)
        finally:
            fake.restore()
        self.assertEqual(result["code"], "DRY_RUN_FAILED")
        self.assertIn("TEMPLATE_COMMAND_MISMATCH", "; ".join(
            result["dry_run_report"]["errors"]))
        self.assertEqual(
            [c for c in fake.calls if c[0] == "execute"], [])

    def test_dry_run_confirmed_executes(self):
        """dry_run_confirmed → 才进执行链（同一门禁链）。"""
        self.ctx = _save_aware_ctx(
            report_dir=Path(self.tmp.name) / "reports2")
        plan, _ = self._high_plan(["isis 1", "import-route isis level-1"])
        self.ctx["dry_run_confirmed"] = True
        fake = _FakeChain().install()
        try:
            result = _confirm(self.ctx, plan)
        finally:
            fake.restore()
        self.assertTrue(result["success"])
        self.assertEqual(result["auto_dispatch"]["status"], "AUTO_DONE")
        self.assertEqual(len([c for c in fake.calls if c[0] == "execute"]), 1)


class TestRollbackGateSemantics(unittest.TestCase):
    """WP11N-1④：自动回滚走同一 executor 门禁（预授权 rollback），锁内执行。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.ctx = {"db": None, "root": str(self.out),
                    "report_dir": str(self.out / "reports")}

    def tearDown(self):
        self.tmp.cleanup()

    def test_default_rollback_uses_executor_gates(self):
        """读回不一致 → 默认回滚路径自建提案 + approve + token + executor.execute。"""
        from core import workflow
        from core import auto_dispatch, proposal, exec_token

        db_path = self.out / "wf.sqlite"
        db = workflow.WorkflowDB(str(db_path))
        self.ctx["db"] = db
        proj = db.create_project("wp11n", str(self.out))
        base = db.create_baseline(proj, version="v-base")
        db.add_version(base, "AR3", "b" * 64, "pre")

        cmds = ["vlan 20"]
        thash = proposal.template_commands_hash(cmds)
        prop_id = proposal.create_proposal(
            db, base, "AR3", cmds, reason="WP11N 语义测试",
            verify_commands=["display vlan"], rollback="undo vlan 20",
            config_sha256="b" * 64, risk="low",
            template_id="vlan_dhcp_basic_v1", template_hash=thash)
        proposal.submit_for_approval(db, prop_id)
        proposal.approve(db, prop_id, "test")

        transport_calls = []

        def _transport(dev, cmd, timeout=30):
            if isinstance(cmd, (list, tuple)):
                cmd = " ".join(str(c) for c in cmd)
            transport_calls.append((dev, str(cmd)))
            if str(cmd) == "display current-configuration":
                return "vlan 10\nvlan 20\n"   # 真变更后态
            if str(cmd) == "display saved-configuration":
                return "vlan 10\nvlan 20\n"   # save 已持久化
            if str(cmd) == "save":
                return "Info: saved successfully."
            return "ok"

        def _save_fn(b):
            return {"saved_text": "vlan 10\nvlan 20\n", "save_echo": "ok"}

        # 读回返回与 saved 不一致的 current → 触发自动回滚
        def _readback(b):
            return "vlan 10\nvlan 20\nCORRUPTED\n"

        binding = {"device": "AR3", "commands": cmds,
                   "rollback": "undo vlan 20",
                   "before_snapshot": "vlan 10\n",
                   "current_config_sha256": "b" * 64,
                   "verify_commands": ["display vlan"], "baseline_id": base,
                   "risk": "low", "template_id": "vlan_dhcp_basic_v1",
                   "template_hash": thash}
        self.ctx["transport_fn"] = _transport
        try:
            res = auto_dispatch.auto_dispatch_execute(
                self.ctx, binding, risk="low", save_fn=_save_fn,
                readback_fn=_readback)
            self.assertEqual(res["status"], "MISMATCH_ROLLED_BACK")
            rb = res["rollback"]
            self.assertTrue(rb["ok"], rb["detail"])
            # 回滚走同一门禁：撤销提案被创建并批准，executor.execute 被调用
            rows = db.conn.execute(
                "SELECT commands FROM proposals WHERE reason LIKE "
                "'%WP11-2 自动回滚%'").fetchall()
            self.assertTrue(rows, "回滚未创建提案")
            self.assertIn("undo vlan 20", rows[0]["commands"])
            # executor.execute 经由真实链调用（undo 命令下发到 transport）
            self.assertIn(("AR3", "undo vlan 20"), transport_calls)
        finally:
            db.close()

    def test_device_lock_busy_semantics(self):
        """设备锁被占 → DEVICE_LOCK_BUSY（回滚也不在锁外执行）。"""
        from core import auto_dispatch, device_lock
        device_lock.DEFAULT_REGISTRY.acquire("AR3")
        try:
            binding = {"device": "AR3", "commands": ["vlan 10"],
                       "rollback": "undo vlan 10",
                       "before_snapshot": "vlan 10\n",
                       "current_config_sha256": "a" * 64}
            res = auto_dispatch.auto_dispatch_execute(
                {"root": self.tmp.name}, binding,
                execute_fn=lambda b: {"ok": True},
                save_fn=lambda b: {"saved_text": "vlan 10\n"},
                readback_fn=lambda b: "vlan 10\n")
            self.assertEqual(res["status"], "DEVICE_LOCK_BUSY")
        finally:
            device_lock.DEFAULT_REGISTRY.release("AR3")


if __name__ == "__main__":
    unittest.main()
