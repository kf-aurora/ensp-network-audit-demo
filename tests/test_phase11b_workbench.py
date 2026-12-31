# -*- coding: utf-8 -*-
""" WP1-WP3 单元测试。

覆盖：
- WP1: entry_profile load/resolve/build_connect_fn/build_reader_fn/profile_to_ctx
- WP2: runtime_evidence derive_prefix_commands/parse_*/build_runtime_facts
- WP3: plan_candidates.candidates_from_diagnosis + template_registry 新模板
- WP0: _chain_change 状态语义（all-false → DONE, executable+complete → AWAIT）

全部离线 mock，不连真实设备。
"""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "nl_entry"))

import core  # noqa: E402
from core import request_orchestrator as ro  # noqa: E402
from core import truth_gate  # noqa: E402
from core import runtime_evidence  # noqa: E402
from core import entry_profile  # noqa: E402
from core import plan_candidates  # noqa: E402
from core import template_registry  # noqa: E402
from core import strategy_template_binder  # noqa: E402

import mock_read_fn  # noqa: E402

TRUTH_PATH = ROOT / "topo_guide" / "lab6_truth.yaml"


def _ctx(**overrides):
    ctx = {
        "truth_path": str(TRUTH_PATH),
        "model_name": "xing4.1",
        "image_attachment": False,
        "transport_fn": mock_read_fn.mock_read_fn,
    }
    ctx.update(overrides)
    return ctx


# ===================================================================
# WP2: runtime_evidence
# ===================================================================

class TestRuntimeEvidence(unittest.TestCase):
    """WP2 运行态解析器 + 命令派生。"""

    @classmethod
    def setUpClass(cls):
        truth_gate.register_model_capability("xing4.1", ["text"])

    def setUp(self):
        self.truth = truth_gate.load_truth(TRUTH_PATH)

    def test_derive_prefix_commands_from_truth(self):
        """约束 1：前缀查询命令从 truth.pcs 派生，不硬编码。"""
        cmds = runtime_evidence.derive_prefix_commands(self.truth)
        self.assertTrue(len(cmds) > 0)
        for cmd in cmds:
            self.assertTrue(cmd.startswith("display ip routing-table"))
        # 至少包含 PC3 的 192.168.8.0/24
        self.assertTrue(any("192.168.8" in c for c in cmds))

    def test_derive_prefix_commands_missing_subnet(self):
        """truth.pcs 缺 subnet → 跳过，不猜。"""
        fake_truth = {"truth": {"pcs": {"PC1": {"subnet": "needs_confirm"}}}}
        cmds = runtime_evidence.derive_prefix_commands(fake_truth)
        self.assertEqual(cmds, [])

    def test_runtime_commands_includes_generic_and_prefix(self):
        cmds = runtime_evidence.runtime_commands(self.truth)
        self.assertIn("display isis peer", cmds)
        self.assertTrue(any(c.startswith("display ip routing-table") for c in cmds))
        # 通用命令 + 派生前缀命令
        self.assertTrue(any(c.startswith("display ip routing-table") for c in cmds))

    def test_parse_isis_peer_valid(self):
        text = ("System ID        Interface       State  HoldTime  Type\n"
               "0001.0001.0001  GE0/0/0        Up     28s       L1\n")
        facts, rep = runtime_evidence.parse_isis_peer(text)
        self.assertTrue(rep["ok"])
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["sys_id"], "0001.0001.0001")

    def test_parse_isis_peer_empty(self):
        facts, rep = runtime_evidence.parse_isis_peer("")
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["classified"], "empty")

    def test_parse_isis_peer_paging_residue(self):
        text = "System ID  Interface\n0001.0001.0001  GE0/0/0\n---- More ----"
        facts, rep = runtime_evidence.parse_isis_peer(text)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["classified"], "paging_residue")

    def test_parse_isis_lsdb_valid(self):
        text = ("LSP ID          Level  Len  Flags\n"
               "0001.0001.0001.00-00  L1   86   * *\n")
        facts, rep = runtime_evidence.parse_isis_lsdb(text)
        self.assertTrue(rep["ok"])
        self.assertEqual(len(facts), 1)

    def test_parse_routing_table_valid(self):
        text = ("Route Flags: R - relay, D - download to fib\n"
                "Summary/Prefix Routes: 3\n"
                "  192.168.8.0/24    IS_L2    10  10  192.168.1.1  GE0/0/1\n")
        facts, rep = runtime_evidence.parse_routing_table(text)
        self.assertTrue(rep["ok"])
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["prefix"], "192.168.8.0/24")
        self.assertEqual(facts[0]["protocol"], "IS_L2")

    def test_parse_routing_table_empty_means_no_route(self):
        """空回显 = 无路由 = 有效事实（非解析失败）。"""
        facts, rep = runtime_evidence.parse_routing_table(
            "Route Flags: R - relay\nSummary/Prefix Routes: 0\n")
        self.assertTrue(rep["ok"])
        self.assertEqual(facts, [])

    def test_parse_interface_brief_valid(self):
        text = ("Interface         PHY   Protocol  IP Address\n"
                "GE0/0/0          up    up        192.168.1.1\n"
                "GE0/0/1          up    up        unassigned\n")
        facts, rep = runtime_evidence.parse_interface_brief(text)
        self.assertTrue(rep["ok"])
        self.assertEqual(len(facts), 2)
        self.assertEqual(facts[0]["ip"], "192.168.1.1")
        self.assertEqual(facts[1]["ip"], "")

    def test_build_runtime_facts_all_success(self):
        """全命令解析成功 → RUNTIME_VERIFIED。"""
        collected = {
            "AR1": {"commands": {
                "display isis peer": "System ID        Interface       State  HoldTime  Type\n0001.0001.0001  GE0/0/0        Up     28s       L1\n",
                "display ip routing-table 192.168.8.0 24":
                    "192.168.8.0/24    IS_L2    10  10  192.168.1.1  GE0/0/1\n",
            }}
        }
        result = runtime_evidence.build_runtime_facts(collected)
        self.assertEqual(result["verdict_kind"], "RUNTIME_VERIFIED")
        self.assertIn("AR1", result["facts"])

    def test_build_runtime_facts_parse_failure_downgrades(self):
        """约束 4：解析失败 → MIXED/STATIC_ONLY，不升级为 RUNTIME_VERIFIED。"""
        collected = {
            "AR1": {"commands": {
                "display isis peer": "",  # 空 → 解析失败
            }}
        }
        result = runtime_evidence.build_runtime_facts(collected)
        self.assertNotEqual(result["verdict_kind"], "RUNTIME_VERIFIED")
        self.assertTrue(result["parse_errors"])

    def test_build_runtime_facts_collection_failure(self):
        """采集失败 → missing，不产出半截数据结论。"""
        collected = {
            "AR1": {"status": "unverified", "message": "连接失败"}
        }
        result = runtime_evidence.build_runtime_facts(collected)
        self.assertIn("AR1", result["missing"])
        self.assertEqual(result["verdict_kind"], "STATIC_ONLY")

    def test_build_runtime_facts_command_failure(self):
        """单命令采集失败 → parse_errors，不静默当没问题。"""
        collected = {
            "AR1": {"commands": {
                "display isis peer": {"status": "unverified", "message": "超时"},
            }}
        }
        result = runtime_evidence.build_runtime_facts(collected)
        self.assertTrue(result["parse_errors"])
        self.assertNotEqual(result["verdict_kind"], "RUNTIME_VERIFIED")


# ===================================================================
# WP1: entry_profile
# ===================================================================

class TestEntryProfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        truth_gate.register_model_capability("xing4.1", ["text"])
    """WP1 连接档案加载/校验/只读连接器边界。"""

    def setUp(self):
        self.truth = truth_gate.load_truth(TRUTH_PATH)

    def test_load_example_profile(self):
        """example 模板可加载。"""
        profile = entry_profile.load_profile(
            entry_profile.EXAMPLE_PROFILE_PATH)
        self.assertEqual(profile["lab_id"], "lab6")
        self.assertIn("AR1", profile["devices"])

    def test_load_missing_profile_raises(self):
        with self.assertRaises(entry_profile.ProfileError):
            entry_profile.load_profile(ROOT / "config" / "nonexistent.yaml")

    def test_resolve_profile_missing_device(self):
        """档案缺 truth 白名单设备 → 拒绝（不猜）。"""
        profile = {"lab_id": "test", "devices": {"AR1": {"port": 2000}}}
        ports, errors = entry_profile.resolve_profile(profile, self.truth)
        self.assertTrue(errors)
        self.assertFalse(ports)

    def test_resolve_profile_valid(self):
        """完整档案 → 端口映射校验通过。"""
        profile = {"lab_id": "test", "devices": {
            name: {"port": 2000 + i} for i, name in enumerate(
                self.truth["whitelist"]["device_names"])}}
        ports, errors = entry_profile.resolve_profile(profile, self.truth)
        self.assertFalse(errors)
        self.assertEqual(len(ports), len(self.truth["whitelist"]["device_names"]))

    def test_resolve_profile_port_conflict(self):
        """端口冲突 → 拒绝。"""
        names = self.truth["whitelist"]["device_names"]
        profile = {"lab_id": "test", "devices": {
            names[0]: {"port": 2000},
            names[1]: {"port": 2000},  # 冲突
        }}
        # 只放两台，其余缺失也会被拒
        ports, errors = entry_profile.resolve_profile(profile, self.truth)
        self.assertTrue(errors)

    def test_build_connect_fn_returns_readonly(self):
        """约束 5：build_connect_fn 返回只读连接器。"""
        profile = {"lab_id": "test", "devices": {}}
        mock_factory = MagicMock()
        mock_conn = MagicMock()
        mock_factory.return_value = mock_conn
        connect_fn = entry_profile.build_connect_fn(profile, factory=mock_factory)
        result = connect_fn({"host": "127.0.0.1", "port": 2000})
        self.assertIsInstance(result, entry_profile.ReadonlyConnection)

    def test_readonly_connection_rejects_non_display(self):
        """只读连接器拒绝非 display 命令。"""
        mock_conn = MagicMock()
        ro_conn = entry_profile.ReadonlyConnection(mock_conn)
        with self.assertRaises(PermissionError):
            ro_conn.send_command("system-view")

    def test_readonly_connection_accepts_display(self):
        """只读连接器放行 display 命令。"""
        mock_conn = MagicMock()
        mock_conn.send_command.return_value = "output"
        ro_conn = entry_profile.ReadonlyConnection(mock_conn)
        result = ro_conn.send_command("display current-configuration")
        mock_conn.send_command.assert_called_once()

    def test_readonly_connection_write_channel_validates_lines(self):
        """write_channel 累积行缓冲，逐行校验白名单。"""
        mock_conn = MagicMock()
        ro_conn = entry_profile.ReadonlyConnection(mock_conn)
        ro_conn.write_channel("display isis peer\n")
        # 非白名单行被拒绝
        with self.assertRaises(PermissionError):
            ro_conn.write_channel("system-view\n")

    def test_build_reader_fn_validates_command(self):
        """reader_fn 校验命令白名单。"""
        reader = entry_profile.build_reader_fn()
        mock_conn = MagicMock()
        with self.assertRaises(PermissionError):
            reader(mock_conn, "system-view")

    def test_profile_to_ctx_valid(self):
        """profile_to_ctx 成功 → 返回 connect_fn/reader_fn/port_map。"""
        names = self.truth["whitelist"]["device_names"]
        profile = {"lab_id": "test", "devices": {
            name: {"port": 2000 + i} for i, name in enumerate(names)}}
        ctx = entry_profile.profile_to_ctx(profile, self.truth, str(TRUTH_PATH))
        self.assertIn("connect_fn", ctx)
        self.assertIn("reader_fn", ctx)
        self.assertIn("port_map", ctx)
        self.assertEqual(ctx["truth_path"], str(TRUTH_PATH))

    def test_profile_to_ctx_invalid_raises(self):
        """档案校验失败 → ProfileError，不回退缺省。"""
        profile = {"lab_id": "test", "devices": {"AR1": {"port": 2000}}}
        with self.assertRaises(entry_profile.ProfileError):
            entry_profile.profile_to_ctx(profile, self.truth)


# ===================================================================
# WP3: candidates_from_diagnosis + 新模板
# ===================================================================

class TestCandidatesFromDiagnosis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        truth_gate.register_model_capability("xing4.1", ["text"])
    """WP3 诊断结论 → 确定性候选。"""

    def _make_diag(self, change_items, device_procs=None,
                   device_prefix_names=None):
        return {
            "analysis": {
                "change_items": change_items,
                "device_procs": device_procs or {},
                "device_prefix_names": device_prefix_names or {},
                "route_analysis": {
                    "destination": {"subnet": "192.168.8.0/24"},
                },
            },
            "evidence_hashes": {
                "AR1:display current-configuration": "abc123",
            },
        }

    def test_isis_route_leak_executable(self):
        """direction+prefix+process_id 齐全 → executable=true。"""
        diag = self._make_diag(
            [{"device": "AR1", "kind": "isis_route_leak",
              "action": "AR1 L1→L2 渗透放行 192.168.8.0/24",
              "risk": "medium", "requires_confirm": False}],
            device_procs={"AR1": "1"},
            device_prefix_names={"AR1": []})
        candidates = plan_candidates.candidates_from_diagnosis(diag)
        self.assertTrue(len(candidates) >= 1)
        executable = [c for c in candidates if c.get("executable")]
        self.assertTrue(executable)
        self.assertEqual(executable[0]["template_id"], "isis_route_leak_v1")
        self.assertIn("execution_binding", executable[0])

    def test_missing_process_id_unsupported(self):
        """process_id 提取不到 → executable=false（需人工确认）。"""
        diag = self._make_diag(
            [{"device": "AR1", "kind": "isis_route_leak",
              "action": "AR1 L1→L2 渗透放行 192.168.8.0/24",
              "risk": "medium", "requires_confirm": False}],
            device_procs={},  # 无进程号
            device_prefix_names={"AR1": []})
        candidates = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(any(c.get("executable") for c in candidates))

    def test_existing_prefix_name_unsupported(self):
        """已有同名 ip-prefix → executable=false（需人工确认）。"""
        diag = self._make_diag(
            [{"device": "AR1", "kind": "isis_route_leak",
              "action": "AR1 L1→L2 渗透放行 192.168.8.0/24",
              "risk": "medium", "requires_confirm": False}],
            device_procs={"AR1": "1"},
            device_prefix_names={"AR1": ["isis_leak_l1_to_l2_AR1"]})
        candidates = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(any(c.get("executable") for c in candidates))

    def test_requires_confirm_direction_item(self):
        """requires_confirm=True → 方向项 executable=false。"""
        diag = self._make_diag(
            [{"device": "AR1", "kind": "isis_route_leak",
              "action": "AR1 L1→L2 渗透放行 192.168.8.0/24",
              "risk": "high", "requires_confirm": True}])
        candidates = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(any(c.get("executable") for c in candidates))

    def test_non_isis_item_direction_only(self):
        """非路由渗透变更项 → 方向项 executable=false。"""
        diag = self._make_diag(
            [{"device": "AR1", "kind": "vlan_change",
              "action": "AR1 创建 VLAN 10",
              "risk": "medium", "requires_confirm": False}])
        candidates = plan_candidates.candidates_from_diagnosis(diag)
        self.assertFalse(any(c.get("executable") for c in candidates))


class TestNewTemplates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        truth_gate.register_model_capability("xing4.1", ["text"])
    """WP3 新模板渲染。"""

    def test_isis_route_leak_l1_to_l2(self):
        params = {"device": "AR1", "direction": "l1_to_l2",
                  "prefix": "192.168.8.0/24", "process_id": "1"}
        result = template_registry.render_template("isis_route_leak_v1", params)
        self.assertIsInstance(result["commands"], list)
        self.assertTrue(result["commands"])
        blob = json.dumps(result["commands"], ensure_ascii=False)
        self.assertIn("import-route", blob)
        self.assertIn("filter-policy", blob)

    def test_isis_route_leak_l2_to_l1(self):
        params = {"device": "AR1", "direction": "l2_to_l1",
                  "prefix": "192.168.8.0/24", "process_id": "1"}
        result = template_registry.render_template("isis_route_leak_v1", params)
        blob = json.dumps(result["commands"], ensure_ascii=False)
        self.assertIn("import-route", blob)

    def test_isis_route_leak_invalid_direction(self):
        params = {"device": "AR1", "direction": "invalid",
                  "prefix": "192.168.8.0/24", "process_id": "1"}
        with self.assertRaises(template_registry.UnsupportedTemplateError):
            template_registry.render_template("isis_route_leak_v1", params)

    def test_isis_filter_policy_render(self):
        params = {"device": "AR1", "policy_name": "p1",
                  "prefix": "192.168.8.0/24"}
        result = template_registry.render_template(
            "isis_filter_policy_v1", params)
        self.assertIsInstance(result["commands"], list)
        self.assertTrue(result["commands"])

    def test_binder_tags_include_new(self):
        """strategy_template_binder 新 tag → 模板绑定。"""
        bound = strategy_template_binder.bind(
            {"template_tags": ["isis_leak"]},
            {"device": "AR1", "direction": "l1_to_l2",
             "prefix": "192.168.8.0/24", "process_id": "1"})
        self.assertEqual(bound["status"], "BOUND")
        self.assertEqual(bound["template_id"], "isis_route_leak_v1")

    def test_binder_filter_policy_tag(self):
        bound = strategy_template_binder.bind(
            {"template_tags": ["isis_filter_policy"]},
            {"device": "AR1", "policy_name": "p1",
             "prefix": "192.168.8.0/24"})
        self.assertEqual(bound["status"], "BOUND")
        self.assertEqual(bound["template_id"], "isis_filter_policy_v1")


# ===================================================================
# WP0: _chain_change 状态语义
# ===================================================================

class TestWP0StatusSemantics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        truth_gate.register_model_capability("xing4.1", ["text"])
    """WP0: all-false → DONE; executable+complete → AWAIT_SINGLE_APPROVAL。"""

    def test_change_plan_all_direction_done(self):
        """全部方向项 → DONE（无 approval_id）。"""
        result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                           context=_ctx())
        self.assertEqual(result["status"], ro.DONE)
        self.assertNotIn("approval_id", result)
        # DONE from change has executable key; DONE from diagnose may not
        if "analysis" in result:
            self.assertFalse(result["executable"])

    def test_change_plan_with_executable_candidate_awaits(self):
        """mock executable 候选 → AWAIT_SINGLE_APPROVAL。"""
        ctx = _ctx()
        orig_build = ro._build_candidates
        ro._build_candidates = lambda c, t, d: [{
            "strategy_id": "primary-AR1",
            "name": "模板渲染",
            "template_tags": ["isis_leak"],
            "template_id": "isis_route_leak_v1",
            "template_hash": "abc",
            "estimated_commands": ["system-view", "isis 1", "return"],
            "verify_commands": ["display isis route"],
            "rollback": "undo import-route isis",
            "risk": "medium",
            "executable": True,
            "execution_binding": {
                "device": "AR1",
                "commands": ["system-view", "isis 1", "return"],
                "current_config_sha256": "abc",
                "verify_commands": ["display isis route"],
                "rollback": "undo import-route isis",
                "before_snapshot": "before",
                "after_snapshot": "after",
            },
        }]
        try:
            result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                               context=ctx)
        finally:
            ro._build_candidates = orig_build
        self.assertEqual(result["status"], ro.AWAIT_SINGLE_APPROVAL,
                         "Expected AWAIT_SINGLE_APPROVAL with executable candidate, got %s" % result.get("status"))
        self.assertIn("approval_id", result)
        self.assertTrue(result["executable"])
        self.assertTrue(result["execution_binding_available"])

    def test_change_plan_executable_incomplete_binding_done(self):
        """executable=true 但 binding 不完整 → DONE（不误导为可确认）。"""
        ctx = _ctx()
        orig_build = ro._build_candidates
        ro._build_candidates = lambda c, t, d: [{
            "strategy_id": "primary-AR1",
            "name": "模板渲染",
            "template_tags": ["isis_leak"],
            "template_id": "isis_route_leak_v1",
            "template_hash": "abc",
            "estimated_commands": ["system-view"],
            "verify_commands": [],
            "rollback": "",
            "risk": "medium",
            "executable": True,
            "execution_binding": {
                "device": "AR1",
                "commands": [],  # 缺命令 → 不完整
                "current_config_sha256": "",
                "verify_commands": [],
                "rollback": "",
                "before_snapshot": "",
                "after_snapshot": "",
            },
        }]
        try:
            result = ro.handle("PC2 访问 PC3 要经 AR3，给我最小修改方案",
                               context=ctx)
        finally:
            ro._build_candidates = orig_build
        self.assertEqual(result["status"], ro.DONE)
        self.assertNotIn("approval_id", result)


if __name__ == "__main__":
    unittest.main()
