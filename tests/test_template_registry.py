# -*- coding: utf-8 -*-
"""Phase 4 模板库测试：template_registry / template_proposal / anti_patterns。"""
import tempfile
import unittest
from pathlib import Path

from core import anti_patterns, template_proposal, template_registry
from core import executor, proposal, workflow


class TestTemplateRegistry(unittest.TestCase):
    def test_list_templates_count_30(self):
        ids = [t["template_id"] for t in template_registry.list_templates("vrp5")]
        # WP-W2 注册 7 个 WLAN 模板后 23；批 4 补批注册
        # wlan_ac_uplink_trunk_v1 后 24； 增补 6 个混合模板后 30
        self.assertEqual(len(ids), 30)
        self.assertEqual(len(set(ids)), 30)  # 无重复

    def test_match_import_static_scene(self):
        tid, meta = template_registry.match_template(
            "vrp5", "IS-IS 引入静态路由（import-route static）")
        self.assertEqual(tid, "isis_import_static_v1")
        self.assertIn("process_id", meta["required_params"])

    def test_list_templates_all_vrp5(self):
        for meta in template_registry.list_templates("vrp5"):
            self.assertEqual(meta["platform"], "vrp5")
            self.assertTrue(meta["template_id"])
            self.assertTrue(meta["required_params"])

    def test_list_templates_vrp8_empty_reserved(self):
        # vrp8 预留分支：当前为空
        self.assertEqual(template_registry.list_templates("vrp8"), [])

    def test_match_template_hit_by_scene(self):
        tid, meta = template_registry.match_template(
            "vrp5", "VLAN/Access/Trunk/VLANIF/DHCP")
        self.assertEqual(tid, "vlan_dhcp_basic_v1")
        self.assertEqual(meta["template_id"], tid)

    def test_match_template_model_filter(self):
        tid, _ = template_registry.match_template(
            "vrp5", "VLAN/Access/Trunk/VLANIF/DHCP", model="S5700")
        self.assertEqual(tid, "vlan_dhcp_basic_v1")
        # VRRP 模板不支持 AR2220 → 不匹配
        tid2, err = template_registry.match_template(
            "vrp5", "VRRP", model="AR2220")
        self.assertIsNone(tid2)
        self.assertIsInstance(err, template_registry.UnsupportedTemplateError)

    def test_match_unsupported_scene(self):
        tid, err = template_registry.match_template("vrp5", "VXLAN",
                                                    model="S6720")
        self.assertIsNone(tid)
        self.assertIsInstance(err, template_registry.UnsupportedTemplateError)
        self.assertIn("VXLAN", err.reason)

    def test_match_unsupported_platform(self):
        tid, err = template_registry.match_template("vrp8", "OSPF area/network/认证/ABR")
        self.assertIsNone(tid)
        self.assertIsInstance(err, template_registry.UnsupportedTemplateError)

    def test_render_ospf_multi_line_list(self):
        # commands 必须是多行列表（每行一个元素），不是单行拼接
        r = template_registry.render_template("ospf_basic_v1", {
            "device": "R1", "process_id": "1", "area_id": "0.0.0.0",
            "network": "10.0.0.0 0.0.0.255"})
        self.assertIsInstance(r["commands"], list)
        self.assertEqual(r["commands"], [
            "ospf 1",
            " area 0.0.0.0",
            "  network 10.0.0.0 0.0.0.255",
        ])
        # verify_commands 也是列表
        self.assertEqual(r["verify_commands"],
                         ["display ospf peer brief", "display ospf routing"])
        self.assertIn("undo ospf 1", r["rollback"])

    def test_render_all_15_templates(self):
        # 15 个模板全部可渲染（各自最小必填参数）
        cases = {
            "vlan_dhcp_basic_v1": {"device": "SW1", "vlan_id": "10",
                                  "vlanif_ip": "192.168.10.1/24"},
            "ospf_basic_v1": {"device": "R1", "process_id": "1",
                             "area_id": "0", "network": "10.0.0.0 0.0.0.255"},
            "bgp_basic_v1": {"device": "R1", "as_number": "65001",
                             "peer_ip": "10.0.0.2"},
            "static_route_v1": {"device": "R1", "dest_network": "0.0.0.0/0",
                                "next_hop": "10.0.0.1"},
            "gre_basic_v1": {"device": "R1", "tunnel_id": "0",
                             "source_ip": "1.1.1.1", "dest_ip": "2.2.2.2"},
            "ipsec_basic_v1": {"device": "R1", "peer_ip": "10.0.0.2",
                               "acl_id": "3000"},
            "vrrp_basic_v1": {"device": "SW1", "vrid": "10",
                              "virtual_ip": "192.168.10.254"},
            "bfd_basic_v1": {"device": "R1", "peer_ip": "10.0.0.2"},
            "nat_static_v1": {"device": "R1", "global_ip": "202.1.1.1",
                               "inside_ip": "192.168.1.1"},
            "acl_basic_v1": {"device": "R1", "acl_id": "3000"},
            "route_policy_v1": {"device": "R1", "policy_name": "P1"},
            "ssh_local_user_v1": {"device": "R1", "username": "admin"},
            "isis_basic_v1": {"device": "R1", "net_id": "10.0000.0000.0001.00",
                              "level": "level-1"},
        }
        for tid, params in cases.items():
            r = template_registry.render_template(tid, params)
            self.assertIsInstance(r["commands"], list)
            self.assertTrue(r["commands"], "%s 渲染为空" % tid)
            self.assertTrue(r["verify_commands"], "%s 无验证命令" % tid)

    def test_render_missing_params(self):
        with self.assertRaises(template_registry.UnsupportedTemplateError) as cm:
            template_registry.render_template("ospf_basic_v1", {
                "device": "R1", "process_id": "1", "network": "10.0.0.0 0.0.0.255"})
        self.assertIn("area_id", cm.exception.missing_params)

    def test_render_unknown_template(self):
        with self.assertRaises(template_registry.UnsupportedTemplateError):
            template_registry.render_template("no_such_v1", {})

    def test_render_dangerous_command_rejected(self):
        # 渲染出危险命令（save）→ 拒绝，不产出部分命令
        orig = template_registry._build_commands
        template_registry._build_commands = lambda tid, p: ["save"]
        try:
            with self.assertRaises(template_registry.UnsupportedTemplateError) as cm:
                template_registry.render_template("ospf_basic_v1", {
                    "device": "R1", "process_id": "1", "area_id": "0",
                    "network": "10.0.0.0 0.0.0.255"})
            self.assertIn("危险命令", str(cm.exception))
        finally:
            template_registry._build_commands = orig

    def test_render_unsafe_undo_rejected(self):
        orig = template_registry._build_commands
        template_registry._build_commands = lambda tid, p: ["undo"]
        try:
            with self.assertRaises(template_registry.UnsupportedTemplateError):
                template_registry.render_template("static_route_v1", {
                    "device": "R1", "dest_network": "0.0.0.0/0",
                    "next_hop": "10.0.0.1"})
        finally:
            template_registry._build_commands = orig


class TestTemplateProposal(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p4_tpl_"))
        self.db = workflow.WorkflowDB(self.tmp / "workflow.sqlite")
        self.pid = self.db.create_project("test", "/tmp/test")
        self.bid = self.db.create_baseline(self.pid, "v1.0")
        self.db.add_version(self.bid, "R1", "config_sha256_1", "manual")

    def tearDown(self):
        self.db.close()

    def _tpl_params(self):
        return {"device": "R1", "process_id": "1", "area_id": "0",
                "network": "10.0.0.0 0.0.0.255"}

    def test_template_proposal_starts_draft(self):
        pid = template_proposal.create_proposal_from_template(
            self.db, self.bid, "R1", "ospf_basic_v1", self._tpl_params(),
            "test reason", "config_sha256_1")
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "draft")
        # 命令来自模板渲染
        self.assertIn("ospf 1", prop["commands"])
        self.assertEqual(prop["verify_commands"],
                         ["display ospf peer brief", "display ospf routing"])

    def test_template_proposal_not_auto_executed(self):
        # 创建提案后不得自动执行：仍是 draft，且门禁拒绝
        pid = template_proposal.create_proposal_from_template(
            self.db, self.bid, "R1", "ospf_basic_v1", self._tpl_params(),
            "test reason", "config_sha256_1")
        ok, error, _ = executor.check_execution_gate(
            self.db, pid, confirm=True,
            current_config_sha256="config_sha256_1")
        self.assertFalse(ok)
        self.assertIn("approved", error)
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "draft")

    def test_template_proposal_requires_approval_gate(self):
        pid = template_proposal.create_proposal_from_template(
            self.db, self.bid, "R1", "ospf_basic_v1", self._tpl_params(),
            "test reason", "config_sha256_1")
        proposal.submit_for_approval(self.db, pid)
        prop = self.db.get_proposal(pid)
        self.assertEqual(prop["status"], "pending")  # 停在 pending 等审批
        # 未审批 → 门禁拒绝
        ok, error, _ = executor.check_execution_gate(
            self.db, pid, confirm=True,
            current_config_sha256="config_sha256_1")
        self.assertFalse(ok)
        self.assertIn("approved", error)

    def test_template_proposal_full_gate_path(self):
        pid = template_proposal.create_proposal_from_template(
            self.db, self.bid, "R1", "ospf_basic_v1", self._tpl_params(),
            "test reason", "config_sha256_1")
        proposal.submit_for_approval(self.db, pid)
        proposal.approve(self.db, pid, "admin")
        # 审批后门禁放行（mock 执行仍由 executor.execute 单独验证）
        ok, error, _ = executor.check_execution_gate(
            self.db, pid, confirm=True,
            current_config_sha256="config_sha256_1")
        self.assertTrue(ok, error)

    def test_preview_template_no_proposal(self):
        preview = template_proposal.preview_template(
            "ospf_basic_v1", self._tpl_params())
        self.assertEqual(preview["template_id"], "ospf_basic_v1")
        self.assertIn("ospf 1", preview["commands"])
        self.assertIn("display ospf peer brief", preview["verify_commands"])
        self.assertIn("rollback", preview)
        # 预览不落库：提案表无新增行
        rows = self.db.conn.execute(
            "SELECT COUNT(*) AS c FROM proposals").fetchone()["c"]
        self.assertEqual(rows, 0)


class TestAntiPatterns(unittest.TestCase):
    def test_bgp_missing_peer_enable_positive(self):
        findings = anti_patterns.check_anti_patterns(
            ["bgp 65001", " peer 10.0.0.2 next-hop-local"])
        codes = [f["code"] for f in findings]
        self.assertIn("ANTI_BGP_MISSING_PEER_ENABLE", codes)

    def test_bgp_peer_enable_negative(self):
        findings = anti_patterns.check_anti_patterns(
            ["bgp 65001", " peer 10.0.0.2 as-number 65002",
             " peer 10.0.0.2 enable"])
        self.assertEqual(findings, [])

    def test_ipsec_no_bind_positive(self):
        findings = anti_patterns.check_anti_patterns(
            ["ipsec policy pol1 1 isakmp"])
        codes = [f["code"] for f in findings]
        self.assertIn("ANTI_IPSEC_NO_BIND", codes)

    def test_ipsec_bound_negative(self):
        # 命令列表中无孤立 ipsec policy 行 → 不报
        findings = anti_patterns.check_anti_patterns(
            ["display ipsec sa", "display ike sa"])
        self.assertEqual(findings, [])

    def test_trunk_no_allow_positive(self):
        findings = anti_patterns.check_anti_patterns(
            ["interface GE0/0/1", " port link-type trunk"])
        codes = [f["code"] for f in findings]
        self.assertIn("ANTI_VLAN_NO_TRUNK_ALLOW", codes)

    def test_trunk_allow_negative(self):
        # 模板渲染结果（trunk 端口已放行）→ 0 反模式
        r = template_registry.render_template("vlan_dhcp_basic_v1", {
            "device": "SW1", "vlan_id": "10",
            "vlanif_ip": "192.168.10.1/24",
            "trunk_ports": ["GE0/0/1"]})
        self.assertEqual(anti_patterns.check_anti_patterns(r["commands"]), [])

    def test_vxlan_old_device_positive(self):
        findings = anti_patterns.check_anti_patterns(
            ["vxlan 100", "bridge-domain 100"], model="S3700")
        codes = [f["code"] for f in findings]
        self.assertIn("ANTI_UNSUPPORTED_VXLAN", codes)

    def test_vxlan_new_device_negative(self):
        findings = anti_patterns.check_anti_patterns(
            ["vxlan 100", "bridge-domain 100"], model="S6720")
        self.assertEqual(findings, [])

    def test_vxlan_no_model_negative(self):
        findings = anti_patterns.check_anti_patterns(
            ["vxlan 100"], model=None)
        self.assertEqual(findings, [])


class TestTemplateAuthorization(unittest.TestCase):
    """Phase 5 冻结前安全核实：模板来源授权不可伪造。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p5_auth_"))
        self.db = workflow.WorkflowDB(self.tmp / "workflow.sqlite")
        self.pid = self.db.create_project("test", "/tmp/test")
        self.bid = self.db.create_baseline(self.pid, "v1.0")
        self.db.add_version(self.bid, "R1", "config_sha256_1", "manual")

    def tearDown(self):
        self.db.close()

    def _tpl_params(self):
        return {"device": "R1", "process_id": "1", "area_id": "0",
                "network": "10.0.0.0 0.0.0.255"}

    def test_forged_template_id_rejected(self):
        # 直接调 create_proposal 伪造 template_id → 拒绝
        with self.assertRaises(ValueError) as cm:
            proposal.create_proposal(
                self.db, self.bid, "R1",
                commands=["ospf 1"],
                reason="r", verify_commands=["display ospf peer brief"],
                rollback="none", config_sha256="cs1",
                template_id="not_a_real_template", template_hash="x")
        self.assertIn("TEMPLATE_NOT_REGISTERED", str(cm.exception))
        # 纵深防御：直接 SQL 入库伪造提案 → executor 执行门禁拒绝
        import json as _json
        cur = self.db.conn.execute(
            "INSERT INTO proposals(baseline_id, status, commands, reason, "
            "verify_commands, rollback, plan_hash, config_sha256, "
            "protected_blocks, template_id, template_hash, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.bid, "draft", _json.dumps(["ospf 1"]), "r",
             _json.dumps(["display ospf peer brief"]), "none", "h", "cs1",
             "[]", "not_a_real_template", "x", "2026-12-20T00:00:00Z"))
        self.db.conn.commit()
        forged_id = cur.lastrowid
        proposal.submit_for_approval(self.db, forged_id)
        proposal.approve(self.db, forged_id, "admin")
        r = executor.execute(self.db, forged_id, "R1", True,
                             current_config_sha256="cs1")
        self.assertFalse(r["ok"])
        self.assertIn("TEMPLATE_NOT_REGISTERED", r["error"])

    def test_template_hash_mismatch_rejected(self):
        # template_id 合法但 template_hash 与命令不一致 → 拒绝
        rendered = template_registry.render_template(
            "ospf_basic_v1", self._tpl_params())
        with self.assertRaises(ValueError) as cm:
            proposal.create_proposal(
                self.db, self.bid, "R1",
                commands=rendered["commands"],
                reason="r", verify_commands=rendered["verify_commands"],
                rollback=rendered["rollback"],
                config_sha256="cs1",
                template_id="ospf_basic_v1",
                template_hash="deadbeef" * 8)
        self.assertIn("TEMPLATE_COMMAND_MISMATCH", str(cm.exception))

    def test_allow_config_blacklist_still_enforced(self):
        # allow_config=True 下黑名单/注入仍生效（不因放行配置命令而失守）
        import transport
        validated, errors = transport.validate_patch_commands(
            ["ospf 1", "save", "ospf 1; rm -rf /"], allow_config=True)
        self.assertEqual(validated, ["ospf 1"])
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("危险命令" in e for e in errors))
        self.assertTrue(any("注入" in e for e in errors))

    def test_allow_config_permits_view_switch_commands(self):
        # Phase 6 澄清：allow_config=True 放行视图切换命令
        # （system-view/quit 不因"非 display"被拒；黑名单仍全查）
        import transport
        validated, errors = transport.validate_patch_commands(
            ["system-view", "ospf 2",
             "default-route-advertise cost 250", "quit", "quit"],
            allow_config=True)
        self.assertEqual(validated, [
            "system-view", "ospf 2",
            "default-route-advertise cost 250", "quit", "quit"])
        self.assertEqual(errors, [])
        # 危险命令仍拒（save/reboot/无范围 undo）
        v2, e2 = transport.validate_patch_commands(
            ["system-view", "save", "reboot", "undo"], allow_config=True)
        self.assertEqual(v2, ["system-view"])
        self.assertEqual(len(e2), 3)
        self.assertTrue(any("危险命令" in e for e in e2))
        self.assertTrue(any("无范围 undo" in e for e in e2))


    def test_allow_config_targeted_undo_permitted(self):
        # Phase 6 固化：定向 undo <target>（模板生成）放行；裸 undo 拒绝
        import transport
        validated, errors = transport.validate_patch_commands(
            ["undo ospf 2", "undo default-route-advertise cost 200"],
            allow_config=True)
        self.assertEqual(validated, [
            "undo ospf 2", "undo default-route-advertise cost 200"])
        self.assertEqual(errors, [])

    def test_executor_rejects_non_template_config_commands(self):
        # 非模板来源提案：任意配置命令拼接一律拒绝（allow_config 不授权）
        import tempfile as _tf
        from pathlib import Path as _P
        tmp = _P(_tf.mkdtemp(prefix="p6_nt_"))
        db = workflow.WorkflowDB(tmp / "w.sqlite")
        pid = db.create_project("t", "/tmp/t")
        bid = db.create_baseline(pid, "v1.0")
        db.add_version(bid, "R1", "cs1", "manual")
        forged = proposal.create_proposal(
            db, bid, "R1",
            commands=["system-view", "interface GE0/0/0",
                      "ip address 1.1.1.1 24", "quit", "quit"],
            reason="r", verify_commands=["display current-configuration"],
            rollback="none", config_sha256="cs1")
        # 无 template_id → 执行时非 display 命令被拒
        proposal.submit_for_approval(db, forged)
        proposal.approve(db, forged, "admin")
        r = executor.execute(db, forged, "R1", True,
                             current_config_sha256="cs1")
        self.assertFalse(r["ok"])
        self.assertIn("非 display 命令未授权", r["error"])
        db.close()

    def test_non_template_targeted_undo_rejected(self):
        # Phase 6 确认：非模板提案即使定向 undo <target> 也拒绝
        # （undo 放行窗口仅 allow_config=True，仅模板绑定提案可达）
        import json as _json
        import tempfile as _tf
        from pathlib import Path as _P
        tmp = _P(_tf.mkdtemp(prefix="p6_undo_"))
        db = workflow.WorkflowDB(tmp / "w.sqlite")
        pid = db.create_project("t", "/tmp/t")
        bid = db.create_baseline(pid, "v1.0")
        db.add_version(bid, "R1", "cs1", "manual")
        cur = db.conn.execute(
            "INSERT INTO proposals(baseline_id, status, commands, reason, "
            "verify_commands, rollback, plan_hash, config_sha256, "
            "protected_blocks, template_id, template_hash, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (bid, "draft", _json.dumps(["undo ospf 2"]), "r",
             _json.dumps(["display current-configuration"]), "none",
             "h", "cs1", "[]", "", "", "2026-12-20T00:00:00Z"))
        db.conn.commit()
        forged_id = cur.lastrowid
        proposal.submit_for_approval(db, forged_id)
        proposal.approve(db, forged_id, "admin")
        r = executor.execute(db, forged_id, "R1", True,
                             current_config_sha256="cs1")
        self.assertFalse(r["ok"])
        self.assertIn("非 display 命令未授权", r["error"])
        db.close()

    def test_forged_template_undo_with_bad_hash_rejected(self):
        # Phase 6 确认：定向 undo 走模板绑定——伪造 template_id +
        # 定向 undo 命令但 template_hash 不匹配 → TEMPLATE_COMMAND_MISMATCH
        import json as _json
        import tempfile as _tf
        from pathlib import Path as _P
        tmp = _P(_tf.mkdtemp(prefix="p6_forg_"))
        db = workflow.WorkflowDB(tmp / "w.sqlite")
        pid = db.create_project("t", "/tmp/t")
        bid = db.create_baseline(pid, "v1.0")
        db.add_version(bid, "R1", "cs1", "manual")
        cur = db.conn.execute(
            "INSERT INTO proposals(baseline_id, status, commands, reason, "
            "verify_commands, rollback, plan_hash, config_sha256, "
            "protected_blocks, template_id, template_hash, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (bid, "draft", _json.dumps(["undo ospf 2"]), "r",
             _json.dumps(["display current-configuration"]), "none",
             "h", "cs1", "[]", "ospf_basic_v1", "deadbeef" * 8,
             "2026-12-20T00:00:00Z"))
        db.conn.commit()
        forged_id = cur.lastrowid
        proposal.submit_for_approval(db, forged_id)
        proposal.approve(db, forged_id, "admin")
        r = executor.execute(db, forged_id, "R1", True,
                             current_config_sha256="cs1")
        self.assertFalse(r["ok"])
        self.assertIn("TEMPLATE_COMMAND_MISMATCH", r["error"])
        db.close()


if __name__ == "__main__":
    unittest.main()
