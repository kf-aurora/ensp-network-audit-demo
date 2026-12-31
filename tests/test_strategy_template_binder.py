# -*- coding: utf-8 -*-
"""3 策略→模板绑定测试（离线、合成策略、不依赖 eNSP）。

覆盖：template_tags 索引完整性、命中绑定（template_hash 与
proposal.template_commands_hash 同口径）、UNSUPPORTED_TEMPLATE（无命中 /
参数缺失 / 渲染失败）、基础模板渲染命令与哈希回归（确定性 + 无 CLI 命令）、
GRE over IPsec 组合试点、build_proposal_binding 四元组、executor 三重
门禁不放宽（stub db 走通/拒绝样例）。
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import proposal  # noqa: E402
from core import strategy_template_binder as binder  # noqa: E402
from core import template_registry  # noqa: E402

CLI_FORBIDDEN = ("system-view", "save", "reboot", "reset", "delete",
                 "format")

# 基础模板的合成渲染参数（IS-IS 系模板的渲染回归见 tests/test_wp_tmpl_import_static.py）
RENDER_PARAMS = {
    "vlan_dhcp_basic_v1": {"device": "R1", "vlan_id": 100,
                           "vlanif_ip": "192.0.2.1/24"},
    "ospf_basic_v1": {"device": "R1", "process_id": 1, "area_id": "0.0.0.0",
                      "network": "203.0.113.0/30"},
    "bgp_basic_v1": {"device": "R1", "as_number": 65001,
                     "peer_ip": "203.0.113.2"},
    "static_route_v1": {"device": "R1", "dest_network": "192.0.2.0/24",
                        "next_hop": "203.0.113.2"},
    "gre_basic_v1": {"device": "R1", "tunnel_id": 1,
                     "source_ip": "203.0.113.1", "dest_ip": "203.0.113.2"},
    "ipsec_basic_v1": {"device": "R1", "peer_ip": "203.0.113.2",
                       "acl_id": 3000},
    "vrrp_basic_v1": {"device": "SW1", "vrid": 1,
                      "virtual_ip": "192.0.2.254"},
    "bfd_basic_v1": {"device": "R1", "peer_ip": "203.0.113.2"},
    "nat_static_v1": {"device": "R1", "global_ip": "203.0.113.10",
                      "inside_ip": "192.0.2.10"},
    "acl_basic_v1": {"device": "R1", "acl_id": 3000},
    "route_policy_v1": {"device": "R1", "policy_name": "p1"},
    "ssh_local_user_v1": {"device": "R1", "username": "admin"},
    "isis_basic_v1": {"device": "R1", "net_id": "49.0001.1921.6800.1001.00",
                      "level": 1},
}


class TemplateTagsIndexTestCase(unittest.TestCase):
    def test_index_covers_all_bindable_templates(self):
        index = binder.build_template_tags_index()
        covered = {tid for tids in index.values() for tid in tids}
        # WP-W2 注册 7 个 WLAN 模板后注册表 23 模板；批 4 补批
        # wlan_ac_uplink_trunk_v1 后 24； 增补 6 个混合模板后 30
        self.assertEqual(len(template_registry.TEMPLATE_META), 30)
        # 策略绑定索引覆盖全部「策略可绑」模板；WP-W2 的 7 个 WLAN
        # 模板为要求驱动直投提案链路（WP-W3 直接 proposal 下发），
        # 不经策略 template_tags 绑定——显式排除并断言其余全覆盖
        direct_dispatch = {
            "wlan_lsw_trunk_v1", "wlan_ar2_subif_dhcp_v1",
            "wlan_ar1_route_v1", "wlan_ac_vlanif_v1",
            "wlan_ac_ssid_sec_vap_v1", "wlan_ac_radio_ap_v1",
            "wlan_ac_capwap_v1", "wlan_ac_uplink_trunk_v1",
            #  六个混合模板：场景执行器直投，同口径排除
            "wlan_mixed_sw2_trunk_v1", "wlan_mixed_sw1_l3_dhcp_v1",
            "wlan_mixed_router_vlan200_v1", "wlan_mixed_ac_dhcp_v1",
            "wlan_mixed_ac_dual_ssid_vap_v1", "wlan_mixed_ac_radio_ap_v1",
        }
        for tid in template_registry.TEMPLATE_META:
            if tid in direct_dispatch:
                continue
            self.assertIn(tid, covered)

    def test_index_values_all_registered(self):
        for tids in binder.build_template_tags_index().values():
            for tid in tids:
                self.assertTrue(template_registry.template_registered(tid))


class BindHitTestCase(unittest.TestCase):
    def test_bound_with_hash(self):
        strategy = {"strategy_id": "S-OSPF-01", "template_tags": ["ospf_area"]}
        ctx = {"device": "R1", "process_id": 1, "area_id": "0.0.0.0",
               "network": "203.0.113.0/30"}
        out = binder.bind(strategy, ctx)
        self.assertEqual(out["status"], "BOUND")
        self.assertEqual(out["template_id"], "ospf_basic_v1")
        self.assertEqual(out["template_hash"],
                         proposal.template_commands_hash(
                             out["estimated_commands"]))
        self.assertTrue(out["estimated_commands"])

    def test_unknown_tag_unsupported(self):
        out = binder.bind({"template_tags": ["no_such_tag"]}, {})
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("NO_TEMPLATE_MATCH", out["reason"])

    def test_missing_params_unsupported(self):
        out = binder.bind({"template_tags": ["gre_tunnel"]},
                          {"device": "R1"})
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("PARAM_MISSING", out["reason"])

    def test_empty_tags_unsupported(self):
        out = binder.bind({"template_tags": []}, {})
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")

    def test_invalid_strategy_rejected(self):
        with self.assertRaises(binder.BinderError):
            binder.bind("not-a-dict", {})


class ComboPilotTestCase(unittest.TestCase):
    def _strategy(self):
        return {"strategy_id": "S-GRE-IPSEC-01",
                "template_tags": ["gre_tunnel", "ipsec_vpn"]}

    def _ctx(self):
        return {"device": "R1", "tunnel_id": 1,
                "source_ip": "203.0.113.1", "dest_ip": "203.0.113.2",
                "peer_ip": "203.0.113.2", "acl_id": 3000}

    def test_combo_bound(self):
        out = binder.bind_combo_gre_ipsec(self._strategy(), self._ctx())
        self.assertEqual(out["status"], "BOUND")
        self.assertEqual(out["combo"], "gre_over_ipsec")
        self.assertEqual(out["template_ids"],
                         ["gre_basic_v1", "ipsec_basic_v1"])
        # 确定性拼接：GRE 命令在前，IPsec 命令在后
        gre = template_registry.render_template(
            "gre_basic_v1", {k: v for k, v in self._ctx().items()
                             if k in ("device", "tunnel_id", "source_ip",
                                      "dest_ip")})["commands"]
        ipsec = template_registry.render_template(
            "ipsec_basic_v1", {k: v for k, v in self._ctx().items()
                               if k in ("device", "peer_ip", "acl_id")}
            )["commands"]
        self.assertEqual(out["estimated_commands"], gre + ipsec)
        self.assertEqual(out["template_hash"],
                         proposal.template_commands_hash(
                             out["estimated_commands"]))

    def test_combo_missing_params_unsupported(self):
        ctx = self._ctx()
        del ctx["acl_id"]
        out = binder.bind_combo_gre_ipsec(self._strategy(), ctx)
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("PARAM_MISSING", out["reason"])

    def test_combo_tags_incomplete(self):
        out = binder.bind_combo_gre_ipsec(
            {"template_tags": ["gre_tunnel"]}, self._ctx())
        self.assertEqual(out["status"], "UNSUPPORTED_TEMPLATE")
        self.assertIn("COMBO_TAGS_MISSING", out["reason"])

    def test_bind_routes_combo_when_both_tags(self):
        out = binder.bind(self._strategy(), self._ctx())
        self.assertEqual(out["status"], "BOUND")
        self.assertEqual(out["template_ids"],
                         ["gre_basic_v1", "ipsec_basic_v1"])


class ThirteenTemplateRegressionTestCase(unittest.TestCase):
    def test_all_13_render_deterministic_no_cli(self):
        for tid, params in RENDER_PARAMS.items():
            with self.subTest(template=tid):
                out1 = template_registry.render_template(tid, params)
                out2 = template_registry.render_template(tid, params)
                self.assertEqual(out1["commands"], out2["commands"])
                self.assertEqual(
                    proposal.template_commands_hash(out1["commands"]),
                    proposal.template_commands_hash(out2["commands"]))
                for cmd in out1["commands"]:
                    for token in CLI_FORBIDDEN:
                        self.assertIsNone(
                            re.search(r"\b%s\b" % re.escape(token), cmd),
                            "%s 渲染出危险命令 %r" % (tid, cmd))

    def test_registry_includes_new_templates(self):
        #  不改注册表；WP-TMPL 增补 isis_import_static_v1 后
        # 为 16；WP-W2 注册 7 个 WLAN 模板后为 23；批 4 补批注册
        # wlan_ac_uplink_trunk_v1 后为 24； 增补 6 个混合模板后 30
        self.assertEqual(len(template_registry.TEMPLATE_META), 30)


class ProposalBindingTestCase(unittest.TestCase):
    def test_binding_four_tuple(self):
        strategy = {"template_tags": ["ospf_area"]}
        ctx = {"device": "R1", "process_id": 1, "area_id": "0.0.0.0",
               "network": "203.0.113.0/30"}
        b = binder.build_proposal_binding(
            strategy, ctx, plan_hash="sha256:plan", config_sha256="sha256:cfg")
        for key in ("template_id", "template_hash", "plan_hash",
                    "config_sha256"):
            self.assertIn(key, b)
        self.assertEqual(b["template_id"], "ospf_basic_v1")
        self.assertEqual(b["plan_hash"], "sha256:plan")
        self.assertEqual(b["config_sha256"], "sha256:cfg")

    def test_unbound_strategy_rejected(self):
        with self.assertRaises(binder.BinderError):
            binder.build_proposal_binding({"template_tags": []}, {})


class ExecutorGateUnweakenedTestCase(unittest.TestCase):
    """executor.check_execution_gate 三重门禁不放宽（stub db）。"""

    def _db(self, status):
        class _DB:
            def get_proposal(self, pid):
                return {"id": pid, "status": status,
                        "plan_hash": "sha256:plan",
                        "config_sha256": "sha256:cfg"}

        return _DB()

    def test_pass_when_approved_confirm_hashes_match(self):
        ok, err, _ = __import__(
            "core.executor", fromlist=["check_execution_gate"]). \
            check_execution_gate(self._db("approved"), 1, True,
                                current_config_sha256="sha256:cfg",
                                current_plan_hash="sha256:plan")
        self.assertTrue(ok, err)

    def test_reject_when_not_approved(self):
        from core import executor
        ok, err, _ = executor.check_execution_gate(
            self._db("draft"), 1, True)
        self.assertFalse(ok)
        self.assertIn("approved", err)

    def test_reject_when_confirm_false(self):
        from core import executor
        ok, err, _ = executor.check_execution_gate(
            self._db("approved"), 1, False)
        self.assertFalse(ok)
        self.assertIn("confirm", err)

    def test_reject_on_hash_mismatch(self):
        from core import executor
        ok, err, _ = executor.check_execution_gate(
            self._db("approved"), 1, True,
            current_config_sha256="sha256:other")
        self.assertFalse(ok)
        self.assertIn("config_sha256 不一致", err)


if __name__ == "__main__":
    unittest.main()
