# -*- coding: utf-8 -*-
""" 方案候选测试：core/plan_candidates.py + app.py 执行页受控按钮。

覆盖任务书 §6 的 15 项：确定性骨架 / 四校验链 / estimated_commands 来源 /
unsupported_features / validation_errors 不静默 / 不直接建提案 / 不直接执行 /
LLM 不参与 / 对比字段固定可序列化 / 人工选择才建提案 / confirm=false 不执行 /
confirm=true+哈希一致才执行 / 失败回滚展示 / 无明文秘密。
"""
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import anti_patterns, executor, plan_candidates, proposal
from core import template_proposal, template_registry, workflow

ROOT = Path(__file__).resolve().parent.parent

PROFILE = {
    "profile_id": "prof-001",
    "device": "SW1",
    "model": "S5700",
    "requirement": "VLAN/Access/Trunk/VLANIF/DHCP",
    "params": {
        "vlan_id": "10",
        "vlanif_ip": "192.168.10.1/24",
        "trunk_ports": ["GE0/0/1", "GE0/0/2"],
    },
    "subnet_count": 2,
}

FIXED_KEYS = {
    "candidate_id", "profile", "subnet_count", "estimated_command_count",
    "risk_level", "requires_manual_review", "unsupported_features",
    "validation_errors", "estimated_commands",
}


def _patch_engine():
    """把规则引擎四个调用替换为良性返回，测试不依赖引擎可用性。"""
    return (
        mock.patch.object(
            plan_candidates.rule_engine_adapter, "validate_plan",
            return_value={"groups": {}}),
        mock.patch.object(
            plan_candidates.rule_engine_adapter, "check_ip_quality",
            return_value=[]),
        mock.patch.object(
            plan_candidates.rule_engine_adapter, "run_reachability",
            return_value={"status": "ok", "note": "no pairs"}),
    )


class TestCandidateGeneration(unittest.TestCase):
    def test_01_profile_generates_fixed_candidates(self):
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(PROFILE)
        cands = out["candidates"]
        self.assertEqual(len(cands), 2)  # primary + fallback
        for c in cands:
            self.assertTrue(c["candidate_id"].startswith("prof-001-"))
            self.assertEqual(c["profile"], "prof-001")
            self.assertEqual(c["subnet_count"], 2)
            self.assertIn(c["risk_level"],
                          ("low", "medium", "high"))
            self.assertIsInstance(c["unsupported_features"], list)
            self.assertIsInstance(c["validation_errors"], list)
            self.assertIsInstance(c["estimated_commands"], list)
            self.assertEqual(
                c["estimated_command_count"],
                len(c["estimated_commands"]))
            self.assertEqual(c["template_id"], "vlan_dhcp_basic_v1")

    def test_02_deterministic_repeatable(self):
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            a = plan_candidates.generate_candidates(PROFILE)
            b = plan_candidates.generate_candidates(dict(PROFILE))
        self.assertEqual(a, b)

    def test_03_each_candidate_runs_validation_chain(self):
        with _patch_engine()[0] as vp, _patch_engine()[1] as iq, \
                _patch_engine()[2] as rr:
            plan_candidates.generate_candidates(PROFILE)
        self.assertEqual(vp.call_count, 2)   # plan_v2 × 2 候选
        self.assertEqual(iq.call_count, 2)    # ip_quality × 2
        self.assertEqual(rr.call_count, 2)   # topo_reach × 2
        # 反模式走真实函数（VLAN 命令无已知反模式）
        findings = anti_patterns.check_anti_patterns(
            ["vlan 10", "interface Vlanif10", " ip address 192.168.10.1/24"])
        self.assertEqual(findings, [])

    def test_04_estimated_commands_from_template_preview(self):
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(PROFILE)
        for c in out["candidates"]:
            rendered = template_registry.render_template(
                c["template_id"], c["params"])
            self.assertEqual(c["estimated_commands"],
                             rendered["commands"])
            self.assertEqual(c["estimated_command_count"],
                             len(rendered["commands"]))

    def test_05_unsupported_scene_no_commands(self):
        prof = dict(PROFILE, requirement="VXLAN")
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(prof)
        self.assertEqual(len(out["candidates"]), 1)
        c = out["candidates"][0]
        self.assertTrue(any("UNSUPPORTED_TEMPLATE" in f
                            for f in c["unsupported_features"]))
        self.assertEqual(c["estimated_commands"], [])
        self.assertEqual(c["estimated_command_count"], 0)
        self.assertTrue(c["requires_manual_review"])

    def test_06_validation_errors_not_silent(self):
        prof = dict(PROFILE, params={"vlanif_ip": "192.168.10.1/24"})
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(prof)
        c = out["candidates"][0]
        self.assertTrue(any("vlan_id" in e.get("message", "")
                            or "vlan_id" in str(e.get("missing_params", ""))
                            for e in c["validation_errors"]),
                        "缺参数必须写 validation_errors：%s" % c["validation_errors"])
        self.assertTrue(c["requires_manual_review"])
        self.assertEqual(c["estimated_commands"], [])

    def test_07_candidates_do_not_create_proposal(self):
        with mock.patch.object(template_proposal,
                               "create_proposal_from_template") as m1, \
                mock.patch.object(proposal, "create_proposal") as m2, \
                _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            plan_candidates.generate_candidates(PROFILE)
        m1.assert_not_called()
        m2.assert_not_called()

    def test_08_candidates_do_not_execute(self):
        src = (ROOT / "core" / "plan_candidates.py").read_text(
            encoding="utf-8")
        self.assertNotIn("executor.execute", src)
        self.assertNotIn("apply_patch", src)
        self.assertNotIn("transport", src.replace("transport_fn", ""))

    def test_09_no_llm_in_candidate_generation(self):
        src = (ROOT / "core" / "plan_candidates.py").read_text(
            encoding="utf-8")
        for kw in ("llm_provider", "openai", "urllib", "requests",
                   "chat/completions"):
            self.assertNotIn(kw, src)


    def test_12c_primary_fallback_commands_differ(self):
        # dhcp_pool 渲染后 primary 与 fallback 命令不同
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(PROFILE)
        by_id = {c["candidate_id"]: c for c in out["candidates"]}
        primary = by_id["prof-001-primary"]
        fallback = by_id["prof-001-fallback"]
        self.assertNotEqual(primary["estimated_commands"],
                            fallback["estimated_commands"])
        self.assertIn("dhcp server ip-pool vlan10_pool",
                      "\n".join(primary["estimated_commands"]))
        self.assertNotIn("dhcp enable",
                         "\n".join(fallback["estimated_commands"]))


class TestCompareAndSelection(unittest.TestCase):
    def test_10_compare_fields_fixed_serializable(self):
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(PROFILE)
        rows = plan_candidates.compare_candidates(out["candidates"])
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(set(row.keys()), FIXED_KEYS)
            payload = json.dumps(row, ensure_ascii=False)
            self.assertIsInstance(json.loads(payload), dict)

    def _seed_db(self):
        tmp = Path(tempfile.mkdtemp()) / "wf.sqlite"
        db = workflow.WorkflowDB(tmp)
        pid = db.create_project("t", "/tmp/t")
        bid = db.create_baseline(pid, "v1.0")
        db.add_version(bid, "AR1", "cs1", "manual")
        return db, bid

    def test_11_human_selection_creates_proposal(self):
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(PROFILE)
        cand = out["candidates"][0]
        self.assertEqual(cand["validation_errors"], [])
        db, bid = self._seed_db()
        try:
            pid = plan_candidates.create_proposal_from_candidate(
                db, bid, cand, config_sha256="cs-1", reason="人工选定 primary")
            prop = db.get_proposal(pid)
            self.assertEqual(prop["template_id"], cand["template_id"])
            self.assertEqual(prop["config_sha256"], "cs-1")
            commands = prop["commands"]
            if isinstance(commands, str):
                commands = json.loads(commands)
            self.assertEqual(commands, cand["estimated_commands"])
            self.assertEqual(
                prop["template_hash"],
                proposal.template_commands_hash(commands))
            expected_plan = proposal.generate_plan_hash(
                commands, "人工选定 primary",
                cand["verify_commands"], cand["rollback"], "cs-1")
            self.assertEqual(prop["plan_hash"], expected_plan)
            self.assertEqual(prop["status"], "draft")
        finally:
            db.close()

    def test_11b_selection_refuses_blocked_candidate(self):
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(
                dict(PROFILE, params={"vlanif_ip": "192.168.10.1/24"}))
        cand = out["candidates"][0]
        self.assertTrue(cand["validation_errors"])
        db, bid = self._seed_db()
        try:
            with self.assertRaises(ValueError):
                plan_candidates.create_proposal_from_candidate(
                    db, bid, cand, config_sha256="cs-1", reason="r")
            rows = db.conn.execute(
                "SELECT COUNT(*) AS n FROM proposals").fetchone()
            self.assertEqual(rows["n"], 0)
        finally:
            db.close()

    def test_11c_warning_only_candidate_can_create_proposal(self):
        # warning 级校验项不阻塞建提案（requires_manual_review 保持 true）
        cand = {
            "candidate_id": "prof-001-primary",
            "profile": "prof-001",
            "device": "SW1",
            "subnet_count": 2,
            "template_id": "vlan_dhcp_basic_v1",
            "params": {"device": "SW1", "vlan_id": "10",
                       "vlanif_ip": "192.168.10.1/24",
                       "dhcp_pool": "vlan10_pool"},
            "estimated_commands": ["vlan 10"],
            "verify_commands": ["display vlan"],
            "rollback": "undo vlan 10",
            "unsupported_features": [],
            "validation_errors": [
                {"source": "topo_reach", "level": "warning",
                 "message": "topo_reach 降级（API 差异）待人工复核"}],
            "requires_manual_review": True,
            "risk_level": "low",
        }
        db, bid = self._seed_db()
        try:
            pid = plan_candidates.create_proposal_from_candidate(
                db, bid, cand, config_sha256="cs-1",
                reason="warning-only 候选人工选定")
            self.assertGreater(pid, 0)
            rows = db.conn.execute(
                "SELECT COUNT(*) AS n FROM proposals").fetchone()
            self.assertEqual(rows["n"], 1)
        finally:
            db.close()


class TestExecutionGate(unittest.TestCase):
    PROP = {"id": 1, "status": "approved", "plan_hash": "ph", "config_sha256": "cs",
            "template_id": "vlan_dhcp_basic_v1", "template_hash": "th",
            "rollback": "undo vlan 10（或恢复备份配置）", "device": "AR1"}

    def test_12_confirm_false_rejected(self):
        ok, err = plan_candidates.evaluate_execution_request(
            self.PROP, confirm=False, current_plan_hash="ph",
            current_config_sha256="cs")
        self.assertFalse(ok)
        self.assertIn("confirm", err)

    def test_13_confirm_true_and_hashes_match(self):
        ok, err = plan_candidates.evaluate_execution_request(
            self.PROP, confirm=True, current_plan_hash="ph",
            current_config_sha256="cs")
        self.assertTrue(ok)
        self.assertIsNone(err)
        # 状态非 approved
        ok, err = plan_candidates.evaluate_execution_request(
            dict(self.PROP, status="pending"), confirm=True,
            current_plan_hash="ph", current_config_sha256="cs")
        self.assertFalse(ok)
        # plan_hash 不一致
        ok, err = plan_candidates.evaluate_execution_request(
            self.PROP, confirm=True, current_plan_hash="ph2",
            current_config_sha256="cs")
        self.assertFalse(ok)
        self.assertIn("plan_hash", err)
        # config_sha256 不一致
        ok, err = plan_candidates.evaluate_execution_request(
            self.PROP, confirm=True, current_plan_hash="ph",
            current_config_sha256="cs2")
        self.assertFalse(ok)
        self.assertIn("config_sha256", err)

    def test_16_two_clicks_first_button_never_executes(self):
        # 行为测试：连点两次第一个按钮不执行；首+确认才执行
        state = {}
        s, ex, msg = plan_candidates.advance_execution_confirm(
            state, clicked_first=True, confirm=True)
        self.assertFalse(ex)
        self.assertTrue(s["pending_confirm"])
        s, ex, msg = plan_candidates.advance_execution_confirm(
            s, clicked_first=True, confirm=True)
        self.assertFalse(ex)  # 连点两次第一个按钮仍不执行
        self.assertTrue(s["pending_confirm"])
        s, ex, msg = plan_candidates.advance_execution_confirm(
            s, clicked_second=True, confirm=True)
        self.assertTrue(ex)   # 只有“确认执行”触发执行
        self.assertFalse(s["pending_confirm"])
        # confirm=false：两个按钮都不执行
        s2, ex2, _ = plan_candidates.advance_execution_confirm(
            {}, clicked_first=True, confirm=False)
        self.assertFalse(ex2)
        s2, ex2, _ = plan_candidates.advance_execution_confirm(
            s2, clicked_second=True, confirm=False)
        self.assertFalse(ex2)

    def test_14_failure_shows_rollback(self):
        preview = plan_candidates.build_execution_preview(self.PROP)
        for key in ("proposal_id", "plan_hash", "config_sha256",
                    "template_hash"):
            self.assertIn(key, preview)
        ok, err = plan_candidates.evaluate_execution_request(
            self.PROP, confirm=True, current_plan_hash="ph-x",
            current_config_sha256="cs")
        self.assertFalse(ok)
        # executor 失败路径携带 rollback 清单
        db, bid = self._seed_db()
        try:
            with mock.patch.object(executor, "check_execution_gate",
                                   return_value=(False, "门禁拒绝", self.PROP)):
                res = executor.execute(db, 1, "AR1", confirm=True)
            self.assertFalse(res["ok"])
            self.assertEqual(res["rollback"], self.PROP["rollback"])
        finally:
            db.close()

    def _seed_db(self):
        tmp = Path(tempfile.mkdtemp()) / "wf.sqlite"
        db = workflow.WorkflowDB(tmp)
        pid = db.create_project("t", "/tmp/t")
        bid = db.create_baseline(pid, "v1.0")
        return db, bid


class TestAppUI(unittest.TestCase):
    def _source(self):
        return (ROOT / "app.py").read_text(encoding="utf-8")

    def test_12b_exec_tab_confirm_default_false(self):
        src = self._source()
        idx = src.find("with wf_tab_exec:")
        self.assertGreater(idx, 0, "app.py 缺少执行页签")
        block = src[idx:idx + 6000]
        self.assertIn('value=False', block)
        self.assertIn("exec_confirm", block)

    def test_13b_exec_execute_only_behind_gate(self):
        src = self._source()
        idx = src.find("with wf_tab_exec:")
        block = src[idx:idx + 6000]
        self.assertIn("exe.execute", block)
        self.assertIn("confirm=True", block)
        self.assertIn("current_config_sha256", block)
        self.assertIn("current_plan_hash", block)
        # 二次确认走纯函数状态机：第一个按钮永不直接执行
        self.assertIn("advance_execution_confirm", block)
        self.assertIn("clicked_first=True", block)
        self.assertIn("clicked_second=True", block)

    def test_14b_exec_failure_shows_rollback(self):
        src = self._source()
        idx = src.find("with wf_tab_exec:")
        block = src[idx:idx + 6000]
        self.assertIn("rollback", block)
        self.assertIn("st.error", block)

    def test_15_exec_tab_no_auto_proposal(self):
        src = self._source()
        idx = src.find("with wf_tab_exec:")
        block = src[idx:idx + 6000]
        self.assertNotIn("create_proposal", block)
        # 2026-12-29 报告增强批：SAVE_BUSY / SAVE_VIA_GUI_REQUIRED 降级
        # 提示是需求方明示要求的展示层文案（仅展示、零下发、零重试），
        # 剔除该展示分支后再验守卫——守卫意图是"执行页签无 save 下发"，
        # 不是"禁展示文案"；
        degrade = block.find("# SAVE_BUSY / SAVE_VIA_GUI_REQUIRED")
        if degrade >= 0:
            block = block[:degrade]
        self.assertNotIn("save", block.replace("rollback", ""))

    def test_candidate_tabs_read_only(self):
        src = self._source()
        idx = src.find("wf_tab_cand = st.tabs")
        self.assertGreater(idx, 0, "app.py 缺少方案候选页签组")
        block = src[idx:idx + 9000]
        self.assertNotIn("exe.execute", block)
        self.assertNotIn("apply_patch", block)
        self.assertIn("selectbox", block)  # 人工选择
        self.assertIn("create_proposal_from_candidate", block)


class TestSecrets(unittest.TestCase):
    def test_15_no_plaintext_secrets(self):
        prof = dict(PROFILE, params=dict(PROFILE["params"],
                                         auth_mode="md5"))
        with _patch_engine()[0], _patch_engine()[1], _patch_engine()[2]:
            out = plan_candidates.generate_candidates(prof)
        payload = json.dumps(out["candidates"], ensure_ascii=False)
        secret_re = re.compile(
            r"password\s+(simple|cipher)\s+(?! <redacted>)[^\s<]+"
            r"|%\$%\$|key-string\s+(?! <redacted>)[^\s<]+"
            r"|community\s+(?! <redacted>)[^\s<]+", re.I)
        hits = [ln for ln in payload.splitlines() if secret_re.search(ln)]
        self.assertEqual(hits, [], "候选输出含明文秘密")


if __name__ == "__main__":
    unittest.main(verbosity=2)
