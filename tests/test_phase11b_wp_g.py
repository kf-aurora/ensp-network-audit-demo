# -*- coding: utf-8 -*-
"""WP-G 验证补齐单测：G1 认证模式对账（要求 3）+ G2 窄模式与开销（要求 5）。

- G1 正向：骨干 domain 认证 / 非骨干接口认证 → 通过（note）；
- G1 失败：骨干缺 domain / 非骨干缺接口认证 → error finding；
- G2 正向：cost-style narrow + 无手工覆盖 → 通过；
- G2 失败：缺 cost-style → error；手工 isis cost → warning；
- 脱敏：key-string 明文不进 findings/notes/features；
- 期望角色从 truth auth_expectation 文本加载（：预期过真值关，
  行为验证：改 truth 期望文本→对账对象随之变化）。
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import request_orchestrator as ro  # noqa: E402
from core import truth_gate  # noqa: E402

TRUTH_PATH = str(ROOT / "topo_guide" / "lab6_truth.yaml")


def _cfg(sysname, body):
    return "sysname %s\n%s" % (sysname, body)


def _iface(name, ip, extra=""):
    return ("interface %s\n"
            " ip address %s 255.255.255.0\n"
            " isis enable 1\n%s" % (name, ip, extra))


def _run(collected):
    loaded = truth_gate.load_truth(TRUTH_PATH)
    return ro._analyze_collected(collected, loaded)


def _findings_of(analysis, prefix):
    return [f for f in (analysis or {}).get("findings") or []
            if str(f.get("evidence_snippet", "")).startswith(prefix)]


def _notes_of(analysis, keyword):
    return [n for n in (analysis or {}).get("notes") or []
            if keyword in n]


BACKBONE = {
    "AR1": _cfg("AR1", "isis 1\n"
                " network-entity 47.0001.0000.0000.0001.00\n"
                " is-level level-2\n"
                " cost-style narrow\n"
                " domain authentication-mode md5 key-string BackboneKey1\n"
                + _iface("GigabitEthernet0/0/1", "10.10.123.1")),
    "AR2": _cfg("AR2", "isis 1\n"
                " network-entity 48.0001.0000.0000.0002.00\n"
                " is-level level-1-2\n"
                " cost-style narrow\n"
                " domain authentication-mode md5 key-string BackboneKey2\n"
                + _iface("GigabitEthernet0/0/0", "10.10.123.2")),
    "AR3": _cfg("AR3", "isis 1\n"
                " network-entity 49.0001.0000.0000.0003.00\n"
                " is-level level-1-2\n"
                " cost-style narrow\n"
                " domain authentication-mode md5 key-string BackboneKey3\n"
                + _iface("GigabitEthernet0/0/0", "10.10.123.3")),
    "AR5": _cfg("AR5", "isis 1\n"
                " network-entity 49.0001.0000.0000.0005.00\n"
                " is-level level-1-2\n"
                " cost-style narrow\n"
                " domain authentication-mode md5 key-string BackboneKey5\n"
                + _iface("GigabitEthernet0/0/1", "10.10.75.5")),
}

NONBACKBONE = {
    "AR4": _cfg("AR4", "isis 1\n"
                " network-entity 48.0001.0000.0000.0004.00\n"
                " is-level level-1\n"
                " cost-style narrow\n"
                + _iface("GigabitEthernet0/0/0", "10.10.24.4",
                         " isis authentication-mode md5 key-string IfaceKey4\n")),
    "AR7": _cfg("AR7", "isis 1\n"
                " network-entity 49.0001.0000.0000.0007.00\n"
                " is-level level-1\n"
                " cost-style narrow\n"
                + _iface("GigabitEthernet0/0/0", "10.10.75.7",
                         " isis authentication-mode md5 key-string IfaceKey7\n")),
}


def _collected(*devs):
    out = {}
    for name in devs:
        text = (BACKBONE.get(name) or NONBACKBONE.get(name) or "").format(
            name=name)
        out[name] = {"commands": {"display current-configuration": text}}
    return out


class TestG1AuthMode(unittest.TestCase):

    def test_g1_all_configured_pass(self):
        """G1 正向：骨干 domain + 非骨干接口认证 → 无要求 3 finding。"""
        a = _run(_collected("AR1", "AR2", "AR3", "AR5", "AR4", "AR7"))
        self.assertEqual(_findings_of(a, "要求 3"), [])
        self.assertTrue(_notes_of(a, "domain 认证"))
        self.assertTrue(_notes_of(a, "接口认证"))

    def test_g1_backbone_missing_domain_auth_fail(self):
        """G1 失败：骨干缺 domain 认证 → error finding。"""
        texts = dict(BACKBONE)
        texts["AR5"] = _cfg("AR5", "isis 1\n"
                            " network-entity 49.0001.0000.0000.0005.00\n"
                            " is-level level-1-2\n"
                            " cost-style narrow\n"
                            + _iface("GigabitEthernet0/0/1", "10.10.75.5"))
        collected = {"AR5": {"commands": {
            "display current-configuration": texts["AR5"]}}}
        a = _run(collected)
        fails = _findings_of(a, "要求 3")
        self.assertEqual(len(fails), 1)
        self.assertEqual(fails[0]["device"], "AR5")
        self.assertEqual(fails[0]["severity"], "error")
        self.assertIn("缺 domain 认证", fails[0]["evidence_snippet"])

    def test_g1_nonbackbone_missing_iface_auth_fail(self):
        """G1 失败：非骨干接口缺认证 → error finding。"""
        texts = dict(NONBACKBONE)
        texts["AR4"] = _cfg("AR4", "isis 1\n"
                            " network-entity 48.0001.0000.0000.0004.00\n"
                            " is-level level-1\n"
                            " cost-style narrow\n"
                            + _iface("GigabitEthernet0/0/0", "10.10.24.4"))
        collected = {"AR4": {"commands": {
            "display current-configuration": texts["AR4"]}}}
        a = _run(collected)
        fails = _findings_of(a, "要求 3")
        self.assertEqual(len(fails), 1)
        self.assertEqual(fails[0]["device"], "AR4")
        self.assertIn("缺接口认证", fails[0]["evidence_snippet"])

    def test_g1_secret_redacted(self):
        """脱敏：key-string 明文不进 findings/notes/features。"""
        a = _run(_collected("AR2"))
        blob = json.dumps({"findings": a.get("findings") or [],
                           "notes": a.get("notes") or []},
                          ensure_ascii=False)
        self.assertNotIn("BackboneKey2", blob)
        self.assertNotIn("key-string BackboneKey2", blob)
        feats = ro._parse_config_features(
            BACKBONE["AR2"])
        line = feats["procs"]["1"]["domain_auth"]["line"]
        self.assertIn("***", line)
        self.assertNotIn("BackboneKey2", line)


class TestG2CostStyle(unittest.TestCase):

    def test_g2_narrow_pass(self):
        """G2 正向：cost-style narrow + 无手工覆盖 → 通过。"""
        a = _run(_collected("AR2"))
        self.assertEqual(_findings_of(a, "要求 5"), [])
        self.assertTrue(_notes_of(a, "cost-style narrow 已配置"))

    def test_g2_missing_cost_style_fail(self):
        """G2 失败：进程缺 cost-style → error finding。"""
        texts = dict(BACKBONE)
        texts["AR2"] = _cfg("AR2", "isis 1\n"
                            " network-entity 48.0001.0000.0000.0002.00\n"
                            " is-level level-1-2\n"
                            + _iface("GigabitEthernet0/0/0", "10.10.123.2"))
        collected = {"AR2": {"commands": {
            "display current-configuration": texts["AR2"]}}}
        a = _run(collected)
        fails = _findings_of(a, "要求 5")
        self.assertEqual(len(fails), 1)
        self.assertEqual(fails[0]["device"], "AR2")
        self.assertIn("未配置窄模式", fails[0]["evidence_snippet"])

    def test_g2_manual_cost_warn(self):
        """G2 失败样例：接口手工 isis cost → warning finding。"""
        texts = dict(BACKBONE)
        texts["AR1"] = _cfg("AR1", "isis 1\n"
                            " network-entity 47.0001.0000.0000.0001.00\n"
                            " is-level level-2\n"
                            " cost-style narrow\n"
                            " domain authentication-mode md5 key-string K1\n"
                            + _iface("GigabitEthernet0/0/1", "10.10.123.1",
                                     " isis cost 100\n"))
        collected = {"AR1": {"commands": {
            "display current-configuration": texts["AR1"]}}}
        a = _run(collected)
        warns = [f for f in _findings_of(a, "要求 5")
                 if f["severity"] == "warning"]
        self.assertTrue(any("手工 isis cost" in f["evidence_snippet"]
                            for f in warns))

    def test_g2_value_not_hardcoded(self):
        """口径锁定：数值级验证 needs_confirm，不猜数值。"""
        a = _run(_collected("AR2"))
        self.assertTrue(_notes_of(a, "带宽-开销映射数值"))


class TestExpectationLoadedFromTruth(unittest.TestCase):

    def _features(self, texts):
        return {name: ro._parse_config_features(text)
                for name, text in texts.items()}

    def test_expectation_follows_truth_text(self):
        """ 行为验证：期望集随 truth 文本变化（对账对象随之变化）。"""
        truth = truth_gate.load_truth(TRUTH_PATH)["truth"]
        no_domain = BACKBONE["AR2"].replace(
            " domain authentication-mode md5 key-string BackboneKey2", "")
        feats = self._features({"AR2": no_domain})

        # 默认期望（骨干 AR1/AR2/AR3/AR5）：AR2 缺 domain → 报 AR2
        f1, n1 = [], []
        ro._check_auth_and_cost(truth, feats, f1, n1)
        self.assertEqual([x["device"] for x in f1 if
                          str(x["evidence_snippet"]).startswith("要求 3")],
                         ["AR2"])

        # 改 truth 期望文本（骨干仅 AR9）：AR2 不在期望集 → 不报
        modified = json.loads(json.dumps(truth))
        modified["requirements_6"]["auth_expectation_from_requirements"] = {
            "backbone_domain_auth": "AR9（骨干域）采用 domain 认证模式",
            "non_backbone_interface_auth": truth["requirements_6"]
            ["auth_expectation_from_requirements"]
            ["non_backbone_interface_auth"],
            "auth_key_and_algorithm": "needs_confirm",
        }
        f2, n2 = [], []
        ro._check_auth_and_cost(modified, feats, f2, n2)
        self.assertEqual([x["device"] for x in f2 if
                          str(x["evidence_snippet"]).startswith("要求 3")],
                         [])


if __name__ == "__main__":
    unittest.main()
