# -*- coding: utf-8 -*-
""" IS-IS 审计插件测试：golden + 失败样例 + 降级样例。

覆盖任务书 §6 测试清单 1–16：
空/非字符串降级、干净配置、ISIS-01~06、STATE-01/02、facts_sink、
运行态缺失降级、baseline_cfg 三种形态、去重排序四字段、AST 扫描、golden 脱敏。
"""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.isis_audit import IsisAuditPlugin, PLUGIN_INFO  # noqa: E402
import scan_project  # noqa: E402

GOLDEN_DIR = Path(__file__).resolve().parent / "golden" / "isis"

CONFIG_CLEAN = "\n".join([
    "#",
    "sysname AR1",
    "#",
    "isis 100",
    " is-level level-1",
    " network-entity 47.0013.0000.0000.0001.00",
    "#",
    "interface GigabitEthernet0/0/0",
    " isis enable 100",
    " isis authentication-mode simple <redacted>",
    " isis level-1",
    "#",
    "interface GigabitEthernet0/0/1",
    " isis enable 100",
    "#",
    "return",
    "",
])

BASELINE = {
    "expected_processes": [
        {"process_id": 100, "net": "47.0013.0000.0000.0001.00",
         "level": "level-1"},
    ],
    "expected_interfaces": ["GigabitEthernet0/0/0",
                            "GigabitEthernet0/0/1"],
    "expect_neighbor": True,
}

PEER_UP = "\n".join([
    "Peer Information For ISIS(100)",
    "System ID      Interface        Circuit Id     State HoldTime  Type   PRI",
    "--------------- ---------------- --------------- ------ --------- -----  ---",
    "0013.0000.0002  GE0/0/0         0013.0000.0001.01  Up   25s   L1      64",
    "",
])

PEER_DOWN = "\n".join([
    "Peer Information For ISIS(100)",
    "System ID      Interface        Circuit Id     State HoldTime  Type   PRI",
    "--------------- ---------------- --------------- ------ --------- -----  ---",
    "0013.0000.0002  GE0/0/0         0013.0000.0001.01  Init 25s   L1      64",
    "",
])

IFACE_RUNTIME = "\n".join([
    "Interface information for ISIS(100)",
    "Interface  Id       IPV4 State   State      Theme        Cost  Status  DIS   MTU  Nbrs",
    "GE0/0/0     0013.0000.0001  Up    Up         L1          10    Up      0013.0000.0099  1500  1",
    " DIS        : 0013.0000.0099",
    "",
])


def find(findings, code):
    return [item for item in findings if code in item["missing"]]


def run(config, baseline=None, runtime=None, sink=None):
    return IsisAuditPlugin().execute(
        config, facts_sink=sink, baseline_cfg=baseline,
        runtime_facts=runtime or {})


class TestIsisBasics(unittest.TestCase):
    def test_01_plugin_info_and_declared_commands(self):
        plugin = IsisAuditPlugin()
        self.assertEqual(plugin.name, "isis")
        self.assertEqual(plugin.config_extra_commands,
                         ["display isis brief", "display isis interface"])
        self.assertEqual(plugin.runtime_commands, ["display isis peer"])
        self.assertIn("ISIS-02", PLUGIN_INFO["rules"])

    def test_02_non_string_input_raises(self):
        with self.assertRaises(TypeError):
            IsisAuditPlugin().execute(123)

    def test_03_empty_config_no_crash(self):
        findings = run("")
        self.assertEqual(findings, [])

    def test_04_clean_config_no_findings(self):
        sink = {}
        findings = run(CONFIG_CLEAN, BASELINE, {"display isis peer": PEER_UP},
                       sink)
        self.assertEqual(findings, [])
        self.assertEqual(sink["isis_process"][0]["process_id"], 100)
        self.assertEqual(sink["isis_process"][0]["net"],
                         "47.0013.0000.0000.0001.00")
        self.assertEqual(len(sink["isis_interfaces"]), 2)

    def test_05_facts_sink_shape(self):
        sink = {}
        run(CONFIG_CLEAN, sink=sink)
        self.assertIn("isis_process", sink)
        self.assertIn("isis_interfaces", sink)
        self.assertEqual(sink["isis_process"][0]["level"], "level-1")


class TestIsisStaticRules(unittest.TestCase):
    def test_10_isis_01_process_missing(self):
        baseline = {"expected_processes": [
            {"process_id": 100, "net": "47.0013.0000.0000.0001.00"}]}
        findings = run("sysname AR1\nreturn\n", baseline)
        self.assertTrue(find(findings, "ISIS-01"))

    def test_11_isis_01_process_id_mismatch(self):
        baseline = {"expected_processes": [
            {"process_id": 200, "net": "47.0013.0000.0000.0002.00"}]}
        findings = run(CONFIG_CLEAN, baseline)
        self.assertTrue(find(findings, "ISIS-01"))

    def test_12_isis_02_net_missing(self):
        cfg = "\n".join([
            "isis 100",
            " is-level level-1",
            "interface GigabitEthernet0/0/0",
            " isis enable 100",
            "return",
        ])
        findings = run(cfg)
        self.assertTrue(find(findings, "ISIS-02"))

    def test_13_isis_02_net_malformed(self):
        for bad in ("47.0013.0000.0002.00", "47.0013.0000.0000.0001.0",
                    "47.0013.0000.0000.0001.000", "GG13.0000.0000.0001.00",
                    "47.0013.0000.0000.0001.0ab"):
            cfg = "\n".join([
                "isis 100",
                " network-entity %s" % bad,
                "interface GigabitEthernet0/0/0",
                " isis enable 100",
                "return",
            ])
            self.assertTrue(find(run(cfg), "ISIS-02"), "应判非法：%s" % bad)

    def test_14_isis_02_net_valid(self):
        for good in ("47.0013.0000.0000.0001.00",
                     "49.0001.2222.3333.4444.00",
                     "aa.bbbb.cccc.dddd.eeee.ff"):
            cfg = "\n".join([
                "isis 100",
                " network-entity %s" % good,
                "interface GigabitEthernet0/0/0",
                " isis enable 100",
                "return",
            ])
            self.assertFalse(find(run(cfg), "ISIS-02"), "应判合法：%s" % good)

    def test_15_isis_03_enable_undefined_process(self):
        cfg = "\n".join([
            "isis 100",
            " network-entity 47.0013.0000.0000.0001.00",
            "interface GigabitEthernet0/0/0",
            " isis enable 999",
            "return",
        ])
        findings = run(cfg)
        self.assertTrue(find(findings, "ISIS-03"))

    def test_16_isis_04_baseline_interface_not_enabled(self):
        baseline = {"expected_interfaces": [
            "GigabitEthernet0/0/0", "GigabitEthernet0/0/9"]}
        findings = run(CONFIG_CLEAN, baseline)
        self.assertTrue(find(findings, "ISIS-04"))

    def test_17_isis_05_auth_missing(self):
        baseline = {"expected_processes": [
            {"process_id": 100, "auth_mode": "simple"}]}
        cfg = "\n".join([
            "isis 100",
            " network-entity 47.0013.0000.0000.0001.00",
            "interface GigabitEthernet0/0/0",
            " isis enable 100",
            "return",
        ])
        findings = run(cfg, baseline)
        self.assertTrue(find(findings, "ISIS-05"))

    def test_18_isis_05_auth_mismatch(self):
        baseline = {"expected_processes": [
            {"process_id": 100, "auth_mode": "md5"}]}
        findings = run(CONFIG_CLEAN, baseline)
        self.assertTrue(find(findings, "ISIS-05"))

    def test_19_isis_06_level_conflict(self):
        cfg = "\n".join([
            "isis 100",
            " is-level level-1",
            " network-entity 47.0013.0000.0000.0001.00",
            "interface GigabitEthernet0/0/0",
            " isis enable 100",
            " isis level-2",
            "return",
        ])
        findings = run(cfg)
        self.assertTrue(find(findings, "ISIS-06"))


class TestIsisStateRules(unittest.TestCase):
    def test_20_state_01_no_up_neighbor(self):
        findings = run(CONFIG_CLEAN, BASELINE,
                       {"display isis peer": PEER_DOWN})
        self.assertTrue(find(findings, "ISIS-STATE-01"))

    def test_21_state_01_no_runtime_degrades_to_info(self):
        findings = run(CONFIG_CLEAN, BASELINE, {})
        state = find(findings, "ISIS-STATE-01")
        self.assertEqual(len(state), 1)
        self.assertEqual(state[0]["type"], "info")

    def test_22_state_01_no_runtime_empty_text_degrades(self):
        findings = run(CONFIG_CLEAN, BASELINE,
                       {"display isis peer": "  "})
        state = find(findings, "ISIS-STATE-01")
        self.assertEqual(len(state), 1)
        self.assertEqual(state[0]["type"], "info")

    def test_23_state_02_dis_mismatch(self):
        baseline = dict(BASELINE)
        baseline["expected_dis"] = "0013.0000.0098"
        findings = run(CONFIG_CLEAN, baseline,
                       {"display isis peer": PEER_UP,
                        "display isis interface": IFACE_RUNTIME})
        self.assertTrue(find(findings, "ISIS-STATE-02"))

    def test_24_state_02_no_baseline_no_judgement(self):
        findings = run(CONFIG_CLEAN, None,
                       {"display isis peer": PEER_UP,
                        "display isis interface": IFACE_RUNTIME})
        self.assertFalse(find(findings, "ISIS-STATE-02"))

    def test_25_state_rules_not_silent_pass(self):
        # 运行态有回显但邻居 Init：必须报错，不得静默 PASS
        findings = run(CONFIG_CLEAN, BASELINE,
                       {"display isis peer": PEER_DOWN})
        self.assertTrue(any("STATE-01" in item["missing"]
                            for item in findings))


class TestBaselineCfgForms(unittest.TestCase):
    def test_30_none_baseline(self):
        self.assertEqual(run(CONFIG_CLEAN, None), [])

    def test_31_empty_dict_baseline(self):
        self.assertEqual(run(CONFIG_CLEAN, {}), [])

    def test_32_string_baseline(self):
        # 字符串 baseline：按文本解析，不强制嵌套 dict，不崩
        findings = run(CONFIG_CLEAN, "isis 100")
        self.assertEqual(findings, [])

    def test_33_nested_dict_baseline(self):
        # expect_neighbor=True 且无运行态：STATE-01 降级 info（非 FAIL）
        findings = run(CONFIG_CLEAN, BASELINE)
        hard = [item for item in findings if item["type"] != "info"]
        self.assertEqual(hard, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "info")


class TestFindingContract(unittest.TestCase):
    def test_40_dedupe_and_sort(self):
        cfg = "\n".join([
            "isis 100",
            " network-entity bad",
            "interface GigabitEthernet0/0/0",
            " isis enable 999",
            "interface GigabitEthernet0/0/1",
            " isis enable 999",
            "return",
        ])
        findings = run(cfg)
        keys = [(item["interface"], item["missing"]) for item in findings]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), len(set(keys)))

    def test_41_four_fields_complete(self):
        findings = run("isis 100\n network-entity bad\nreturn\n")
        for item in findings:
            self.assertEqual(set(item), {"type", "interface", "missing",
                                         "suggestion"})
            self.assertIn(item["type"], ("error", "warning", "info"))
            self.assertTrue(item["missing"])
            self.assertTrue(item["suggestion"])

    def test_42_no_device_names_in_plugin(self):
        # 设备范围只放矩阵/基线：插件源码不得硬编码设备名
        source = (ROOT / "plugins" / "isis_audit.py").read_text(
            encoding="utf-8")
        for name in ("AR1", "AR2", "AR9", "AR13", "AR14", "Core1"):
            self.assertNotIn('"%s"' % name, source)


class TestAstScanAndGolden(unittest.TestCase):
    def test_50_plugin_info_ast_scannable(self):
        info = scan_project._literal_info(ROOT / "plugins" / "isis_audit.py")
        self.assertIsNotNone(info)
        self.assertEqual(info["name"], "isis")
        self.assertIn("ISIS-STATE-01", info["rules"])

    def test_51_ast_scan_finds_plugin(self):
        plugins = scan_project.scan_plugins()
        names = [plugin["name"] for plugin in plugins]
        self.assertIn("isis", names)

    def _golden(self, name):
        path = GOLDEN_DIR / ("%s.cfg" % name)
        self.assertTrue(path.is_file(), "缺少 golden：%s" % path)
        return path.read_text(encoding="utf-8")

    def test_52_golden_clean(self):
        self.assertEqual(run(self._golden("clean")), [])

    def test_53_golden_failures(self):
        cases = {
            "net_missing": ("ISIS-02", None),
            "net_malformed": ("ISIS-02", None),
            "enable_undefined": ("ISIS-03", None),
            "baseline_missing_enable": ("ISIS-04",
                                        {"expected_interfaces": [
                                            "GigabitEthernet0/0/9"]}),
            "auth_missing": ("ISIS-05",
                             {"expected_processes": [
                                 {"process_id": 100, "auth_mode": "simple"}]}),
            "level_conflict": ("ISIS-06", None),
        }
        for name, (code, baseline) in cases.items():
            findings = run(self._golden(name), baseline)
            self.assertTrue(find(findings, code),
                            "golden %s 应命中 %s" % (name, code))

    def test_54_golden_redacted(self):
        import re
        secret_re = re.compile(
            r"(password|key-string|cipher|community|md5|simple)\s+"
            r"(?!<redacted>)\S+", re.I)
        for path in sorted(GOLDEN_DIR.glob("*.cfg")):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(
                secret_re.search(text),
                "golden %s 含明文秘密" % path.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
