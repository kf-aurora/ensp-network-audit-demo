# -*- coding: utf-8 -*-
""" IS-IS 跨设备一致性审计测试（16 项 unittest）。

五规则正反例 + 误报反例（L2-only 跨 area / L1-2 组合）+ 运行态降级 info
+ facts_sink 复用（零新增字段）+ 反硬编码 + 无 CLI / 无自动修复 +
四字段契约。真实 16 台 as-built 验证不进 unittest（独立留证脚本）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.isis_audit import IsisAuditPlugin  # noqa: E402
from core import isis_cross  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "golden" / "isis_cross"

PEER_UP_L1 = "\n".join([
    "Peer Information For ISIS(100)",
    "System ID      Interface        Circuit Id     State HoldTime  Type   PRI",
    "--------------- ---------------- --------------- ------ --------- -----  ---",
    "0000.0000.0002  GE0/0/0         0013.0000.0001.01  Up   25s   L1      64",
    "",
])


def load_pair(name):
    return (GOLDEN / ("%s_a.cfg" % name)).read_text(encoding="utf-8"), \
        (GOLDEN / ("%s_b.cfg" % name)).read_text(encoding="utf-8")


def device(config, name="N1", runtime=None):
    sink = {}
    IsisAuditPlugin().execute(config, facts_sink=sink)
    return {"device": name, "config_text": config,
            "facts_sink": sink, "runtime_facts": runtime or {}}


def run(*devs):
    return isis_cross.audit_isis_cross(list(devs))


def by_code(findings, code):
    return [f for f in findings if code in f["missing"]]


CONFIG_L1 = "\n".join([
    "#", "sysname N1", "#",
    "isis 100", " is-level level-1",
    " network-entity 47.0013.0000.0000.0001.00", "#",
    "interface GigabitEthernet0/0/0",
    " ip address 10.0.0.1 255.255.255.252",
    " isis enable 100", "#", "return", "",
])
CONFIG_L1_OTHER_AREA = CONFIG_L1.replace(
    "47.0013.0000.0000.0001.00", "47.0099.0000.0000.0001.00")
CONFIG_L2 = "\n".join([
    "#", "sysname N1", "#",
    "isis 100", " is-level level-2",
    " network-entity 47.0099.0000.0000.0001.00", "#",
    "interface GigabitEthernet0/0/0",
    " ip address 10.0.0.1 255.255.255.252",
    " isis enable 100", "#", "return", "",
])


class TestCross01(unittest.TestCase):
    def test_01_same_sysid_same_domain_error(self):
        a, b = load_pair("sysid_dup")
        out = run(device(a, "N1"), device(b, "N2"))
        items = by_code(out["findings"], "ISIS-CROSS-01")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("N1", items[0]["interface"])
        self.assertIn("N2", items[0]["interface"])
        self.assertIn("47.0013", items[0]["missing"])

    def test_02_distinct_sysid_or_illegal_net_no_finding(self):
        a, b = load_pair("clean")
        out = run(device(a, "N1"), device(b, "N2"))
        self.assertEqual(by_code(out["findings"], "ISIS-CROSS-01"), [])
        # NET 非法设备跳过跨设备判定
        bad = device(CONFIG_L1.replace(
            "47.0013.0000.0000.0001.00", "47.0013.0000.0000.0001"), "N3")
        out2 = run(device(CONFIG_L1, "N1"), bad)
        self.assertEqual(by_code(out2["findings"], "ISIS-CROSS-01"), [])

    def test_03_same_sysid_isolated_domain_info(self):
        # 同 System ID、不同 area、无互联链路 → 基线隔离不同域 → info
        a = device(CONFIG_L1, "N1")
        b = device(CONFIG_L1_OTHER_AREA.replace(
            "sysname N1", "sysname N2").replace(
            "10.0.0.1", "10.0.9.1"), "N2")
        out = run(a, b)
        items = by_code(out["findings"], "ISIS-CROSS-01")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "info")
        self.assertIn("N1", items[0]["interface"])
        self.assertIn("N2", items[0]["interface"])
        self.assertIn("47.0013", items[0]["missing"])


class TestCross02(unittest.TestCase):
    def test_04_l1_area_mismatch_error(self):
        a, b = load_pair("l1_area_mismatch")
        out = run(device(a, "N1", runtime={"display isis peer": PEER_UP_L1}),
                  device(b, "N2"))
        items = by_code(out["findings"], "ISIS-CROSS-02")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("GE0/0/0", items[0]["interface"])
        self.assertIn("47.0013", items[0]["missing"])
        self.assertIn("47.0099", items[0]["missing"])

    def test_05_l2_only_cross_area_no_finding(self):
        a, b = load_pair("clean")
        a2 = device(a, "N1")
        b2 = device(b, "N2")
        # 两端进程改为 level-2（跨 area 合法）
        for d in (a2, b2):
            d["facts_sink"]["isis_process"][0]["level"] = "level-2"
        out = run(a2, b2)
        self.assertEqual(by_code(out["findings"], "ISIS-CROSS-02"), [])

    def test_06_static_only_l1_area_info(self):
        a, b = load_pair("l1_area_mismatch")
        out = run(device(a, "N1"), device(b, "N2"))  # 无运行态
        items = by_code(out["findings"], "ISIS-CROSS-02")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "info")


class TestCross03(unittest.TestCase):
    def _pair(self, name, runtime=None):
        a, b = load_pair(name)
        return run(device(a, "N1", runtime=runtime), device(b, "N2"))

    def test_07_l1_l1_same_area_zero(self):
        out = self._pair("clean", runtime={"display isis peer": PEER_UP_L1})
        self.assertEqual(by_code(out["findings"], "ISIS-CROSS-03"), [])

    def test_08_l2_l2_cross_area_zero(self):
        a, b = load_pair("l1_l2_incompatible")
        da = device(a, "N1")
        db = device(b, "N2")
        for d in (da, db):
            d["facts_sink"]["isis_process"][0]["level"] = "level-2"
        out = run(da, db, )
        self.assertEqual(by_code(out["findings"], "ISIS-CROSS-03"), [])

    def test_09_l1_2_combos_zero(self):
        a, b = load_pair("clean")
        da, db = device(a, "N1"), device(b, "N2")
        da["facts_sink"]["isis_process"][0]["level"] = "level-1-2"
        out = run(da, db)
        self.assertEqual(by_code(out["findings"], "ISIS-CROSS-03"), [])
        # B 端 level-2 + A 端 L1-2 兜底 → 不报
        db["facts_sink"]["isis_process"][0]["level"] = "level-2"
        out = run(da, db)
        self.assertEqual(by_code(out["findings"], "ISIS-CROSS-03"), [])

    def test_10_pure_l1_vs_pure_l2_runtime_error_static_info(self):
        out = self._pair(
            "l1_l2_incompatible",
            runtime={"display isis peer": PEER_UP_L1})
        items = by_code(out["findings"], "ISIS-CROSS-03")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        out2 = self._pair("l1_l2_incompatible")  # 无运行态 → info
        items2 = by_code(out2["findings"], "ISIS-CROSS-03")
        self.assertEqual(len(items2), 1)
        self.assertEqual(items2[0]["type"], "info")


class TestCross04(unittest.TestCase):
    def test_11_auth_mode_mismatch_error_cipher_diff_info(self):
        a, b = load_pair("auth_mismatch")
        out = run(device(a, "N1"), device(b, "N2"))
        items = by_code(out["findings"], "ISIS-CROSS-04")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["type"], "error")
        self.assertIn("md5", items[0]["missing"])
        self.assertIn("simple", items[0]["missing"])
        # 密文内容差异 → info（固定文案），不报 error
        a2, b2 = load_pair("cipher_info")
        out2 = run(device(a2, "N1"), device(b2, "N2"))
        items2 = by_code(out2["findings"], "ISIS-CROSS-04")
        self.assertEqual(len(items2), 1)
        self.assertEqual(items2[0]["type"], "info")
        self.assertIn("VRP5 cipher 密文不可跨设备直接比较，需人工核对",
                      items2[0]["missing"])


class TestCross05(unittest.TestCase):
    def test_12_area_auth_mismatch_warning_cipher_info(self):
        a, b = load_pair("area_auth_mismatch")
        out = run(device(a, "N1"), device(b, "N2"))
        items = by_code(out["findings"], "ISIS-CROSS-05")
        self.assertEqual(len(items), 2)  # warning（mode 不一致）+ info（密文）
        levels = {i["type"] for i in items}
        self.assertIn("warning", levels)
        self.assertIn("info", levels)
        warns = [i for i in items if i["type"] == "warning"]
        self.assertIn("md5", warns[0]["missing"])
        self.assertIn("hmac-sha256", warns[0]["missing"])
        infos = [i for i in items if i["type"] == "info"]
        self.assertIn("VRP5 cipher 密文不可跨设备直接比较，需人工核对",
                      infos[0]["missing"])


class TestContract(unittest.TestCase):
    def test_13_facts_sink_reuse_zero_new_fields(self):
        src = (ROOT / "core" / "isis_cross.py").read_text(encoding="utf-8")
        # 只消费  facts_sink 现有字段，不新增 sink 写入
        for kw in ('facts_sink["', 'sink["isis_', 'sink['):
            self.assertNotIn(kw, src,
                             "cross 模块不得写 facts_sink（零新增字段）")
        self.assertIn("isis_process", src)
        self.assertIn("isis_interfaces", src)

    def test_14_no_hardcoded_device_names(self):
        src = (ROOT / "core" / "isis_cross.py").read_text(encoding="utf-8")
        for name in ("AR1", "AR2", "AR3", "AR4", "AR5", "AR6",
                     "AR9", "AR10", "AR11", "AR12"):
            self.assertNotIn(name, src,
                             "规则代码不得硬编码设备名：%s" % name)

    def test_15_no_cli_no_autofix_no_file_write(self):
        src = (ROOT / "core" / "isis_cross.py").read_text(encoding="utf-8")
        for kw in ("system-view", "render_template", "create_proposal",
                  "apply_patch", "executor", "write_text", "write_bytes",
                  "open("):
            self.assertNotIn(kw, src,
                             "cross 模块不得生成 CLI / 写文件：%s" % kw)
        # suggestion 不得含可执行命令
        a, b = load_pair("sysid_dup")
        out = run(device(a, "N1"), device(b, "N2"))
        for f in out["findings"]:
            for cmd in ("system-view", "interface ", "undo ",
                        "isis enable"):
                self.assertNotIn(cmd, f["suggestion"])

    def test_16_four_field_contract_and_entities(self):
        a, b = load_pair("sysid_dup")
        out = run(device(a, "N1"), device(b, "N2"))
        self.assertIn("findings", out)
        for f in out["findings"]:
            self.assertEqual(set(f), {"type", "interface", "missing",
                                     "suggestion"})
            self.assertIn(f["type"], ("error", "warning", "info"))
        # 跨设备影响实体：device pair / link / area 均出现在文本
        blob = " ".join(f["interface"] + f["missing"]
                        for f in out["findings"])
        self.assertIn("N1", blob)
        self.assertIn("N2", blob)
        self.assertIn("47.0013", blob)


if __name__ == "__main__":
    unittest.main()
