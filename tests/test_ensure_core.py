# -*- coding: utf-8 -*-
"""P1-2a ensure_* 原子骨架测试：golden 逐例驱动（ensure_golden_v2.json
正 4 反 7）+ 校验器/渲染器/分类器补充用例。

golden → 骨架驱动的确定性映射（golden 文件冻结不改）：
- 会话 FakeSession：prompt 按 preconditions；enter_system_view 回显
  含「Enter system view」；send 按命令脚本化回显（save 自动应答 y）；
- POS-SYSTEM-VIEW-CONVERGED：golden commands_sent 首条 system-view 由
  precheck 承担，断言渲染批 = golden[1:]；
- POS-IDEMPOTENT-ADDR-EXISTS：回显 Error+already exists → IDEMPOTENT_OK；
- NEG-*：失败形态经显式 commands 覆盖或 limitation 触发，断言 status/
  conflict_labels/persisted（见 EXPECT 映射）。
"""
import json
import unittest
from pathlib import Path

from core import ensure_core

GOLDEN = (Path(__file__).resolve().parents[1]
          / "docs" / "contracts" / "golden" / "ensure_golden_v2.json")


class FakeSession:
    """脚本化会话（无 IO；鸭子接口 prompt/enter_system_view/send）。"""

    def __init__(self, prompt, echoes, sv_echo="Enter system view.\r\n"):
        self.prompt = prompt
        self._echoes = dict(echoes)
        self._sv = sv_echo

    def enter_system_view(self):
        return self._sv

    def send(self, cmd):
        if cmd == ensure_core.COMPARE_CMD:
            return self._echoes.get("compare", "")
        if cmd == "save":
            # save 纪律：纯 CR + 单字符 y 应答（会话侧模拟）
            return self._echoes.get("save", "")
        return self._echoes.get(cmd, "%s\r\n" % cmd)


def drive(case):
    """golden 样例 → run_ensure 调用（确定性装配）。"""
    req = {"ensure_version": "v1",
           "fact_type": case.get("template", case.get("fact_type", "vlanif")),
           "device_role": "SW1", "redacted": True,
           "ir_target": case.get("ir_target", {})}
    if case.get("commands"):
        req["commands"] = case["commands"]
    elif case.get("commands_sent"):
        # golden commands_sent 首条 system-view 由 precheck 承担
        first = case["commands_sent"][0]
        req["commands"] = case["commands_sent"][1:] if first == "system-view" \
            else case["commands_sent"]
    if case.get("preconditions") and case["id"] != "NEG-PROMPT-DEFAULT-HUAWEI":
        import re as _re
        for pre in case["preconditions"]:
            m = _re.search(r"prompt=<([^>]+)>", pre)
            if m:
                req["device_role"] = m.group(1)
    prompt = "<%s>" % req["device_role"]
    echoes = {c: ("%s\r\n" % c) for c in req.get("commands", [])}
    if case["id"] == "POS-IDEMPOTENT-ADDR-EXISTS":
        req["device_role"] = "Router"
        prompt = "<Router>"
        echoes = {"ip address 192.168.200.2 255.255.255.252":
                  " ip address 192.168.200.2 255.255.255.252\r\n"
                  "Error: The address already exists."}
    if case["id"] == "POS-RADIO-BIND-GOLDEN":
        req["device_role"] = "AC1"
        prompt = "<AC1>"
        req["ir_target"] = {"ap_id": 1, "ap_mac": "00e0-fcee-6830",
                            "vap": "vap-work", "wlan_id": 1,
                            "radio": 0, "channel": 1}
        req["fact_type"] = "radio_bind"
        echoes = {}
    if case["id"] == "POS-SAVE-STRICT-CR":
        echoes = {"save": "Configuration file had been saved successfully"}
    # 正向 compare 默认 SAME（负例 NEG-COMPARE-BUSY 单独覆盖 busy）
    if case["id"] != "NEG-COMPARE-BUSY" and case["id"].startswith("POS-"):
        echoes["compare"] = ("The current configuration is the same as the "
                             "next startup configuration file.")
    if case["id"] == "NEG-COMPARE-BUSY":
        echoes = {"compare": "Error: System is busy, please try again later"}
        req["ir_target"] = {"vlan_batch": "100 101 102 200",
                            "vlanif": {"id": 101,
                                       "ip": "192.168.101.254 255.255.255.0"}}
    if case["id"] == "NEG-SAVE-TRAILING-NEWLINE":
        req["commands"] = ["save\r\n"]
        echoes = {"save\r\n": "save\r\n(y/n)[n]:\r\n"}
    if case["id"] == "NEG-PROMPT-DEFAULT-HUAWEI":
        prompt = "<Huawei>"          # 前置失败：默认名禁直写
    if case["id"] == "NEG-AP2-GUEST-CH40":
        req["ir_target"] = {"limitation": "ap2_guest_ch40"}
    if case["id"] == "NEG-BATCH-OVER-10":
        req["commands"] = ["cmd%d" % i for i in range(11)]
    if case["id"] == "NEG-OPTION43-ASCII":
        echoes = {"option 43 ascii 192.168.100.254":
                  "option 43 ascii 192.168.100.254\r\n"
                  "only supports hex type"}
    if case["id"] == "NEG-QUIT-LEADING-SPACE":
        echoes = {" quit": " quit\r\n<Huawei>"}
    if case["id"] == "NEG-SAVE-TRAILING-NEWLINE":
        echoes = {"save\r\n": "save\r\n(y/n)[n]:\r\n"}
    sess = FakeSession(prompt, echoes)
    return ensure_core.run_ensure(req, sess), req


# id → 断言函数（golden expect 字段的机器可读映射）
EXPECT = {
    "POS-SYSTEM-VIEW-CONVERGED": lambda o, c: (
        o["status"] == "CONVERGED" and o["persisted"] is True),
    "POS-IDEMPOTENT-ADDR-EXISTS": lambda o, c: (
        o["status"] == "IDEMPOTENT_OK"
        and "CONFLICT_ADDR_INUSE" in o["conflict_labels"]),
    "POS-RADIO-BIND-GOLDEN": lambda o, c: (
        o["status"] == "CONVERGED"
        and "vap-profile vap-work wlan 1" in o["commands_sent"]),
    "POS-SAVE-STRICT-CR": lambda o, c: (
        o["status"] == "CONVERGED" and o["persisted"] is True),
    "NEG-PROMPT-DEFAULT-HUAWEI": lambda o, c: (
        o["status"] == "BLOCKED"
        and "BLOCKED" in o["conflict_labels"]),
    "NEG-OPTION43-ASCII": lambda o, c: (
        o["status"] == "FAILED"
        and any("hex C0A864FE" in l for l in o["conflict_labels"])),
    "NEG-QUIT-LEADING-SPACE": lambda o, c: (
        o["status"] == "FAILED"
        and "CONFLICT_VIEW_STUCK" in o["conflict_labels"]),
    "NEG-SAVE-TRAILING-NEWLINE": lambda o, c: (
        o["status"] == "FAILED"
        and any("纯 \\r" in l for l in o["conflict_labels"])),
    "NEG-COMPARE-BUSY": lambda o, c: (
        o["persisted"] is False
        and "CONFLICT_GATE_BUSY" in o["conflict_labels"]),
    "NEG-AP2-GUEST-CH40": lambda o, c: (
        o["status"] == "CONFLICT_CHANNEL_FALLBACK_INVALID"),
    "NEG-BATCH-OVER-10": lambda o, c: (
        "REJECT_BATCH" in o["conflict_labels"]),
}


class TestEnsureGolden(unittest.TestCase):
    """golden 正 4 反 7 逐例回归。"""

    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))

    def test_golden_cases(self):
        for case in self.golden["positive"] + self.golden["negative"]:
            with self.subTest(case=case["id"]):
                out, _ = drive(case)
                self.assertTrue(EXPECT[case["id"]](out, case),
                                "%s => %s" % (case["id"], out))


class TestEnsureContractExtras(unittest.TestCase):
    """校验器 / 渲染器 / 分类器补充用例。"""

    def test_reject_version(self):
        val = ensure_core.validate_ensure_request(
            {"ensure_version": "canon_v1", "fact_type": "save",
             "device_role": "Router", "ir_target": {}})
        self.assertFalse(val["ok"])
        self.assertTrue(any("REJECT_VERSION" in e for e in val["errors"]))

    def test_reject_role(self):
        val = ensure_core.validate_ensure_request(
            {"ensure_version": "v1", "fact_type": "save",
             "device_role": "Huawei", "ir_target": {}})
        self.assertTrue(any("REJECT_ROLE" in e for e in val["errors"]))

    def test_reject_batch(self):
        val = ensure_core.validate_ensure_request(
            {"ensure_version": "v1", "fact_type": "save",
             "device_role": "Router", "ir_target": {},
             "commands": ["c%d" % i for i in range(11)]})
        self.assertTrue(any("REJECT_BATCH" in e for e in val["errors"]))

    def test_reject_secret(self):
        val = ensure_core.validate_ensure_request(
            {"ensure_version": "v1", "fact_type": "save",
             "device_role": "Router",
             "ir_target": {"psk": "security wpa2 psk pass-phrase *** aes"},
             "redacted": False})
        self.assertTrue(any("REJECT_SECRET" in e for e in val["errors"]))

    def test_secret_redacted_passes(self):
        val = ensure_core.validate_ensure_request(
            {"ensure_version": "v1", "fact_type": "save",
             "device_role": "Router",
             "ir_target": {"note": "pass-phrase *** 已脱敏"},
             "redacted": True})
        self.assertTrue(val["ok"], val)

    def test_unsupported_template(self):
        with self.assertRaises(ensure_core.EnsureError):
            ensure_core.render_commands("bogus_template", {})

    def test_renderer_deterministic(self):
        spec = {"ap_id": 1, "ap_mac": "00e0-fcee-6830", "vap": "vap-work",
                "wlan_id": 1, "radio": 0, "channel": 1}
        self.assertEqual(ensure_core.render_commands("radio_bind", spec),
                         ensure_core.render_commands("radio_bind", dict(spec)))
        cmds = ensure_core.render_commands("radio_bind", spec)
        self.assertEqual(cmds[-1], "quit")          # quit 无前导空格
        self.assertIn("vap-profile vap-work wlan 1", cmds)

    def test_readback_anchor_missing(self):
        cls = ensure_core.classify_readback("display vlan", "陈旧的 <Huawei>")
        self.assertFalse(cls["ok"])

    def test_readback_idempotent(self):
        cls = ensure_core.classify_readback(
            "ip address 192.168.200.2 255.255.255.252",
            " ip address 192.168.200.2 255.255.255.252\r\n"
            "Error: The address already exists.")
        self.assertTrue(cls["ok"] and cls["idempotent"])

    def test_persistence_same(self):
        p = ensure_core.classify_persistence(
            "The current configuration is the same as the next "
            "startup configuration file.")
        self.assertTrue(p["persisted"] and p["verdict"] == "SAME")

    def test_persistence_busy(self):
        p = ensure_core.classify_persistence("Error: System is busy")
        self.assertFalse(p["persisted"])
        self.assertEqual(p["verdict"], "PERSIST_UNCONFIRMED")

    def test_precheck_enter_sv_text_judge(self):
        sess = FakeSession("<SW1>", {}, sv_echo="<SW1>[SW1]")   # 无文本判据
        pre = ensure_core.precheck_session(sess, "SW1")
        self.assertFalse(pre["ok"])
        sess = FakeSession("<SW1>", {}, sv_echo="Enter system view.")
        self.assertTrue(ensure_core.precheck_session(sess, "SW1")["ok"])


if __name__ == "__main__":
    unittest.main()
