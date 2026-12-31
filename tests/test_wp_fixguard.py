# -*- coding: utf-8 -*-
""" 命令级接口真值守卫（方案 B）回归。

- 负向：fix 段含错口 → 拒下发 + executor 零调用断言（需求方条件②）；
- 正向：真值 fix 放行；
- 子接口父口核对 / Vlanif 声明核对 / PORT_TRUTH_MISSING fail-closed；
- 场景加载即校验：错口加载期拦 + fix 未声明 truth_basis 拒载
  （迁移即重派生）；
- 案例库条目「fix 段错口漏检（wlan2 第三段）」在案。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import topo_link_truth as tlt  # noqa: E402
from core import command_truth_guard as ctg  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "wp_smart1"


def _table():
    return tlt.TopoTruthTable.from_topo_file(
        FIXTURE / "wlan.topo.sample")


class TestFixDispatchGuard(unittest.TestCase):
    """fix 段同权守卫（措施 1）。"""

    def setUp(self):
        self.table = _table()

    def test_negative_wrong_port_rejected(self):
        """负向：AR1 fix 引用 GE0/0/1（真值表无连线）→ 拒 + 零调用。"""
        calls = []

        def executor(device, commands):
            calls.append((device, commands))

        verdict = ctg.guarded_execute(
            self.table, "AR1",
            ["interface GigabitEthernet0/0/1",
             "ip address 192.168.12.1 255.255.255.0"],
            executor=executor)
        self.assertFalse(verdict["dispatched"])
        self.assertTrue(any(s["signal"] == tlt.SIGNAL_PORT_MAPPING_SUSPECT
                            for s in verdict["guard"]["signals"]))
        self.assertEqual(calls, [])  # executor 零调用

    def test_positive_truth_port_allowed(self):
        """正向：AR1 fix 引用 GE0/0/0（真值表有连线）→ 放行。"""
        calls = []

        def executor(device, commands):
            calls.append((device, commands))

        verdict = ctg.guarded_execute(
            self.table, "AR1",
            ["interface GigabitEthernet0/0/0",
             "ip address 192.168.12.1 255.255.255.0"],
            executor=executor)
        self.assertTrue(verdict["dispatched"])
        self.assertEqual(len(calls), 1)

    def test_subif_parent_must_have_link(self):
        """子接口 X.Y：父口 X 必须有连线（AR2 GE0/0/0.202 放行、
        GE0/0/1.202 拒）。"""
        ok = ctg.guard_fix_dispatch(
            self.table, "AR2",
            ["interface GigabitEthernet0/0/0.202",
             "ip address 192.168.202.1 255.255.255.0"])
        self.assertTrue(ok["allow"])
        bad = ctg.guard_fix_dispatch(
            self.table, "AR2",
            ["interface GigabitEthernet0/0/1.202",
             "ip address 192.168.202.1 255.255.255.0"])
        self.assertFalse(bad["allow"])
        self.assertTrue(any(s["signal"] == tlt.SIGNAL_PORT_MAPPING_SUSPECT
                            for s in bad["signals"]))

    def test_vlanif_declared_vs_undeclared(self):
        """Vlanif 引用：声明 VLAN 放行、未声明拒（虚拟口真值=场景声明）。"""
        ok = ctg.guard_fix_dispatch(
            self.table, "AC1",
            ["interface Vlanif202",
             "ip address 192.168.202.1 255.255.255.0"],
            declared_vlans=[202])
        self.assertTrue(ok["allow"])
        bad = ctg.guard_fix_dispatch(
            self.table, "AC1",
            ["interface Vlanif999",
             "ip address 192.168.9.1 255.255.255.0"],
            declared_vlans=[202])
        self.assertFalse(bad["allow"])

    def test_port_ref_without_table_fail_closed(self):
        """物理端口引用而真值表缺失 → PORT_TRUTH_MISSING fail-closed。"""
        with self.assertRaises(tlt.PortTruthMissing) as ctx:
            ctg.guard_fix_dispatch(None, "AR1",
                                  ["interface GigabitEthernet0/0/0"])
        self.assertEqual(ctx.exception.signal,
                         tlt.SIGNAL_PORT_TRUTH_MISSING)

    def test_vlanif_without_table_ok(self):
        """Vlanif 引用不依赖真值表（声明核对）——无表仍可裁决。"""
        verdict = ctg.guard_fix_dispatch(None, "AC1",
                                         ["interface Vlanif202"],
                                         declared_vlans=[202])
        self.assertTrue(verdict["allow"])


class TestScenarioLoadValidation(unittest.TestCase):
    """场景加载即校验（措施 3）+ 迁移即重派生（措施 4）。"""

    def setUp(self):
        self.table = _table()

    def _scenario(self, fix_cmds, truth_basis=None):
        entry = {
            "note": "AR1 互联口修正",
            "device": "AR1",
            "commands": fix_cmds,
        }
        if truth_basis:
            entry["truth_basis"] = "topo:AR1↔AR2"
        return {"scenario_id": "fixguard_test",
                "post_batch5_fixes": [entry]}

    def test_wrong_port_blocked_at_load(self):
        """错口 fix → 加载期拦（allow=False + PORT_MAPPING_SUSPECT）。"""
        verdict = ctg.validate_scenario_load(
            self._scenario(["interface GigabitEthernet0/0/1",
                            "ip address 192.168.12.1 255.255.255.0"]),
            table=self.table)
        self.assertFalse(verdict["allow"])
        self.assertTrue(any(s["signal"] == tlt.SIGNAL_PORT_MAPPING_SUSPECT
                            for s in verdict["signals"]))
        # 覆盖矩阵在案（来源可溯）
        self.assertIn("AR1", verdict["matrix"])

    def test_fix_without_truth_basis_refused(self):
        """fix 含端口引用未声明 truth_basis → 拒载（迁移即重派生）。"""
        verdict = ctg.validate_scenario_load(
            self._scenario(["interface GigabitEthernet0/0/0",
                            "ip address 192.168.12.1 255.255.255.0"]),
            table=self.table)
        self.assertFalse(verdict["allow"])
        self.assertTrue(any(s["signal"] == "FIX_TRUTH_BASIS_MISSING"
                            for s in verdict["signals"]))

    def test_fix_with_truth_basis_allowed(self):
        """真值 fix + truth_basis 声明 → 加载放行。"""
        verdict = ctg.validate_scenario_load(
            self._scenario(["interface GigabitEthernet0/0/0",
                            "ip address 192.168.12.1 255.255.255.0"],
                           truth_basis=True),
            table=self.table)
        self.assertTrue(verdict["allow"])

    def test_load_without_table_records_missing(self):
        """加载期无真值表：物理端口引用记 PORT_TRUTH_MISSING（不静默）。"""
        verdict = ctg.validate_scenario_load(
            self._scenario(["interface GigabitEthernet0/0/0",
                            "ip address 192.168.12.1 255.255.255.0"],
                           truth_basis=True))
        self.assertFalse(verdict["allow"])
        self.assertTrue(any(s["signal"] == tlt.SIGNAL_PORT_TRUTH_MISSING
                            for s in verdict["signals"]))


class TestCaseLibrary(unittest.TestCase):
    """案例库条目「fix 段错口漏检（wlan2 第三段）」在案。"""

    def test_case_entry_exists(self):
        case = ctg.CASE_LIBRARY
        self.assertEqual(case["case_id"],
                         "fix_segment_wrong_port_wlan2_phase3")
        self.assertIn("fix 段错口漏检", case["title"])
        self.assertIn("root_cause", case)
        self.assertIn("prevention", case)
        for measure in ("fix 同权守卫", "整批预检扫描",
                        "场景加载即校验", "迁移即重派生"):
            self.assertTrue(any(p.startswith(measure)
                                for p in case["prevention"]),
                            "prevention 缺 %s" % measure)


if __name__ == "__main__":
    unittest.main()