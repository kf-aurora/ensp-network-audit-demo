# -*- coding: utf-8 -*-
"""WP-SMART-1-1 拓扑接口真值表（审定口径回归）。

- 只从 .topo 原文件解析，按 slot 分段展开接口序号（AR2220 0-based
  start=0 / S5700-AC 1-based 默认 1）——禁止全局 index+1 硬推；
- 不能唯一解析 → PortTruthMissing（PORT_TRUTH_MISSING）fail-closed；
- 守卫真拦下发（需求方条件②）：dispatch_guarded 信号存在时
  executor/transport **零调用**（负向断言 + 正向对照）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import topo_link_truth as tlt  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "wp_smart1"


def _table():
    return tlt.TopoTruthTable.from_topo_file(FIXTURE / "wlan.topo.sample")


class TestSlotExpansion(unittest.TestCase):
    def test_ac1_tarindex0_is_ge0_0_1(self):
        """事故根因：AC1 tarIndex=0 → GE0/0/1（1-based，默认 start=1）。"""
        table = _table()
        self.assertEqual(table.expand_port("AC1", 0), "GigabitEthernet0/0/1")

    def test_lsw1_srcindex1_is_ge0_0_2(self):
        """对端 LSW1 srcIndex=1 → GE0/0/2（topo 连线事实）。"""
        table = _table()
        self.assertEqual(table.expand_port("LSW1", 1), "GigabitEthernet0/0/2")

    def test_ar2220_multislot_0based(self):
        """多槽 AR2220：slot0 start=0 → GigabitEthernet0/0/0；索引 2 落
        slot1 → GigabitEthernet0/1/0。全局 index+1 在此会错推——按槽
        展开才对。"""
        table = _table()
        self.assertEqual(table.expand_port("AR2", 0),
                         "GigabitEthernet0/0/0")
        self.assertEqual(table.expand_port("AR2", 2),
                         "GigabitEthernet0/1/0")

    def test_truth_table_link_pair(self):
        """真值表连线对：LSW1 GE0/0/2 ↔ AC1 GE0/0/1。"""
        table = _table()
        self.assertEqual(table.peer_port("AC1", "GigabitEthernet0/0/1"),
                         ("LSW1", "GigabitEthernet0/0/2"))
        self.assertEqual(table.peer_port("LSW1", "GigabitEthernet0/0/2"),
                         ("AC1", "GigabitEthernet0/0/1"))
        self.assertEqual(table.ports_of("AC1"),
                         {"GigabitEthernet0/0/1"})


class TestFailClosed(unittest.TestCase):
    def test_index_out_of_range(self):
        table = _table()
        with self.assertRaises(tlt.PortTruthMissing) as ctx:
            table.expand_port("AC1", 24)
        self.assertEqual(ctx.exception.signal,
                         tlt.SIGNAL_PORT_TRUTH_MISSING)

    def test_unknown_device(self):
        table = _table()
        with self.assertRaises(tlt.PortTruthMissing) as ctx:
            table.expand_port("R9", 0)
        self.assertEqual(ctx.exception.signal,
                         tlt.SIGNAL_PORT_TRUTH_MISSING)

    def test_missing_topo_file(self):
        with self.assertRaises(tlt.PortTruthMissing) as ctx:
            tlt.TopoTruthTable.from_topo_file(FIXTURE / "no_such.topo")
        self.assertEqual(ctx.exception.signal,
                         tlt.SIGNAL_PORT_TRUTH_MISSING)

    def test_no_hardcoded_ports_in_truth_core(self):
        """源码门禁：真值表核心不得硬编码端口名（端口一律来自 .topo 解析）。"""
        src = (ROOT / "core" / "topo_link_truth.py").read_text(
            encoding="utf-8")
        self.assertNotIn("GE0/0/2", src)
        self.assertNotIn("GigabitEthernet0/0/1", src)


class TestGuardBlocksDispatch(unittest.TestCase):
    def test_render_target_ge02_blocked(self):
        """渲染目标 GE0/0/2（事故误配口）→ PORT_MAPPING_SUSPECT 拦截。"""
        table = _table()
        verdict = tlt.guard_dispatch(table, "AC1", "GigabitEthernet0/0/2")
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["signals"][0]["signal"],
                         tlt.SIGNAL_PORT_MAPPING_SUSPECT)

    def test_render_target_ge01_allowed(self):
        """渲染目标 GE0/0/1（真值表真口）→ allow（无 PHY 状态时）。"""
        table = _table()
        verdict = tlt.guard_dispatch(table, "AC1", "GigabitEthernet0/0/1")
        self.assertTrue(verdict["allow"])

    def test_phy_asymmetry_signal(self):
        """本端 down 对端 up → PHY_ASYMMETRY（转链路层核查单）。"""
        table = _table()
        phy = {("AC1", "GigabitEthernet0/0/1"): "up",
               ("LSW1", "GigabitEthernet0/0/2"): "down"}
        verdict = tlt.guard_dispatch(table, "AC1", "GigabitEthernet0/0/1",
                                     phy_states=phy)
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["signals"][0]["signal"],
                         tlt.SIGNAL_PHY_ASYMMETRY)

    def test_dispatch_guarded_zero_calls_negative(self):
        """条件②负向：信号存在 → executor/transport 零调用。"""
        table = _table()
        calls = []

        def executor(device, port):
            calls.append(("executor", device, port))

        def transport(device, port):
            calls.append(("transport", device, port))

        out = tlt.dispatch_guarded(table, "AC1", "GigabitEthernet0/0/2",
                                    executor=executor, transport=transport)
        self.assertFalse(out["dispatched"])
        self.assertEqual(calls, [])  # 零调用——守卫真拦下发

    def test_dispatch_guarded_forwards_when_allowed(self):
        """条件②正向对照：allow=True 才转发（证明拦截不是恒 False）。"""
        table = _table()
        calls = []

        def executor(device, port):
            calls.append(("executor", device, port))

        out = tlt.dispatch_guarded(table, "AC1", "GigabitEthernet0/0/1",
                                    executor=executor)
        self.assertTrue(out["dispatched"])
        self.assertEqual(calls, [("executor", "AC1",
                                  "GigabitEthernet0/0/1")])


class TestRealEnspFormat(unittest.TestCase):
    """真实 eNSP .topo 格式（wlan_real.topo，2026-12-28 记档文件副本）。"""

    def _table(self):
        return tlt.TopoTruthTable.from_ensp_file(
            FIXTURE / "wlan_real.topo")

    def test_ac1_uplink_is_ge0_0_1(self):
        """事故根因（真实文件）：AC1 tarIndex=0 → GE0/0/1（1-based 基准）。"""
        table = self._table()
        self.assertEqual(table.expand_port("AC1", 0),
                         "GigabitEthernet0/0/1")

    def test_lsw1_side_is_ge0_0_2(self):
        """对端：LSW1 srcIndex=1 → GE0/0/2。"""
        table = self._table()
        self.assertEqual(table.expand_port("LSW1", 1),
                         "GigabitEthernet0/0/2")

    def test_real_link_pair(self):
        table = self._table()
        self.assertEqual(table.peer_port("AC1", "GigabitEthernet0/0/1"),
                         ("LSW1", "GigabitEthernet0/0/2"))
        self.assertEqual(table.ports_of("LSW1"),
                         {"GigabitEthernet0/0/1", "GigabitEthernet0/0/2",
                          "GigabitEthernet0/0/3", "GigabitEthernet0/0/4",
                          "GigabitEthernet0/0/5"})

    def test_ar2220_0based_on_real_file(self):
        """AR2220 0-based：真实文件 slot 段 count=1+count=2 连续展开。"""
        table = self._table()
        self.assertEqual(table.expand_port("AR2", 0),
                         "GigabitEthernet0/0/0")
        self.assertEqual(table.expand_port("AR2", 2),
                         "GigabitEthernet0/0/2")

    def test_unknown_model_fail_closed(self):
        """未标定型号 → PORT_TRUTH_MISSING（不猜基准）。"""
        with self.assertRaises(tlt.PortTruthMissing) as ctx:
            tlt.TopoTruthTable.from_ensp_file(
                FIXTURE / "wlan_real.topo",
                port_base={"AR2220": 0})   # S5700/AC6605 未标定
        self.assertEqual(ctx.exception.signal,
                         tlt.SIGNAL_PORT_TRUTH_MISSING)

    def test_guard_on_real_truth(self):
        """真实真值表守卫：GE0/0/2 拦截、GE0/0/1 放行。"""
        table = self._table()
        self.assertFalse(tlt.guard_dispatch(
            table, "AC1", "GigabitEthernet0/0/2")["allow"])
        self.assertTrue(tlt.guard_dispatch(
            table, "AC1", "GigabitEthernet0/0/1")["allow"])


if __name__ == "__main__":
    unittest.main()
