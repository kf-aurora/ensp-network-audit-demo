# -*- coding: utf-8 -*-
"""WP-SMART-1-2 因果根因推断器回归 + 唯一验收口径实测。

- 事故链回放（defect_ge02_misconfig.json）：平台**自主**报"配错接口
  GE0/0/2、真连线口 GE0/0/1"+ 守卫拒下发——零人工输入；
- R1（Vlanif down 成员口关联）/ R2（渲染目标 vs 真值表）/ R3（saved vs
  running）规则各自回归；
- 采集缺口提示：ip brief 缺二层口 → 提示补 display interface brief。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import causal_inference as ci  # noqa: E402
from core import topo_link_truth as tlt  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "wp_smart1"


class TestUniqueAcceptanceReplay(unittest.TestCase):
    """唯一验收口径（DoD#1）：回放事故缺陷样例，零人工输入。"""

    def test_autonomous_verdict_and_guard_refuse(self):
        out = ci.replay_defect_fixture(FIXTURE)
        # 平台自主报出：配错接口 GE0/0/2、真连线口 GE0/0/1
        self.assertIn("配错接口", out["autonomous_verdict"])
        self.assertIn("GE0/0/2", out["autonomous_verdict"])
        self.assertIn("GE0/0/1", out["autonomous_verdict"])
        # 守卫拒下发
        self.assertFalse(out["guard"]["allow"])
        self.assertEqual(out["guard"]["signals"][0]["signal"],
                         tlt.SIGNAL_PORT_MAPPING_SUSPECT)
        # 根因候选排序存在且带证据路径
        self.assertEqual(out["verdict"], "ROOT_CAUSE_RANKED")
        top = out["candidates"][0]
        self.assertIn("GigabitEthernet0/0/2", top["cause"])
        self.assertIn("GigabitEthernet0/0/1", top["cause"])
        self.assertTrue(top["evidence_path"])
        self.assertIn("R2", out["evidence_rules_used"])

    def test_verdict_sentence_exact(self):
        """验收句式：平台自己说出"配错 GE0/0/2、真口 GE0/0/1"。"""
        out = ci.replay_defect_fixture(FIXTURE)
        self.assertIn("配错接口 GE0/0/2", out["autonomous_verdict"])
        self.assertIn("真连线口 GE0/0/1", out["autonomous_verdict"])


class TestRules(unittest.TestCase):
    def setUp(self):
        self.table = tlt.TopoTruthTable.from_topo_file(
            FIXTURE / "wlan.topo.sample")

    def _brief(self, rows):
        lines = ["Interface                   PHY   Protocol"]
        for name, phy, proto in rows:
            lines.append("%-24s %-4s %-8s" % (name, phy, proto))
        return "\n".join(lines)

    def test_r1_vlanif_down_member_ports(self):
        """R1：Vlanif100 down + 成员口状态 → 关联候选（带证据）。"""
        brief = self._brief([
            ("Vlanif100", "down", "down"),
            ("GigabitEthernet0/0/1", "up", "up"),
        ])
        out = ci.infer_root_causes(
            brief, current_cfg="", truth_table=self.table,
            render_target=("AC1", "GigabitEthernet0/0/1"),
            vlan_members={"100": ["GigabitEthernet0/0/1"]})
        causes = " ".join(c["cause"] for c in out["candidates"])
        self.assertIn("Vlanif100", causes)
        self.assertNotIn("VlanifVlanif", causes)  # 无双重前缀
        self.assertIn("R1", out["evidence_rules_used"])

    def test_r3_saved_vs_running(self):
        """R3：saved 独有配置未进 running → 未 save 丢失风险候选。"""
        brief = self._brief([("GigabitEthernet0/0/1", "up", "up")])
        current = "interface GigabitEthernet0/0/1\n shutdown\n"
        saved = "! capwrap source 1\n"
        out = ci.infer_root_causes(
            brief, current, truth_table=self.table,
            render_target=("AC1", "GigabitEthernet0/0/1"),
            saved_cfg=saved)
        causes = " ".join(c["cause"] for c in out["candidates"])
        self.assertIn("未 save", causes)
        self.assertIn("R3", out["evidence_rules_used"])

    def test_collect_gap_hint(self):
        """ip brief 缺二层口（空 brief）→ 提示补 display interface brief。"""
        out = ci.infer_root_causes(
            "", current_cfg="", truth_table=self.table,
            render_target=("AC1", "GigabitEthernet0/0/1"))
        self.assertIn("display interface brief", out["collect_gap_hint"])

    def test_no_root_cause_when_clean(self):
        brief = self._brief([("GigabitEthernet0/0/1", "up", "up")])
        out = ci.infer_root_causes(
            brief, current_cfg="", truth_table=self.table,
            render_target=("AC1", "GigabitEthernet0/0/1"))
        self.assertEqual(out["verdict"], "NO_ROOT_CAUSE")


if __name__ == "__main__":
    unittest.main()
