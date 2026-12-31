# -*- coding: utf-8 -*-
"""：确定性 DAG 编排器测试。

正例：拓扑序稳定 / 菱形 / 空 / 单节点 / 多独立分支。
负例：环路 / 缺失依赖 / 自依赖 / 重复 id / 冲突标签互斥 / 缺 id /
非列表输入。
幂等：同一集合重复调用输出逐字符一致。
零活设备依赖。
"""
import unittest

from core import plan_dag


class TestPlanDagPositive(unittest.TestCase):
    """正例：拓扑序稳定 / 菱形 / 空 / 单节点 / 多独立分支。"""

    def test_empty(self):
        result = plan_dag.plan_dag([])
        self.assertEqual(result, {"layers": [], "atom_count": 0})

    def test_single_node(self):
        result = plan_dag.plan_dag([{"id": "a"}])
        self.assertEqual(result, {"layers": [["a"]], "atom_count": 1})

    def test_linear_chain(self):
        """线性链 a→b→c：分层 [[a],[b],[c]]。"""
        atoms = [
            {"id": "a"},
            {"id": "b", "depends_on": ["a"]},
            {"id": "c", "depends_on": ["b"]},
        ]
        result = plan_dag.plan_dag(atoms)
        self.assertEqual(result["layers"], [["a"], ["b"], ["c"]])

    def test_diamond(self):
        """菱形：a→b,a→c,b→d,c→d。分层 [[a],[b,c],[d]]。"""
        atoms = [
            {"id": "a"},
            {"id": "b", "depends_on": ["a"]},
            {"id": "c", "depends_on": ["a"]},
            {"id": "d", "depends_on": ["b", "c"]},
        ]
        result = plan_dag.plan_dag(atoms)
        self.assertEqual(result["layers"], [["a"], ["b", "c"], ["d"]])

    def test_multi_independent_branches(self):
        """多独立分支：a→b, c→d（无依赖关系）。分层 [[a,c],[b,d]]。"""
        atoms = [
            {"id": "a"},
            {"id": "b", "depends_on": ["a"]},
            {"id": "c"},
            {"id": "d", "depends_on": ["c"]},
        ]
        result = plan_dag.plan_dag(atoms)
        self.assertEqual(result["layers"], [["a", "c"], ["b", "d"]])

    def test_same_layer_lexicographic_order(self):
        """同层按 id 字典序稳定排序：c,a,b（无依赖）→ [[a,b,c]]。"""
        atoms = [{"id": "c"}, {"id": "a"}, {"id": "b"}]
        result = plan_dag.plan_dag(atoms)
        self.assertEqual(result["layers"], [["a", "b", "c"]])

    def test_conflict_labels_passthrough(self):
        """冲突标签字段不影响排序（仅互斥检测用）。"""
        atoms = [
            {"id": "a", "conflict_labels": []},
            {"id": "b", "depends_on": ["a"],
             "conflict_labels": ["CONFLICT_ADDR_INUSE"]},
        ]
        result = plan_dag.plan_dag(atoms)
        self.assertEqual(result["layers"], [["a"], ["b"]])

    def test_idempotent(self):
        """同一集合重复调用输出逐字符一致。"""
        atoms = [
            {"id": "a"},
            {"id": "b", "depends_on": ["a"]},
            {"id": "c", "depends_on": ["a"]},
            {"id": "d", "depends_on": ["b", "c"]},
        ]
        r1 = plan_dag.plan_dag(atoms)
        r2 = plan_dag.plan_dag(atoms)
        self.assertEqual(repr(r1), repr(r2))
        self.assertEqual(r1, r2)


class TestPlanDagNegative(unittest.TestCase):
    """负例：环路 / 缺失依赖 / 自依赖 / 重复 id / 冲突标签互斥 / 缺 id。"""

    def test_cycle(self):
        """环路 a→b→a：DAG_CYCLE，附环路径。"""
        atoms = [
            {"id": "a", "depends_on": ["b"]},
            {"id": "b", "depends_on": ["a"]},
        ]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_CYCLE", str(cm.exception))

    def test_self_dependency(self):
        """自依赖 a→a：DAG_SELF_DEP。"""
        atoms = [{"id": "a", "depends_on": ["a"]}]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_SELF_DEP", str(cm.exception))

    def test_missing_dependency(self):
        """缺失依赖 a→x（x 不存在）：DAG_MISSING_DEP。"""
        atoms = [{"id": "a", "depends_on": ["x"]}]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_MISSING_DEP", str(cm.exception))

    def test_duplicate_id(self):
        """重复 id：DAG_DUP_ID。"""
        atoms = [{"id": "a"}, {"id": "a"}]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_DUP_ID", str(cm.exception))

    def test_missing_id(self):
        """缺 id：DAG_MISSING_ID。"""
        atoms = [{"depends_on": []}]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_MISSING_ID", str(cm.exception))

    def test_conflict_exclusion(self):
        """互斥冲突标签共存：DAG_CONFLICT。"""
        atoms = [
            {"id": "a", "conflict_labels": ["CONFLICT_ADDR_INUSE"]},
            {"id": "b", "conflict_labels": ["CONFLICT_WLAN_ID_INUSE"]},
        ]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_CONFLICT", str(cm.exception))

    def test_non_list_input(self):
        """非列表输入：DAG_FIELD。"""
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag("not a list")
        self.assertIn("DAG_FIELD", str(cm.exception))

    def test_depends_on_not_list(self):
        """depends_on 非列表：DAG_FIELD。"""
        atoms = [{"id": "a", "depends_on": "b"}]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_FIELD", str(cm.exception))

    def test_conflict_labels_not_list(self):
        """conflict_labels 非列表：DAG_FIELD。"""
        atoms = [{"id": "a", "conflict_labels": "CONFLICT_ADDR_INUSE"}]
        with self.assertRaises(plan_dag.DagError) as cm:
            plan_dag.plan_dag(atoms)
        self.assertIn("DAG_FIELD", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
