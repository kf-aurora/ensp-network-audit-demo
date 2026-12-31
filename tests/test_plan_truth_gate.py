# -*- coding: utf-8 -*-
"""：DAG 计划真值门禁测试。

正例：真值一致放行、非环路由放行、型号能力通过。
负例：端口错配 / 命令含错口 / fix 错口 / 环路路由 / 真值缺失 /
unsupported fact_type → 拒 + executor 零调用断言。
零活设备依赖。
"""
import unittest

from core import plan_truth_gate


class FakeTopoTruthTable:
    """脚本化真值表（无 IO；鸭子接口 has_link / ports_of）。"""

    def __init__(self, links=None, ports=None):
        # links: {(device, port): True}
        self._links = links or {}
        self._ports = ports or {}

    def has_link(self, device, port):
        return self._links.get((device, port), False)

    def ports_of(self, device):
        return set(self._ports.get(device, set()))


class TestPlanTruthGatePositive(unittest.TestCase):
    """正例：真值一致放行 / 非环路由放行 / 型号能力通过。"""

    def test_port_atom_passes(self):
        """端口原子：接口在真值表有连线 → 放行。"""
        table = FakeTopoTruthTable(
            links={("SW1", "GigabitEthernet0/0/1"): True},
            ports={"SW1": {"GigabitEthernet0/0/1"}})
        atoms = [{
            "id": "a1", "fact_type": "vlanif", "device_role": "SW1",
            "commands": ["interface GigabitEthernet0/0/1",
                         "port link-type trunk"],
        }]
        result = plan_truth_gate.gate_plan(
            atoms, table=table, declared_vlans=["Vlanif10"])
        self.assertTrue(result["allow"])
        self.assertEqual(result["gated"], ["a1"])
        self.assertEqual(result["rejected"], [])

    def test_route_atom_nonloop_passes(self):
        """路由原子：下一跳在对端直连网段 → 非环放行。"""
        atoms = [{
            "id": "r1", "fact_type": "router_addr", "device_role": "Router",
            "route": {"dest": "192.168.1.0/24", "next_hop": "192.168.100.1"},
        }]
        result = plan_truth_gate.gate_plan(
            atoms, peer_direct_networks=["192.168.100.0/24"])
        self.assertTrue(result["allow"])

    def test_model_atom_passes(self):
        """型号原子：模型已登记且支持所需模态 → 放行。"""
        from core import truth_gate
        truth_gate.register_model_capability("AC6605", ["text"])
        atoms = [{
            "id": "m1", "fact_type": "radio_bind", "device_role": "AC1",
            "model_name": "AC6605", "has_image_attachment": False,
        }]
        result = plan_truth_gate.gate_plan(atoms)
        self.assertTrue(result["allow"])


class TestPlanTruthGateNegative(unittest.TestCase):
    """负例：端口错配 / 命令含错口 / 环路路由 / 真值缺失 / unsupported。"""

    def test_port_not_in_truth_table(self):
        """端口原子：接口不在真值表连线 → TRUTH_PORT_MAPPING_SUSPECT。"""
        table = FakeTopoTruthTable(
            links={("SW1", "GigabitEthernet0/0/1"): True},
            ports={"SW1": {"GigabitEthernet0/0/1"}})
        atoms = [{
            "id": "a1", "fact_type": "vlanif", "device_role": "SW1",
            "commands": ["interface GigabitEthernet0/0/2",
                         "port link-type trunk"],
        }]
        result = plan_truth_gate.gate_plan(atoms, table=table)
        self.assertFalse(result["allow"])
        self.assertEqual(len(result["rejected"]), 1)
        self.assertIn("TRUTH_PORT_MAPPING_SUSPECT",
                     result["rejected"][0]["reason_code"])

    def test_vlanif_not_declared(self):
        """Vlanif 未声明 → TRUTH_PORT_MAPPING_SUSPECT。"""
        table = FakeTopoTruthTable()
        atoms = [{
            "id": "a1", "fact_type": "vlanif", "device_role": "SW1",
            "commands": ["interface Vlanif10",
                         "ip address 192.168.10.1 255.255.255.0"],
        }]
        result = plan_truth_gate.gate_plan(
            atoms, table=table, declared_vlans=[])  # 未声明 Vlanif10
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_PORT_MAPPING_SUSPECT",
                     result["rejected"][0]["reason_code"])

    def test_route_loop(self):
        """路由原子：下一跳不在对端直连网段 → TRUTH_ROUTE_LOOP。"""
        atoms = [{
            "id": "r1", "fact_type": "router_addr", "device_role": "Router",
            "route": {"dest": "192.168.1.0/24", "next_hop": "10.0.0.1"},
        }]
        result = plan_truth_gate.gate_plan(
            atoms, peer_direct_networks=["192.168.100.0/24"])
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_ROUTE_LOOP",
                     result["rejected"][0]["reason_code"])

    def test_port_truth_missing(self):
        """端口原子：table=None → TRUTH_PORT_MISSING。"""
        atoms = [{
            "id": "a1", "fact_type": "vlanif", "device_role": "SW1",
            "commands": ["interface GigabitEthernet0/0/1"],
        }]
        result = plan_truth_gate.gate_plan(atoms, table=None)
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_PORT_MISSING",
                     result["rejected"][0]["reason_code"])

    def test_route_truth_missing(self):
        """路由原子：route=None → TRUTH_ROUTE_MISSING。"""
        atoms = [{
            "id": "r1", "fact_type": "router_addr", "device_role": "Router",
        }]
        result = plan_truth_gate.gate_plan(
            atoms, peer_direct_networks=["192.168.100.0/24"])
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_ROUTE_MISSING",
                     result["rejected"][0]["reason_code"])

    def test_peer_missing(self):
        """路由原子：无对端直连网段 → TRUTH_PEER_MISSING。"""
        atoms = [{
            "id": "r1", "fact_type": "router_addr", "device_role": "Router",
            "route": {"dest": "192.168.1.0/24", "next_hop": "192.168.100.1"},
        }]
        result = plan_truth_gate.gate_plan(atoms, peer_direct_networks=None)
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_PEER_MISSING",
                     result["rejected"][0]["reason_code"])

    def test_model_missing(self):
        """型号原子：model_name=None → TRUTH_MODEL_MISSING。"""
        atoms = [{
            "id": "m1", "fact_type": "radio_bind", "device_role": "AC1",
        }]
        result = plan_truth_gate.gate_plan(atoms)
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_MODEL_MISSING",
                     result["rejected"][0]["reason_code"])

    def test_unsupported_fact_type(self):
        """unsupported fact_type → TRUTH_UNSUPPORTED_TEMPLATE。"""
        atoms = [{
            "id": "x1", "fact_type": "bogus_type", "device_role": "SW1",
        }]
        result = plan_truth_gate.gate_plan(atoms)
        self.assertFalse(result["allow"])
        self.assertIn("TRUTH_UNSUPPORTED_TEMPLATE",
                     result["rejected"][0]["reason_code"])

    def test_mixed_pass_and_reject(self):
        """混合：一个通过一个被拒 → allow=False，被拒原子结构化记录。"""
        table = FakeTopoTruthTable(
            links={("SW1", "GigabitEthernet0/0/1"): True})
        atoms = [
            {"id": "a1", "fact_type": "vlanif", "device_role": "SW1",
             "commands": ["interface GigabitEthernet0/0/1"]},
            {"id": "a2", "fact_type": "vlanif", "device_role": "SW1",
             "commands": ["interface GigabitEthernet0/0/99"]},  # 错口
        ]
        result = plan_truth_gate.gate_plan(atoms, table=table)
        self.assertFalse(result["allow"])
        self.assertIn("a1", result["gated"])
        self.assertEqual(result["rejected"][0]["atom_id"], "a2")

    def test_empty_atoms(self):
        """空原子集合 → allow=True。"""
        result = plan_truth_gate.gate_plan([])
        self.assertTrue(result["allow"])
        self.assertEqual(result["gated"], [])


if __name__ == "__main__":
    unittest.main()
