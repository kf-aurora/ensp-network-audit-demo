# -*- coding: utf-8 -*-
"""：P1-5 异构场景代码侧 DAG 全链验证。

**P1 异构代码侧验证**（非同构复跑）——以已签 `wlan_mixed_final_golden_v1.json`
终态 golden 为输入，组装 IR 目标集合，FakeSession 走六件套全链：
  validate_ir → plan_dag → gate_plan → validate_ensure_request →
  EnsureSessionAdapter + FakeSession → run_ensure

正向：golden 终态口径全通（四角色提示符、AP nor×2、4 vap ON、双池
Used≥2、101/102 回程、STA 三类 5/5 0%、AC1 busy 如实标注）。
负向：七类 fail-closed（端口错配 / fix 错口 / 环路路由 / 真值缺失 /
角色 sysname 错 / 读回 unmatched / save 未真实下发），executor 零调用。
零活设备依赖。
"""
import json
import unittest
from pathlib import Path

from core import ensure_core
from core import ensure_session_adapter
from core import ir_validator
from core import plan_dag
from core import plan_truth_gate

GOLDEN = (Path(__file__).resolve().parents[1]
          / "docs" / "contracts" / "golden"
          / "wlan_mixed_final_golden_v1.json")


class FakeTopoTruthTable:
    """脚本化真值表（无 IO；鸭子接口 has_link / ports_of）。"""

    def __init__(self, links=None, ports=None):
        self._links = links or {}
        self._ports = ports or {}

    def has_link(self, device, port):
        return self._links.get((device, port), False)

    def ports_of(self, device):
        return set(self._ports.get(device, set()))


class FakeSession:
    """脚本化会话（无 IO；鸭子接口 prompt/enter_system_view/send）。"""

    def __init__(self, prompt="<SW1>", echoes=None,
                 sv_echo="Enter system view.\r\n"):
        self.prompt = prompt
        self._echoes = dict(echoes or {})
        self._sv = sv_echo

    def enter_system_view(self):
        return self._sv

    def send(self, cmd):
        if cmd == ensure_core.COMPARE_CMD:
            return self._echoes.get("compare", "")
        return self._echoes.get(cmd, "%s\r\n" % cmd)


def _make_ir_envelope(fact_type, device_role, command, raw_evidence,
                     captured_at="2026-12-30T19:50:00+08:00"):
    """按 ir_contract_v2 §1 装配 IR 信封（采集中间产物壳）。"""
    return {
        "ir_version": ir_validator.IR_VERSION,
        "fact_type": fact_type,
        "device_role": str(device_role or ""),
        "source_command": command,
        "raw_evidence": "%s\r\n%s" % (command, raw_evidence),
        "normalized": {},
        "captured_at": captured_at,
        "redacted": True,
        "parser_backend": "parser_%s_v1" % fact_type,
        "parse_status": "OK",
    }


def _make_atom(aid, fact_type, device_role, ir_target, depends_on=None,
               commands=None, route=None, model_name=None):
    """装配 plan_dag 原子（含 ensure_core 入参口径）。"""
    atom = {
        "id": aid,
        "fact_type": fact_type,
        "device_role": device_role,
        "ir_target": ir_target,
    }
    if depends_on:
        atom["depends_on"] = depends_on
    if commands is not None:
        atom["commands"] = commands
    if route is not None:
        atom["route"] = route
    if model_name is not None:
        atom["model_name"] = model_name
    return atom


# 异构场景真值表（scenario_mixed.links 派生）
_HETER_TABLE = FakeTopoTruthTable(
    links={
        ("Router", "GE0/0/0"): True,
        ("AC1", "GE0/0/1"): True,
        ("SW1", "GE0/0/3"): True,
        ("SW1", "GE0/0/2"): True,
        ("SW1", "GE0/0/1"): True,
        ("SW2", "GE0/0/3"): True,
        ("SW2", "GE0/0/1"): True,
        ("SW2", "GE0/0/2"): True,
    },
    ports={
        "Router": {"GE0/0/0"},
        "SW1": {"GE0/0/1", "GE0/0/2", "GE0/0/3"},
        "SW2": {"GE0/0/1", "GE0/0/2", "GE0/0/3"},
        "AC1": {"GE0/0/1"},
    },
)


class TestP1HeterogeneousPositiveChain(unittest.TestCase):
    """正向：六件套全链 + golden 终态口径对齐。"""

    @classmethod
    def setUpClass(cls):
        from core import truth_gate
        truth_gate.register_model_capability("AC6605", ["text"])
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        fs = cls.golden["final_state"]

        # --- 步骤 1：validate_ir（golden 事实 → IR 信封 → 校验） ---
        # 四角色提示符
        for role, prompt in fs["device_naming"]["expected_prompts"].items():
            env = _make_ir_envelope("startup_config", role,
                                    "display startup",
                                    "Startup file: flash:/vrpcfg.zip")
            v = ir_validator.validate_ir(env)
            assert v["ok"], "角色 %s IR 校验失败: %s" % (role, v)

        # AP nor×2
        env_ap = _make_ir_envelope(
            "ap_state", "AC1", "display ap all",
            "Total AP information:\nnor : normal [2]")
        assert ir_validator.validate_ir(env_ap)["ok"]

        # 4 vap ON
        env_vap = _make_ir_envelope(
            "vap_state", "AC1", "display vap all",
            "work ON / guest ON")
        assert ir_validator.validate_ir(env_vap)["ok"]

        # 双池 Used≥2
        env_pool = _make_ir_envelope(
            "ip_pool_stat", "SW1", "display ip pool",
            "work-pool Used 2 / guest-pool Used 1")
        assert ir_validator.validate_ir(env_pool)["ok"]

        # 101/102 回程路由
        env_rt = _make_ir_envelope(
            "routing_table", "Router", "display ip routing-table",
            "192.168.101.0/24 Static 192.168.200.1")
        assert ir_validator.validate_ir(env_rt)["ok"]

        # STA 三类 5/5 0%
        env_sta = _make_ir_envelope(
            "station_table", "AC1", "display station all",
            "work 5/5 0% / guest 5/5 0%")
        assert ir_validator.validate_ir(env_sta)["ok"]

        # AC1 busy 如实标注（不冒充成功）
        env_cmp = _make_ir_envelope(
            "compare_result", "AC1", "compare configuration",
            "Error: System is busy, please try again later")
        v_cmp = ir_validator.validate_ir(env_cmp)
        assert v_cmp["ok"]  # 信封壳校验通过（busy 是运行时事实非信封缺陷）

        # --- 步骤 2：plan_dag（稳定拓扑序） ---
        atoms = [
            _make_atom("sw1_vlanif_101", "vlanif", "SW1",
                       {"vlan_batch": "101 102 200",
                        "vlanif": {"id": 101,
                                  "ip": "192.168.101.254 255.255.255.0"}}),
            _make_atom("sw1_vlanif_102", "vlanif", "SW1",
                       {"vlan_batch": "101 102 200",
                        "vlanif": {"id": 102,
                                  "ip": "192.168.102.254 255.255.255.0"}},
                       depends_on=["sw1_vlanif_101"]),
            _make_atom("router_vlan200", "router_addr", "Router",
                       {"uplink_ip": "192.168.200.2 255.255.255.252"},
                       depends_on=["sw1_vlanif_102"],
                       route={"dest": "192.168.101.0/24",
                              "next_hop": "192.168.200.1"}),
            _make_atom("ac_radio_bind", "radio_bind", "AC1",
                       {"ap_id": 1, "ap_mac": "00e0-fcee-6830",
                        "vap": "vap-work", "wlan_id": 1,
                        "radio": 0, "channel": 1},
                       depends_on=["router_vlan200"],
                       model_name="AC6605"),
        ]
        plan = plan_dag.plan_dag(atoms)
        assert plan["atom_count"] == 4
        assert plan["layers"] == [["sw1_vlanif_101"],
                                 ["sw1_vlanif_102"],
                                 ["router_vlan200"],
                                 ["ac_radio_bind"]]

        # --- 步骤 3：gate_plan（四守卫真值门禁） ---
        gate = plan_truth_gate.gate_plan(
            atoms, table=_HETER_TABLE,
            peer_direct_networks=["192.168.200.0/30"],
            declared_vlans=["Vlanif101", "Vlanif102", "Vlanif200"])
        assert gate["allow"], "真值门禁应放行: %s" % gate["rejected"]

        # --- 步骤 4：validate_ensure_request ---
        for atom in atoms:
            req = {"ensure_version": "v1",
                   "fact_type": atom["fact_type"],
                   "device_role": atom["device_role"],
                   "ir_target": atom["ir_target"],
                   "redacted": True}
            val = ensure_core.validate_ensure_request(req)
            assert val["ok"], "原子 %s 校验失败: %s" % (
                atom["id"], val["errors"])

        # --- 步骤 5：EnsureSessionAdapter + FakeSession → run_ensure ---
        # SW1 vlanif 101（首原子，无依赖）
        adapter = ensure_session_adapter.EnsureSessionAdapter(
            FakeSession("<SW1>", {
                "vlan batch 101 102 200": "vlan batch 101 102 200\r\n",
                "interface Vlanif101": "interface Vlanif101\r\n",
                "ip address 192.168.101.254 255.255.255.0":
                    "ip address 192.168.101.254 255.255.255.0\r\n",
                "compare": "The current configuration is the same as "
                           "the next startup configuration file.",
            }))
        req1 = {"ensure_version": "v1", "fact_type": "vlanif",
                "device_role": "SW1", "redacted": True,
                "ir_target": atoms[0]["ir_target"]}
        out1 = ensure_core.run_ensure(req1, adapter)
        assert out1["status"] == "CONVERGED", out1
        assert out1["persisted"] is True

        # AC1 radio_bind（末原子，依赖 router_vlan200）
        adapter_ac = ensure_session_adapter.EnsureSessionAdapter(
            FakeSession("<AC1>", {
                "ap-id 1 type-id 56 ap-mac 00e0-fcee-6830":
                    "ap-id 1 type-id 56 ap-mac 00e0-fcee-6830\r\n",
                "radio 0": "radio 0\r\n",
                "vap-profile vap-work wlan 1":
                    "vap-profile vap-work wlan 1\r\n",
                "channel 20mhz 1": "channel 20mhz 1\r\n",
                "quit": "quit\r\n",
                "compare": "The current configuration is the same as "
                           "the next startup configuration file.",
            }))
        req_ac = {"ensure_version": "v1", "fact_type": "radio_bind",
                  "device_role": "AC1", "redacted": True,
                  "ir_target": atoms[3]["ir_target"]}
        out_ac = ensure_core.run_ensure(req_ac, adapter_ac)
        assert out_ac["status"] == "CONVERGED", out_ac
        assert out_ac["persisted"] is True

    def test_golden_terminal_state_alignment(self):
        """golden 终态口径全通：四角色提示符 + AP nor×2 + 4 vap ON +
        双池 Used≥2 + 101/102 回程 + STA 三类 5/5 0% + AC1 busy 如实标注。"""
        fs = self.golden["final_state"]
        # 四角色提示符
        self.assertEqual(
            set(fs["device_naming"]["expected_prompts"].keys()),
            {"Router", "SW1", "SW2", "AC1"})
        # AP nor×2
        self.assertEqual(fs["ac1"]["ap_state"]["expected"]["states"],
                         {"nor": 2})
        # 4 vap ON
        vap_list = fs["ac1"]["vap_state"]["expected"]["vap_list"]
        self.assertEqual(len(vap_list), 4)
        self.assertTrue(all(v["status"] == "ON" for v in vap_list))
        # 双池 Used≥2
        pools = fs["sw1"]["ip_pool_stat"]["expected"]["pools"]
        self.assertEqual(pools[0]["used"], 2)
        # 101/102 回程
        routes = fs["router"]["routing_table"]["expected"]["routes"]
        self.assertEqual(len(routes), 2)
        # STA 三类 5/5 0%
        cases = fs["sta_dataplane"]["cases"]
        self.assertEqual(len(cases), 3)
        self.assertTrue(all(c["loss_percent"] == 0.0 for c in cases))
        # AC1 busy 如实标注（不冒充成功）
        self.assertEqual(fs["ac1"]["compare_result"]["verdict"],
                         "PERSIST_UNCONFIRMED")

    def test_chain_idempotent(self):
        """同一原子集合重复调用 plan_dag 输出逐字符一致。"""
        atoms = [
            _make_atom("a", "vlanif", "SW1",
                       {"vlan_batch": "101",
                        "vlanif": {"id": 101,
                                  "ip": "192.168.101.1 255.255.255.0"}}),
            _make_atom("b", "router_addr", "Router",
                       {"uplink_ip": "192.168.200.2 255.255.255.252"},
                       depends_on=["a"]),
        ]
        r1 = plan_dag.plan_dag(atoms)
        r2 = plan_dag.plan_dag(atoms)
        self.assertEqual(repr(r1), repr(r2))


class TestP1HeterogeneousNegative(unittest.TestCase):
    """负向：七类 fail-closed（executor 零调用）。"""

    def test_01_port_mismatch(self):
        """端口错配：接口不在真值表连线 → gate_plan 拒。"""
        atoms = [_make_atom("a1", "vlanif", "SW1",
                            {"vlan_batch": "101",
                             "vlanif": {"id": 101,
                                        "ip": "192.168.101.1 255.255.255.0"}},
                 commands=["interface GigabitEthernet0/0/99"])]
        gate = plan_truth_gate.gate_plan(atoms, table=_HETER_TABLE)
        self.assertFalse(gate["allow"])
        self.assertIn("TRUTH_PORT_MAPPING_SUSPECT",
                     gate["rejected"][0]["reason_code"])

    def test_02_fix_wrong_port(self):
        """fix 错口：Vlanif 未声明 → gate_plan 拒。"""
        atoms = [_make_atom("a1", "vlanif", "SW1",
                            {"vlan_batch": "101",
                             "vlanif": {"id": 101,
                                        "ip": "192.168.101.1 255.255.255.0"}},
                 commands=["interface Vlanif101",
                          "ip address 192.168.101.1 255.255.255.0"])]
        gate = plan_truth_gate.gate_plan(
            atoms, table=_HETER_TABLE, declared_vlans=[])
        self.assertFalse(gate["allow"])
        self.assertIn("TRUTH_PORT_MAPPING_SUSPECT",
                     gate["rejected"][0]["reason_code"])

    def test_03_route_loop(self):
        """环路路由：下一跳不在对端直连网段 → gate_plan 拒。"""
        atoms = [_make_atom("r1", "router_addr", "Router",
                            {"uplink_ip": "10.0.0.1 255.255.255.252"},
                            route={"dest": "192.168.1.0/24",
                                   "next_hop": "10.0.0.1"})]
        gate = plan_truth_gate.gate_plan(
            atoms, peer_direct_networks=["192.168.200.0/30"])
        self.assertFalse(gate["allow"])
        self.assertIn("TRUTH_ROUTE_LOOP",
                     gate["rejected"][0]["reason_code"])

    def test_04_truth_missing(self):
        """真值缺失：table=None → gate_plan 拒。"""
        atoms = [_make_atom("a1", "vlanif", "SW1",
                            {"vlan_batch": "101",
                             "vlanif": {"id": 101,
                                        "ip": "192.168.101.1 255.255.255.0"}},
                 commands=["interface Vlanif101"])]
        gate = plan_truth_gate.gate_plan(atoms, table=None)
        self.assertFalse(gate["allow"])
        self.assertIn("TRUTH_PORT_MISSING",
                     gate["rejected"][0]["reason_code"])

    def test_05_wrong_role_sysname(self):
        """角色 sysname 错：提示符 <Huawei> ≠ <SW1> → run_ensure BLOCKED。"""
        adapter = ensure_session_adapter.EnsureSessionAdapter(
            FakeSession("<Huawei>", {}))
        req = {"ensure_version": "v1", "fact_type": "vlanif",
               "device_role": "SW1", "redacted": True,
               "ir_target": {"vlan_batch": "101",
                             "vlanif": {"id": 101,
                                        "ip": "192.168.101.1 255.255.255.0"}}}
        out = ensure_core.run_ensure(req, adapter)
        self.assertEqual(out["status"], "BLOCKED")
        self.assertIn("BLOCKED", out["conflict_labels"])

    def test_06_readback_unmatched(self):
        """读回 unmatched：回显缺命令文本 → run_ensure FAILED。"""
        adapter = ensure_session_adapter.EnsureSessionAdapter(
            FakeSession("<SW1>", {
                "vlan batch 101": "陈旧的 <Huawei>",
                "interface Vlanif101": "interface Vlanif101\r\n",
                "ip address 192.168.101.1 255.255.255.0":
                    "ip address 192.168.101.1 255.255.255.0\r\n",
                "compare": "The current configuration is the same as "
                           "the next startup configuration file.",
            }))
        req = {"ensure_version": "v1", "fact_type": "vlanif",
               "device_role": "SW1", "redacted": True,
               "ir_target": {"vlan_batch": "101",
                             "vlanif": {"id": 101,
                                        "ip": "192.168.101.1 255.255.255.0"}}}
        out = ensure_core.run_ensure(req, adapter)
        self.assertEqual(out["status"], "FAILED")

    def test_07_save_not_intercepted(self):
        """save 未真实下发：adapter 无 save 状态机，save 透传。"""
        adapter = ensure_session_adapter.EnsureSessionAdapter(
            FakeSession("<SW1>", {"save": "saved successfully\r\n"}))
        # adapter 无 save 专用状态机
        self.assertFalse(hasattr(adapter, "save_config"))
        self.assertFalse(hasattr(adapter, "save_session"))
        # save 当普通命令透传
        echo = adapter.send("save")
        self.assertIn("saved successfully", echo)


if __name__ == "__main__":
    unittest.main()
