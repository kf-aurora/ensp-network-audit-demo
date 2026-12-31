# -*- coding: utf-8 -*-
"""渲染参数派生规则回归测试（需求方 2026-12-26 裁定，WP-D1）。

覆盖：
- 静态路由下一跳一律从真值 runtime_verified 派生——对端在其链路条目
  （peer == dev）里记录的自身接口 IP；
- dev 侧与对端侧须双向实测（runtime_verified），缺一 fail-closed；
- 提取不到（未实测 / 歧义 / 交叉验证失败）→ fail-closed UNSUPPORTED；
- 猜测值场景（.1/.2 尾号默认值）必须被拦，绝不允许进入渲染参数；
- kind=static_route 变更项 → 派生成功才 executable=true；
- kind=import_route：动作含字面 import-route static 且进程号提取到 →
  WP-TMPL 模板候选（isis_import_static_v1）；否则方向项 fail-closed。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import plan_candidates  # noqa: E402


def _truth():
    """lab6 真值最小镜像（runtime_verified 口径）。

    数据口径：链路条目的 actual_ip 是**本端设备**接口 IP；
    AR4 GE0/0/1=10.10.48.4，AR8 GE0/0/0=10.10.48.8（真机实测）。
    """
    return {
        "devices": {
            "AR4": {
                "links": [
                    {"local": "GE0/0/0", "peer": "AR2",
                     "subnet": "10.10.24.0/24"},
                    {"local": "GE0/0/1", "peer": "AR8",
                     "subnet": "10.10.48.0/24",
                     "actual_ip": "10.10.48.4",
                     "ip_status": "runtime_verified_2026-12-26"},
                    {"local": "GE0/0/2", "peer": "PC1",
                     "subnet": "192.168.80.0/24"},
                ],
                "static_routes_declared": [
                    {"prefix": "192.168.8.0/24",
                     "intent": "静态路由引入 IS-IS（import-route static）"},
                ],
            },
            "AR8": {
                "links": [
                    {"local": "GE0/0/0", "peer": "AR4",
                     "subnet": "10.10.48.0/24",
                     "actual_ip": "10.10.48.8",
                     "ip_status": "runtime_verified_2026-12-26"},
                    {"local": "GE0/0/1", "peer": "PC3",
                     "subnet": "192.168.8.0/24"},
                ],
                "static_routes_declared": [
                    {"prefix": "default (0.0.0.0/0)",
                     "intent": "默认路由指向 AR4"},
                ],
            },
        },
    }


class TestDeriveStaticRouteParams(unittest.TestCase):
    """派生规则：成功路径 + 全部 fail-closed 路径。"""

    def test_ar8_default_route_derives_peer_next_hop(self):
        """AR8 默认路由：下一跳 = AR4 条目里的 10.10.48.4（不是 AR8 自己的 .8）。"""
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "0.0.0.0/0", _truth())
        self.assertIsNone(err)
        self.assertEqual(params["device"], "AR8")
        self.assertEqual(params["dest_network"], "0.0.0.0 0.0.0.0")
        self.assertEqual(params["next_hop"], "10.10.48.4")

    def test_ar4_static_route_derives_peer_next_hop(self):
        """AR4 到 192.168.8.0/24：下一跳 = AR8 条目里的 10.10.48.8。"""
        params, err = plan_candidates.derive_static_route_params(
            "AR4", "192.168.8.0/24", _truth())
        self.assertIsNone(err)
        self.assertEqual(params["dest_network"],
                         "192.168.8.0 255.255.255.0")
        self.assertEqual(params["next_hop"], "10.10.48.8")

    def test_cross_check_passes_with_collected_iface_ip(self):
        """采集配置交叉验证通过 → derivation_source=config_cross_verified。"""
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "0.0.0.0/0", _truth(),
            {"AR8": {"ge0/0/0": ["10.10.48.8"]}})
        self.assertIsNone(err)
        self.assertEqual(params["next_hop"], "10.10.48.4")
        self.assertEqual(params["derivation_source"], "config_cross_verified")

    def test_guessed_value_scenario_must_be_blocked(self):
        """猜测值场景：dev 侧 actual_ip 缺失 → fail-closed，绝不猜 .1/.2。"""
        truth = _truth()
        # AR8 侧链路无 actual_ip（未实测）
        truth["devices"]["AR8"]["links"][0] = {
            "local": "GE0/0/0", "peer": "AR4", "subnet": "10.10.48.0/24"}
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "0.0.0.0/0", truth)
        self.assertIsNone(params)
        self.assertIn("NEXT_HOP_UNDERIVED", str(err))
        # 渲染参数里不得出现任何猜测尾号
        self.assertNotIn("10.10.48.1", str(err))
        self.assertNotIn("10.10.48.2", str(err))

    def test_peer_side_unverified_blocked(self):
        """对端条目未实测（peer 侧无 runtime_verified）→ fail-closed。"""
        truth = _truth()
        # AR4 侧条目降级为 needs_confirm（AR8 默认路由派生被拦）
        truth["devices"]["AR4"]["links"][1] = {
            "local": "GE0/0/1", "peer": "AR8", "subnet": "10.10.48.0/24",
            "actual_ip": "10.10.48.4", "ip_status": "needs_confirm"}
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "0.0.0.0/0", truth)
        self.assertIsNone(params)
        self.assertIn("NEXT_HOP_UNDERIVED", str(err))

    def test_ambiguous_next_hop_blocked(self):
        """默认路由存在多个双向实测路由器链路 → 歧义 fail-closed。"""
        truth = _truth()
        truth["devices"]["AR2"] = {
            "links": [
                {"local": "GE0/0/0", "peer": "AR8",
                 "subnet": "10.10.28.0/24",
                 "actual_ip": "10.10.28.2",
                 "ip_status": "runtime_verified_2026-12-26"},
            ],
        }
        truth["devices"]["AR8"]["links"].append({
            "local": "GE0/0/2", "peer": "AR2", "subnet": "10.10.28.0/24",
            "actual_ip": "10.10.28.8",
            "ip_status": "runtime_verified_2026-12-26"})
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "0.0.0.0/0", truth)
        self.assertIsNone(params)
        self.assertIn("NEXT_HOP_AMBIGUOUS", str(err))

    def test_cross_check_failure_blocked(self):
        """采集配置中无同网段接口 IP → 交叉验证失败 fail-closed。"""
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "0.0.0.0/0", _truth(),
            {"AR8": {"ge0/0/1": ["192.168.8.1"]}})
        self.assertIsNone(params)
        self.assertIn("IFACE_CROSS_CHECK_FAILED", str(err))

    def test_invalid_dest_prefix_blocked(self):
        """非法目的网段 → fail-closed。"""
        params, err = plan_candidates.derive_static_route_params(
            "AR8", "not-a-prefix", _truth())
        self.assertIsNone(params)
        self.assertIn("DEST_NETWORK_UNDERIVED", str(err))

    def test_device_not_in_truth_blocked(self):
        """设备不在真值 → fail-closed。"""
        params, err = plan_candidates.derive_static_route_params(
            "AR99", "0.0.0.0/0", _truth())
        self.assertIsNone(params)
        self.assertIn("DEVICE_NOT_IN_TRUTH", str(err))


class TestCandidatesFromDiagnosisStatic(unittest.TestCase):
    """candidates_from_diagnosis：static_route / import_route 分支。"""

    def _diag(self, items, procs=None, prefix_names=None):
        return {
            "analysis": {
                "change_items": items,
                "device_iface_ips": {
                    "AR8": {"ge0/0/0": ["10.10.48.8"]},
                    "AR4": {"ge0/0/1": ["10.10.48.4"]},
                },
                "device_procs": procs or {},
                "device_prefix_names": prefix_names or {},
            },
            "evidence_hashes": {},
        }

    def test_static_route_item_becomes_executable_candidate(self):
        """派生成功 → executable=true 候选，命令含实测下一跳（对端 IP）。"""
        diag = self._diag([{
            "device": "AR8", "kind": "static_route",
            "action": "补齐回程默认路由",
            "reason": "回程缺失", "risk": "medium",
            "requires_confirm": False,
        }])
        cands = plan_candidates.candidates_from_diagnosis(
            diag, _truth())
        executable = [c for c in cands if c.get("executable")]
        self.assertEqual(len(executable), 1)
        cand = executable[0]
        self.assertEqual(cand["strategy_id"], "static-AR8")
        self.assertIn("ip route-static 0.0.0.0 0.0.0.0 10.10.48.4",
                      cand["estimated_commands"])
        binding = cand["execution_binding"]
        self.assertEqual(binding["device"], "AR8")
        self.assertEqual(binding["params_derivation"]["next_hop"],
                         "10.10.48.4")

    def test_static_route_item_blocked_when_underived(self):
        """下一跳提取不到 → 方向项 fail-closed，不产可执行候选。"""
        truth = _truth()
        truth["devices"]["AR8"]["links"][0] = {
            "local": "GE0/0/0", "peer": "AR4", "subnet": "10.10.48.0/24"}
        diag = self._diag([{
            "device": "AR8", "kind": "static_route",
            "action": "补齐回程默认路由",
            "reason": "回程缺失", "risk": "medium",
            "requires_confirm": False,
        }])
        cands = plan_candidates.candidates_from_diagnosis(diag, truth)
        self.assertFalse(any(c.get("executable") for c in cands))
        reasons = " ".join(c.get("unsupported_reason", "")
                           for c in cands)
        self.assertIn("fail-closed", reasons)

    def test_import_route_item_non_static_action_direction_only(self):
        """动作文本不含字面 import-route static → 方向项 fail-closed。"""
        diag = self._diag([{
            "device": "AR4", "kind": "import_route",
            "action": "将静态路由 192.168.8.0/24 引入 IS-IS",
            "reason": "未进入路由域", "risk": "high",
            "requires_confirm": False,
        }])
        cands = plan_candidates.candidates_from_diagnosis(
            diag, _truth())
        self.assertFalse(any(c.get("executable") for c in cands))
        reasons = " ".join(c.get("unsupported_reason", "")
                           for c in cands)
        self.assertIn("非 static 引入", reasons)

    def test_import_route_static_becomes_executable_candidate(self):
        """WP-TMPL：动作含字面 import-route static + 进程号提取到
        → executable=true 候选（命令来自模板渲染，非自由 CLI）。"""
        diag = self._diag([{
            "device": "AR4", "kind": "import_route",
            "action": "AR4 import-route static 192.168.8.0/24",
            "reason": "未进入路由域", "risk": "high",
            "requires_confirm": False,
        }], procs={"AR4": "1"})
        cands = plan_candidates.candidates_from_diagnosis(
            diag, _truth())
        executable = [c for c in cands if c.get("executable")]
        self.assertEqual(len(executable), 1)
        cand = executable[0]
        self.assertEqual(cand["template_id"], "isis_import_static_v1")
        self.assertIn("import-route static filter-policy ip-prefix "
                      "isis_import_static_AR4",
                      " ".join(cand["estimated_commands"]))
        self.assertIn("undo import-route static", cand["rollback"])

    def test_isis_route_leak_branch_unchanged(self):
        """isis_route_leak 分支回归：参数缺失仍降级方向项。"""
        diag = self._diag([{
            "device": "AR3", "kind": "isis_route_leak",
            "action": "配置 L1→L2 路由渗透并放行 192.168.8.0/24",
            "reason": "x", "risk": "high",
            "requires_confirm": False,
        }])
        cands = plan_candidates.candidates_from_diagnosis(
            diag, _truth())
        # AR3 不在测试 truth 中 → 方向项降级
        self.assertFalse(any(c.get("executable") for c in cands))


if __name__ == "__main__":
    unittest.main()
