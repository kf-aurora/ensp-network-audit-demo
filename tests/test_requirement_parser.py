# -*- coding: utf-8 -*-
"""Phase 5 需求解析测试：NL → v2 草稿、字段白名单、TODO_CONFIRM、
校验修正闭环、人工确认边界。全部离线（fake provider，不接真实 LLM）。"""
import tempfile
import unittest
from pathlib import Path

from core import requirement_parser as rp

GOOD_YAML = """
network_meta: {name: demo, version: v2}
devices:
  - {name: R1, vendor: huawei-vrp}
  - {name: R2, vendor: huawei-vrp}
links:
  - name: L1
    link_type: p2p
    endpoint_a: {device: R1, interface: GE0/0/0}
    endpoint_b: {device: R2, interface: GE0/0/0}
    ip_a: 10.0.0.1/30
    ip_b: 10.0.0.2/30
"""

BAD_IP_YAML = """
network_meta: {name: demo, version: v2}
devices:
  - {name: R1, vendor: huawei-vrp}
  - {name: R2, vendor: huawei-vrp}
links:
  - name: L1
    link_type: p2p
    endpoint_a: {device: R1, interface: GE0/0/0}
    endpoint_b: {device: R2, interface: GE0/0/0}
    ip_a: 10.0.0.1/24
    ip_b: 10.0.0.2/30
"""


class TestParseRequirement(unittest.TestCase):
    def test_valid_nl_to_schema_draft(self):
        r = rp.parse_requirement(
            "R1 GE0/0/0 对接 R2 GE0/0/0，IP 10.0.0.1/30 对端 10.0.0.2/30",
            provider=rp.FakeLLMProvider([GOOD_YAML]))
        draft = r["draft"]
        self.assertEqual(draft["network_meta"]["version"], "v2")
        self.assertEqual([d["name"] for d in draft["devices"]],
                         ["R1", "R2"])
        self.assertEqual(draft["links"][0]["ip_a"], "10.0.0.1/30")
        self.assertEqual(r["missing_fields"], [])

    def test_missing_ip_becomes_todo_confirm(self):
        draft = rp.parse_requirement(
            "R1 GE0/0/0 对接 R2 GE0/0/0",
            provider=rp.FakeLLMProvider([GOOD_YAML]))["draft"]
        draft["links"][0]["ip_a"] = ""  # 模拟 LLM 缺失 IP
        r2 = rp.parse_requirement(
            "x", provider=rp.FakeLLMProvider([rp.dump_yaml(draft)]))
        self.assertEqual(r2["draft"]["links"][0]["ip_a"], "TODO_CONFIRM")
        self.assertTrue(any("ip_a" in m for m in r2["missing_fields"]))

    def test_unknown_fields_rejected_with_warning(self):
        bad = "network_meta: {name: x, version: v2, bogus: 1}\n" \
              "devices: [{name: R1, bogus_dev: true}]\n" \
              "links: []\n"
        r = rp.parse_requirement("x",
                                 provider=rp.FakeLLMProvider([bad]))
        self.assertIn("network_meta.bogus", r["unknown_fields"])
        self.assertIn("devices.bogus_dev", r["unknown_fields"])
        self.assertNotIn("bogus", r["draft"]["network_meta"])
        self.assertNotIn("bogus_dev", r["draft"]["devices"][0])

    def test_secrets_use_ref_not_plaintext(self):
        y = GOOD_YAML + """
bgp:
  - instance_id: 65001
    device: R1
    local_as: 65001
    peers:
      - peer_ip: 10.0.0.2
        peer_as: 65002
"""
        r = rp.parse_requirement("x",
                                 provider=rp.FakeLLMProvider([y]))
        peer = r["draft"]["bgp"][0]["peers"][0]
        self.assertEqual(peer["password_ref"], "TODO_SECRET_REF")
        text = yaml_text(r["draft"])
        self.assertIn("TODO_SECRET_REF", text)
        self.assertNotIn("secret123", text)  # 无编造明文密钥

    def test_no_cli_commands_in_draft(self):
        # Phase 5 边界：草稿不得包含设备 CLI 命令
        r = rp.parse_requirement(
            "R1 GE0/0/0 对接 R2 GE0/0/0，IP 10.0.0.1/30 对端 10.0.0.2/30",
            provider=rp.FakeLLMProvider([GOOD_YAML]))
        text = rp.dump_yaml(r["draft"])
        for cli in ("ospf 1", "system-view", "save", "vlan 10",
                    "ip route-static"):
            self.assertNotIn(cli, text)


class TestValidationLoop(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p5_plan_"))
        self.plans_root = self.tmp / "proj"

    def test_fix_one_round_then_pass(self):
        # 初始草稿 bad IP → 校验不过 → 回传修正 → good → passed（2 次修正）
        provider = rp.FakeLLMProvider([BAD_IP_YAML, GOOD_YAML])
        draft = rp.parse_requirement(
            "x", provider=rp.FakeLLMProvider([BAD_IP_YAML]))["draft"]
        out = rp.run_validation_loop(draft, "demo", str(self.plans_root),
                                     provider=provider)
        self.assertEqual(out["status"], "passed")
        self.assertEqual(out["rounds"], 2)
        self.assertEqual(out["errors"], [])
        self.assertTrue(Path(out["draft_path"]).exists())

    def test_two_rounds_still_failing_stops(self):
        provider = rp.FakeLLMProvider([BAD_IP_YAML, BAD_IP_YAML])
        draft = rp.parse_requirement(
            "x", provider=rp.FakeLLMProvider([BAD_IP_YAML]))["draft"]
        out = rp.run_validation_loop(draft, "demo2", str(self.plans_root),
                                     provider=provider)
        self.assertEqual(out["status"], "needs_human")
        self.assertEqual(out["rounds"], 2)
        self.assertTrue(out["errors"])  # 交人工
        codes = [e["code"] for e in out["errors"]]
        self.assertIn("LINK_ENDPOINT_MISMATCH", codes)

    def test_draft_written_only_to_drafts_dir(self):
        provider = rp.FakeLLMProvider([GOOD_YAML])
        draft = rp.parse_requirement(
            "x", provider=rp.FakeLLMProvider([GOOD_YAML]))["draft"]
        out = rp.run_validation_loop(draft, "demo3", str(self.plans_root),
                                     provider=provider)
        self.assertTrue((self.plans_root / "plans/v2/drafts/demo3.yaml")
                        .exists())
        # 正式目录不得存在（人工确认前）
        self.assertFalse((self.plans_root / "plans/v2/demo3.yaml").exists())


class TestPromoteBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p5_prom_"))
        self.plans_root = self.tmp / "proj"
        draft = {"network_meta": {"name": "d", "version": "v2"},
                 "devices": [], "links": []}
        rp.save_draft(draft, "draft1", str(self.plans_root))

    def test_promote_requires_human_confirm(self):
        with self.assertRaises(rp.RequirementParseError) as cm:
            rp.promote_draft("draft1", str(self.plans_root),
                             confirmed=False)
        self.assertIn("人工确认", str(cm.exception))
        self.assertFalse((self.plans_root / "plans/v2/draft1.yaml").exists())

    def test_promote_after_confirm(self):
        dst = rp.promote_draft("draft1", str(self.plans_root),
                               confirmed=True)
        self.assertTrue(dst.exists())
        self.assertEqual(dst.parent.name, "v2")
        self.assertEqual(dst.parent.parent.name, "plans")

    def test_promoted_file_hash_matches_draft(self):
        import hashlib
        draft = {"network_meta": {"name": "d", "version": "v2"},
                 "devices": [], "links": []}
        rp.save_draft(draft, "hashcheck", str(self.plans_root))
        dst = rp.promote_draft("hashcheck", str(self.plans_root),
                               confirmed=True)
        h_draft = hashlib.sha256(
            (self.plans_root / "plans/v2/drafts/hashcheck.yaml")
            .read_bytes()).hexdigest()
        h_promoted = hashlib.sha256(dst.read_bytes()).hexdigest()
        self.assertEqual(h_draft, h_promoted)
        # 提升后草稿保留（不删除），内容一致
        self.assertTrue((self.plans_root / "plans/v2/drafts/hashcheck.yaml")
                        .exists())


def yaml_text(draft):
    import yaml
    return yaml.safe_dump(draft, allow_unicode=True)


if __name__ == "__main__":
    unittest.main()
