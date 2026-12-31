# -*- coding: utf-8 -*-
""" 证据裁剪器测试（离线，不依赖 eNSP / 外网 / LLM）。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import evidence_compactor  # noqa: E402


def _evidence(extra=None):
    ev = {
        "findings": [{
            "device": "R1",
            "severity": "high",
            "evidence_commands": ["display version"],
            "evidence_snippet": "邻居 Down ×2",
            "evidence_sha256": "b" * 64,
        }],
        "diff_summary": "保护段新增 vlan 100",
        "topology_subgraph": {
            "devices": [{"name": "R1", "role": ["router"]}],
            "links": [{"name": "link-1"}],
        },
    }
    if isinstance(extra, dict):
        ev.update(extra)
    return ev


class WhitelistTestCase(unittest.TestCase):
    def test_no_full_config_no_secrets(self):
        out = evidence_compactor.compact(
            _evidence({"config_text": "interface GE0/0/0",
                       "password": "supersecret123",
                       "md5_hash": "d41d8cd98f00b204e9800998ecf8427e",
                       "findings": [{
                           "device": "R1", "severity": "high",
                           "secret_community": "r0",
                           "evidence_snippet": "x" * 900,
                           "evidence_sha256": "a" * 64,
                           "unknown_field": "drop-me"}]}))
        ctx = out["context"]
        blob = repr(ctx)
        for banned in ("supersecret123", "r0", "config_text",
                      "interface GE0/0/0", "unknown_field", "md5_hash",
                      "secret_community", "x" * 401):
            self.assertNotIn(banned, blob)
        # 白名单字段保留
        self.assertEqual(ctx["findings"][0]["device"], "R1")
        self.assertEqual(len(ctx["findings"][0]["evidence_snippet"]),
                         400)  # 截断

    def test_unknown_fields_dropped(self):
        out = evidence_compactor.compact(
            _evidence({"mystery": 1, "findings": [{
                "device": "R1", "severity": "low",
                "evidence_commands": ["display version"],
                "evidence_snippet": "s",
                "evidence_sha256": "c" * 64,
                "junk": "x"}]}))
        self.assertNotIn("mystery", out["context"])
        f = out["context"]["findings"][0]
        self.assertEqual(set(f.keys()),
                         {"device", "severity", "evidence_commands",
                          "evidence_snippet", "evidence_sha256"})

    def test_empty_evidence_rejected(self):
        with self.assertRaises(evidence_compactor.CompactorError):
            evidence_compactor.compact("not-a-dict")


class BudgetTestCase(unittest.TestCase):
    def test_single_cap_exceeded(self):
        c = evidence_compactor.EvidenceCompactor(token_cap=10)
        out = c.compact(_evidence())
        self.assertTrue(out["budget_exceeded"])
        self.assertIn("单次", out["reason"])
        self.assertIsNone(out["context"])

    def test_daily_budget_exceeded(self):
        # 单次 78 token；预算 120：第一次通过、第二次超限
        c = evidence_compactor.EvidenceCompactor(
            token_cap=1500, daily_budget=120)
        first = c.compact(_evidence(), device="R1")
        second = c.compact(
            _evidence({"diff_summary": "保护段新增 vlan 101"}),
            device="R1")
        self.assertFalse(first["budget_exceeded"])
        self.assertTrue(second["budget_exceeded"])
        self.assertIn("每日", second["reason"])

    def test_daily_budget_per_device(self):
        c = evidence_compactor.EvidenceCompactor(
            token_cap=1500, daily_budget=300)
        a = c.compact(_evidence(), device="R1")
        b = c.compact(_evidence(), device="R2")
        self.assertFalse(a["budget_exceeded"])
        self.assertFalse(b["budget_exceeded"])  # R2 独立计数


class CacheTestCase(unittest.TestCase):
    def test_cache_hit_dedup(self):
        c = evidence_compactor.EvidenceCompactor()
        first = c.compact(_evidence())
        second = c.compact(_evidence())
        self.assertFalse(first["cache_hit"])
        self.assertTrue(second["cache_hit"])
        self.assertEqual(first["evidence_hash"],
                         second["evidence_hash"])

    def test_cache_key_is_canonical_hash(self):
        a = evidence_compactor.compact(_evidence())
        b = evidence_compactor.compact(_evidence())
        self.assertEqual(a["evidence_hash"], b["evidence_hash"])


if __name__ == "__main__":
    unittest.main()
