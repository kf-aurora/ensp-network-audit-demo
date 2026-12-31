# -*- coding: utf-8 -*-
"""WP-V4-2/3 单测：趋势统计口径 + 只读 REST API（零设备写）。

覆盖（对照审定方案 + 放行裁定硬条件）：
- 趋势口径：KB 增长 / promote 审批链 / 巡检 verdict 分布 / stale /
  按日时序（真实数据合成；无数据如实报空）；
- REST 鉴权：缺/错 Key 401、对 Key 200（health 也鉴权）；
- 写端点零暴露：POST/PUT/DELETE/PATCH/OPTIONS 一律 405、未知路径 404、
  GET 带 body 400、写链路径不在路由表内；
- Key 纪律：access_log 无 Key 明文；
- 并发硬条件：双线程并发 trends 端点不触发 sqlite 错误、全 200；
- 非环回绑定拒启动 / 缺 Key 拒启动（fail-closed）；
- 静态扫描：rest_api 不 import executor/auto_dispatch/transport。
"""
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import rest_api, trend_stats  # noqa: E402

KEY = "test-key-0123456789abcdef"
BAD_KEY = "wrong-key"


class _ServerMixin(unittest.TestCase):
    """起真实 ThreadingHTTPServer（端口 0 取实际端口）。"""

    @classmethod
    def setUpClass(cls):
        cls.server = rest_api.build_server(
            host="127.0.0.1", port=0, api_key=KEY)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path, key=KEY, method="GET", body=None):
        url = "http://127.0.0.1:%d%s" % (self.port, path)
        headers = {}
        if key is not None:
            headers["Authorization"] = "Bearer %s" % key
        data = json.dumps(body).encode("utf-8") if body is not None \
            else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(
                    resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))


class TestAuthAndRoutes(_ServerMixin):
    """鉴权 + 路由表 + 写拦截负向集。"""

    def test_health_requires_auth(self):
        self.assertEqual(self._get("/api/v1/health", key=None)[0], 401)
        self.assertEqual(self._get("/api/v1/health", key=BAD_KEY)[0], 401)
        status, body = self._get("/api/v1/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_all_read_routes_200(self):
        for path in ("/api/v1/inspection/batches",
                     "/api/v1/diagnosis/batch/whatever",
                     "/api/v1/fault_kb",
                     "/api/v1/trends/summary",
                     "/api/v1/trends/inspections",
                     "/api/v1/trends/promotions",
                     "/api/v1/topology"):
            status, _ = self._get(path)
            self.assertEqual(status, 200, path)

    def test_write_methods_rejected_405(self):
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
            for path in ("/api/v1/health", "/api/v1/trends/summary"):
                status, body = self._get(path, method=method)
                self.assertEqual(status, 405, "%s %s" % (method, path))
                self.assertIn("METHOD_NOT_ALLOWED", body["error"])

    def test_unknown_path_404(self):
        status, body = self._get("/api/v1/secret/keys")
        self.assertEqual(status, 404)
        self.assertIn("不存在", body["message"])

    def test_get_with_body_rejected_400(self):
        status, _ = self._get("/api/v1/health", body={"x": 1})
        self.assertEqual(status, 400)

    def test_head_allowed(self):
        url = "http://127.0.0.1:%d/api/v1/health" % self.port
        req = urllib.request.Request(url, method="HEAD",
                                     headers={"Authorization":
                                              "Bearer %s" % KEY})
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 200)


class TestKeyDiscipline(_ServerMixin):
    """Key 纪律：access_log 无 Key 明文。"""

    def test_key_not_in_access_log(self):
        for _ in range(3):
            self._get("/api/v1/trends/summary")
            self._get("/api/v1/health", key=BAD_KEY)
        for line in self.server.access_log:
            self.assertNotIn(KEY, line)
            self.assertNotIn(BAD_KEY, line)


class TestConcurrencyHardCondition(_ServerMixin):
    """审定硬条件：双线程并发 trends 端点不触发 sqlite 错误。"""

    def test_concurrent_trends_requests(self):
        errors = []

        def worker():
            try:
                for _ in range(10):
                    for path in ("/api/v1/trends/inspections",
                                "/api/v1/trends/summary",
                                "/api/v1/inspection/batches"):
                        status, _ = self._get(path)
                        if status != 200:
                            errors.append((path, status))
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


class TestBuildServerGuards(unittest.TestCase):
    """fail-closed 启动守卫。"""

    def test_non_loopback_rejected(self):
        with self.assertRaises(ValueError):
            rest_api.build_server(host="0.0.0.0", port=0, api_key=KEY)

    def test_missing_key_rejected(self):
        with self.assertRaises(ValueError):
            rest_api.build_server(host="127.0.0.1", port=0, api_key="")


class TestStaticWriteIsolation(unittest.TestCase):
    """写面隔离静态扫描：rest_api 不 import 写链模块。"""

    def test_no_write_chain_imports(self):
        src = (ROOT / "core" / "rest_api.py").read_text(encoding="utf-8")
        import re
        for mod in ("executor", "auto_dispatch", "transport",
                    "workflow", "proposal"):
            pat = re.compile(r"^\s*(import|from)\s+.*\b%s\b" % mod,
                             re.MULTILINE)
            self.assertIsNone(pat.search(src),
                             "rest_api 不得 import 写链模块 %s" % mod)


class TestTrendStatsRealData(unittest.TestCase):
    """趋势口径真实数据（合成 SQLite + promote_log + KB 副本）。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "wf.sqlite"
        conn = sqlite3.connect(str(self.db))
        conn.executescript("""
        CREATE TABLE inspection_batches (
            batch_id TEXT PRIMARY KEY, triggered_by TEXT NOT NULL,
            started_at TEXT NOT NULL, ended_at TEXT, device_set TEXT NOT NULL,
            command_set TEXT NOT NULL, verdict_counts TEXT NOT NULL,
            drift_verdict TEXT NOT NULL, config_hashes TEXT,
            evidence_dir TEXT, report_path TEXT, stale INTEGER NOT NULL
            DEFAULT 0, scheduler_meta TEXT, mcp_bulk_read_policy TEXT);
        CREATE TABLE inspection_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id TEXT NOT NULL,
            report_format TEXT NOT NULL, report_path TEXT NOT NULL,
            generated_at TEXT NOT NULL);
        CREATE TABLE proposals (id INTEGER PRIMARY KEY, status TEXT,
                                risk TEXT);
        """)
        conn.execute(
            "INSERT INTO inspection_batches VALUES"
            "('b-20261227-1','manual','2026-12-27T08:00:00Z',NULL,"
            "'AR2','cmd','{\"error\": 1, \"warning\": 2}','STATIC_DEVIATION',"
            "NULL,NULL,NULL,0,NULL,NULL)")
        conn.execute(
            "INSERT INTO inspection_batches VALUES"
            "('b-20261226-1','scheduler','2026-12-26T08:00:00Z',NULL,"
            "'AR2','cmd','{\"warning\": 1}','STATIC_OK',NULL,NULL,NULL,"
            "1,NULL,NULL)")
        conn.execute(
            "INSERT INTO inspection_reports(batch_id, report_format,"
            " report_path, generated_at) VALUES"
            "('b-20261227-1','markdown','reports/x.md','2026-12-27T08:05:00Z')")
        conn.execute("INSERT INTO proposals(id, status, risk) "
                     "VALUES(1,'approved','low'),(2,'draft','high')")
        conn.commit()
        conn.close()
        self.log = Path(self.tmp.name) / "promote_log"
        self.log.mkdir()
        (self.log / "promote_20261226T101500Z.json").write_text(
            json.dumps({"event": "knowledge_promotion", "fault_id": "F034",
                        "approved_by": "KF-aurora",
                        "promoted_at": "2026-12-26T10:15:00Z",
                        "evidence_hash": "a" * 64,
                        "regression_check": "PASS"}), encoding="utf-8")
        (self.log / "promote_20261227T090000Z.json").write_text(
            json.dumps({"event": "knowledge_promotion", "fault_id": "F035",
                        "approved_by": "KF-aurora",
                        "promoted_at": "2026-12-27T09:00:00Z",
                        "evidence_hash": "b" * 64,
                        "regression_check": "PASS"}), encoding="utf-8")
        self.kb = Path(self.tmp.name) / "kb.yaml"
        self.kb.write_text(
            "entries:\n"
            "  - fault_id: F033\n    title: old\n"
            "  - fault_id: F034\n    title: new\n"
            "    promoted_at: '2026-12-26T10:15:00Z'\n"
            "    approved_by: KF-aurora\n"
            "    symptom_signature: {assertions: [{field: facts.x,"
            " op: eq, value: 1}]}\n",
            encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_inspection_trends_caliber(self):
        out = trend_stats.inspection_trends(str(self.db))
        self.assertEqual(out["batches"], 2)
        self.assertEqual(out["verdict_totals"], {"error": 1, "warning": 3})
        self.assertEqual(out["drift_dist"],
                         {"STATIC_DEVIATION": 1, "STATIC_OK": 1})
        self.assertEqual(out["stale_batches"], 1)
        self.assertEqual(out["stale"], True)
        self.assertEqual(out["daily_series"],
                         [{"date": "2026-12-26", "batches": 1, "errors": 0},
                          {"date": "2026-12-27", "batches": 1,
                           "errors": 1}])

    def test_promotion_events_chain(self):
        out = trend_stats.promotion_events(str(self.log))
        self.assertEqual(out["total"], 2)
        self.assertTrue(out["regression_all_pass"])
        self.assertEqual(out["events"][0]["fault_id"], "F034")
        self.assertEqual(out["events"][0]["approved_by"], "KF-aurora")

    def test_kb_growth_caliber(self):
        out = trend_stats.kb_stats(str(self.kb))
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["signature_entries"], 1)
        self.assertEqual(out["legacy_entries"], 1)
        self.assertEqual(out["monthly_histogram"], {"2026-12": 1})

    def test_summary_aggregates(self):
        out = trend_stats.summary(str(self.db), str(self.kb), str(self.log))
        self.assertEqual(out["kb"]["total"], 2)
        self.assertEqual(out["promotions"]["total"], 2)
        self.assertEqual(out["inspections"]["batches"], 2)
        self.assertEqual(out["workflow"]["proposals"]["total"], 2)
        self.assertEqual(out["workflow"]["proposals"]["dist"]["approved"], 1)

    def test_empty_data_honest(self):
        empty_db = Path(self.tmp.name) / "empty.sqlite"
        empty_db.touch()
        out = trend_stats.inspection_trends(str(empty_db))
        self.assertEqual(out["batches"], 0)
        self.assertIn("（如实）", out["note"])
        out2 = trend_stats.promotion_events(str(self.log / "nope"))
        self.assertEqual(out2["total"], 0)
        self.assertIn("（如实）", out2["note"])

    def test_list_batches_and_reports(self):
        out = trend_stats.list_batches(str(self.db), limit=10)
        self.assertEqual(out["total"], 2)
        ids = {b["batch_id"] for b in out["batches"]}
        self.assertIn("b-20261227-1", ids)
        br = trend_stats.list_batches(str(self.db),
                                      batch_id="b-20261227-1")
        self.assertEqual(br["total"], 1)
        self.assertEqual(br["batches"][0]["report_paths"][0]
                         ["report_format"], "markdown")
        rep = trend_stats.batch_reports("b-20261227-1", str(self.db))
        self.assertEqual(len(rep["reports"]), 1)
        missing = trend_stats.batch_reports("no-such-batch")
        self.assertEqual(missing["reports"], [])
        self.assertIn("无已存储报告", missing["note"])

    def test_fault_kb_entries_filter(self):
        out = trend_stats.fault_kb_entries(None, str(self.kb))
        self.assertEqual(len(out["entries"]), 2)
        one = trend_stats.fault_kb_entries("F034", str(self.kb))
        self.assertEqual(len(one["entries"]), 1)
        self.assertEqual(one["entries"][0]["fault_id"], "F034")
        self.assertTrue(one["entries"][0]["signature"])


if __name__ == "__main__":
    unittest.main()
