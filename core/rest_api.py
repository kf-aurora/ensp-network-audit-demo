# -*- coding: utf-8 -*-
"""WP-V4-3 只读 REST API（纯标准库，零第三方依赖）。

审定方案（docs/wp_v4_rest_api_proposal.md）机械保证：
- 方法白名单：仅 GET/HEAD；POST/PUT/DELETE/PATCH/OPTIONS 一律 405；
- 路径白名单：ROUTES 常量表（写链路径不在表内——不存在而非拒绝）；
- GET 携带 body → 400；非环回绑定拒启动（tools/rest_api.py 入口校验）；
- 鉴权：Authorization: Bearer <key>，hmac.compare_digest 常数时间比对，
  Key 不入日志（log_message 只记 path + status）；
- 本模块顶层不 import executor / auto_dispatch / transport（写面隔离，
  静态扫描断言在 tests/test_rest_api.py）。
"""
from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core import trend_stats  # noqa: E402  唯一依赖：只读统计模块

API_PREFIX = "/api/v1"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")

# 路由表（审定方案 §2.3；写链路径不在表内）
ROUTES = {
    "GET": {
        "/api/v1/health": "health",
        "/api/v1/inspection/batches": "inspection_batches",
        "/api/v1/diagnosis/batch/": "diagnosis_batch",
        "/api/v1/fault_kb": "fault_kb",
        "/api/v1/trends/summary": "trends_summary",
        "/api/v1/trends/inspections": "trends_inspections",
        "/api/v1/trends/promotions": "trends_promotions",
        "/api/v1/topology": "topology",
    },
    "HEAD": {
        "/api/v1/health": "health",
        "/api/v1/fault_kb": "fault_kb",
        "/api/v1/trends/summary": "trends_summary",
    },
}


class ApiError(Exception):
    """API 层结构化错误（status + code + message）。"""

    def __init__(self, status, code, message):
        super().__init__(code, message)
        self.status = status
        self.code = code
        self.message = message


def _json_bytes(payload):
    return json.dumps(payload, ensure_ascii=False,
                      default=str).encode("utf-8")


def _dispatch(method, path, query, key):
    """路由分发（纯函数；返回 (status, payload)）。"""
    if method not in ROUTES:
        raise ApiError(405, "METHOD_NOT_ALLOWED",
                       "只读 API：仅 GET/HEAD（写意图一律拒绝）")
    routes = ROUTES[method]
    name = routes.get(path)
    if name is None:
        # 前缀路由：inspection/batches/<id>、diagnosis/batch/<id>
        for prefix, n in routes.items():
            if prefix.endswith("/") and path.startswith(prefix) \
                    and len(path) > len(prefix):
                name = n
                break
    if name is None:
        raise ApiError(404, "NOT_FOUND",
                       "路径不存在（写链路径不在路由表内——不存在而非拒绝）")
    if name == "health":
        return 200, {"ok": True, "service": "ensp-readonly-api"}
    if name == "inspection_batches":
        return 200, trend_stats.list_batches(
            limit=int((query.get("limit") or ["50"])[0]),
            batch_id=(query.get("batch_id") or [""])[0] or None)
    if name == "diagnosis_batch":
        return 200, trend_stats.batch_reports(
            (query.get("batch_id") or [""])[0] or None)
    if name == "fault_kb":
        return 200, trend_stats.fault_kb_entries(
            fault_id=(query.get("fault_id") or [""])[0] or None)
    if name == "trends_summary":
        return 200, trend_stats.summary()
    if name == "trends_inspections":
        return 200, trend_stats.inspection_trends()
    if name == "trends_promotions":
        return 200, trend_stats.promotion_events(
            limit=int((query.get("limit") or ["50"])[0]))
    if name == "topology":
        return 200, trend_stats.topology_view()
    raise ApiError(500, "INTERNAL", "路由实现缺失：%s" % name)


def make_handler(api_key):
    """构造带 Key 绑定的请求处理器类（闭包注入，不入模块全局）。"""

    class _Handler(BaseHTTPRequestHandler):
        server_version = "EnspReadOnlyAPI/1.0"

        # ---- 写方法机械拦截：405（覆盖默认 501）----
        def do_POST(self):  # noqa: N802
            self._reject_write("POST")
        do_PUT = do_POST
        do_DELETE = do_POST
        do_PATCH = do_POST
        do_OPTIONS = do_POST

        def _reject_write(self, method):
            self._send(405, {"error": "METHOD_NOT_ALLOWED",
                             "message": "只读 API：%s 一律拒绝"
                                        % method,
                             "write_endpoints": 0})

        def _check_auth(self):
            header = self.headers.get("Authorization") or ""
            token = header[7:].strip() if header.startswith("Bearer ") \
                else ""
            if not token or not hmac.compare_digest(token, api_key):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Bearer realm="ensp"')
                self.send_header("Content-Type", "application/json")
                body = _json_bytes({"error": "UNAUTHORIZED",
                                    "message": "API Key 缺失或错误"})
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return False
            return True

        def _send(self, status, payload):
            body = _json_bytes(payload)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _handle(self):
            if not self._check_auth():
                return
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)
            # GET 携带 body → 400（GET 不应有 body）
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                # WP-V4-F 加固：同步读完 body 再判定 400——消除
                # ThreadingHTTPServer 异步处理竞态窗口（客户端仍在写
                # body 时服务端已回 400 → RST/断连，偶发 ERROR 重跑绿）
                try:
                    self.rfile.read(min(length, 10 * 1024 * 1024))
                except Exception:  # noqa: BLE001  读失败仍按 400 判定
                    pass
                self._send(400, {"error": "GET_BODY_NOT_ALLOWED",
                                 "message": "GET 不接受请求体"})
                return
            try:
                status, payload = _dispatch(self.command, parsed.path,
                                            query, api_key)
            except ApiError as exc:
                self._send(exc.status, {"error": exc.code,
                                        "message": exc.message})
                return
            except Exception as exc:  # noqa: BLE001  fail-closed 500
                self._send(500, {"error": "INTERNAL",
                                 "message": str(exc)})
                return
            self._send(status, payload)

        def do_GET(self):  # noqa: N802
            self._handle()

        def do_HEAD(self):  # noqa: N802
            self._handle()

        def log_message(self, fmt, *args):  # noqa: A003
            # Key 纪律：只记 method/path/status，绝不打 header
            try:
                path = urlparse(self.path).path
            except Exception:  # noqa: BLE001
                path = "?"
            self.server.access_log.append(
                "%s %s %s" % (self.command, path,
                              getattr(self, "status_code", "?")))

    return _Handler


def build_server(host=DEFAULT_HOST, port=DEFAULT_PORT, api_key=""):
    """构造 ThreadingHTTPServer（非环回绑定 fail-closed 拒绝）。"""
    if host not in LOOPBACK_HOSTS:
        raise ValueError("REST API 仅允许环回绑定（%s 非环回，拒启动）"
                         % host)
    if not api_key:
        raise ValueError("缺 ENSP_API_KEY——fail-closed 拒启动"
                         "（不生成默认 Key）")
    handler = make_handler(api_key)
    server = ThreadingHTTPServer((host, port), handler)
    server.ensp_api_key = api_key
    server.access_log = []
    return server


def serve_forever(host=DEFAULT_HOST, port=DEFAULT_PORT, api_key=""):
    """阻塞服务（tools/rest_api.py 入口）。"""
    server = build_server(host=host, port=port, api_key=api_key)
    server.serve_forever()
    return server
