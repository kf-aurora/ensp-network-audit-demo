# -*- coding: utf-8 -*-
"""v2.2 传输层 mock 冒烟测试：不依赖真实设备。"""
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import transport  # noqa: E402
from core import device_manager  # noqa: E402

try:
    from netmiko.exceptions import AuthenticationException
except Exception:  # pragma: no cover
    class AuthenticationException(Exception):
        pass


def make_item(name, protocol="ssh", ip="127.0.0.1", port=None):
    conn = {"ip": ip, "username": "u", "password": "p", "protocol": protocol}
    if port is not None:
        conn["port"] = port
    return {"name": name, "conn": conn}


class FakeConnection:
    def __init__(self):
        self.commands = []
        self.disconnected = False

    def send_command(self, command, **kwargs):
        self.commands.append((command, kwargs))
        return "command-output"

    def disconnect(self):
        self.disconnected = True


class TransportTest(unittest.TestCase):
    def tearDown(self):
        transport.reset_defaults()

    def test_01_protocol_dispatch(self):
        transport.configure({"connect_retries": 0, "retry_interval": 0})
        fake = FakeConnection()
        with mock.patch.object(transport, "ConnectHandler", return_value=fake) as ch:
            transport.connect(transport.build_params(make_item("R1", "ssh")),
                              name="R1", protocol="ssh")
            self.assertEqual(ch.call_args.kwargs["device_type"], "huawei")
            self.assertEqual(ch.call_args.kwargs["timeout"], transport.CONNECT_TIMEOUT)

            ch.reset_mock()
            transport.connect(transport.build_params(make_item("R2", "telnet", port=2001)),
                              name="R2", protocol="telnet")
            self.assertEqual(ch.call_args.kwargs["device_type"], "huawei_telnet")
            self.assertEqual(ch.call_args.kwargs["port"], 2001)

    def test_02_connect_retry_count(self):
        transport.configure({"connect_retries": 2, "retry_interval": 0})
        with mock.patch.object(transport, "ConnectHandler",
                               side_effect=[TimeoutError("connect timeout"),
                                            TimeoutError("connect timeout"),
                                            FakeConnection()]) as ch:
            connection = transport.connect(
                transport.build_params(make_item("R3")), name="R3", protocol="ssh")
        self.assertIsInstance(connection, FakeConnection)
        self.assertEqual(ch.call_count, 3)

    def test_03_auth_failure_is_not_retried(self):
        transport.configure({"connect_retries": 2, "retry_interval": 0})
        with mock.patch.object(transport, "ConnectHandler",
                               side_effect=AuthenticationException("bad password")) as ch:
            with self.assertRaises(AuthenticationException):
                transport.connect(transport.build_params(make_item("R4")),
                                  name="R4", protocol="ssh")
        self.assertEqual(ch.call_count, 1)

    def test_04_command_timeout_and_short_session(self):
        transport.configure({"command_timeout": 77})
        fake = FakeConnection()
        with mock.patch.object(transport, "ConnectHandler", return_value=fake):
            outputs = transport.collect_config(make_item("R5"), protocol="ssh")
        self.assertEqual(outputs["display current-configuration"], "command-output")
        self.assertEqual(fake.commands[0][1]["read_timeout"], 77)
        self.assertTrue(fake.disconnected)

    def test_05_concurrency_limit(self):
        transport.configure({"connect_retries": 0, "retry_interval": 0,
                             "max_workers": 3})
        active = 0
        peak = 0
        lock = threading.Lock()

        class SlowConnection(FakeConnection):
            pass

        def factory(**kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            return SlowConnection()

        items = [make_item("C%d" % index) for index in range(6)]
        with mock.patch.object(transport, "ConnectHandler", side_effect=factory):
            results = transport.collect_many(
                items,
                lambda item: transport.connect(transport.build_params(item),
                                               name=item["name"], protocol="ssh"))
        self.assertEqual(len(results), 6)
        self.assertLessEqual(peak, 3)

    def test_06_single_failure_does_not_block_others(self):
        def worker(item):
            if item["name"] == "BAD":
                raise RuntimeError("boom")
            return "ok"

        items = [make_item("GOOD1"), make_item("BAD"), make_item("GOOD2")]
        results = transport.collect_many(items, worker, max_workers=3)
        by_name = {item["name"]: (_, error) for item, _, error in results}
        self.assertEqual(by_name["GOOD1"][0], "ok")
        self.assertEqual(by_name["GOOD2"][0], "ok")
        self.assertIsNotNone(by_name["BAD"][1])

    def test_07_invalid_protocol_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            item = make_item("BAD", protocol="ftps", ip="1.1.1.1")
            v10 = mock.Mock(BACKUP_DIR=str(base / "backup"))
            text, snapshot, error = device_manager.collect_online(
                v10, item, base / "reports", "20260101-000000")
            self.assertIsNone(text)
            self.assertIsNone(snapshot)
            self.assertIn("协议非法", error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
