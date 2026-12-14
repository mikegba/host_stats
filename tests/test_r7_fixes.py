"""R7: fixes for the whole-PR re-review after R6 (bridge transport and containment, start-up
minute index, PSI detection by parsing, SLI-B3 on sock_diag failure, warm-up priming)."""

from __future__ import annotations

import http.client
import json
import socket
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _http_harness import register_in_memory_server, unregister_in_memory_server  # noqa: E402
from host_stats import pcp_bridge  # noqa: E402
from host_stats.pcp_catalog import evaluate_sli_sample  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402

LINUX = sys.platform.startswith("linux")
BIG = {"values": [{"name": f"metric.{i}", "instances": [{"value": i}]} for i in range(400)]}


class _TruncatingHandler(BaseHTTPRequestHandler):
    """Like pmproxy 7.1.1: a chunked reply, cut after the first chunk for `Connection: close`."""

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps(BIG).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        chunks = [body[:4096], body[4096:]]
        close = self.headers.get("Connection", "").lower() == "close"
        for i, chunk in enumerate(chunks):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            if close and i == 0:
                self.wfile.flush()
                self.close_connection = True
                return
        self.wfile.write(b"0\r\n\r\n")

    def log_message(self, *args) -> None:
        pass


class BridgeTransportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.srv = register_in_memory_server(ThreadingHTTPServer(("127.0.0.1", 0), _TruncatingHandler))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/pmapi/fetch"

    def tearDown(self) -> None:
        unregister_in_memory_server(self.srv)
        self.srv.shutdown()
        self.srv.server_close()

    def test_a_reply_larger_than_one_chunk_arrives_whole(self) -> None:
        self.assertEqual(pcp_bridge._http_json(self.url), BIG)

    def test_a_silent_server_times_out_as_a_bridge_error(self) -> None:
        from _http_harness import register_silent_port, unregister_silent_port

        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen(1)  # accepts the connection, never answers
        port = silent.getsockname()[1]
        register_silent_port(port)
        try:
            with mock.patch.object(pcp_bridge, "REQUEST_TIMEOUT_S", 0.5):
                t0 = time.monotonic()
                with self.assertRaises(pcp_bridge.BridgeError) as ctx:
                    pcp_bridge._http_json(f"http://127.0.0.1:{port}/x")
                self.assertLess(time.monotonic() - t0, 5.0)
                self.assertIn("TimeoutError", str(ctx.exception))
        finally:
            unregister_silent_port(port)
            silent.close()


class BridgeContainmentTest(unittest.TestCase):
    def _bridge(self) -> pcp_bridge.PmproxyBridge:
        b = pcp_bridge.PmproxyBridge(base_url="http://127.0.0.1:9")
        b.enabled = True
        return b

    def test_any_poll_failure_is_published_not_raised(self) -> None:
        for exc in (http.client.IncompleteRead(b"x"), ValueError("bad instance id"), KeyError("x")):
            b = self._bridge()
            with mock.patch.object(b, "_poll", side_effect=exc):
                b.poll_once()  # must not raise
            snap = b.snapshot()
            self.assertIn(snap["status"], ("unreachable", "error"), repr(exc))
            self.assertTrue(snap["error"], repr(exc))

    def test_an_old_connected_block_is_reported_stale(self) -> None:
        block = {"status": "connected", "pmie": [], "agents_total": 3, "agents_failed": [],
                 "updated_s_ago": 10 * pcp_bridge.POLL_INTERVAL_S}
        self.assertIn("stale", pcp_bridge.describe(block).lower())
        block["updated_s_ago"] = 1.0
        self.assertNotIn("stale", pcp_bridge.describe(block).lower())


class SliB3Test(unittest.TestCase):
    def test_sock_diag_failure_breaches_b3(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["platform"]["provenance"] = {"network.rtt": "unavailable: sock_diag failed (EPERM); /proc/net/tcp has no RTT"}
        b3 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B3")
        self.assertIs(b3["good"], False)
        self.assertIn("sock_diag", b3["detail"])


@unittest.skipUnless(LINUX, "Linux backend")
class CollectorR7Test(unittest.TestCase):
    def test_first_recorded_minute_is_not_split_by_the_next_sample(self) -> None:
        import host_stats.collector as col
        from host_stats.collector import create_collector

        times = iter([120.0 + 59.99, 120.0 + 60.5, 120.0 + 61.0, 120.0 + 62.0])
        cur = [120.0 + 59.99]

        def clock(self):
            cur[0] = next(times, cur[0])
            return cur[0]

        with mock.patch.object(col.HostTelemetryCollector, "_steady_wall_clock", clock):
            c = create_collector(history_len=60)
            self.addCleanup(c.close)
            c.sample(60)  # still minute 3: must not finish a minute
        self.assertEqual(list(c.slo_minutes_a), [])
        self.assertEqual(list(c.slo_minutes_b), [])
        self.assertTrue(all(len(h) == 0 for h in c._sli_minutes.values()))

    def test_warm_up_primes_every_source_before_the_first_recorded_sample(self) -> None:
        import host_stats.linux_collector as lc

        calls = []
        real = lc.LinuxHostTelemetryCollector._query_cpu

        def counting(self):
            calls.append(1)
            return real(self)

        with mock.patch.object(lc.LinuxHostTelemetryCollector, "_query_cpu", counting):
            c = lc.LinuxHostTelemetryCollector(history_len=60)
            self.addCleanup(c.close)
        self.assertEqual(len(calls), 2, "one priming reading, then the first recorded sample")
        self.assertEqual(len([v for v in c.cpu_history if v is not None]), 1)

    def test_masked_or_partial_pressure_files_fall_back_to_the_model(self) -> None:
        import host_stats.linux_collector as lc

        real = lc._read_optional
        cases = {
            "masked (empty)": lambda p: "" if p.startswith("/proc/pressure/") else real(p),
            "memory unreadable": lambda p: None if p == "/proc/pressure/memory" else real(p),
        }
        for name, reader in cases.items():
            with self.subTest(name), mock.patch.object(lc, "_read_optional", side_effect=reader):
                c = lc.LinuxHostTelemetryCollector(history_len=60)
                self.addCleanup(c.close)
                self.assertTrue(c.platform_info()["provenance"]["psi"].startswith("synthesized"), name)

    def test_close_stops_the_bridge_thread(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        thread = c.pcp_bridge._thread
        c.close()
        if thread is not None:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
