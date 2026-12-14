"""R6: fixes for the whole-PR merge review (psi=0 start-up, socket attribution over every live
socket, warm-up baselines, start-up minute symmetry, no wildcard CORS)."""

from __future__ import annotations

import os
import sys
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats.pcp_catalog import evaluate_sli_sample  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402

LINUX = sys.platform.startswith("linux")


class SocketAttributionSummaryTest(unittest.TestCase):
    def test_unresolved_pid_hidden_and_pid_zero(self) -> None:
        from host_stats.pcp_catalog import socket_attribution

        sockets = [
            {"pid": 10, "owner_hidden": False},   # attributed
            {"pid": 999, "owner_hidden": False},  # PID with no resolved process name
            {"pid": 0, "owner_hidden": False},    # Windows "Idle": no owning process
            {"pid": -1, "owner_hidden": True},    # owner hidden from this collector
        ]
        self.assertEqual(socket_attribution(sockets, known_pids={10, 0}),
                         {"sockets": 4, "hidden": 1, "unowned": 0, "unattributed": 2})

    def test_b2_uses_the_summary_over_every_live_socket(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["pmie_rules"] = [{}] * 12
        snap["network"]["sockets"] = [{"pid": 10, "process": "python3", "owner_hidden": False}]
        snap["network"]["attribution"] = {"sockets": 40, "hidden": 3, "unattributed": 1}
        b2 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B2")
        self.assertIs(b2["good"], False, "one unattributed socket beyond the 8 shown still counts")
        snap["network"]["attribution"] = {"sockets": 3, "hidden": 3, "unattributed": 0}
        b2 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B2")
        self.assertIsNone(b2["good"], "every socket hidden: not judged")


@unittest.skipUnless(LINUX, "Linux backend")
class LinuxCollectorFixesTest(unittest.TestCase):
    def test_psi_disabled_at_boot_starts_and_marks_psi_synthesized(self) -> None:
        import host_stats.linux_collector as lc

        real = lc._read_optional
        # psi=0: /proc/pressure exists but its files cannot be read.
        with mock.patch.object(lc, "_read_optional",
                               side_effect=lambda p: None if p.startswith("/proc/pressure/") else real(p)):
            c = lc.LinuxHostTelemetryCollector(history_len=60)
            prov = c.platform_info()["provenance"]
        self.assertTrue(prov["psi"].startswith("synthesized"))
        self.assertTrue(prov["psi.irq.full"].startswith("synthesized"))

    def test_attribution_covers_sockets_beyond_the_eight_shown(self) -> None:
        import host_stats.linux_collector as lc
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        me = os.getpid()
        socks = [lc.TcpSocket("ESTAB", f"10.0.0.1:{4000 + i}", "10.0.0.2:80", 10_000 - i, os.geteuid(),
                              900_000 + i, 1.0, 0) for i in range(8)]
        # A ninth socket, ranked last (no send queue), whose owner is not found and not hidden.
        socks.append(lc.TcpSocket("CLOSE-WAIT", "10.0.0.1:5000", "10.0.0.2:80", 0, os.geteuid(), 900_100, None, 0))
        owners = {900_000 + i: me for i in range(8)}
        with mock.patch.object(c, "_dump_tcp", return_value=socks), \
                mock.patch.object(lc, "scan_socket_owners", return_value=(owners, set())):
            net = c._query_tcp({me: "python3"})
        self.assertEqual(len(net["sockets"]), 8, "the display still shows 8")
        self.assertEqual(net["attribution"], {"sockets": 9, "hidden": 0, "unowned": 0, "unattributed": 1})

    def test_first_warm_up_sample_records_nothing(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        recorded = [v for v in c.cpu_history if v is not None]
        self.assertEqual(len(recorded), 1, "only the second warm-up sample (with baselines) is recorded")

    def test_start_up_minute_boundary_keeps_lens_and_sli_histories_aligned(self) -> None:
        import host_stats.collector as col
        from host_stats.collector import create_collector

        # The clock reads 59.99 s into a minute when the collector anchors, then 60.5 s.
        base = [None]

        def clock(self):  # first call anchors in minute N, every later call is in minute N+1
            if base[0] is None:
                base[0] = 120.0 + 59.99
                return base[0]
            return 120.0 + 60.5

        with mock.patch.object(col.HostTelemetryCollector, "_steady_wall_clock", clock):
            c = create_collector(history_len=60)
        sli_len = len(next(iter(c._sli_minutes.values())))
        self.assertEqual(len(c.slo_minutes_a), sli_len,
                         "a minute in which no sample was folded is recorded by neither the lens nor the SLIs")


@unittest.skipUnless(LINUX or sys.platform == "win32", "needs a collector backend")
class NoWildcardCorsTest(unittest.TestCase):
    def test_api_does_not_allow_other_origins(self) -> None:
        from _http_harness import register_in_memory_server, unregister_in_memory_server
        from host_stats import web_server

        srv = register_in_memory_server(
            web_server.ResilientThreadingHTTPServer(("127.0.0.1", 0), web_server.StatsHandler)
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/api/stats", timeout=30) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))
        finally:
            unregister_in_memory_server(srv)
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
