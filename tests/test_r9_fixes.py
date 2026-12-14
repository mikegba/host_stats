"""R9: fixes for the GLM-5.4 whole-PR re-review after R8.

SLI-A7 judges what its metric names, and an unread RTT is null rather than 0 ms (finding 3; R10 then
took RTT out of the judgement, see test_r10_fixes.py).
The coverage tile's share of held minutes (finding 2). Modelled PSI on the PSI themes (finding 1).
Tests that pin behaviours a mutation could remove unseen (finding 4). Windows IPv6 sockets (finding 5).
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats import pcp_bridge  # noqa: E402
from host_stats.collector import (  # noqa: E402
    BURN_FAST_MIN,
    BURN_SLOW_MIN,
    SELF_CPU_MIN_WINDOW_S,
    SLO_WINDOW_MIN,
    burn_rates,
    held_unknown_share_pct,
)
from host_stats.pcp_catalog import compute_psi_impact_themes, evaluate_pmie_rules, evaluate_sli_sample  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402

LINUX = sys.platform.startswith("linux")
WINDOWS = sys.platform == "win32"
SOCK_FAILED = "unavailable: sock_diag failed (EPERM); /proc/net/tcp has no RTT"
WINDOWS_PLACEHOLDERS = {
    "network.rtt": "synthesized: placeholder derived from PID/port (ESTATS not queried)",
    "network.retrans_pct": "synthesized: placeholder",
}


def _a7_snapshot(
    rtt_p99: float | None = 20.0,
    retrans_pct: float | None = 0.1,
    out_segs_per_s: float | None = 500.0,
    provenance: dict | None = None,
) -> dict:
    """A Linux snapshot whose other SLI-A7 terms pass (one NIC up, no CLOSE-WAIT).

    The default send rate is above the 50 segs/s floor, so the retransmission ratio is judged.
    """
    snap = _minimal_snapshot("linux")
    snap["network"].update(
        {"interfaces": [{"up": True}], "rtt_p99_ms": rtt_p99, "retrans_pct": retrans_pct, "out_segs_per_s": out_segs_per_s}
    )
    snap["platform"]["provenance"] = dict(provenance or {})
    return snap


def _sli(snap: dict, sid: str) -> dict:
    return next(s for s in evaluate_sli_sample(snap) if s["id"] == sid)


class SliA7TransportTest(unittest.TestCase):
    """SLI-A7 judges NICs, retransmissions above the send-rate floor and CLOSE-WAIT; RTT is shown (R10)."""

    def test_retransmissions_at_the_limit_are_good(self) -> None:
        a7 = _sli(_a7_snapshot(retrans_pct=5.0), "SLI-A7")
        self.assertIs(a7["good"], True)
        self.assertIn("retrans 5.00% at 500 segs/s (<=5%)", a7["detail"])

    def test_high_retransmissions_above_the_floor_breach_a7(self) -> None:
        self.assertIs(_sli(_a7_snapshot(retrans_pct=5.01, out_segs_per_s=50.1), "SLI-A7")["good"], False)

    def test_high_retransmissions_at_or_below_the_floor_are_good(self) -> None:
        a7 = _sli(_a7_snapshot(retrans_pct=40.0, out_segs_per_s=50.0), "SLI-A7")
        self.assertIs(a7["good"], True, "the design judges the ratio only above 50 segs/s")
        self.assertIn("judged above 50 segs/s", a7["detail"])

    def test_retransmissions_not_measured_leave_a7_unjudged(self) -> None:
        for pct, rate in ((None, 500.0), (0.1, None)):
            with self.subTest(retrans_pct=pct, out_segs_per_s=rate):
                a7 = _sli(_a7_snapshot(retrans_pct=pct, out_segs_per_s=rate), "SLI-A7")
                self.assertIsNone(a7["good"])
                self.assertIn("retrans not measured", a7["detail"])

    def test_unmeasured_retransmissions_do_not_hide_a_measured_breach(self) -> None:
        snap = _a7_snapshot(retrans_pct=None)
        snap["network"]["state_counts"]["CLOSE-WAIT"] = 51
        self.assertIs(_sli(snap, "SLI-A7")["good"], False)

    def test_a_slow_connection_is_shown_and_not_judged(self) -> None:
        a7 = _sli(_a7_snapshot(rtt_p99=999.0), "SLI-A7")
        self.assertIs(a7["good"], True, "RTT P99 is the slowest peer's distance, not this host's health")
        self.assertIn("RTT P99 999.0ms (shown, not judged)", a7["detail"])
        self.assertNotIn("rtt", a7["metric"])

    def test_rtt_the_socket_source_could_not_read_says_so(self) -> None:
        a7 = _sli(_a7_snapshot(rtt_p99=None, provenance={"network.rtt": SOCK_FAILED}), "SLI-A7")
        self.assertIs(a7["good"], True)
        self.assertIn("RTT not measured (socket source failed)", a7["detail"])

    def test_no_established_socket_says_so(self) -> None:
        self.assertIn("RTT none (no established socket)", _sli(_a7_snapshot(rtt_p99=None), "SLI-A7")["detail"])

    def test_modelled_retrans_is_skipped_like_modelled_psi(self) -> None:
        snap = _a7_snapshot(rtt_p99=999.0, retrans_pct=50.0, out_segs_per_s=None, provenance=WINDOWS_PLACEHOLDERS)
        snap["platform"]["os"] = "windows"
        a7 = _sli(snap, "SLI-A7")
        self.assertIs(a7["good"], True, "modelled values neither pass nor fail A7; NIC and CLOSE-WAIT decide")
        self.assertIn("RTT modelled", a7["detail"])
        self.assertIn("retrans modelled, not judged", a7["detail"])

    def test_modelled_terms_do_not_hide_a_down_nic(self) -> None:
        snap = _a7_snapshot(provenance=WINDOWS_PLACEHOLDERS)
        snap["network"]["interfaces"] = [{"up": False}]
        self.assertIs(_sli(snap, "SLI-A7")["good"], False)


@unittest.skipUnless(LINUX, "Linux backend")
class SocketFallbackPublishesNoRttTest(unittest.TestCase):
    def test_fallback_rtt_is_null_and_its_history_a_gap(self) -> None:
        from host_stats import linux_collector
        from host_stats.collector import create_collector

        def refuse(_family: int) -> list:
            raise OSError(1, "Operation not permitted")

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        with mock.patch.object(linux_collector, "sock_diag_dump", refuse):
            snap = c.sample(60)
        net = snap["network"]
        self.assertEqual((net["rtt_p50_ms"], net["rtt_p95_ms"], net["rtt_p99_ms"]), (None, None, None))
        self.assertTrue(all(s["rtt_ms"] is None for s in net["sockets"]), net["sockets"])
        self.assertIsNone(c.net_rtt_p99_history[-1], "an unread RTT is a gap, not a 0 ms measurement")
        prov = snap["platform"]["provenance"]
        self.assertTrue(prov["network.rtt"].startswith("unavailable"))
        self.assertTrue(prov["network.sendq"].startswith("measured: /proc/net/tcp"), prov["network.sendq"])
        a7 = next(s for s in snap["slo"]["slis"] if s["id"] == "SLI-A7")
        self.assertIn("RTT not measured", a7["detail"])


class HeldUnknownShareTest(unittest.TestCase):
    def test_share_counts_only_the_minutes_held(self) -> None:
        self.assertEqual(held_unknown_share_pct([1, 1]), 0.0, "a young window that is all judged is fully covered")
        self.assertEqual(held_unknown_share_pct([None, 1, 1, 1]), 25.0)
        self.assertEqual(held_unknown_share_pct([None]), 100.0)

    def test_no_minute_held_is_none_not_zero(self) -> None:
        self.assertIsNone(held_unknown_share_pct([]))

    def test_only_the_window_counts(self) -> None:
        self.assertEqual(held_unknown_share_pct([None] * 10 + [1] * SLO_WINDOW_MIN), 0.0)
        self.assertEqual(held_unknown_share_pct([1] * 10 + [None] * SLO_WINDOW_MIN), 100.0)

    @unittest.skipUnless(LINUX or WINDOWS, "a collector backend")
    def test_both_lenses_publish_it(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        slo = c.sample(60)["slo"]
        for lens in ("lens_a", "lens_b"):
            self.assertIn("unknown_held_pct", slo[lens])
            self.assertGreater(slo[lens]["unknown_pct"], 99.0, "the whole-window share is unchanged")


class ModelledPsiThemesTest(unittest.TestCase):
    PSI_DRIVEN = ("cpu", "memory", "disk", "psi")

    def test_modelled_psi_labels_every_psi_driven_theme(self) -> None:
        snap = _minimal_snapshot("windows")
        snap["platform"]["provenance"] = {"psi": "synthesized: test model"}
        snap["psi"]["io.some"] = [32.4, 30.0, 20.0]
        snap["psi"]["io.full"] = [19.8, 18.0, 10.0]
        themes = compute_psi_impact_themes(snap)
        for mod in self.PSI_DRIVEN:
            self.assertTrue(themes[mod]["label"].startswith("MODEL "), (mod, themes[mod]["label"]))
        self.assertEqual(themes["disk"]["label"], "MODEL PSI IMPACT")
        self.assertFalse(themes["network"]["label"].startswith("MODEL"), "the network theme takes no PSI input")

    def test_measured_psi_labels_are_unchanged(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["platform"]["provenance"] = {"psi": "measured: /proc/pressure/*"}
        for mod, th in compute_psi_impact_themes(snap).items():
            self.assertFalse(th["label"].startswith("MODEL"), (mod, th["label"]))


class PerSliMinuteHistoryTest(unittest.TestCase):
    @unittest.skipUnless(LINUX or WINDOWS, "a collector backend")
    def test_each_sli_compliance_comes_from_its_own_finished_minutes(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        c._sli_minutes.clear()
        c._sli_cur_good.clear()
        expected = [(0.0, 1), (50.0, 2), (66.67, 3), (75.0, 4)]
        for minute, (pct, judged) in enumerate(expected):
            sli = {"id": "SLI-TEST", "good": minute != 0}
            c._update_sli_minutes([sli], new_minute=minute > 0)
            self.assertEqual((sli["compliance_pct"], sli["judged_minutes"]), (pct, judged), f"minute {minute}")


class SliTermBoundaryTest(unittest.TestCase):
    def test_a4_softirq_plus_hardirq_above_15_percent_breaches(self) -> None:
        snap = _minimal_snapshot("windows")
        snap["cpu"].update({"dpc_pct": 7.5, "intr_pct": 7.5})
        self.assertIs(_sli(snap, "SLI-A4")["good"], True)
        snap["cpu"]["intr_pct"] = 7.6
        self.assertIs(_sli(snap, "SLI-A4")["good"], False)

    def test_a2_needs_twelve_evaluated_rules(self) -> None:
        snap = _minimal_snapshot("windows")
        rules = evaluate_pmie_rules(snap)
        self.assertGreaterEqual(len(rules), 12)
        snap["pmie_rules"] = rules[:12]
        self.assertIs(_sli(snap, "SLI-A2")["good"], True)
        snap["pmie_rules"] = rules[:11]
        self.assertIs(_sli(snap, "SLI-A2")["good"], False)


class SelfCpuShareTest(unittest.TestCase):
    @unittest.skipUnless(LINUX or WINDOWS, "a collector backend")
    def test_a3_share_is_of_the_whole_host_not_one_cpu(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        c.ncpu = 4
        c._self_points.clear()
        c._prev_self_wall = None
        span = SELF_CPU_MIN_WINDOW_S
        readings = iter([(100.0, 10.0), (100.0 + span, 10.0 + span * 4 * 0.02)])  # 2% of 4 CPUs
        now = [0.0, 0.0]

        def advance() -> None:
            now[0], now[1] = next(readings)

        with mock.patch.object(c, "_perf_clock", lambda: now[0]), mock.patch.object(c, "_cpu_clock", lambda: now[1]):
            advance()
            self.assertIsNone(c._self_measurement(now[0])["cpu_host_pct"])
            advance()
            self.assertEqual(c._self_measurement(now[0])["cpu_host_pct"], 2.0)


class BurnWindowTest(unittest.TestCase):
    def test_fast_window_is_one_hour_and_slow_six(self) -> None:
        self.assertEqual((BURN_FAST_MIN, BURN_SLOW_MIN), (60, 360))
        minutes = [1] * 500
        minutes[-61] = 0  # just outside the 1 h window, inside the 6 h one
        minutes[-361] = 0  # just outside the 6 h window
        fast, slow = burn_rates(minutes, objective_pct=99.5)
        self.assertEqual(fast, 0.0)
        self.assertEqual(slow, round((1 / 360) / 0.005, 3))

    def test_no_judged_minute_gives_no_rate(self) -> None:
        self.assertEqual(burn_rates([None] * 10, objective_pct=99.5), (None, None))

    def test_minimum_evidence_floor_prevents_single_bad_minute_page(self) -> None:
        from host_stats.collector import FAST_BURN_MIN_DENOM, SLOW_BURN_MIN_DENOM

        # 1, 2, or 3 bad minutes on a young collector stay below 14.4x; 4 bad minutes cross 14.4x
        for bad_cnt in (1, 2, 3):
            fast, _ = burn_rates(
                [0] * bad_cnt,
                objective_pct=99.5,
                min_window_fast=FAST_BURN_MIN_DENOM,
                min_window_slow=SLOW_BURN_MIN_DENOM,
            )
            self.assertLess(fast, 14.4, f"{bad_cnt} bad minutes must not page")
        fast_4, _ = burn_rates(
            [0] * 4,
            objective_pct=99.5,
            min_window_fast=FAST_BURN_MIN_DENOM,
            min_window_slow=SLOW_BURN_MIN_DENOM,
        )
        self.assertGreaterEqual(fast_4, 14.4, "4 bad minutes in 1h crosses the 14.4x page threshold")


class _StatusHandler(BaseHTTPRequestHandler):
    """Answers every request with a valid JSON body and a non-200 status."""

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({"values": []}).encode()
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class BridgeHttpStatusTest(unittest.TestCase):
    def test_a_non_200_reply_with_a_json_body_is_a_bridge_error(self) -> None:
        from _http_harness import loopback_http_server

        with loopback_http_server(_StatusHandler) as srv:
            with self.assertRaises(pcp_bridge.BridgeError) as ctx:
                pcp_bridge._http_json(f"http://127.0.0.1:{srv.server_address[1]}/pmapi/fetch")
            self.assertIn("503", str(ctx.exception))


@unittest.skipUnless(WINDOWS, "Windows backend")
class WindowsIpv6SocketsTest(unittest.TestCase):
    def setUp(self) -> None:
        from _http_harness import can_connect_loopback

        if not can_connect_loopback():
            self.skipTest("OS sandbox blocks loopback TCP connect (WinError 10013)")
    def test_an_ipv6_loopback_connection_is_read_with_its_owner(self) -> None:
        import ctypes
        import os

        from host_stats.collector import create_collector
        from host_stats.windows_collector import AF_INET, AF_INET6, MIB_TCP6ROW_OWNER_PID

        self.assertEqual(ctypes.sizeof(MIB_TCP6ROW_OWNER_PID), 56, "MIB_TCP6ROW_OWNER_PID is 56 bytes")
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(("::1", 0))
        srv.listen(1)
        sport = srv.getsockname()[1]
        cli = socket.create_connection(("::1", sport))
        self.addCleanup(cli.close)
        conn, _ = srv.accept()
        self.addCleanup(conn.close)
        cport = cli.getsockname()[1]

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        rows = c._tcp_table(AF_INET6)
        self.assertIn(("ESTAB", f"[::1]:{cport}", f"[::1]:{sport}", os.getpid()), rows)
        self.assertIn(("LISTEN", f"[::1]:{sport}", "[::]:0", os.getpid()), rows)
        self.assertFalse(any(local.startswith("[") for _st, local, _r, _p in c._tcp_table(AF_INET)))
        net = c._query_network_and_sockets({os.getpid(): "python"})
        self.assertGreaterEqual(net["state_counts"]["ESTAB"], 2, "both ends of the ::1 connection are counted")

    def test_a_connection_waiting_in_the_accept_queue_has_an_owner(self) -> None:
        """Linux gives such a socket no owner (inode 0, R8). Does Windows report owning PID 0?"""
        import os

        from host_stats.collector import create_collector
        from host_stats.windows_collector import AF_INET

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        sport = srv.getsockname()[1]
        cli = socket.create_connection(("127.0.0.1", sport))  # never accepted
        self.addCleanup(cli.close)
        cport = cli.getsockname()[1]
        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        queued = [r for r in c._tcp_table(AF_INET) if r[1] == f"127.0.0.1:{sport}" and r[2] == f"127.0.0.1:{cport}"]
        self.assertEqual(len(queued), 1, queued)
        self.assertEqual(queued[0][3], os.getpid(), f"accept-queue connection owner: {queued[0]}")
