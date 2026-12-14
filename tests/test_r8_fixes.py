"""R8: fixes for the GLM-5.4 whole-PR review after R7 (sockets with no owning process, owners
that start after the process scan, modelled PSI labelled, lens rule with an unjudged SLI,
bridge stop() on its own thread, pmproxy value checks, Unknown Share over the window, Host
header guard)."""

from __future__ import annotations

import http.client
import math
import os
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats.pcp_catalog import evaluate_pmie_rules, evaluate_sli_sample  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402

LINUX = sys.platform.startswith("linux")


def _b2(snap: dict) -> dict:
    return next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B2")


class UnownedSocketsTest(unittest.TestCase):
    """Finding 1: a socket no process holds is counted, not judged."""

    def test_unowned_sockets_are_counted_apart_from_unattributed(self) -> None:
        from host_stats.pcp_catalog import socket_attribution

        sockets = [
            {"pid": 10, "owner_hidden": False, "unowned": False},  # attributed
            {"pid": -1, "owner_hidden": False, "unowned": True},   # accept queue / kernel
            {"pid": -1, "owner_hidden": False, "unowned": False},  # owner not found, not hidden
        ]
        self.assertEqual(socket_attribution(sockets, known_pids={10}),
                         {"sockets": 3, "hidden": 0, "unowned": 1, "unattributed": 1})

    def test_b2_is_not_failed_by_unowned_sockets(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["pmie_rules"] = [{}] * 12
        snap["network"]["sockets"] = [{"pid": 10, "process": "python3", "owner_hidden": False}]
        snap["network"]["attribution"] = {"sockets": 40, "hidden": 3, "unowned": 3, "unattributed": 0}
        self.assertIs(_b2(snap)["good"], True, "unowned sockets have no owner to attribute")
        self.assertIn("3 held by no process", _b2(snap)["detail"])
        snap["network"]["attribution"] = {"sockets": 4, "hidden": 1, "unowned": 3, "unattributed": 0}
        self.assertIsNone(_b2(snap)["good"], "every socket hidden or unowned: not judged")

    def test_listed_fallback_counts_unowned_too(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["pmie_rules"] = [{}] * 12
        snap["network"].pop("attribution", None)
        snap["network"]["sockets"] = [
            {"pid": 10, "process": "python3", "owner_hidden": False, "unowned": False},
            {"pid": -1, "process": "no process (accept queue or kernel)", "owner_hidden": False, "unowned": True},
        ]
        self.assertIs(_b2(snap)["good"], True)

    @unittest.skipUnless(LINUX, "Linux backend")
    def test_live_accept_queue_sockets_are_unowned_and_held_ones_attributed(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        clients = [socket.create_connection(("127.0.0.1", port)) for _ in range(3)]
        accepted, _ = srv.accept()  # one is taken off the queue: its socket has a process
        try:
            net = c._query_tcp(c._query_processes()["pid_map"])
            dump = [s for s in c._dump_tcp() if s.local.endswith(f":{port}") and s.state == "ESTAB"]
        finally:
            for s in clients + [accepted, srv]:
                s.close()
            c.close()
        self.assertEqual(len(dump), 3, "three server-side sockets, as the kernel lists them")
        self.assertEqual(sorted(s.inode == 0 for s in dump), [False, True, True],
                         "two wait in the accept queue (inode 0); the accepted one has an inode")
        # The summary is over every live socket; judge the ones this test made.
        from host_stats.linux_collector import socket_owner_hidden
        self.assertFalse(socket_owner_hidden(-1, os.geteuid(), 0, {os.geteuid()}), "inode 0 is never hidden")
        self.assertGreaterEqual(net["attribution"]["unowned"], 2)

    @unittest.skipUnless(LINUX, "Linux backend")
    def test_live_records_mark_queued_sockets_unowned(self) -> None:
        import host_stats.linux_collector as lc
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        client = socket.create_connection(("127.0.0.1", port))
        accepted, _ = srv.accept()
        queued = socket.create_connection(("127.0.0.1", port))
        records = []
        real = lc.socket_attribution

        def capture(sockets, known):
            records.extend(sockets)
            return real(sockets, known)

        try:
            with mock.patch.object(lc, "socket_attribution", capture):
                c._query_tcp(c._query_processes()["pid_map"])
        finally:
            for s in (client, accepted, queued, srv):
                s.close()
            c.close()
        mine = [r for r in records if r["local"].endswith(f":{port}")]
        self.assertEqual(len(mine), 2, mine)
        held = next(r for r in mine if not r["unowned"])
        waiting = next(r for r in mine if r["unowned"])
        self.assertEqual(held["pid"], os.getpid(), "an accepted socket is attributed to its process")
        self.assertEqual(waiting["pid"], -1)
        self.assertFalse(waiting["owner_hidden"])
        self.assertEqual(real([waiting], set())["unattributed"], 0)


class LateOwnerNamesTest(unittest.TestCase):
    """Finding 2: an owner that started after the process scan is resolved, not unattributed."""

    def test_missing_pids_are_looked_up_once_and_named(self) -> None:
        from host_stats.pcp_catalog import resolve_late_names, socket_attribution

        sockets = [
            {"pid": 10, "process": "known"},
            {"pid": 20, "process": "pid:20"},  # started after the scan, still running
            {"pid": 30, "process": "pid:30"},  # started and exited
            {"pid": 20, "process": "pid:20"},
        ]
        calls = []

        def lookup(pids):
            calls.append(set(pids))
            return {20: "late", 99: "not asked for"}

        pid_map = {10: "known"}
        names = resolve_late_names(sockets, pid_map, lookup)
        self.assertEqual(calls, [{20, 30}], "one lookup, exactly the PIDs the scan missed")
        self.assertEqual(names, {10: "known", 20: "late"})
        self.assertEqual(pid_map, {10: "known"}, "the process map is not changed")
        self.assertEqual([s["process"] for s in sockets], ["known", "late", "pid:30", "late"])
        self.assertEqual(socket_attribution(sockets, set(names))["unattributed"], 1, "only the exited one")

    def test_no_lookup_when_every_pid_is_known(self) -> None:
        from host_stats.pcp_catalog import resolve_late_names

        lookup = mock.Mock(return_value={})
        resolve_late_names([{"pid": 10}, {"pid": -1}, {"pid": 0}], {10: "a"}, lookup)
        lookup.assert_not_called()

    @unittest.skipUnless(LINUX, "Linux backend")
    def test_live_socket_of_a_process_missing_from_the_map_is_attributed(self) -> None:
        import host_stats.linux_collector as lc
        from host_stats.collector import create_collector

        me = os.getpid()
        self.assertIn(me, lc.read_process_names({me, 2**22 + 12345}), "this process is readable")
        self.assertNotIn(2**22 + 12345, lc.read_process_names({2**22 + 12345}), "no such process")
        c = create_collector(history_len=60)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        client = socket.create_connection(("127.0.0.1", port))
        accepted, _ = srv.accept()
        records = []
        real = lc.socket_attribution

        def capture(sockets, known):
            records.extend((dict(s), set(known)) for s in sockets)
            return real(sockets, known)

        pid_map = {p: n for p, n in c._query_processes()["pid_map"].items() if p != me}
        try:
            with mock.patch.object(lc, "socket_attribution", capture):
                c._query_tcp(pid_map)
        finally:
            for s in (client, accepted, srv):
                s.close()
            c.close()
        mine = [(r, k) for r, k in records if r["pid"] == me]
        self.assertTrue(mine, "this process's sockets were found")
        for record, known in mine:
            self.assertFalse(record["process"].startswith("pid:"), record)
            self.assertIn(me, known, "attributed")


@unittest.skipUnless(sys.platform == "win32", "Windows backend")
class WindowsLateOwnerNamesTest(unittest.TestCase):
    def test_fresh_snapshot_names_this_process_and_omits_a_missing_pid(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        try:
            names = c._process_names({os.getpid(), 2**31 - 7})
        finally:
            c.close()
        self.assertTrue(names.get(os.getpid(), "").lower().startswith("python"), names)
        self.assertNotIn(2**31 - 7, names)


class ModelledPsiTest(unittest.TestCase):
    """Finding 3: modelled PSI is labelled wherever it is shown."""

    def _snap(self, psi_src: str, irq_src: str) -> dict:
        snap = _minimal_snapshot("linux")
        snap["platform"]["provenance"] = {"psi": psi_src, "psi.irq.full": irq_src}
        return snap

    def test_psi_rules_are_flagged_and_labelled_only_when_modelled(self) -> None:
        rules = {r["id"]: r for r in evaluate_pmie_rules(self._snap("synthesized: model", "measured: kernel"))}
        for rid in ("PSI-01", "PSI-02", "PSI-03"):
            self.assertIs(rules[rid]["modelled"], True, rid)
            self.assertTrue(rules[rid]["value"].endswith("(modelled)"), rules[rid]["value"])
        self.assertIs(rules["PSI-04"]["modelled"], False, "irq pressure measured here")
        self.assertIs(rules["CPU-01"]["modelled"], False)
        measured = evaluate_pmie_rules(self._snap("measured: kernel", "measured: kernel"))
        self.assertFalse(any(r["modelled"] for r in measured))
        self.assertFalse(any("modelled" in r["value"] for r in measured))
        irq_only = {r["id"]: r for r in evaluate_pmie_rules(self._snap("measured: kernel", "synthesized: x"))}
        self.assertIs(irq_only["PSI-04"]["modelled"], True)

    def test_pill_prefix_follows_provenance(self) -> None:
        try:
            from host_stats.app import psi_prefix
        except ImportError as exc:  # tkinter missing on this interpreter
            self.skipTest(f"pill needs tkinter: {exc}")
        self.assertEqual(psi_prefix(self._snap("synthesized: model", "synthesized: model")), "Modelled ")
        self.assertEqual(psi_prefix(self._snap("measured: kernel", "measured: kernel")), "")


class LensRuleWithUnjudgedSliTest(unittest.TestCase):
    """Finding 4: a sample with an unjudged SLI is not a good lens sample."""

    def test_unjudged_sli_makes_the_lens_sample_unknown_unless_one_is_bad(self) -> None:
        from host_stats.collector import lens_sample_state

        self.assertIsNone(lens_sample_state([True, None, True]))
        self.assertIs(lens_sample_state([True, None, False]), False)
        self.assertIs(lens_sample_state([True, True]), True)


class BridgeStopOnPollerThreadTest(unittest.TestCase):
    """Finding 5: stop() called on the poller thread does not try to join itself."""

    def test_stop_from_the_poller_thread_raises_nothing(self) -> None:
        from host_stats.pcp_bridge import PmproxyBridge

        bridge = PmproxyBridge(base_url="http://127.0.0.1:9", identity=("x", "h"))
        raised = []
        old_hook = threading.excepthook
        threading.excepthook = lambda args: raised.append(args.exc_value)
        try:
            bridge.poll_once = bridge.stop  # e.g. the collector's finalizer, run by a GC on this thread
            bridge.start()
            bridge._thread.join(timeout=10)
        finally:
            threading.excepthook = old_hook
        self.assertFalse(bridge._thread.is_alive(), "the poller exited")
        self.assertEqual(raised, [], "no 'cannot join current thread'")


class BridgeValueChecksTest(unittest.TestCase):
    """Finding 6: pmproxy values are checked, and a bad one is published as status error."""

    def _values(self, numrules, status=0, true=5):
        return {
            "pmcd.agent.status": {1: status},
            "pmcd.pmie.numrules": {4242: numrules},
            "pmcd.pmie.eval.true": {4242: true},
        }

    def test_bad_values_reject_the_reply(self) -> None:
        from host_stats.pcp_bridge import BridgeReplyError, summarise

        for numrules in ("many", 1e308, -1, 1.5, True, math.nan, math.inf, 2**32, [1], None):
            with self.subTest(numrules=numrules), self.assertRaises(BridgeReplyError):
                summarise(self._values(numrules), {}, {}, None, 0.0)
        for status in ("x", 2**31, 0.5):
            with self.subTest(status=status), self.assertRaises(BridgeReplyError):
                summarise(self._values(3, status=status), {}, {}, None, 0.0)
        with self.assertRaises(BridgeReplyError):
            summarise(self._values(3, true="7"), {}, {}, (0.0, self._values(3)), 1.0)

    def test_whole_floats_and_negative_status_are_accepted(self) -> None:
        from host_stats.pcp_bridge import describe, summarise

        block = summarise(self._values(33.0, status=-5), {1: "linux"}, {}, (0.0, self._values(33)), 2.0)
        self.assertEqual(block["pmie"][0]["rules"], 33)
        self.assertEqual(block["agents_failed"], ["linux"])
        self.assertEqual(block["pmie"][0]["true_per_s"], 0.0)
        block["status"] = "connected"
        self.assertIn("33 rules", describe(block))

    def test_poll_publishes_a_bad_value_as_error(self) -> None:
        from host_stats.pcp_bridge import PmproxyBridge, describe

        def fetch(url):
            if "/pmapi/context" in url:
                return {"labels": {"hostname": "h"}}
            if "/pmapi/indom" in url:
                return {"instances": []}
            return {"values": [{"name": "pmcd.pmie.numrules", "instances": [{"instance": 1, "value": "many"}]}]}

        bridge = PmproxyBridge(base_url="http://pmproxy.test", fetcher=fetch, identity=(None, "h"))
        bridge.poll_once()
        block = bridge.snapshot()
        self.assertEqual(block["status"], "error")
        self.assertIn("pmcd.pmie.numrules", block["error"])
        self.assertTrue(describe(block).startswith("PCP pmproxy: error"))

    def test_docstring_lists_error_and_urllib_request_is_gone(self) -> None:
        import host_stats.pcp_bridge as pb

        self.assertIn("``error``", pb.__doc__)
        source = Path(pb.__file__).read_text(encoding="utf-8")
        self.assertNotIn("import urllib.request", source)
        self.assertNotIn("import urllib.error", source)


class UnknownShareOverWindowTest(unittest.TestCase):
    """Finding 7: Unknown Share is a share of the 1440-minute window."""

    def test_minutes_not_held_count_as_unknown(self) -> None:
        from host_stats.collector import SLO_WINDOW_MIN, unknown_share_pct

        self.assertEqual(SLO_WINDOW_MIN, 1440)
        self.assertEqual(unknown_share_pct([1, 1]), round(100.0 * 1438 / 1440, 2))
        self.assertEqual(unknown_share_pct([1] * 1440), 0.0)
        self.assertEqual(unknown_share_pct([None] + [1] * 1439), round(100.0 / 1440, 2))
        self.assertEqual(unknown_share_pct([None] * 10 + [1] * 1440), 0.0, "only the last 1440 count")
        self.assertEqual(unknown_share_pct([]), 100.0)

    @unittest.skipUnless(LINUX or sys.platform == "win32", "needs a collector backend")
    def test_fresh_collector_reports_almost_all_unknown(self) -> None:
        from host_stats.collector import create_collector

        c = create_collector(history_len=60)
        try:
            snap = c.sample()
        finally:
            c.close()
        self.assertGreater(snap["slo"]["lens_a"]["unknown_pct"], 99.0)
        self.assertGreater(snap["slo"]["lens_b"]["unknown_pct"], 99.0)


class HostHeaderGuardTest(unittest.TestCase):
    """Finding 8: a request naming another host (DNS rebinding) is refused."""

    def test_allowed_names_and_host_parsing(self) -> None:
        from host_stats.web_server import allowed_hosts, host_header_name

        self.assertEqual(allowed_hosts("127.0.0.1"), frozenset({"localhost", "127.0.0.1", "::1"}))
        self.assertEqual(allowed_hosts("0.0.0.0", ["Box.LAN", " "]),
                         frozenset({"localhost", "127.0.0.1", "::1", "box.lan"}), "a wildcard is never a name")
        self.assertIn("192.168.1.5", allowed_hosts("192.168.1.5"))
        self.assertIn("fe80::1", allowed_hosts("::", ["[fe80::1]"]))
        cases = {"127.0.0.1:8765": "127.0.0.1", "LocalHost": "localhost", "[::1]:8765": "::1",
                 "[::1]": "::1", "attacker.example:8765": "attacker.example", "::1": "::1"}
        for header, name in cases.items():
            self.assertEqual(host_header_name(header), name, header)

    @unittest.skipUnless(LINUX or sys.platform == "win32", "needs a collector backend")
    def test_server_refuses_a_foreign_host_and_serves_loopback(self) -> None:
        from _http_harness import loopback_http_server
        from host_stats import web_server

        with loopback_http_server(web_server.StatsHandler, web_server.ResilientThreadingHTTPServer) as srv:
            port = srv.server_address[1]

            def status(host):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                try:
                    conn.putrequest("GET", "/favicon.ico", skip_host=True)
                    if host is not None:
                        conn.putheader("Host", host)
                    conn.endheaders()
                    return conn.getresponse().status
                finally:
                    conn.close()

            self.assertEqual(status(f"attacker.example:{port}"), 403)
            self.assertEqual(status("attacker.example"), 403)
            self.assertEqual(status(f"127.0.0.1:{port}"), 204)
            self.assertEqual(status(f"localhost:{port}"), 204)
            self.assertEqual(status(None), 204, "no Host header: not a browser page")
            srv.allowed_hosts = web_server.allowed_hosts("0.0.0.0", ["box.lan"])
            self.assertEqual(status(f"box.lan:{port}"), 204, "--allow-host")
            self.assertEqual(status(f"attacker.example:{port}"), 403)

    @unittest.skipUnless(LINUX or sys.platform == "win32", "needs a collector backend")
    def test_offline_tailwind_bundle_and_csp_headers(self) -> None:
        from _http_harness import loopback_http_server
        from host_stats import web_server

        for ui_path in (web_server._UI_PILL_PATH, web_server._UI_SLO_PATH):
            html_text = ui_path.read_text(encoding="utf-8")
            self.assertNotIn("cdn.tailwindcss.com", html_text, ui_path.name)
            self.assertIn('/static/tailwind.css', html_text, ui_path.name)

        with loopback_http_server(web_server.StatsHandler, web_server.ResilientThreadingHTTPServer) as srv:
            port = srv.server_address[1]
            for route in ("/", "/slo"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                try:
                    conn.request("GET", route)
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200, route)
                    csp = resp.getheader("Content-Security-Policy") or ""
                    self.assertIn("default-src 'self'", csp, route)
                    self.assertIn("connect-src 'self'", csp, route)
                finally:
                    conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            try:
                conn.request("GET", "/static/tailwind.css")
                resp = conn.getresponse()
                body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("text/css", resp.getheader("Content-Type") or "")
                self.assertIn(".flex", body)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
