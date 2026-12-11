"""R10: fixes for the GLM-5.4 whole-PR re-review after R9.

SLI-A7's retransmission ratio over a 60 s window with the design's 50 segs/s floor, and RTT shown
but not judged (finding 1, owner decisions). A Windows TCP table that cannot be read fails SLI-B3
instead of passing silently (finding 2). Behaviours a mutation could remove unseen (finding 3): an
unjudged SLI leaves the lens minute unjudged on a real collector, and the pill's badge fits its label.
The A7 term tests themselves are in test_r9_fixes.SliA7TransportTest.
"""

from __future__ import annotations

import sys
import time
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats import collector as collector_mod  # noqa: E402
from host_stats import windows_collector as wc  # noqa: E402  (ctypes only; imports on every OS)
from host_stats.pcp_catalog import compute_psi_impact_themes, evaluate_sli_sample  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402

LINUX = sys.platform.startswith("linux")
WINDOWS = sys.platform == "win32"

try:
    import tkinter

    HAS_TK = True
except ImportError:  # some interpreters ship without tkinter
    HAS_TK = False


@unittest.skipUnless(LINUX, "the window lives in the Linux backend (imports pwd)")
class WindowedRetransTest(unittest.TestCase):
    """windowed_retrans: (RetransSegs, OutSegs) readings rated over up to the last 60 s."""

    def setUp(self) -> None:
        from host_stats.linux_collector import windowed_retrans

        self.rate = windowed_retrans
        self.window: deque = deque()

    def test_the_first_reading_is_not_measured(self) -> None:
        r = self.rate(self.window, 100.0, 5, 1000)
        self.assertEqual((r.delta, r.pct, r.out_segs_per_s), (0, None, None))

    def test_ratio_and_send_rate_over_the_window(self) -> None:
        self.rate(self.window, 100.0, 5, 1000)
        r = self.rate(self.window, 110.0, 8, 1600)
        self.assertEqual((r.delta, r.pct, r.out_segs_per_s), (3, 0.5, 60.0))

    def test_the_window_spans_many_readings_and_the_delta_only_the_last(self) -> None:
        self.rate(self.window, 0.0, 0, 0)
        self.rate(self.window, 30.0, 10, 1000)
        r = self.rate(self.window, 60.0, 12, 2000)
        self.assertEqual(r.delta, 2, "the delta is since the previous reading")
        self.assertEqual((r.pct, r.out_segs_per_s), (0.6, 33.3), "the ratio is over the whole 60 s")

    def test_readings_older_than_60_s_leave_the_window(self) -> None:
        self.rate(self.window, 0.0, 0, 0)
        self.rate(self.window, 30.0, 100, 1000)
        r = self.rate(self.window, 60.5, 101, 2000)
        self.assertEqual((r.pct, r.out_segs_per_s), (0.1, 32.8), "the t=0 reading is 60.5 s old and dropped")

    def test_after_a_gap_longer_than_the_window_nothing_is_measured(self) -> None:
        self.rate(self.window, 0.0, 0, 0)
        r = self.rate(self.window, 61.0, 50, 100)
        self.assertEqual((r.delta, r.pct, r.out_segs_per_s), (50, None, None))

    def test_a_counter_reset_counts_as_zero(self) -> None:
        self.rate(self.window, 0.0, 500, 9000)
        r = self.rate(self.window, 10.0, 3, 100)
        self.assertEqual((r.delta, r.pct, r.out_segs_per_s), (0, 0.0, 0.0))

    def test_nothing_sent_is_zero_percent_unless_something_was_retransmitted(self) -> None:
        self.rate(self.window, 0.0, 0, 100)
        self.assertEqual(self.rate(self.window, 10.0, 0, 100).pct, 0.0)
        self.assertEqual(self.rate(self.window, 20.0, 1, 100).pct, 100.0)


@unittest.skipUnless(LINUX, "Linux backend")
class LiveRetransWindowTest(unittest.TestCase):
    def test_a_sample_after_the_warm_up_is_measured_from_proc_net_snmp(self) -> None:
        # The collector's start-up warm-up takes the first reading, so the first served sample
        # already has one to rate against (the first reading itself: WindowedRetransTest).
        c = collector_mod.create_collector(history_len=60)
        self.addCleanup(c.close)
        net = c.sample(60)["network"]
        self.assertIsInstance(net["retrans_pct"], float)
        self.assertIsInstance(net["out_segs_per_s"], float)
        self.assertIn("over up to the last 60 s", c.platform_info()["provenance"]["network.retrans_pct"])


class _FakeIpHlpApi:
    """IP Helper whose GetExtendedTcpTable fails for some families; GetIfTable reports nothing.

    ``failing`` maps a family to the error its sizing call returns; ``failing_fill`` to the error
    returned when filling the table, after a sizing call that succeeds. Other families are read
    and hold no socket.
    """

    def __init__(self, failing: dict[int, int], failing_fill: dict[int, int] | None = None) -> None:
        self.failing = failing
        self.failing_fill = failing_fill or {}

    def GetExtendedTcpTable(self, buf, size, _order, family, _table, _reserved) -> int:  # noqa: N802 (Win32 name)
        if family in self.failing:
            return self.failing[family]
        if family in self.failing_fill:
            if buf is None:
                size._obj.value = 4
                return wc.ERROR_INSUFFICIENT_BUFFER
            return self.failing_fill[family]
        size._obj.value = 0  # read, and no socket in the table
        return 0

    def GetIfTable(self, _buf, _size, _order) -> int:  # noqa: N802 (Win32 name)
        return 0


def _windows_collector(failing: dict[int, int], failing_fill: dict[int, int] | None = None) -> wc.WindowsHostTelemetryCollector:
    """A Windows collector bound to a fake IP Helper (runs on every OS: no DLL is loaded)."""
    c = object.__new__(wc.WindowsHostTelemetryCollector)
    c.iphlpapi = _FakeIpHlpApi(failing, failing_fill)
    c._tcp_table_errors = []
    c._prev_net_time = 0.0
    c._prev_net_bytes = (0, 0)
    c._process_names = lambda pids: {}
    return c


class WindowsSocketTableFailureTest(unittest.TestCase):
    """A TCP table GetExtendedTcpTable cannot read is recorded and fails SLI-B3 (R10 finding 2)."""

    def test_a_failed_table_read_raises_and_an_empty_table_is_empty(self) -> None:
        c = _windows_collector({wc.AF_INET6: 87})
        self.assertEqual(c._tcp_table(wc.AF_INET), [])
        with self.assertRaises(OSError) as caught:
            c._tcp_table(wc.AF_INET6)
        self.assertEqual(caught.exception.errno, 87)

    def test_a_table_that_sizes_but_cannot_be_filled_raises(self) -> None:
        c = _windows_collector({}, failing_fill={wc.AF_INET: wc.ERROR_INSUFFICIENT_BUFFER})
        with self.assertRaises(OSError) as caught:
            c._tcp_table(wc.AF_INET)
        self.assertEqual(caught.exception.errno, wc.ERROR_INSUFFICIENT_BUFFER)

    def test_the_failure_is_in_provenance_and_cleared_when_reads_recover(self) -> None:
        c = _windows_collector({wc.AF_INET6: 87})
        c._query_network_and_sockets({})
        sockets_src = c.platform_info()["provenance"]["network.sockets"]
        self.assertTrue(sockets_src.startswith("unavailable: IPv6: GetExtendedTcpTable returned 87"), sockets_src)
        c.iphlpapi = _FakeIpHlpApi({})
        c._query_network_and_sockets({})
        self.assertTrue(c.platform_info()["provenance"]["network.sockets"].startswith("measured"))

    def test_sli_b3_fails_and_names_the_table(self) -> None:
        snap = _minimal_snapshot("windows")
        snap["platform"].setdefault("provenance", {})
        snap["platform"]["provenance"]["network.sockets"] = "unavailable: IPv6: GetExtendedTcpTable returned 87"
        b3 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B3")
        self.assertIs(b3["good"], False)
        self.assertIn("Socket table not read: unavailable: IPv6", b3["detail"])
        snap["platform"]["provenance"]["network.sockets"] = "measured: GetExtendedTcpTable, IPv4 and IPv6"
        self.assertIs(next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B3")["good"], True)


@unittest.skipUnless(LINUX or WINDOWS, "a collector backend")
class LensMinuteFromSliVerdictsTest(unittest.TestCase):
    """On a real collector, a lens minute whose SLIs are good or unjudged is unjudged, not bad."""

    def _record_minute(self, a7_good) -> object:
        """Drive one whole judged minute with every SLI good except SLI-A7; return the minute recorded."""
        real = evaluate_sli_sample

        def slis(snap: dict) -> list:
            return [dict(s, good=a7_good if s["id"] == "SLI-A7" else True) for s in real(snap)]

        c = collector_mod.create_collector(history_len=60)
        self.addCleanup(c.close)
        now = [(int(time.time() // 60) + 1) * 60.0]
        c._clock = lambda: now[0]
        with mock.patch.object(collector_mod, "evaluate_sli_sample", slis):
            for _ in range(3):  # the start-up minute, one whole minute, then the sample that closes it
                c.sample(60)
                now[0] += 60.0
        self.assertTrue(c.slo_minutes_a, "no lens minute was recorded, so nothing was examined")
        return c.slo_minutes_a[-1]

    def test_an_unjudged_sli_leaves_the_minute_unjudged(self) -> None:
        self.assertIsNone(self._record_minute(None))

    def test_all_good_is_a_good_minute_and_one_bad_a_bad_one(self) -> None:
        self.assertEqual(self._record_minute(True), 1)
        self.assertEqual(self._record_minute(False), 0)


@unittest.skipUnless(HAS_TK, "tkinter is not available on this interpreter")
class PopoverBadgeWidthTest(unittest.TestCase):
    LABELS = sorted(
        {
            theme["label"]
            for os_name, psi in (("linux", "measured: kernel"), ("windows", "synthesized: model"))
            for io in (0.0, 4.0, 45.0)  # nominal, contention (full >= 3), impact
            for theme in compute_psi_impact_themes(
                {
                    **_minimal_snapshot(os_name),
                    "psi": {k: [io, io, io] for k in ("cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full")},
                    "platform": {"os": os_name, "provenance": {"psi": psi}},
                }
            ).values()
        }
    )

    def test_the_labels_cover_measured_and_modelled_psi(self) -> None:
        self.assertIn("NOMINAL", self.LABELS)
        self.assertIn("MODEL PSI CONTENTION", self.LABELS)

    def test_the_box_keeps_its_width_for_short_labels_and_grows_for_long_ones(self) -> None:
        from host_stats.app import popover_badge_width

        self.assertEqual(popover_badge_width("NOMINAL"), 104)
        self.assertGreater(popover_badge_width("MODEL PSI CONTENTION"), 104)

    def test_every_label_fits_its_box_in_the_badge_font(self) -> None:
        from tkinter import font as tkfont

        from host_stats.app import POPOVER_BADGE_FONT, popover_badge_width

        try:
            root = tkinter.Tk()
        except tkinter.TclError as exc:  # no display (CI's Linux runner)
            self.skipTest(f"no display to measure fonts: {exc}")
        self.addCleanup(root.destroy)
        badge_font = tkfont.Font(root=root, family=POPOVER_BADGE_FONT[0], size=POPOVER_BADGE_FONT[1], weight="bold")
        for label in self.LABELS:
            with self.subTest(label=label):
                self.assertLessEqual(badge_font.measure(label) + 8, popover_badge_width(label))


if __name__ == "__main__":
    unittest.main()
