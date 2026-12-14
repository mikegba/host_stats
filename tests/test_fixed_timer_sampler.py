"""Tests for Slice S-2 (BLK-002 / Issue #5): fixed-timer sampler, view_snapshot(), and SLI-A3 window resilience."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats.collector import create_collector  # noqa: E402
from host_stats.pcp_catalog import evaluate_pmie_rules  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402


class FixedTimerSamplerTest(unittest.TestCase):
    def test_view_snapshot_does_not_advance_history_rings_and_tracks_age_s(self) -> None:
        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        measured_before = len([x for x in c.cpu_history if x is not None])
        now_perf = [1000.0]
        with mock.patch.object(c, "_perf_clock", lambda: now_perf[0]):
            c._record_tick()
            measured_before = len([x for x in c.cpu_history if x is not None])
            for _ in range(50):
                snap = c.view_snapshot(window_sec=60)
            measured_after = len([x for x in c.cpu_history if x is not None])
            self.assertEqual(measured_before, measured_after, "view_snapshot must never append to history rings")
            self.assertEqual(snap["collector"]["age_s"], 0.0)

            now_perf[0] = 1035.5
            snap_stale = c.view_snapshot(window_sec=60)
            self.assertEqual(snap_stale["collector"]["age_s"], 35.5)

    def test_high_frequency_sample_burst_above_60_per_sec_keeps_sli_a3_measured(self) -> None:
        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        c.ncpu = 4
        c._self_points.clear()
        c._prev_self_wall = None
        now = [100.0, 10.0]
        with mock.patch.object(c, "_perf_clock", lambda: now[0]), mock.patch.object(c, "_cpu_clock", lambda: now[1]):
            # Simulate 700 calls across 12 seconds (~58 calls/s, exceeding 600 raw points)
            for _ in range(700):
                now[0] += 12.0 / 700.0
                now[1] += 0.0001
                m = c._self_measurement(now[0] - 0.001)
            self.assertIsNotNone(
                m["cpu_host_pct"],
                "0.25s anchor coalescing must keep a >=10s baseline in the 600-point buffer under >60/s bursts",
            )

    def test_gap_over_60_seconds_retains_anchor_so_sli_a3_stays_measured(self) -> None:
        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        c.ncpu = 4
        c._self_points.clear()
        c._prev_self_wall = None
        now = [100.0, 10.0]
        with mock.patch.object(c, "_perf_clock", lambda: now[0]), mock.patch.object(c, "_cpu_clock", lambda: now[1]):
            c._self_measurement(now[0])
            now[0] += 12.0
            now[1] += 0.01
            m1 = c._self_measurement(now[0])
            self.assertIsNotNone(m1["cpu_host_pct"])

            # Advance 75 seconds (> SELF_CPU_MAX_WINDOW_S = 60.0s) with no intermediate samples
            now[0] += 75.0
            now[1] += 0.05
            m2 = c._self_measurement(now[0])
            self.assertIsNotNone(
                m2["cpu_host_pct"],
                "after a >60s gap, the last anchor >=10s old must be retained until a newer anchor matures",
            )

    def test_background_sampler_advances_ticks_and_stops_cleanly(self) -> None:
        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        before = len([x for x in c.cpu_history if x is not None])
        c.start_sampler(interval_s=0.1)
        time.sleep(0.35)
        c.stop_sampler()
        after = len([x for x in c.cpu_history if x is not None])
        self.assertGreater(after, before, "background sampler must advance ticks automatically")
        self.assertIsNone(c._sampler_thread_ref[0])

    def test_empty_volumes_records_not_measured_in_fs01_and_ui_verdict_drops_rtt(self) -> None:
        for os_name in ("windows", "linux"):
            snap = _minimal_snapshot(os_name)
            snap["disk"]["volumes"] = []
            fs01 = next(r for r in evaluate_pmie_rules(snap) if r["id"] == "FS-01")
            self.assertFalse(fs01["fired"])
            self.assertEqual(fs01["value"], "not measured")
            self.assertIn("no local volume", fs01["message"])

        slo_html = (REPO_ROOT / "host_stats" / "ui" / "slo.html").read_text(encoding="utf-8")
        self.assertIn("d.collector.age_s > 30", slo_html)
        self.assertIn("5B. Volume Capacity (no local volume)", slo_html)
        self.assertNotIn("rttHigh(150)", slo_html)
        self.assertIn("burn_slow_history = c.slo.burn_slow_history.map((v, i) => i >= tailStart ? 7.2 : v)", slo_html)


if __name__ == "__main__":
    unittest.main()
