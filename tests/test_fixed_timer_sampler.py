"""Tests for Slice S-2 (BLK-002 / Issue #5): fixed-timer sampler, view_snapshot(), and SLI-A3 window resilience."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from test_linux_collector import FakeCollector  # noqa: E402


class FixedTimerSamplerTest(unittest.TestCase):
    def test_view_snapshot_does_not_advance_history_rings_and_tracks_age_s(self) -> None:
        c = FakeCollector(history_len=60)
        self.addCleanup(c.close)
        measured_before = len([x for x in c.cpu_history if x is not None])
        t0 = c.perf
        for _ in range(50):
            snap = c.view_snapshot(window_sec=60)
        measured_after = len([x for x in c.cpu_history if x is not None])
        self.assertEqual(measured_before, measured_after, "view_snapshot must never append to history rings")
        self.assertEqual(snap["collector"]["age_s"], 0.0)

        c.perf = t0 + 35.5
        snap_stale = c.view_snapshot(window_sec=60)
        self.assertEqual(snap_stale["collector"]["age_s"], 35.5)

    def test_high_frequency_sample_burst_above_60_per_sec_keeps_sli_a3_measured(self) -> None:
        c = FakeCollector(history_len=60)
        self.addCleanup(c.close)
        # Simulate 700 samples across 12 seconds (~58 samples/s, exceeding 600 raw points)
        for i in range(700):
            c.perf += 12.0 / 700.0
            c.cpu_time += 0.0001
            snap = c.sample(60)
        self.assertIsNotNone(
            snap["collector"]["cpu_host_pct"],
            "0.25s anchor coalescing must keep a >=10s baseline in the 600-point buffer under >60/s bursts",
        )
        a3 = next(s for s in snap["slo"]["slis"] if s["id"] == "SLI-A3")
        self.assertIs(a3["good"], True)

    def test_gap_over_60_seconds_retains_anchor_so_sli_a3_stays_measured(self) -> None:
        c = FakeCollector(history_len=60)
        self.addCleanup(c.close)
        c.perf += 12.0
        c.cpu_time += 0.01
        snap1 = c.sample(60)
        self.assertIsNotNone(snap1["collector"]["cpu_host_pct"])

        # Advance 75 seconds (> SELF_CPU_MAX_WINDOW_S = 60.0s) with no intermediate samples
        c.perf += 75.0
        c.cpu_time += 0.05
        snap2 = c.sample(60)
        self.assertIsNotNone(
            snap2["collector"]["cpu_host_pct"],
            "after a >60s gap, the last anchor >=10s old must be retained until a newer anchor matures",
        )

    def test_background_sampler_advances_ticks_and_stops_cleanly(self) -> None:
        c = FakeCollector(history_len=60)
        self.addCleanup(c.close)
        before = len([x for x in c.cpu_history if x is not None])
        c.start_sampler(interval_s=0.1)
        time.sleep(0.28)
        c.stop_sampler()
        after = len([x for x in c.cpu_history if x is not None])
        self.assertGreater(after, before, "background sampler must advance ticks automatically")
        t = c._sampler_thread_ref[0]
        self.assertIsNone(t)


if __name__ == "__main__":
    unittest.main()
