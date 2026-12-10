"""History and SLO minutes hold only what was measured: gaps are None, never invented values."""

from __future__ import annotations

import sys
import time
import unittest
from collections import deque
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from host_stats import collector as collector_mod  # noqa: E402
from host_stats.collector import HostTelemetryCollector, burn_rate, minute_compliance_pct  # noqa: E402

HAS_BACKEND = sys.platform.startswith(("linux", "win32"))


class RollupTest(unittest.TestCase):
    sw = staticmethod(HostTelemetryCollector._slice_window)

    def test_all_gap_bucket_stays_a_gap(self) -> None:
        seq = deque([None] * 240 + [5.0] * 120)
        out = self.sw(seq, 360, max_points=120, rollup="max")
        self.assertEqual(len(out), 120)
        self.assertTrue(all(v is None for v in out[:80]))
        self.assertTrue(all(v == 5.0 for v in out[80:]))

    def test_mixed_bucket_aggregates_only_measured_points(self) -> None:
        seq = deque([None, 2.0, None, 4.0])
        self.assertEqual(self.sw(seq, 4, max_points=1, rollup="max"), [4.0])
        self.assertEqual(self.sw(seq, 4, max_points=1, rollup="min"), [2.0])
        self.assertEqual(self.sw(seq, 4, max_points=1, rollup="mean"), [3.0])
        self.assertEqual(self.sw(seq, 4, max_points=1, rollup="sum"), [6.0])

    def test_short_window_returns_points_with_gaps_kept(self) -> None:
        seq = deque([None] * 50 + [1.0] * 10)
        out = self.sw(seq, 60)
        self.assertEqual(out.count(None), 50)


class MinuteMathTest(unittest.TestCase):
    def test_compliance_ignores_unknown_minutes(self) -> None:
        self.assertEqual(minute_compliance_pct([1, None, None, 0], True), 66.67)
        self.assertEqual(minute_compliance_pct([None, None], True), 100.0)

    def test_burn_rate_is_bad_fraction_over_budget_fraction(self) -> None:
        # 99.5% objective -> budget fraction 0.005; 3 bad of 60 judged = 0.05 -> 10x burn.
        self.assertAlmostEqual(burn_rate([1] * 57 + [0] * 3, objective_pct=99.5), 10.0)
        self.assertEqual(burn_rate([1] * 60, objective_pct=99.5), 0.0)
        self.assertIsNone(burn_rate([None, None], objective_pct=99.5), "no judged minutes -> no burn rate")
        self.assertAlmostEqual(burn_rate([None, 0, 1, 1], objective_pct=99.5), (1 / 3) / 0.005, places=3)


@unittest.skipUnless(HAS_BACKEND, "needs a collector backend for this OS")
class CollectorHistoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.coll = collector_mod.create_collector(history_len=120)
        cls.snap = cls.coll.sample(window_sec=120)

    def test_history_before_the_first_samples_is_a_gap(self) -> None:
        hist = self.snap["cpu"]["history"]
        measured = [v for v in hist if v is not None]
        self.assertGreater(hist.count(None), 0, "unmeasured history must be None, not a seeded value")
        self.assertLessEqual(len(measured), 3, "only the warm-up samples and this one were measured")
        self.assertIsNotNone(hist[-1])

    def test_slo_starts_with_no_invented_good_minutes(self) -> None:
        lens = self.snap["slo"]["lens_a"]
        self.assertLessEqual(len(lens["minute_bars"]), 2)
        # The budget is 0.5% (1 - 99.5%) of the 1440-minute window's capacity, never a 28d figure.
        self.assertAlmostEqual(lens["budget_total_min"], 7.2, places=3)
        self.assertAlmostEqual(lens["budget_left_min"], max(0.0, 7.2 - lens["bad_minutes"]), places=3)


@unittest.skipUnless(HAS_BACKEND, "needs a collector backend for this OS")
class UnknownMinutesTest(unittest.TestCase):
    def test_minutes_without_samples_count_as_unknown(self) -> None:
        coll = collector_mod.create_collector(history_len=60)
        # Start the fake clock at the next real minute: a clock earlier than the one the
        # collector started with would be a step back, which records no minute.
        now = [(int(time.time() // 60) + 1) * 60.0]
        coll._clock = lambda: now[0]
        coll.sample(60)
        now[0] += 5 * 60  # five minutes with no sample at all
        snap = coll.sample(60)
        lens = snap["slo"]["lens_a"]
        self.assertEqual(lens["minute_bars"][-5:-1], [None, None, None, None])
        self.assertGreater(lens["unknown_pct"], 0.0)
        a1 = next(s for s in snap["slo"]["slis"] if s["id"] == "SLI-A1")
        self.assertGreaterEqual(a1["unknown_minutes"], 4)


if __name__ == "__main__":
    unittest.main()
