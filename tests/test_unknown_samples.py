"""R1a: an unmeasured input is unknown, never good or bad; A3 is measured over a real window.

Pre-mortem rows 2-7 of phase R1 (handoff/host-stats.md): each test here guards one.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats.collector import fold_minute, minute_compliance_pct  # noqa: E402
from host_stats.pcp_catalog import evaluate_sli_sample  # noqa: E402
from test_linux_collector import _minimal_snapshot  # noqa: E402


def _good(snap: dict) -> dict:
    return {s["id"]: s["good"] for s in evaluate_sli_sample(snap)}


class MinuteFoldTest(unittest.TestCase):
    def test_bad_sample_is_not_hidden_by_unknown_samples(self) -> None:
        state = None
        for g in (None, False, None, True):
            state = fold_minute(state, g)
        self.assertIs(state, False)

    def test_unknown_then_good_is_good(self) -> None:
        self.assertIs(fold_minute(fold_minute(None, None), True), True)

    def test_only_unknown_samples_leave_the_minute_unknown(self) -> None:
        self.assertIsNone(fold_minute(fold_minute(None, None), None))

    def test_compliance_is_none_when_nothing_was_judged(self) -> None:
        self.assertIsNone(minute_compliance_pct([None, None], None))
        self.assertEqual(minute_compliance_pct([1, None, 0], None), 50.0)


class UnmeasuredInputsTest(unittest.TestCase):
    def test_a3_unknown_without_cpu_measurement(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["collector"]["cpu_host_pct"] = None
        self.assertIsNone(_good(snap)["SLI-A3"])

    def test_a3_still_bad_when_measured_over_limit(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["collector"]["cpu_host_pct"] = 3.0
        self.assertIs(_good(snap)["SLI-A3"], False)

    def test_a6_unknown_without_volumes(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["disk"]["volumes"] = []
        self.assertIsNone(_good(snap)["SLI-A6"])

    def test_a7_unknown_without_interfaces(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["network"]["interfaces"] = []
        self.assertIsNone(_good(snap)["SLI-A7"])

    def test_a7_bad_with_a_down_interface(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["network"]["interfaces"] = [{"up": True}, {"up": False}]
        self.assertIs(_good(snap)["SLI-A7"], False)


class SynthesizedPsiTest(unittest.TestCase):
    def _windows(self) -> dict:
        snap = _minimal_snapshot("windows")
        snap["platform"]["provenance"] = {
            "psi": "synthesized: Windows has no PSI; modelled",
            "psi.irq.full": "synthesized: hottest-core DPC+ISR share",
        }
        snap["network"]["interfaces"] = [{"up": True}]
        return snap

    def test_synthesized_psi_is_not_judged(self) -> None:
        snap = self._windows()
        for k in snap["psi"]:
            snap["psi"][k] = [90.0, 90.0, 90.0]
        good = _good(snap)
        self.assertTrue(good["SLI-A4"] and good["SLI-A5"] and good["SLI-A6"])

    def test_non_psi_terms_still_judged_when_psi_is_synthesized(self) -> None:
        snap = self._windows()
        snap["memory"]["commit_pct"] = 95.0
        snap["disk"]["volumes"] = [{"pct": 95.0}]
        good = _good(snap)
        self.assertIs(good["SLI-A5"], False)
        self.assertIs(good["SLI-A6"], False)

    def test_measured_psi_is_judged(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["platform"]["provenance"] = {"psi": "measured: /proc/pressure/*"}
        snap["psi"]["io.some"] = [60.0, 60.0, 60.0]
        self.assertIs(_good(snap)["SLI-A6"], False)


@unittest.skipUnless(sys.platform.startswith("linux"), "needs a real backend")
class CollectorWindowTest(unittest.TestCase):
    def setUp(self) -> None:
        from host_stats.collector import create_collector

        self.c = create_collector(history_len=60)

    def _feed(self, points: list[tuple[float, float]]) -> list:
        """Drive the self-measurement with fake (wall s, process-CPU s) readings."""
        it = iter(points)
        out = []
        for _ in points:
            wall, cpu = next(it)
            self.c._perf_clock = lambda w=wall: w
            self.c._cpu_clock = lambda c=cpu: c
            out.append(self.c._self_measurement(wall)["cpu_host_pct"])
        return out

    def test_back_to_back_samples_are_unknown_not_a_breach(self) -> None:
        self.c._self_points.clear()
        shares = self._feed([(1000.0 + 0.02 * i, 50.0 + 0.001 * i) for i in range(20)])
        self.assertEqual(shares, [None] * 20)

    def test_share_is_averaged_over_the_window(self) -> None:
        self.c._self_points.clear()
        # 1 s cadence, 1.5 ms CPU each; then a burst of 10 samples 20 ms apart.
        pts = [(2000.0 + i, 10.0 + 0.0015 * i) for i in range(12)]
        last_w, last_c = pts[-1]
        pts += [(last_w + 0.02 * (j + 1), last_c + 0.0015 * (j + 1)) for j in range(10)]
        shares = self._feed(pts)
        measured = [s for s in shares if s is not None]
        self.assertTrue(measured, "a >= 10 s window must produce a measurement")
        self.assertLess(max(measured), 2.0)

    def test_first_sample_after_start_records_no_invented_bad_a3(self) -> None:
        a3 = next(s for s in self.c.sample(60)["slo"]["slis"] if s["id"] == "SLI-A3")
        self.assertIsNot(a3["good"], False)

    def test_clock_stepping_back_records_no_minute(self) -> None:
        now = [600_000.0]
        self.c._clock = lambda: now[0]
        self.c.sample(60)
        now[0] += 60
        self.c.sample(60)
        before = len(self.c.slo_minutes_a)
        now[0] -= 120
        self.c.sample(60)
        self.assertEqual(len(self.c.slo_minutes_a), before)

    def test_budget_follows_the_in_memory_window(self) -> None:
        lens = self.c.sample(60)["slo"]["lens_a"]
        self.assertEqual(lens["window_min"], 1440)
        self.assertAlmostEqual(lens["budget_total_min"], 7.2, places=3)


if __name__ == "__main__":
    unittest.main()
