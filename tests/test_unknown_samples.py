"""R1a: an unmeasured input is unknown, never good or bad; A3 is measured over a real window.

Each test guards one row of the R1/R2 pre-mortems (unmeasured input, bad sample hidden, A3
window, start-up minute, synthesized PSI, clock steps, budget, privilege-hidden sockets).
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


class PrivilegeHiddenSocketsTest(unittest.TestCase):
    """Linux without root: other users' sockets have pid -1 (owner hidden), not unattributed."""

    def _b2(self, sockets: list) -> dict:
        snap = _minimal_snapshot("linux")
        snap["network"]["sockets"] = sockets
        snap["pmie_rules"] = [{}] * 12
        return next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B2")

    def test_visible_sockets_are_judged_and_hidden_ones_counted(self) -> None:
        b2 = self._b2([{"pid": -1, "process": "user:pcp"}, {"pid": 10, "process": "python3"}])
        self.assertIs(b2["good"], True)
        self.assertIn("1 hidden", b2["detail"])

    def test_all_sockets_hidden_is_not_judged(self) -> None:
        self.assertIsNone(self._b2([{"pid": -1, "process": "user:root"}])["good"])

    def test_a_visible_unattributed_socket_is_still_bad(self) -> None:
        b2 = self._b2([{"pid": -1, "process": "user:pcp"}, {"pid": 0, "process": ""}])
        self.assertIs(b2["good"], False)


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

    def test_synthesized_psi_is_not_presented_as_a_passed_check(self) -> None:
        snap = self._windows()
        for k in snap["psi"]:
            snap["psi"][k] = [90.0, 90.0, 90.0]
        slis = {s["id"]: s for s in evaluate_sli_sample(snap)}
        for sid in ("SLI-A4", "SLI-A5", "SLI-A6"):
            self.assertNotIn("90.0%", slis[sid]["detail"], sid)
            self.assertIn("not measured", slis[sid]["detail"], sid)

    def test_b1_counts_only_measured_domains(self) -> None:
        snap = self._windows()
        b1 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B1")
        self.assertIs(b1["good"], True)
        self.assertIn("5/5", b1["detail"])
        self.assertIn("PSI not measured", b1["detail"])
        snap["disk"]["volumes"] = []
        b1 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-B1")
        self.assertIs(b1["good"], False, "a real domain missing is still a blind spot")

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
        # One CPU, so a 1.5 ms burst every 20 ms is a 7.5% per-sample share: the pre-window
        # algorithm breaches 2% here; the 10 s window averages it to well under.
        self.c.ncpu = 1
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

    def _drive_minutes(self, wall_offsets: list[float]) -> int:
        """Advance real (monotonic) time one minute per sample while the wall clock does
        whatever ``wall_offsets`` says; return how many minutes were recorded."""
        mono = [self.c._mono_now()]
        self.c._mono_now = lambda: mono[0]
        start_wall = self.c._wall_now()
        before = len(self.c.slo_minutes_a)
        for off in wall_offsets:
            mono[0] += 60.0
            self.c._wall_now = lambda o=off: start_wall + o
            self.c.sample(60)
        return len(self.c.slo_minutes_a) - before

    def test_wall_clock_step_back_does_not_merge_real_minutes(self) -> None:
        # 5 normal minutes, then the wall clock is stepped back 30 min for the next 30 real minutes.
        recorded = self._drive_minutes([60.0 * i for i in range(1, 6)] + [-1800.0 + 60.0 * i for i in range(30)])
        self.assertEqual(recorded, 35, "every real minute is recorded once")

    def test_wall_clock_jump_forward_invents_no_unknown_minutes(self) -> None:
        recorded = self._drive_minutes([60.0, 3 * 3600.0, 3 * 3600.0 + 60.0])
        self.assertEqual(recorded, 3)

    def test_no_sli_claims_a_28_day_budget(self) -> None:
        for s in self.c.sample(60)["slo"]["slis"]:
            self.assertNotIn("budget_28d_min", s, s["id"])

    def test_budget_follows_the_in_memory_window(self) -> None:
        lens = self.c.sample(60)["slo"]["lens_a"]
        self.assertEqual(lens["window_min"], 1440)
        self.assertAlmostEqual(lens["budget_total_min"], 7.2, places=3)


if __name__ == "__main__":
    unittest.main()
