"""The pill's sparkline: gaps break the line and a lone measured point is kept (drawn as a dot)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import tkinter  # noqa: F401  (the pill module needs it; some interpreters ship without)
except ImportError:
    HAS_TK = False
else:
    HAS_TK = True
if HAS_TK:
    from host_stats.app import sparkline_runs  # a missing helper must fail, not skip


@unittest.skipUnless(HAS_TK, "tkinter is not available on this interpreter")
class SparklineRunsTest(unittest.TestCase):
    def test_lone_point_between_gaps_is_its_own_run(self) -> None:
        runs = sparkline_runs([None, 10.0, None, 20.0, 30.0], 0, 0, 100, 20)
        self.assertEqual([len(r) for r in runs], [1, 2])

    def test_all_gaps_draw_nothing(self) -> None:
        self.assertEqual(sparkline_runs([None, None], 0, 0, 100, 20), [])

    def test_points_stay_inside_the_box(self) -> None:
        for run in sparkline_runs([0.0, 50.0, 250.0], 10, 5, 100, 20):
            for px, py in run:
                self.assertTrue(10 <= px <= 110 and 5 <= py <= 25, (px, py))


if __name__ == "__main__":
    unittest.main()
