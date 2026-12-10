"""The web apps' chart builders draw gaps (null) as gaps: run the shipped JS under node."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "host_stats" / "ui"
NODE = shutil.which("node")

# Each builder is self-contained apart from these page globals.
PRELUDE = """
const WINDOW_LABELS = {60: {title: "Last 1m", left: "-1m", mid: "-30s"}};
let selectedWindowSec = 60;
const window = {_lastRenderedData: null};
"""

HELPERS = ("isMeasured", "numericValues", "lastNumeric", "seriesSegments")


def _function_source(html: str, name: str) -> str:
    """The text of ``function name(...) { ... }`` from a page, by brace matching."""
    start = html.index(f"function {name}(")
    depth, i = 0, html.index("{", html.index(")", start))
    while True:
        ch = html[i]
        depth += ch == "{"
        depth -= ch == "}"
        i += 1
        if depth == 0:
            return html[start:i]


def _run(page: str, builder: str, calls: list[str]) -> list[str]:
    html = (UI / page).read_text(encoding="utf-8")
    src = PRELUDE + "\n".join(_function_source(html, n) for n in (*HELPERS, builder))
    src += "\nconsole.log(JSON.stringify([" + ", ".join(calls) + "]));"
    # Source goes in on stdin, not argv: argv is encoded with the locale (ASCII under LANG=C).
    out = subprocess.run([NODE], input=src, capture_output=True, encoding="utf-8", timeout=30, check=True)
    return json.loads(out.stdout)


GAPPY = '[null, null, 10, 20, null, 30, 40]'


@unittest.skipUnless(NODE, "node is not installed")
class GapRenderingTest(unittest.TestCase):
    def _check(self, svgs: list[str]) -> None:
        gappy, all_gap, full = svgs
        for svg in svgs:
            self.assertNotIn("NaN", svg)
        self.assertEqual(gappy.count("<polyline"), 2, "one line per measured run")
        self.assertEqual(all_gap.count("<polyline"), 0, "nothing drawn for an all-gap series")
        self.assertEqual(full.count("<polyline"), 1)

    def test_app1_multi_series_builder(self) -> None:
        svgs = _run("index.html", "svgMultiTimeSeries", [
            f'svgMultiTimeSeries({{seriesList: [{{name: "x", data: {d}, color: "#fff", fillOpacity: 0.1}}]}})'
            for d in (GAPPY, "[null, null, null]", "[1, 2, 3]")
        ])
        self._check(svgs)
        self.assertEqual(svgs[0].count("<polygon"), 2, "one fill per measured run")
        self.assertIn("<strong>40%</strong>", svgs[0], "legend shows the last measured value")
        self.assertIn("<strong>—</strong>", svgs[1], "legend has no value to show yet")

    def test_app2_threshold_builder(self) -> None:
        svgs = _run("slo.html", "buildThresholdTimeSeriesSVG", [
            f'buildThresholdTimeSeriesSVG({{seriesList: [{{name: "x", data: {d}, color: "#fff", fillOpacity: 0.1}}]}})'
            for d in (GAPPY, "[null, null, null]", "[1, 2, 3]")
        ])
        self._check(svgs)
        self.assertIn("<strong>—</strong>", svgs[1])

    def test_app2_mini_sparkline(self) -> None:
        svgs = _run("slo.html", "buildMiniSparklineSVG", [
            f"buildMiniSparklineSVG({d})" for d in (GAPPY, "[null, null, null]", "[1, 2, 3]")
        ])
        self._check(svgs)

    def test_a_lone_measured_point_is_drawn_as_a_dot_by_every_builder(self) -> None:
        lone = "[null, 5, null, 6, 7]"  # one lone point, then a two-point run
        svgs = [
            _run("index.html", "svgMultiTimeSeries", [
                f'svgMultiTimeSeries({{seriesList: [{{name: "x", data: {lone}, color: "#fff"}}]}})'])[0],
            _run("slo.html", "buildThresholdTimeSeriesSVG", [
                f'buildThresholdTimeSeriesSVG({{seriesList: [{{name: "x", data: {lone}, color: "#fff"}}]}})'])[0],
            _run("slo.html", "buildMiniSparklineSVG", [f"buildMiniSparklineSVG({lone})"])[0],
        ]
        for name, svg in zip(("svgMultiTimeSeries", "buildThresholdTimeSeriesSVG", "buildMiniSparklineSVG"), svgs):
            self.assertEqual(svg.count("<circle"), 1, f"{name}: the lone point must be visible")
            self.assertEqual(svg.count("<polyline"), 1, f"{name}: the two-point run is a line")

    def test_gap_positions_get_no_points(self) -> None:
        svg = _run("index.html", "svgMultiTimeSeries", [
            'svgMultiTimeSeries({seriesList: [{name: "x", data: [null, null, 10, 20, null, 30, 40], color: "#fff"}]})'
        ])[0]
        points = " ".join(re.findall(r'<polyline[^>]*points="([^"]+)"', svg)).split()
        self.assertEqual(len(points), 4, "only the 4 measured values become points")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(NODE, "node is not installed")
class TriStateHelpersTest(unittest.TestCase):
    """An unjudged verdict (null) or an unmeasured value never renders as good or as a number."""

    def _helpers(self, page: str) -> list:
        html = (UI / page).read_text(encoding="utf-8")
        src = "\n".join(_function_source(html, n) for n in ("isMeasured", "verdictKey", "fmtMeasured", "windowHours"))
        src += (
            "\nconsole.log(JSON.stringify([verdictKey(true), verdictKey(false), verdictKey(null),"
            " verdictKey(undefined), fmtMeasured(null, 1, '%'), fmtMeasured(99.456, 1, '%'),"
            " windowHours({window_min: 1440})]));"
        )
        out = subprocess.run([NODE], input=src, capture_output=True, encoding="utf-8", timeout=30, check=True)
        return json.loads(out.stdout)

    def test_both_pages(self) -> None:
        for page in ("index.html", "slo.html"):
            with self.subTest(page=page):
                self.assertEqual(
                    self._helpers(page), ["good", "bad", "unknown", "unknown", "—", "99.5%", 24]
                )
