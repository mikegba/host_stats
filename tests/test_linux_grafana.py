"""Tests for the Linux Grafana dashboard and recording rules (pure: no network, any OS).

Run with:  python -m unittest discover -s tests -p "test_*.py"
"""

from __future__ import annotations

import copy
import json
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GRAFANA = REPO_ROOT / "grafana"
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(GRAFANA))

from grafana.generate_dashboard import build_dashboard, lint_dashboard  # noqa: E402
from linux_dashboard import (  # noqa: E402
    PANEL_OVERRIDES,
    build_linux_dashboard,
    iter_exprs,
    lint_linux_dashboard,
)
from linux_rules import PMPROXY_SCRAPE_JOBS, SLIS, STEAL_BREACH_PCT, build_rules_yaml  # noqa: E402

from host_stats import pcp_catalog  # noqa: E402

PROMQL_WORDS = {
    "by", "on", "without", "ignoring", "group_left", "group_right", "bool", "and", "or", "unless", "offset",
    "inf", "nan", "e",
}


def _dump(dash: dict) -> str:
    return json.dumps(dash, indent=2) + "\n"


def metric_names(expr: str) -> set:
    """Metric names referenced by a PromQL expression (recording rules and functions excluded)."""
    expr = re.sub(r'"[^"]*"', '""', expr)  # string literals (label values, regexes)
    expr = re.sub(r"\{[^}]*\}", "", expr)  # label matchers
    expr = re.sub(r"\[[^\]]*\]", "", expr)  # range selectors / subqueries
    expr = re.sub(r"\b(by|on|without|ignoring|group_left|group_right)\s*\([^)]*\)", "", expr)
    names = set()
    for m in re.finditer(r"(?<![\w:$.])([a-zA-Z_][\w:]*)(?![\w:])(?!\s*\()", expr):
        word = m.group(1)
        if word in PROMQL_WORDS or ":" in word or word.startswith("__"):
            continue
        names.add(word)
    return names


def _fixture_names() -> set:
    lines = (REPO_ROOT / "tests" / "fixtures" / "linux_pcp_metric_names.txt").read_text(encoding="utf-8").splitlines()
    return {line for line in lines if line and not line.startswith("#")}


class WindowsDashboardUnchangedTest(unittest.TestCase):
    def test_generator_reproduces_committed_windows_json_byte_for_byte(self) -> None:
        committed = (GRAFANA / "pcp_windows_host_and_socket_health_dashboard.json").read_text(encoding="utf-8")
        self.assertEqual(_dump(build_dashboard()), committed)

    def test_building_linux_does_not_mutate_the_windows_dashboard(self) -> None:
        windows = build_dashboard()
        before = _dump(windows)
        build_linux_dashboard(windows)
        self.assertEqual(_dump(windows), before)


class LinuxDashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dash = build_linux_dashboard(build_dashboard())

    def test_committed_linux_json_matches_generator(self) -> None:
        committed = (GRAFANA / "pcp_linux_host_and_socket_health_dashboard.json").read_text(encoding="utf-8")
        self.assertEqual(_dump(self.dash), committed, "regenerate with: python grafana/generate_dashboard.py")

    def test_passes_the_shared_design_lint_and_the_linux_lint(self) -> None:
        lint_dashboard(self.dash)
        lint_linux_dashboard(self.dash)

    def test_linux_lint_rejects_a_windows_metric(self) -> None:
        leaked = copy.deepcopy(self.dash)
        leaked["panels"][3]["targets"][0]["expr"] = 'mem_windows_low_memory_notification{host=~"$host"}'
        with self.assertRaisesRegex(AssertionError, "mem_windows_"):
            lint_linux_dashboard(leaked)

    def test_linux_lint_rejects_windows_vocabulary(self) -> None:
        leaked = copy.deepcopy(self.dash)
        leaked["panels"][3]["title"] = "Commit Charge %"
        with self.assertRaisesRegex(AssertionError, "Commit Charge"):
            lint_linux_dashboard(leaked)

    def test_override_for_missing_panel_or_target_fails_fast(self) -> None:
        windows = build_dashboard()
        for panel in windows["panels"]:
            if panel.get("id") == 30:
                panel["targets"] = [t for t in panel["targets"] if t["refId"] != "B"]
        with self.assertRaisesRegex(KeyError, "refId 'B'"):
            build_linux_dashboard(windows)

    def test_adding_an_existing_refid_fails_fast(self) -> None:
        import linux_dashboard

        saved = linux_dashboard.PANEL_OVERRIDES[18]["add_targets"]
        try:
            linux_dashboard.PANEL_OVERRIDES[18]["add_targets"] = {"A": ("x", "y")}
            with self.assertRaisesRegex(KeyError, "already has target refId 'A'"):
                build_linux_dashboard(build_dashboard())
        finally:
            linux_dashboard.PANEL_OVERRIDES[18]["add_targets"] = saved

    def test_every_queried_metric_exists_on_linux(self) -> None:
        known = _fixture_names()
        exprs = [(loc, e) for loc, e in iter_exprs(self.dash) if not e.startswith("label_values(")]
        self.assertGreater(len(exprs), 50)
        unknown = {(loc, n) for loc, e in exprs for n in metric_names(e) if n not in known}
        self.assertEqual(unknown, set())

    def test_overrides_cover_only_existing_panels(self) -> None:
        def ids(panels):
            for p in panels:
                yield p["id"]
                yield from ids(p.get("panels", []))

        self.assertLessEqual(set(PANEL_OVERRIDES), set(ids(self.dash["panels"])))

    def test_dashboard_has_its_own_uid_and_linux_title(self) -> None:
        self.assertEqual(self.dash["uid"], "pcp-linux-health-slo")
        self.assertIn("Linux", self.dash["title"])


class MetricNameExtractionTest(unittest.TestCase):
    def test_extracts_metrics_and_skips_functions_labels_and_rules(self) -> None:
        expr = (
            'max by(host) (rate(kernel_all_cpu_intr{host=~"$host", instname!~"lo"}[1m])) / 10 '
            "/ on(host) max by(host) (hinv_ncpu) > bool 0 or sli:pcp_linux_x:good_min"
        )
        self.assertEqual(metric_names(expr), {"kernel_all_cpu_intr", "hinv_ncpu"})


class LinuxRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.yaml = build_rules_yaml()

    def test_committed_rules_match_generator(self) -> None:
        committed = (GRAFANA / "pcp_linux_slo_recording_and_alert_rules.yml").read_text(encoding="utf-8")
        self.assertEqual(self.yaml, committed, "regenerate with: python grafana/generate_dashboard.py")

    def test_no_label_less_zero_fill(self) -> None:
        self.assertNotIn("vector(0)", self.yaml)

    def test_every_sli_records_unknown_before_good_before_bad(self) -> None:
        self.assertEqual(len(SLIS), 10)
        for name, *_ in SLIS:
            positions = [self.yaml.index(f"record: {name}:{state}\n") for state in ("unknown_min", "good_min", "bad_min")]
            self.assertEqual(positions, sorted(positions), name)

    def test_every_rule_metric_exists_on_linux(self) -> None:
        known = _fixture_names() | {"up", "pcp_host_planned_maintenance"}
        exprs = re.findall(r"expr: \|\n((?: {10}.*\n)+)", self.yaml)
        self.assertGreater(len(exprs), 30)
        unknown = {n for e in exprs for n in metric_names(e) if n not in known}
        self.assertEqual(unknown, set())

    def test_scrape_jobs_cover_every_metric_the_rules_and_dashboard_use(self) -> None:
        requested = [n.strip() for names in PMPROXY_SCRAPE_JOBS.values() for n in names.split(",")]
        prefixes = tuple(re.sub(r"[^a-zA-Z0-9_]", "_", n) for n in requested)
        dash = build_linux_dashboard(build_dashboard())
        exprs = [e for _, e in iter_exprs(dash) if not e.startswith("label_values(")]
        exprs += re.findall(r"expr: \|\n((?: {10}.*\n)+)", self.yaml)
        used = {n for e in exprs for n in metric_names(e)} - {"up", "pcp_host_planned_maintenance"}
        uncovered = {n for n in used if not n.startswith(prefixes)}
        self.assertEqual(uncovered, set())

    def test_steal_threshold_matches_host_stats(self) -> None:
        self.assertEqual(STEAL_BREACH_PCT, pcp_catalog.STEAL_BREACH_PCT)
        a4 = self.yaml[self.yaml.index("record: sli:pcp_linux_avail_compute:good_min"):]
        a4 = a4[: a4.index("- record:", 1)]
        self.assertIn(f"rate(kernel_all_cpu_steal[1m])) / 10 / on(host) max by(host) (hinv_ncpu) <= {STEAL_BREACH_PCT:g})", a4)

    def test_core_scrape_job_requests_no_optional_pmda(self) -> None:
        core = PMPROXY_SCRAPE_JOBS["pcp-pmproxy"]
        for optional in ("proc.", "network.persocket", "systemd.", "mem.vmstat."):
            self.assertNotIn(optional, core)

    def test_s4_rules_precedence_and_r10_a7_invariants(self) -> None:
        from slo_rules import optional_term
        from windows_rules import build_rules_yaml as build_win_yaml

        win_yaml = build_win_yaml()
        term = optional_term("a <= 1", "b")
        self.assertTrue(term.strip().startswith("(") and term.strip().endswith(")"), "optional_term must be wrapped in outer parens")
        self.assertNotIn("[1m])) < 3", self.yaml)
        self.assertNotIn("[1m])) < 3", win_yaml)
        self.assertIn("[2m])) < 1", self.yaml)
        self.assertIn("[2m])) < 1", win_yaml)
        self.assertIn("max_over_time(hinv_ncpu[28d])", self.yaml)
        self.assertIn("max_over_time(hinv_ncpu[28d])", win_yaml)
        # R10: SLI-A7 must not judge round_trip_rtt <= 250.0 on either OS
        self.assertNotIn("round_trip_rtt) <= 250.0", self.yaml)
        self.assertNotIn("round_trip_rtt) <= 250.0", win_yaml)


if __name__ == "__main__":
    unittest.main()
