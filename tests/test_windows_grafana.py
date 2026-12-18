"""Windows Grafana dashboard and generated rules: structure guarantees (pure; any OS)."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GRAFANA = REPO_ROOT / "grafana"
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(GRAFANA))

from grafana.generate_dashboard import build_dashboard  # noqa: E402
from linux_dashboard import iter_exprs  # noqa: E402
from tests.test_linux_grafana import metric_names  # noqa: E402
from windows_rules import SLIS, build_rules_yaml  # noqa: E402

RULE_EXPRS = re.compile(r"expr: \|\n((?: {10}.*\n)+)")


def _windows_fixture_names() -> set[str]:
    """Metrics exported by uplifted pmda_windows (Domain 90, including Cluster 6 PSI),
    windows-derived.conf, pmdasockets (Domain 154), and pmcd on Windows."""
    lines = (REPO_ROOT / "tests" / "fixtures" / "windows_pcp_metric_names.txt").read_text(encoding="utf-8").splitlines()
    return {line for line in lines if line and not line.startswith("#")} | {"up", "pcp_host_planned_maintenance"}


class WindowsRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.yaml = build_rules_yaml()

    def test_committed_rules_match_generator(self) -> None:
        committed = (GRAFANA / "pcp_windows_slo_recording_and_alert_rules.yml").read_text(encoding="utf-8")
        self.assertEqual(self.yaml, committed, "regenerate with: python grafana/generate_dashboard.py")

    def test_no_label_less_zero_fill_and_no_unexported_label_filters(self) -> None:
        self.assertNotIn("vector(0)", self.yaml)
        for pattern in ('state="', 'readonly="', "dst!~", 'instance=~"windows'):
            self.assertNotIn(pattern, self.yaml, pattern)

    def test_every_sli_records_unknown_before_good_before_bad(self) -> None:
        self.assertEqual(len(SLIS), 10)
        for name, *_ in SLIS:
            positions = [self.yaml.index(f"record: {name}:{state}\n") for state in ("unknown_min", "good_min", "bad_min")]
            self.assertEqual(positions, sorted(positions), name)

    def test_every_psi_condition_is_optional(self) -> None:
        exprs = RULE_EXPRS.findall(self.yaml)
        self.assertGreater(len(exprs), 30)
        psi_lines = [line for e in exprs for line in e.splitlines() if "kernel_all_pressure_" in line]
        self.assertGreater(len(psi_lines), 0)
        conditions = [line for line in psi_lines if "<=" in line or "== 1" in line]
        self.assertGreater(len(conditions), 0)
        for e in exprs:
            lines = e.splitlines()
            for i, line in enumerate(lines):
                if "kernel_all_pressure_" in line and ("<=" in line or "== 1" in line):
                    self.assertIn("unless on(host)", lines[i + 1], f"PSI condition not optional: {line.strip()}")


class WindowsDashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.exprs = [e for _, e in iter_exprs(build_dashboard()) if not e.startswith("label_values(")]

    def test_no_known_anti_patterns(self) -> None:
        self.assertGreater(len(self.exprs), 50)
        text = "\n".join(self.exprs)
        for pattern in ("or vector(0)", 'state="', "state=~", 'instance="', "or vector(1)"):
            self.assertNotIn(pattern, text, pattern)

    def test_freshness_interlocks_use_bool(self) -> None:
        fresh = [e for e in self.exprs if "timestamp(kernel_all_uptime" in e]
        self.assertGreaterEqual(len(fresh), 4)
        for e in fresh:
            self.assertIn("<= bool 30", e)

    def test_legends_use_pmproxy_instname(self) -> None:
        dash = json.dumps(build_dashboard())
        self.assertNotIn("{{instance}}", dash)

    def test_every_queried_metric_exists_on_windows_pcp(self) -> None:
        known = _windows_fixture_names()
        all_exprs = list(self.exprs) + RULE_EXPRS.findall(build_rules_yaml())
        self.assertGreater(len(all_exprs), 80)
        unknown = {n for e in all_exprs for n in metric_names(e) if n not in known}
        self.assertEqual(unknown, set())


if __name__ == "__main__":
    unittest.main()
