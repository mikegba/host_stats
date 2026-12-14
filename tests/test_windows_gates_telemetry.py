"""Tests for Windows-only Gates 1-6 extended telemetry, honest history gaps, and modelled provenance."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from host_stats import collector as collector_mod  # noqa: E402
from host_stats import pcp_bridge  # noqa: E402
from host_stats.pcp_catalog import (  # noqa: E402
    LINUX_CATALOG_EXCLUDED,
    PCP_METRIC_CATALOG,
    evaluate_pmie_rules,
    metric_catalog_for,
)
from test_linux_collector import _minimal_snapshot  # noqa: E402

WINDOWS = sys.platform == "win32"
EXT_RULE_IDS = ("STR-01", "STR-02", "ETW-01", "HDW-01", "HYV-01", "WKL-01")
EXT_DOMAINS = ("storage_ext", "etw", "hardware", "hyperv", "workloads")


class WindowsExtendedProvenanceAndRulesTest(unittest.TestCase):
    def _win_ext_snapshot(self, measured: bool = False) -> dict:
        snap = _minimal_snapshot("windows")
        snap["storage_ext"] = {
            "max_fltmgr_name": "WdFilter",
            "max_fltmgr_latency_us": 42.0,
            "nvme_temp_c": 41.0,
            "nvme_spare_pct": 100.0,
        }
        snap["etw"] = {"disk_p99_us": 1180.0}
        snap["hardware"] = {"pkg_temp_c": 54.0, "tjmax_c": 100.0, "pkg_watts": 65.0}
        snap["hyperv"] = {"vp_wait_pct": 0.35}
        snap["workloads"] = {"iis_max_queue": 0, "ad_ldap_bind_ms": 2, "sql_min_ple_s": 4820}
        prefix = "measured: pmda_windows via pmproxy" if measured else "synthesized: modelled fallback"
        snap["platform"]["provenance"] = {k: prefix for k in EXT_DOMAINS}
        return snap

    def test_minimal_windows_snapshot_keeps_12_core_rules(self) -> None:
        rules = evaluate_pmie_rules(_minimal_snapshot("windows"))
        self.assertEqual(len(rules), 12)
        self.assertEqual(rules[-1]["id"], "WIN-TIMER")

    def test_extended_windows_rules_are_flagged_modelled_until_measured(self) -> None:
        modelled_rules = {r["id"]: r for r in evaluate_pmie_rules(self._win_ext_snapshot(measured=False))}
        for rid in EXT_RULE_IDS:
            self.assertIn(rid, modelled_rules)
            self.assertIs(modelled_rules[rid]["modelled"], True, rid)
            self.assertTrue(modelled_rules[rid]["value"].endswith("(modelled)"), modelled_rules[rid]["value"])
            self.assertIn("(modelled, not measured)", modelled_rules[rid]["message"])

        measured_rules = {r["id"]: r for r in evaluate_pmie_rules(self._win_ext_snapshot(measured=True))}
        for rid in EXT_RULE_IDS:
            self.assertIs(measured_rules[rid]["modelled"], False, rid)
            self.assertNotIn("(modelled)", measured_rules[rid]["value"])
            self.assertNotIn("(modelled", measured_rules[rid]["message"])

    def test_linux_never_receives_windows_extended_rules_or_catalog_entries(self) -> None:
        snap = self._win_ext_snapshot(measured=True)
        snap["platform"]["os"] = "linux"
        ids = {r["id"] for r in evaluate_pmie_rules(snap)}
        self.assertTrue(ids.isdisjoint(EXT_RULE_IDS))
        linux_cat = metric_catalog_for("linux")
        for key in LINUX_CATALOG_EXCLUDED:
            self.assertIn(key, PCP_METRIC_CATALOG)
            self.assertNotIn(key, linux_cat)

    def test_pcp_bridge_extracts_windows_ext_metrics_when_present(self) -> None:
        values = {
            "pmcd.agent.status": {79: 0},
            "disk.fltmgr.injected_latency_us": {0: 55.5},
            "etw.disk.p99_latency_us": {-1: 920.0},
            "hardware.cpu.pkg_temp_c": {0: 61.0},
        }
        summary = pcp_bridge.summarise(values, {79: "windows"}, {}, None, 100.0)
        self.assertEqual(
            summary["windows_ext"],
            {
                "disk.fltmgr.injected_latency_us": 55.5,
                "etw.disk.p99_latency_us": 920.0,
                "hardware.cpu.pkg_temp_c": 61.0,
            },
        )


@unittest.skipUnless(WINDOWS, "needs WindowsHostTelemetryCollector")
class WindowsCollectorExtendedHistoryTest(unittest.TestCase):
    def test_extended_history_starts_with_gaps_and_tracks_provenance(self) -> None:
        coll = collector_mod.create_collector(history_len=120)
        self.addCleanup(coll.close)
        snap = coll.sample(120)
        for dom in EXT_DOMAINS:
            self.assertIn(dom, snap)
            self.assertTrue(snap["platform"]["provenance"][dom].startswith("synthesized:"))
        for hist in (
            snap["storage_ext"]["fltmgr_history"],
            snap["etw"]["disk_p99_us_history"],
            snap["hardware"]["pkg_temp_history"],
            snap["hyperv"]["vp_wait_history"],
            snap["workloads"]["sql_ple_history"],
        ):
            self.assertGreater(hist.count(None), 0, "unmeasured history before startup must remain None")
            self.assertIsNotNone(hist[-1])


if __name__ == "__main__":
    unittest.main()
