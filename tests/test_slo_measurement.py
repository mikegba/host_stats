"""SLI-A1..A3 are measured from the collector itself; FS-01 and SLI-A6 share one boundary."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pmhost import pcp_catalog  # noqa: E402
from pmhost.pcp_catalog import evaluate_holistic_verdict, evaluate_pmie_rules, evaluate_sli_sample  # noqa: E402
from pmhost.posture_collector import (  # noqa: E402
    HostPostureEvaluator,
    evaluate_configuration_posture,
    evaluate_observability_posture,
    evaluate_patch_currency,
    evaluate_security_posture,
    evaluate_software_currency,
)

IS_LINUX = sys.platform.startswith("linux")


def _snapshot(collector: dict | None, vol_pct: float = 50.0, platform_os: str | None = None) -> dict:
    snap = {
        "cpu": {"total_pct": 10.0, "dpc_pct": 0.1, "intr_pct": 0.1, "timer_ms": 1.0, "cores": [10.0], "dpc_p99_pct": 0.2},
        "memory": {"used_pct": 20.0, "avail_gb": 8.0, "commit_pct": 30.0, "commit_gb": 3.0, "commit_limit_gb": 10.0,
                   "handles": 100, "total_gb": 10.0},
        "disk": {"volumes": [{"pct": vol_pct}]},
        "network": {"state_counts": {"CLOSE-WAIT": 0, "ESTAB": 1}, "interfaces": [], "sockets": []},
        "psi": {k: [0.0, 0.0, 0.0] for k in ("cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full")},
        "processes": {"top_cpu": [{"pid": 10}], "top_mem": [{"pid": 10}]},
    }
    if collector is not None:
        snap["collector"] = collector
    if platform_os is not None:
        snap["platform"] = {"os": platform_os}
    snap["pmie_rules"] = evaluate_pmie_rules(snap)
    return snap


def _sli(snap: dict, sli_id: str) -> dict:
    return next(s for s in evaluate_sli_sample(snap) if s["id"] == sli_id)


HEALTHY = {"collect_ms": 45.0, "cpu_host_pct": 0.3, "rss_mb": 60.0, "gap_s": 1.0}


class CollectorSelfMeasurementSliTest(unittest.TestCase):
    def test_healthy_collector_is_good_and_detail_shows_measurements(self) -> None:
        snap = _snapshot(HEALTHY)
        a2, a3 = _sli(snap, "SLI-A2"), _sli(snap, "SLI-A3")
        self.assertTrue(a2["good"])
        self.assertIn("45 ms", a2["detail"])
        self.assertTrue(a3["good"])
        self.assertIn("0.30% host CPU", a3["detail"])
        self.assertIn("60 MB RSS", a3["detail"])

    def test_slow_collection_breaches_a2_at_the_boundary(self) -> None:
        self.assertTrue(_sli(_snapshot(dict(HEALTHY, collect_ms=2000.0)), "SLI-A2")["good"])
        self.assertFalse(_sli(_snapshot(dict(HEALTHY, collect_ms=2000.1)), "SLI-A2")["good"])

    def test_overhead_breaches_a3_at_each_boundary(self) -> None:
        self.assertTrue(_sli(_snapshot(dict(HEALTHY, cpu_host_pct=1.99)), "SLI-A3")["good"])
        self.assertFalse(_sli(_snapshot(dict(HEALTHY, cpu_host_pct=2.0)), "SLI-A3")["good"])
        self.assertTrue(_sli(_snapshot(dict(HEALTHY, rss_mb=255.9)), "SLI-A3")["good"])
        self.assertFalse(_sli(_snapshot(dict(HEALTHY, rss_mb=256.0)), "SLI-A3")["good"])

    def test_missing_measurements_are_not_assumed_good(self) -> None:
        snap = _snapshot(None)
        # Not judged (None), not bad (False): an unmeasured input never decides a verdict.
        self.assertIsNone(_sli(snap, "SLI-A2")["good"])
        self.assertIsNone(_sli(snap, "SLI-A3")["good"])
        self.assertIn("not measured", _sli(snap, "SLI-A3")["detail"])
        # Each input on its own: CPU measured but RSS not, and the reverse.
        self.assertIsNone(_sli(_snapshot(dict(HEALTHY, rss_mb=None)), "SLI-A3")["good"])
        self.assertIsNone(_sli(_snapshot(dict(HEALTHY, cpu_host_pct=None)), "SLI-A3")["good"])

    def test_a1_detail_does_not_claim_more_than_it_checks(self) -> None:
        a1 = _sli(_snapshot(HEALTHY), "SLI-A1")
        self.assertTrue(a1["good"])
        self.assertNotIn("PDU", a1["detail"])
        self.assertIn("minutes with no sample", a1["detail"])


class FilesystemBoundaryTest(unittest.TestCase):
    def test_fs01_and_sli_a6_agree_at_every_boundary_value(self) -> None:
        for pct in (89.9, pcp_catalog.FS_FULL_PCT, 90.1):
            snap = _snapshot(HEALTHY, vol_pct=pct)
            fired = next(r for r in snap["pmie_rules"] if r["id"] == "FS-01")["fired"]
            self.assertEqual(fired, not _sli(snap, "SLI-A6")["good"], pct)

    def test_exactly_ninety_percent_is_a_breach(self) -> None:
        snap = _snapshot(HEALTHY, vol_pct=90.0)
        self.assertTrue(next(r for r in snap["pmie_rules"] if r["id"] == "FS-01")["fired"])

    def test_fs01_text_states_the_boundary_it_applies(self) -> None:
        # A rule fired at exactly 90.0 must not show an expression or message saying "> 90".
        for os_name in ("windows", "linux"):
            snap = _snapshot(HEALTHY, vol_pct=90.0, platform_os=os_name)
            fs01 = next(r for r in snap["pmie_rules"] if r["id"] == "FS-01")
            self.assertIn(f">= {pcp_catalog.FS_FULL_PCT:g}", fs01["expr"], os_name)
            self.assertIn(f">={pcp_catalog.FS_FULL_PCT:g}%", fs01["message"], os_name)


class RuleDisplayOrderTest(unittest.TestCase):
    def test_fired_rules_come_first_by_severity_and_survive_the_cap(self) -> None:
        rules = [{"id": f"R{i}", "fired": False, "severity": "WARN"} for i in range(12)]
        rules += [
            {"id": "LATE-INFO", "fired": True, "severity": "INFO"},
            {"id": "LATE-CRIT", "fired": True, "severity": "CRIT"},
            {"id": "LATE-WARN", "fired": True, "severity": "WARN"},
        ]
        shown = pcp_catalog.order_rules_for_display(rules, limit=10)
        self.assertEqual([r["id"] for r in shown[:3]], ["LATE-CRIT", "LATE-WARN", "LATE-INFO"])
        self.assertEqual(len(shown), 10)
        self.assertEqual([r["id"] for r in shown[3:]], [f"R{i}" for i in range(7)], "quiet rules keep their order")


class MinuteComplianceTest(unittest.TestCase):
    def test_compliance_counts_recorded_and_current_minutes(self) -> None:
        from pmhost.collector import minute_compliance_pct

        self.assertEqual(minute_compliance_pct([], True), 100.0)
        self.assertEqual(minute_compliance_pct([], False), 0.0)
        self.assertEqual(minute_compliance_pct([1, 1, 0], True), 75.0)
        self.assertEqual(minute_compliance_pct([1] * 199, False), 99.5)

    def test_catalog_no_longer_invents_a_compliance_value(self) -> None:
        self.assertTrue(all(s["compliance_pct"] is None for s in evaluate_sli_sample(_snapshot(HEALTHY))))

    def test_holistic_verdict_ladder_and_three_adjustment_rules(self) -> None:
        healthy_snap = _snapshot(HEALTHY, platform_os="linux")
        healthy_snap["platform"]["provenance"] = {"psi": "measured: /proc/pressure/*"}
        healthy_snap["network"]["interfaces"] = [{"up": True}]
        healthy_snap["network"]["sockets"] = [{"pid": 10, "process": "python3", "owner_hidden": False}]
        healthy_snap["network"]["retrans_pct"] = 0.01
        healthy_snap["network"]["out_segs_per_s"] = 100.0
        healthy_snap["pmie_rules"] = evaluate_pmie_rules(healthy_snap)
        hv = evaluate_holistic_verdict(healthy_snap)
        self.assertEqual(hv["verdict"], "Healthy")
        self.assertEqual(hv["confidence_cap"], "High")

        # Rule 3: Blind observability forces Unknown + Low confidence cap
        hv_blind = evaluate_holistic_verdict(healthy_snap, posture_lenses={"observability": "Blind"})
        self.assertEqual(hv_blind["verdict"], "Unknown")
        self.assertEqual(hv_blind["confidence_cap"], "Low")

        # Exposure lens at worst level (Critically exposed KEV) while Lens 1 is Unimpaired -> At risk
        hv_kev = evaluate_holistic_verdict(healthy_snap, posture_lenses={"patch": "Critically exposed"})
        self.assertEqual(hv_kev["verdict"], "At risk")

        # Rule 2: Hazardous config amplifies Degraded Lens 1 -> Impaired (Unhealthy)
        deg_snap = dict(healthy_snap, psi=dict(healthy_snap["psi"], **{"memory.some": [6.5, 4.0, 2.0]}))
        hv_watch = evaluate_holistic_verdict(deg_snap, posture_lenses={"config": "Sound", "observability": "Diagnosable"})
        self.assertEqual(hv_watch["verdict"], "Watch")
        hv_amp = evaluate_holistic_verdict(deg_snap, posture_lenses={"config": "Hazardous", "observability": "Diagnosable"})
        self.assertEqual(hv_amp["verdict"], "Unhealthy")
        self.assertTrue(hv_amp["config_amplified"])

        # Rule 1: Duration counts when require_duration=True (<5 bad minutes stays Watch)
        imp_snap = _snapshot(HEALTHY, vol_pct=98.0, platform_os="linux")
        imp_snap["platform"]["provenance"] = {"psi": "measured: /proc/pressure/*"}
        imp_snap["network"]["interfaces"] = [{"up": True}]
        imp_snap["network"]["sockets"] = [{"pid": 10, "process": "python3", "owner_hidden": False}]
        imp_snap["network"]["retrans_pct"] = 0.01
        imp_snap["network"]["out_segs_per_s"] = 100.0
        imp_snap["pmie_rules"] = evaluate_pmie_rules(imp_snap)
        hv_short = evaluate_holistic_verdict(imp_snap, sustained_bad_minutes=2, require_duration=True)
        self.assertEqual(hv_short["verdict"], "Watch")
        hv_sustained = evaluate_holistic_verdict(imp_snap, sustained_bad_minutes=5, require_duration=True)
        self.assertEqual(hv_sustained["verdict"], "Unhealthy")

    def test_six_lens_posture_evaluators_and_plane_c_envelope(self) -> None:
        # BL-POSTURE-1: Software Currency
        self.assertEqual(evaluate_software_currency("linux", days_to_eos_override=400)["state"], "Current")
        self.assertEqual(evaluate_software_currency("linux", days_to_eos_override=90)["state"], "Lagging")
        self.assertEqual(evaluate_software_currency("linux", days_to_eos_override=-5)["state"], "End of life")

        # BL-POSTURE-2: Patch Currency ("A patch counts only when running" + KEV + Essential Eight)
        p_ok = evaluate_patch_currency("linux", pending_reboot_override=False, deleted_libs_override=0, kev_cves_override=[])
        self.assertEqual(p_ok["state"], "Patched")
        self.assertTrue(p_ok["essential_eight_sla_met"])

        p_reboot = evaluate_patch_currency("linux", pending_reboot_override=True, deleted_libs_override=2, kev_cves_override=[])
        self.assertEqual(p_reboot["state"], "Exposed")

        p_kev = evaluate_patch_currency("windows", pending_reboot_override=False, kev_cves_override=["CVE-2024-38063"])
        self.assertEqual(p_kev["state"], "Critically exposed")
        self.assertFalse(p_kev["essential_eight_sla_met"])

        # BL-POSTURE-3: Configuration Posture
        snap = _snapshot(HEALTHY, platform_os="linux")
        snap["platform"]["provenance"] = {"psi": "synthesized: model"}
        cfg = evaluate_configuration_posture(snap)
        self.assertEqual(cfg["state"], "Fragile")
        self.assertTrue(any("Lens 6" in f["amplifies_lens1"] or "memory" in f["amplifies_lens1"] for f in cfg["findings"]))

        # BL-POSTURE-4: Security Posture (unapproved external listener detection)
        snap["network"]["sockets"] = [
            {"state": "LISTEN", "local": "0.0.0.0:4444", "process": "nc", "pid": 99, "owner_hidden": False}
        ]
        sec = evaluate_security_posture(snap)
        self.assertEqual(sec["state"], "Baseline")
        self.assertEqual(len(sec["unapproved_listeners"]), 1)

        # F-BL-POSTURE-1: Plane C envelope size <= 2048 bytes
        evaluator = HostPostureEvaluator(ttl_sec=60.0)
        env = evaluator.evaluate(snap)
        self.assertEqual(env["schema"], "pmhost.plane_c.v1")
        self.assertLessEqual(int(env["envelope_bytes"]), 2048)

        # Pluggable external posture JSON feed ingestion (PMHOST_POSTURE_FEED_PATH / feed_path)
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmpd:
            feed_file = Path(tmpd) / "posture_feed.json"
            feed_file.write_text(
                json.dumps(
                    {
                        "days_to_eos": -10,
                        "pending_reboot": True,
                        "kev_cves": ["CVE-2026-9999"],
                        "patch_latency_days": 45.0,
                        "failed_controls": ["CIS-SSH-01", "CIS-FW-02"],
                    }
                ),
                encoding="utf-8",
            )
            ext_eval = HostPostureEvaluator(ttl_sec=60.0, feed_path=feed_file)
            ext_env = ext_eval.evaluate(snap, force=True)
            self.assertEqual(ext_env["lenses"]["software"], "End of life")  # type: ignore[index]
            self.assertEqual(ext_env["lenses"]["patch"], "Critically exposed")  # type: ignore[index]
            self.assertIn("CVE-2026-9999", ext_env["patch"]["kev_cves"])  # type: ignore[index]
            self.assertIn("CIS-SSH-01", ext_env["security"]["failed_controls"])  # type: ignore[index]


@unittest.skipUnless(sys.platform.startswith(("linux", "win32")), "needs a collector backend for this OS")
class CollectorBlockIntegrationTest(unittest.TestCase):
    def test_snapshot_carries_real_self_measurements(self) -> None:
        from pmhost.collector import create_collector

        coll = create_collector(history_len=60)
        snap = coll.sample(window_sec=60)
        block = snap["collector"]
        self.assertGreater(block["collect_ms"], 0.0)
        self.assertGreater(block["rss_mb"], 1.0)
        # CPU share needs a >= 10 s window; right after start-up it is not yet measured.
        self.assertIsNone(block["cpu_host_pct"])
        # Measured (not None) and not negative; it is rounded to 0.01 s, so a sample taken
        # within 5 ms of the previous one honestly reads 0.0 (seen on a fast CI runner).
        self.assertIsNotNone(block["gap_s"])
        self.assertGreaterEqual(block["gap_s"], 0.0)

    def test_every_sli_reports_compliance_from_its_minute_history(self) -> None:
        from pmhost.collector import create_collector

        coll = create_collector(history_len=60)
        slis = coll.sample(window_sec=60)["slo"]["slis"]
        self.assertEqual(len(slis), 10)
        for s in slis:
            if s["judged_minutes"] == 0:
                # Nothing judged yet (e.g. SLI-A3 before its 10 s CPU window): no compliance.
                self.assertIsNone(s["compliance_pct"], s["id"])
                self.assertIsNone(s["good"], s["id"])
                continue
            self.assertIsInstance(s["compliance_pct"], float, s["id"])
            if s["judged_minutes"] == 1:
                # One judged minute: it is good only if every sample in it was good, so the
                # value is 0 or 100, and a bad latest sample forces 0. (A good latest sample
                # can still sit in a bad minute: the collector's warm-up samples count too.)
                self.assertIn(s["compliance_pct"], (0.0, 100.0), s["id"])
                if s["good"] is False:
                    self.assertEqual(s["compliance_pct"], 0.0, s["id"])


if __name__ == "__main__":
    unittest.main()
