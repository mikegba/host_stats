"""
Generator for ``pcp_windows_slo_recording_and_alert_rules.yml`` (the Windows dialect).

This replaces the hand-written Windows rules, whose structure could not produce correct SLO
arithmetic (a label-less ``vector(0)`` per SLI, comparisons recording values instead of 1,
and good/unknown/bad series that never matched). It uses the shared shape in
``slo_rules.py`` and keeps the designed Windows metrics and thresholds, with these changes:

- Instances are matched with pmproxy's ``instname`` label (``instance`` is Prometheus's
  scrape target). Label filters pmproxy cannot export are gone: ``state="ESTAB"``
  (``network.persocket.state`` is compared numerically, 5 = ESTAB as designed),
  ``readonly="0"`` (read-only filesystems are excluded with ``filesys.readonly``) and ``dst``.
- SLI-A1 no longer requires zero ``pmcd.pdu_out.error``: pmcd answers every request for a
  metric with no current value with an error PDU (about 700/min on a healthy Linux host), so
  it is not a liveness signal.
- PSI (``kernel.all.pressure.*``): stock PCP-for-Windows exports none; our uplifted
  ``pmda_windows`` exports ``kernel.all.pressure.*.total`` in microseconds (``PM_TIME_USEC``,
  matching ``pmdalinux``), so ``% of wall time = rate / 1e4``. Every PSI term is an
  ``optional_term`` (owner decision 2026-12-10): it applies where a PMDA exports PSI and is
  skipped elsewhere, so an SLI is judged on the terms it can measure and never claims a stall
  check it did not make. "Unknown" means the SLI's primary non-PSI input is missing. SLI-B1
  treats the PSI domain the same way.
- The Lens A composite accepts good-or-unknown for SLI-A4..A7.
- SLI-B2's "every socket has a PID" test could never pass (``count(x == 0) == 0`` is empty,
  not 0, when no socket lacks a PID); it is now ``unless`` any socket lacks one.

Every Windows metric name is verified by ``tests/test_windows_grafana.py`` against
``tests/fixtures/windows_pcp_metric_names.txt`` (extracted from ``pmda_windows``,
``windows-derived.conf``, ``pmdasockets``, and ``pmcd``).
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from slo_rules import (
    KNOWN_HOSTS,
    REPORTING,
    Composite,
    Dialect,
    Sli,
    _h,
    build_rules_yaml as _build,
    missing_input_cond,
    optional_term,
)

OBS_PROCS = 'instname=~".*(pmcd|pmie|pmlogger|pmproxy|python.*pmhost).*"'


def _psi_pct(res: str, kind: str) -> str:
    """% of wall time stalled from a kernel.all.pressure.*.total microsecond counter (PM_TIME_USEC)."""
    return f"{_h(f'rate(kernel_all_pressure_{res}_{kind}_total[1m])')} / 1e4"


def _psi_term(res: str, kind: str, limit: float) -> str:
    return optional_term(f"{_psi_pct(res, kind)} <= {limit}", _h(f"kernel_all_pressure_{res}_{kind}_total"))


ESTAB = "count by(host) (network_persocket_state == 5)"

SLIS: List[Sli] = [
    (
        "sli:pcp_win_avail_pipeline", "SLI-A1", "availability", "pcp-windows-observability",
        f"""
(min by(host) (min_over_time(up{{job=~"pcp-pmproxy|pmhost"}}[1m])) == 1)
and on(host) ({_h('max_over_time(pmcd_agent_status{instname=~"windows|sockets"}[1m])')} == 0)
""",
        (
            "cond",
            f"({_h('max_over_time(pcp_host_planned_maintenance[1m])')} == 1)\n"
            f"or on(host) ({KNOWN_HOSTS} unless on(host) {REPORTING})",
        ),
    ),
    (
        "sli:pcp_win_avail_freshness", "SLI-A2", "availability", "pcp-windows-observability",
        f"""
((time() - {_h('timestamp(kernel_all_uptime)')}) <= 30)
and on(host) (sum by(host) (rate(pmcd_pmie_eval_actual[1m])) >= 0.95 * sum by(host) (pmcd_pmie_eval_expected))
and on(host) (sum by(host) (increase(pmcd_pmie_eval_unknown[1m])) == 0)
""",
        ("alias", "sli:pcp_win_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_win_avail_overhead", "SLI-A3", "availability", "pcp-windows-observability",
        f"""
({_h('max_over_time(pmcd_cputime_per_pdu_in[1m])')} < 500)
and on(host) (sum by(host) (rate(process_psinfo_cpu_time{{{OBS_PROCS}}}[1m])) / on(host) {REPORTING} < 0.02)
and on(host) (sum by(host) (process_memory_rss{{instname=~".*(pmcd|pmie|pmlogger|pmproxy).*"}}) < 268435456)
""",
        (
            "cond",
            f"(sli:pcp_win_avail_pipeline:good_min == 0)\n"
            f"or on(host) ({REPORTING} unless on(host) count by(host) (process_psinfo_cpu_time))",
        ),
    ),
    (
        "sli:pcp_win_avail_compute", "SLI-A4", "availability", "windows-host-platform",
        f"""
{_psi_term('cpu', 'some', 25.0)}
and on(host) (
  {_psi_term('irq', 'full', 15.0)}
)
and on(host) (max by(host) (rate(kernel_percpu_cpu_intr[1m]) + rate(kernel_percpu_cpu_dpc[1m])) <= 0.40)
and on(host) (
  (min by(host) (kernel_percpu_cpu_throttle_pct) >= 75.0)
  or on(host) ({_h('kernel_all_cpu_util_total')} <= 50.0)
)
""",
        ("cond", missing_input_cond("kernel_all_cpu_util_total", "2m")),
    ),
    (
        "sli:pcp_win_avail_memory", "SLI-A5", "availability", "windows-host-platform",
        f"""
({_h('max_over_time(mem_util_commit_pct[1m])')} < 92.0)
and on(host) ({_h('max_over_time(mem_windows_low_memory_notification[1m])')} == 0)
and on(host) (
  {_psi_term('memory', 'full', 10.0)}
)
and on(host) (
  (min by(host) (min_over_time(mem_system_free_ptes[1m])) > 5000)
  or on(host) ({_h('max_over_time(mem_system_free_ptes[1m])')} == 0)
)
and on(host) ({_h('max_over_time(mem_pool_non_paged_bytes[1m])')} < 0.15 * {_h('mem_physmem')} * 1024)
and on(host) ({_h('max_over_time(kernel_windows_objects_handles[1m])')} < 250000)
""",
        ("cond", missing_input_cond("mem_util_commit_pct", "2m")),
    ),
    (
        "sli:pcp_win_avail_storage", "SLI-A6", "availability", "windows-host-platform",
        f"""
{_psi_term('io', 'some', 40.0)}
and on(host) (
  {_psi_term('io', 'full', 20.0)}
)
and on(host) ({_h('max_over_time(disk_dev_queue_len[1m])')} <= 4)
and on(host) (max by(host) (max_over_time(filesys_full[1m]) unless on(host, instname) (filesys_readonly == 1)) < 90.0)
""",
        ("cond", missing_input_cond("filesys_full", "2m")),
    ),
    (
        "sli:pcp_win_avail_network", "SLI-A7", "availability", "windows-socket-platform",
        f"""
(min by(host) (network_interface_up) == 1)
and on(host) (
  max by(host) (
    rate(network_interface_in_errors[1m]) + rate(network_interface_out_errors[1m])
    + rate(network_interface_in_drops[1m]) + rate(network_interface_out_drops[1m])
  ) <= 5
)
and on(host) (
  ({_h('rate(network_tcp_retranssegs[1m])')} / clamp_min({_h('rate(network_tcp_outsegs[1m])')}, 1) <= 0.05)
  or on(host) ({_h('rate(network_tcp_outsegs[1m])')} <= 50)
)
and on(host) (
  {optional_term(f"{_h('network_persocket_backoff')} < 3", "count by(host) (network_persocket_backoff)")}
)
and on(host) (
  {optional_term(f"{_h('network_persocket_sendq')} <= 1048576", "count by(host) (network_persocket_sendq)")}
)
and on(host) ({ESTAB} >= 1)
""",
        (
            "cond",
            f"""
({missing_input_cond('network_tcp_outsegs', '2m')})
or on(host) (({_h('rate(network_tcp_totalsegs[1m])')} < 10) unless on(host) {ESTAB})
""",
        ),
    ),
    (
        "sli:pcp_win_intent_coverage", "SLI-B1", "intent", "pcp-windows-observability",
        f"""
(count by(host) (kernel_all_cpu_user) >= 1)
and on(host) (count by(host) (kernel_percpu_cpu_freq_mhz) == on(host) {REPORTING})
and on(host) (count by(host) (mem_util_commit_pct) == 1)
and on(host) (count by(host) (mem_windows_low_memory_notification) == 1)
and on(host) (
  {optional_term("count by(host) (kernel_all_pressure_cpu_some_total) == 1", "count by(host) (kernel_all_pressure_cpu_some_total)")}
)
and on(host) (count by(host) (filesys_full) >= 1)
and on(host) (count by(host) (disk_all_read_bytes) == 1)
and on(host) (count by(host) (network_tcp_outsegs) == 1)
and on(host) (count by(host) (network_persocket_state) >= 1)
and on(host) (count by(host) (process_psinfo_pid) >= 5)
and on(host) (count by(host) (kernel_windows_objects_handles) == 1)
""",
        ("alias", "sli:pcp_win_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_win_intent_attribution", "SLI-B2", "intent", "pcp-windows-observability",
        f"""
({_h('rate(process_psinfo_cpu_time[1m])')} > 0)
and on(host) ({_h('process_memory_private')} > 0)
and on(host) (
  (count by(host) (network_persocket_pid) >= 1)
  unless on(host) (count by(host) (network_persocket_pid == 0) > 0)
)
and on(host) ({_h('pmcd_pmie_numrules')} >= 32)
and on(host) ((time() - {_h('timestamp(pmcd_pmie_eval_actual)')}) <= 30)
""",
        ("alias", "sli:pcp_win_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_win_intent_estats", "SLI-B3", "intent", "pcp-windows-observability",
        f"""
(sli:pcp_win_intent_coverage:good_min == 1)
and on(host) (
  ({_h('pmda_elevated')} == 0)
  or on(host) (
    ({_h('pmda_elevated')} == 1)
    and on(host) (count by(host) (network_persocket_round_trip_rtt > 0) / on(host) clamp_min({ESTAB}, 1) >= 0.99)
  )
)
""",
        (
            "cond",
            f"(sli:pcp_win_avail_pipeline:unknown_min == 1)\n"
            f"or on(host) (({_h('pmda_elevated')} == 1) unless on(host) {ESTAB})",
        ),
    ),
]

COMPOSITES: List[Composite] = [
    (
        "slo:pcp_win_lens_a_availability", "SLO-A-COMPOSITE", "availability",
        """
(sli:pcp_win_avail_pipeline:good_min == 1)
and on(host) (sli:pcp_win_avail_freshness:good_min == 1)
and on(host) (sli:pcp_win_avail_overhead:good_min == 1)
and on(host) ((sli:pcp_win_avail_compute:good_min == 1) or on(host) (sli:pcp_win_avail_compute:unknown_min == 1))
and on(host) ((sli:pcp_win_avail_memory:good_min == 1) or on(host) (sli:pcp_win_avail_memory:unknown_min == 1))
and on(host) ((sli:pcp_win_avail_storage:good_min == 1) or on(host) (sli:pcp_win_avail_storage:unknown_min == 1))
and on(host) ((sli:pcp_win_avail_network:good_min == 1) or on(host) (sli:pcp_win_avail_network:unknown_min == 1))
""",
        "sli:pcp_win_avail_pipeline:unknown_min",
    ),
    (
        "slo:pcp_win_lens_b_intent", "SLO-B-INTENT", "intent",
        """
(sli:pcp_win_intent_coverage:good_min == 1)
and on(host) (sli:pcp_win_intent_attribution:good_min == 1)
and on(host) ((sli:pcp_win_intent_estats:good_min == 1) or on(host) (sli:pcp_win_intent_estats:unknown_min == 1))
""",
        "sli:pcp_win_intent_coverage:unknown_min",
    ),
]

HEADER = """\
# =============================================================================
# PCP Windows Host & Per-Socket Observability — SLI/SLO Recording & Burn-Rate Rules
# GENERATED by grafana/windows_rules.py (run grafana/generate_dashboard.py); do not edit.
# Compatible with VictoriaMetrics (vmalert) and Prometheus (promtool check rules).
#
# Two-Lens good-minute SLO model (SLI-A1..A7, SLI-B1..B3, 99.5% = 201m per 28d):
#   - Lens A (Availability & Resilience): is the observability service and the Windows
#     host/network platform available, fresh, low-overhead and free of resource stalls?
#   - Lens B (Functional Intent): 6-domain coverage, same-minute culprit attribution,
#     and the dual-privilege / RFC 4898 TCP ESTATS contract.
#
# Every minute state is one series per reporting host, value 0 or 1, and
# good + bad + unknown = 1 (see grafana/slo_rules.py).
#
# PSI (kernel.all.pressure.*): stock PCP-for-Windows exports none. PSI terms apply only
# where a PMDA exports them; elsewhere the SLI is judged on its other terms.
# Metric names are as designed for pmda_windows / pmda_sockets and have not been
# checked against a Windows pmproxy. See grafana/windows_rules.py and docs/LINUX_PORT.md.
# =============================================================================
"""

WINDOWS = Dialect(
    header=HEADER,
    group_prefix="pcp_windows",
    lens_a="slo:pcp_win_lens_a_availability",
    lens_b="slo:pcp_win_lens_b_intent",
    alert_prefix="PCPWindows",
    dashboard_uid="pcp-win-health-slo",
    intent_description=(
        "Observability functional intent (6-domain coverage, PID/socket attribution, or ESTATS contract) "
        "failed for >=4 minutes in the last 1h."
    ),
    helpers=(),
    slis=SLIS,
    composites=COMPOSITES,
)


def build_rules_yaml() -> str:
    """Return the complete Windows rules file as YAML text."""
    return _build(WINDOWS)


def write_rules(path: Path) -> None:
    path.write_text(build_rules_yaml(), encoding="utf-8")
