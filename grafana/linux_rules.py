"""
Generator for ``pcp_linux_slo_recording_and_alert_rules.yml``.

The Linux counterpart of the hand-written Windows rules file: the same Two-Lens good-minute
SLO model (SLI-A1..A7, SLI-B1..B3, 99.5% = 201 bad minutes per 28 days), sourced from the
Linux PMDAs. It is generated because every SLI needs the same three-rule shape, and getting
that shape right is what makes the SLO arithmetic hold:

- Every minute state (``unknown_min``, ``good_min``, ``bad_min``) is exactly ONE series per
  reporting host, labelled ``{host}`` plus the rule labels, with value 0 or 1.
  ``(max by(host) (0 * (COND)) + 1)`` is 1 where the condition holds; the fallback
  ``or on(host) (0 * max by(host) (hinv_ncpu))`` is 0 for every other reporting host. A host
  that reports nothing has no series (a gap, never a fabricated 0).
- ``good`` is multiplied by ``(1 - unknown)`` so good + unknown <= 1, and
  ``bad = 1 - good - unknown``: the three always sum to 1 per host and minute.
- Conditions are combined with ``and on(host)``; a fallback that applies only when a source
  is absent uses ``unless on(host) <presence>`` so it can never rescue a failing source.

Deliberate departures from the Windows rules, each from a measurement on a healthy host:

- SLI-A1 drops ``increase(pmcd.pdu_out.error) == 0``: pmcd answers every request for a metric
  with no current value (e.g. irq PSI on kernels without it, proc metrics the client may not
  read) with an error PDU, ~700/min on the reference host, so it is not a liveness signal.
- ``vfs.files.max`` is a 32-bit metric and wraps to -1 when fs.file-max is LONG_MAX (the
  default on modern kernels); a non-positive maximum means no system-wide ceiling.

Units verified against pmproxy on Linux 6.6: ``kernel.all.pressure.*.total`` are microsecond
counters (% = rate / 1e4); ``kernel.all.cpu.*`` are millisecond counters (% = rate / 10 / ncpu).
"""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Dict, List, Optional, Tuple

VIRTUAL_NICS = 'instname!~"lo|veth.*|docker.*|br-.*|virbr.*"'
REPORTING = "max by(host) (hinv_ncpu)"


def _h(metric: str) -> str:
    """One value per host for a per-host scalar metric."""
    return f"max by(host) ({metric})"


def minute_state(cond: str) -> str:
    """1 for hosts where ``cond`` returns a series, 0 for every other reporting host."""
    return f"(max by(host) (0 * (\n{_indent(cond)}\n)) + 1)\nor on(host) (0 * {REPORTING})"


def _indent(text: str, n: int = 2) -> str:
    return textwrap.indent(text.strip("\n"), " " * n)


PSI = {
    (res, kind): f"{_h(f'rate(kernel_all_pressure_{res}_{kind}_total[1m])')} / 1e4"
    for res, kind in (("cpu", "some"), ("memory", "full"), ("io", "some"), ("io", "full"), ("irq", "full"))
}
CPU_INTR_PCT = f"{_h('rate(kernel_all_cpu_intr[1m])')} / 10 / on(host) {REPORTING}"
CPU_STEAL_PCT = f"{_h('rate(kernel_all_cpu_steal[1m])')} / 10 / on(host) {REPORTING}"
#: Same threshold as host_stats' CPU-STEAL rule and Linux SLI-A4 (pcp_catalog.STEAL_BREACH_PCT).
STEAL_BREACH_PCT = 10.0
OBS_PROCS = 'instname=~".*(pmcd|pmie|pmlogger|pmproxy|host_stats).*"'

# Each SLI: (name, sli_id, lens, service, good_cond, unknown_cond_or_alias)
# unknown is either a condition string or ("alias", <recorded unknown_min name>).
Unknown = Tuple[str, str]
SLIS: List[Tuple[str, str, str, str, str, Unknown]] = [
    (
        "sli:pcp_linux_avail_pipeline", "SLI-A1", "availability", "pcp-linux-observability",
        f"""
(min by(host) (min_over_time(up{{job=~"pcp-pmproxy|host_stats"}}[1m])) == 1)
and on(host) ({_h('max_over_time(pmcd_agent_status{instname=~"linux|proc"}[1m])')} == 0)
""",
        ("cond", f"{_h('max_over_time(pcp_host_planned_maintenance[1m])')} == 1"),
    ),
    (
        "sli:pcp_linux_avail_freshness", "SLI-A2", "availability", "pcp-linux-observability",
        f"""
((time() - {_h('timestamp(kernel_all_uptime)')}) <= 30)
and on(host) (sum by(host) (rate(pmcd_pmie_eval_actual[1m])) >= 0.95 * sum by(host) (pmcd_pmie_eval_expected))
and on(host) (sum by(host) (increase(pmcd_pmie_eval_unknown[1m])) == 0)
""",
        ("alias", "sli:pcp_linux_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_linux_avail_overhead", "SLI-A3", "availability", "pcp-linux-observability",
        f"""
({_h('max_over_time(pmcd_cputime_per_pdu_in[1m])')} < 500)
and on(host) (
  sum by(host) (rate(proc_psinfo_utime{{{OBS_PROCS}}}[1m]) + rate(proc_psinfo_stime{{{OBS_PROCS}}}[1m]))
  / 1000 / on(host) {REPORTING} < 0.02
)
and on(host) (sum by(host) (proc_memory_rss{{instname=~".*(pmcd|pmie|pmlogger|pmproxy).*"}}) < 262144)
""",
        # Overhead that cannot be measured (pipeline down, or no proc data for the scraping
        # client) is unknown, not a breach.
        (
            "cond",
            f"(sli:pcp_linux_avail_pipeline:good_min == 0)\n"
            f"or on(host) ({REPORTING} unless on(host) count by(host) (proc_psinfo_utime))",
        ),
    ),
    (
        "sli:pcp_linux_avail_compute", "SLI-A4", "availability", "linux-host-platform",
        f"""
({PSI[('cpu', 'some')]} <= 25.0)
and on(host) (
  ({PSI[('irq', 'full')]} <= 15.0)
  or on(host) (({CPU_INTR_PCT}) <= 15.0 unless on(host) {_h('kernel_all_pressure_irq_full_total')})
)
and on(host) ({CPU_STEAL_PCT} <= {STEAL_BREACH_PCT:g})
""",
        ("cond", f"{_h('count_over_time(kernel_all_pressure_cpu_some_total[1m])')} < 3"),
    ),
    (
        "sli:pcp_linux_avail_memory", "SLI-A5", "availability", "linux-host-platform",
        f"""
({_h('max_over_time(pcp_linux:mem_backing:pct[1m])')} < 92.0)
and on(host) ({PSI[('memory', 'full')]} <= 10.0)
and on(host) ({_h('mem_util_slabUnreclaimable')} < 0.15 * {_h('mem_physmem')})
and on(host) (
  ({_h('vfs_files_count')} < 0.8 * {_h('vfs_files_max')})
  or on(host) ({_h('vfs_files_max')} <= 0)
)
""",
        ("cond", f"{_h('count_over_time(mem_util_available[1m])')} < 3"),
    ),
    (
        "sli:pcp_linux_avail_storage", "SLI-A6", "availability", "linux-host-platform",
        f"""
({PSI[('io', 'some')]} <= 40.0)
and on(host) ({PSI[('io', 'full')]} <= 20.0)
and on(host) ({_h('rate(disk_dev_aveq[1m])')} / 1000 <= 4)
and on(host) (max by(host) (max_over_time(filesys_full[1m]) unless on(host, instname) (filesys_readonly == 1)) < 90.0)
""",
        ("cond", f"{_h('count_over_time(kernel_all_pressure_io_some_total[1m])')} < 3"),
    ),
    (
        "sli:pcp_linux_avail_network", "SLI-A7", "availability", "linux-socket-platform",
        f"""
({REPORTING} unless on(host) (pcp_linux:nic_admin_up_not_running:count > 0))
and on(host) (
  max by(host) (
    rate(network_interface_in_errors{{{VIRTUAL_NICS}}}[1m]) + rate(network_interface_out_errors{{{VIRTUAL_NICS}}}[1m])
    + rate(network_interface_in_drops{{{VIRTUAL_NICS}}}[1m]) + rate(network_interface_out_drops{{{VIRTUAL_NICS}}}[1m])
  ) <= 5
)
and on(host) (
  ({_h('rate(network_tcp_retranssegs[1m])')} / clamp_min({_h('rate(network_tcp_outsegs[1m])')}, 1) <= 0.05)
  or on(host) ({_h('rate(network_tcp_outsegs[1m])')} <= 50)
)
and on(host) (
  ({_h('network_persocket_round_trip_rtt')} <= 250.0)
  or on(host) ({REPORTING} unless on(host) count by(host) (network_persocket_round_trip_rtt))
)
and on(host) (
  ({_h('network_persocket_sendq')} <= 1048576)
  or on(host) ({REPORTING} unless on(host) count by(host) (network_persocket_sendq))
)
and on(host) (({_h('network_tcpconn_established')} + {_h('network_tcpconn_close_wait')}) >= 1)
""",
        (
            "cond",
            f"""
({_h('count_over_time(network_tcp_outsegs[1m])')} < 3)
or on(host) (
  ({_h('network_tcpconn_established')} == 0)
  and on(host) (({_h('rate(network_tcp_insegs[1m])')} + {_h('rate(network_tcp_outsegs[1m])')}) < 10)
)
""",
        ),
    ),
    (
        "sli:pcp_linux_intent_coverage", "SLI-B1", "intent", "pcp-linux-observability",
        f"""
(count by(host) (kernel_all_cpu_user) >= 1)
and on(host) (count by(host) (kernel_percpu_cpu_user) == on(host) {REPORTING})
and on(host) (count by(host) (mem_util_available) == 1)
and on(host) (count by(host) (mem_util_committed_AS) == 1)
and on(host) (count by(host) (kernel_all_pressure_cpu_some_total) == 1)
and on(host) (count by(host) (kernel_all_pressure_memory_full_total) == 1)
and on(host) (count by(host) (kernel_all_pressure_io_some_total) == 1)
and on(host) (count by(host) (filesys_full) >= 1)
and on(host) (count by(host) (disk_all_read_bytes) == 1)
and on(host) (count by(host) (network_tcp_outsegs) == 1)
and on(host) (count by(host) (network_persocket_round_trip_rtt) >= 1)
and on(host) (count by(host) (proc_psinfo_utime) >= 5)
and on(host) (count by(host) (vfs_files_count) == 1)
""",
        ("alias", "sli:pcp_linux_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_linux_intent_attribution", "SLI-B2", "intent", "pcp-linux-observability",
        f"""
({_h('rate(proc_psinfo_utime[1m])')} > 0)
and on(host) ({_h('proc_memory_rss')} > 0)
and on(host) (count by(host) (network_persocket_uid) >= 1)
and on(host) ({_h('pmcd_pmie_numrules')} >= 1)
and on(host) ((time() - {_h('timestamp(pmcd_pmie_eval_actual)')}) <= 30)
""",
        ("alias", "sli:pcp_linux_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_linux_intent_tcpinfo", "SLI-B3", "intent", "pcp-linux-observability",
        f"""
(sli:pcp_linux_intent_coverage:good_min == 1)
and on(host) (
  count by(host) (network_persocket_round_trip_rtt > 0)
  / on(host) clamp_min({_h('network_tcpconn_established')}, 1) >= 0.99
)
""",
        (
            "cond",
            f"(sli:pcp_linux_avail_pipeline:unknown_min == 1)\nor on(host) ({_h('network_tcpconn_established')} == 0)",
        ),
    ),
]

COMPOSITES: List[Tuple[str, str, str, str, str]] = [
    (
        "slo:pcp_linux_lens_a_availability", "SLO-A-COMPOSITE", "availability",
        """
(sli:pcp_linux_avail_pipeline:good_min == 1)
and on(host) (sli:pcp_linux_avail_freshness:good_min == 1)
and on(host) (sli:pcp_linux_avail_overhead:good_min == 1)
and on(host) (sli:pcp_linux_avail_compute:good_min == 1)
and on(host) (sli:pcp_linux_avail_memory:good_min == 1)
and on(host) (sli:pcp_linux_avail_storage:good_min == 1)
and on(host) ((sli:pcp_linux_avail_network:good_min == 1) or on(host) (sli:pcp_linux_avail_network:unknown_min == 1))
""",
        "sli:pcp_linux_avail_pipeline:unknown_min",
    ),
    (
        "slo:pcp_linux_lens_b_intent", "SLO-B-INTENT", "intent",
        """
(sli:pcp_linux_intent_coverage:good_min == 1)
and on(host) (sli:pcp_linux_intent_attribution:good_min == 1)
and on(host) ((sli:pcp_linux_intent_tcpinfo:good_min == 1) or on(host) (sli:pcp_linux_intent_tcpinfo:unknown_min == 1))
""",
        "sli:pcp_linux_intent_coverage:unknown_min",
    ),
]

HEADER = """\
# =============================================================================
# PCP Linux Host & Per-Socket Observability — SLI/SLO Recording & Burn-Rate Rules
# GENERATED by grafana/linux_rules.py (run grafana/generate_dashboard.py); do not edit.
# Compatible with VictoriaMetrics (vmalert) and Prometheus (promtool check rules).
#
# The Linux counterpart of pcp_windows_slo_recording_and_alert_rules.yml: the same
# Two-Lens good-minute SLO model (SLI-A1..A7, SLI-B1..B3, 99.5% = 201m per 28d),
# record names prefixed `pcp_linux_` so both files can load into one Prometheus.
#
# Every minute state is one series per reporting host, value 0 or 1, and
# good + bad + unknown = 1 (see the module docstring of linux_rules.py).
#
# Sources: pmdalinux, pmcd/pmie, pmdaproc (proc.* needs proc PMDA access for the
# scraping client; pmproxy is unauthenticated), pmdasockets (network.persocket.*,
# install with its ./Install). PSI totals are microsecond counters (% = rate / 1e4).
#
# Scraping: set a `host` TARGET label (it then applies to `up` too), and request
# only the metrics used, via pmproxy's names= parameter, split into one job per
# source (linux_rules.PMPROXY_SCRAPE_JOBS): a full /metrics walk took ~40s on a
# 20-CPU host, and one unknown name fails a whole names= request. See docs/LINUX_PORT.md.
# =============================================================================
"""


def _rule(record: str, expr: str, labels: Optional[Dict[str, str]] = None) -> str:
    out = [f"      - record: {record}"]
    if labels:
        out.append("        labels:")
        out += [f'          {k}: "{v}"' for k, v in labels.items()]
    out.append("        expr: |")
    out.append(_indent(expr, 10))
    return "\n".join(out)


def _alert(name: str, expr: str, labels: Dict[str, str], annotations: Dict[str, str]) -> str:
    out = [f"      - alert: {name}", "        expr: |", _indent(expr, 10), "        labels:"]
    out += [f"          {k}: {v}" for k, v in labels.items()]
    out.append("        annotations:")
    out += [f'          {k}: "{v}"' for k, v in annotations.items()]
    return "\n".join(out)


def _sli_rules(name: str, sli_id: str, lens: str, service: str, good: str, unknown: Unknown) -> List[str]:
    labels = {"sli_id": sli_id, "lens": lens, "service": service}
    kind, value = unknown
    unknown_expr = value if kind == "alias" else minute_state(value)
    return [
        _rule(f"{name}:unknown_min", unknown_expr, labels),
        _rule(f"{name}:good_min", f"(\n{_indent(minute_state(good))}\n)\n* on(host) (1 - {name}:unknown_min)", labels),
        _rule(f"{name}:bad_min", f"clamp_min(1 - {name}:good_min - on(host) {name}:unknown_min, 0)", labels),
    ]


def build_rules_yaml() -> str:
    """Return the complete Linux rules file as YAML text."""
    helpers = [
        _rule(
            "pcp_linux:mem_backing:pct",
            f"100 * (({_h('mem_physmem')} - {_h('mem_util_available')}) + ({_h('mem_util_swapTotal')} - {_h('mem_util_swapFree')}))\n"
            f"/ clamp_min({_h('mem_physmem')} + {_h('mem_util_swapTotal')}, 1)",
        ),
        _rule(
            "pcp_linux:nic_admin_up_not_running:count",
            f"count by(host) (\n  (network_interface_running{{{VIRTUAL_NICS}}} == 0)\n"
            f"  and on(host, instname) (network_interface_up == 1)\n)",
        ),
    ]
    sli_rules: List[str] = []
    for sli in SLIS:
        sli_rules += _sli_rules(*sli)
    for name, slo_id, lens, cond, unknown_alias in COMPOSITES:
        labels = {"slo_id": slo_id, "lens": lens}
        sli_rules += [
            _rule(f"{name}:unknown_min", unknown_alias, labels),
            _rule(f"{name}:good_min", f"(\n{_indent(minute_state(cond))}\n)\n* on(host) (1 - {name}:unknown_min)", labels),
            _rule(f"{name}:bad_min", f"clamp_min(1 - {name}:good_min - on(host) {name}:unknown_min, 0)", labels),
        ]

    rolling: List[str] = []
    for lens_name in ("slo:pcp_linux_lens_a_availability", "slo:pcp_linux_lens_b_intent"):
        rolling += [
            _rule(f"{lens_name}:bad_min_5m", f"sum_over_time({lens_name}:bad_min[5m])"),
            _rule(
                f"{lens_name}:compliance_28d_pct",
                f"100 * sum_over_time({lens_name}:good_min[28d])\n"
                f"/ on(host) clamp_min(sum_over_time({lens_name}:good_min[28d]) + on(host) sum_over_time({lens_name}:bad_min[28d]), 1)",
            ),
            _rule(f"{lens_name}:budget_remaining_28d_min", f"201 - sum_over_time({lens_name}:bad_min[28d])"),
            _rule(f"{lens_name}:unknown_share_28d_pct", f"100 * sum_over_time({lens_name}:unknown_min[28d]) / 40320"),
        ]

    a = "slo:pcp_linux_lens_a_availability:bad_min"
    b = "slo:pcp_linux_lens_b_intent:bad_min"
    dash = "http://localhost:3000/d/pcp-linux-health-slo?var-host={{ $labels.host }}"
    alerts = [
        _alert(
            "PCPLinuxAvailabilitySLOFastBurn",
            f"(sum_over_time({a}[1h]) >= 4)\nand\n(sum_over_time({a}[5m]) >= 1)",
            {"severity": "page", "burn_tier": "fast_burn_14_4x", "lens": "availability"},
            {
                "summary": "Fast SLO burn on {{ $labels.host }} (Lens A: Availability & Resilience)",
                "description": "{{ $value }} bad minutes in the last 1h (>=2% of 201m 28d budget) and active in the last 5m.",
                "dashboard_url": f"{dash}&from=now-3h&to=now",
            },
        ),
        _alert(
            "PCPLinuxIntentSLOFastBurn",
            f"(sum_over_time({b}[1h]) >= 4)\nand\n(sum_over_time({b}[5m]) >= 1)",
            {"severity": "page", "burn_tier": "fast_burn_14_4x", "lens": "intent"},
            {
                "summary": "Fast SLO burn on {{ $labels.host }} (Lens B: Functional Intent & Attribution)",
                "description": "Observability functional intent (6-domain coverage, process/socket attribution, or tcp_info fidelity) failed for >=4 minutes in the last 1h.",
                "dashboard_url": f"{dash}&from=now-3h&to=now",
            },
        ),
        _alert(
            "PCPLinuxSLOSlowBurn",
            f"((sum_over_time({a}[6h]) >= 10) and (sum_over_time({a}[30m]) >= 1))\n"
            f"or\n((sum_over_time({b}[6h]) >= 10) and (sum_over_time({b}[30m]) >= 1))",
            {"severity": "page", "burn_tier": "slow_burn_6x"},
            {
                "summary": "Slow SLO burn on {{ $labels.host }} (>=5% of 28d error budget consumed in 6h)",
                "dashboard_url": f"{dash}&from=now-6h&to=now",
            },
        ),
        _alert(
            "PCPLinuxSLOBudgetDrift",
            f"((sum_over_time({a}[3d]) >= 20) and (sum_over_time({a}[6h]) >= 1))\n"
            f"or\n((sum_over_time({b}[3d]) >= 20) and (sum_over_time({b}[6h]) >= 1))",
            {"severity": "ticket", "burn_tier": "budget_drift"},
            {
                "summary": "SLO budget drift on {{ $labels.host }} (>=10% of 28d error budget consumed in 3d)",
                "dashboard_url": f"{dash}&from=now-3d&to=now",
            },
        ),
    ]

    groups = [
        ("pcp_linux_sli_minute_classification", "1m", helpers + sli_rules),
        ("pcp_linux_slo_rolling_windows", "5m", rolling),
        ("pcp_linux_slo_burn_rate_alerts", "1m", alerts),
    ]
    body = ["groups:"]
    for gname, interval, rules in groups:
        body += [f"  - name: {gname}", f"    interval: {interval}", "    rules:", "\n\n".join(rules), ""]
    return HEADER + "\n" + "\n".join(body).rstrip() + "\n"


#: pmproxy /metrics?names= lists, one Prometheus scrape job each. pmproxy (PCP 7.1.1) answers
#: HTTP 400 for the WHOLE request if any one name is unknown to the running PMDAs, so:
#: - "pcp-pmproxy" (the job SLI-A1 watches) lists only exact leaves that pmdalinux and pmcd
#:   always define;
#: - each optional or kernel-dependent source gets its own job, so its absence fails only that
#:   job: proc (pmdaproc access), sockets (pmdasockets), systemd (pmdasystemd), and the
#:   /proc/vmstat-derived reclaim counters whose names vary by kernel.
PMPROXY_SCRAPE_JOBS: Dict[str, str] = {
    "pcp-pmproxy": ",".join(
        [
            "kernel.all.uptime", "kernel.all.load", "kernel.all.runnable", "kernel.all.nprocs", "kernel.all.pid_max",
            "kernel.all.cpu.user", "kernel.all.cpu.nice", "kernel.all.cpu.sys", "kernel.all.cpu.intr",
            "kernel.all.cpu.irq.soft", "kernel.all.cpu.irq.hard", "kernel.all.cpu.steal",
            "kernel.all.pressure.cpu.some.total", "kernel.all.pressure.memory.some.total",
            "kernel.all.pressure.memory.full.total", "kernel.all.pressure.io.some.total",
            "kernel.all.pressure.io.full.total", "kernel.all.pressure.irq.full.total",
            "kernel.percpu.cpu.user", "kernel.percpu.cpu.irq.soft", "kernel.percpu.cpu.irq.hard",
            "hinv.ncpu", "hinv.cpu.clock",
            "mem.physmem", "mem.util.available", "mem.util.cached", "mem.util.dirty", "mem.util.writeback",
            "mem.util.swapTotal", "mem.util.swapFree", "mem.util.slabUnreclaimable", "mem.util.slabReclaimable",
            "mem.util.committed_AS", "mem.util.commitLimit",
            "disk.dev.read", "disk.dev.write", "disk.dev.read_rawactive", "disk.dev.write_rawactive",
            "disk.dev.aveq", "disk.dev.avactive", "disk.all.read_bytes", "disk.all.write_bytes",
            "filesys.full", "filesys.readonly",
            "network.interface.up", "network.interface.running", "network.interface.in.bytes",
            "network.interface.out.bytes", "network.interface.in.errors", "network.interface.out.errors",
            "network.interface.in.drops", "network.interface.out.drops",
            "network.tcp.outsegs", "network.tcp.insegs", "network.tcp.retranssegs", "network.tcp.attemptfails",
            "network.tcp.estabresets", "network.tcpconn",
            "vfs.files.count", "vfs.files.max",
            "pmcd.agent.status", "pmcd.pdu_out.error", "pmcd.cputime.per_pdu_in", "pmcd.pmie",
        ]
    ),
    "pcp-pmproxy-vmstat": "mem.vmstat.pgmajfault,mem.vmstat.pswpin,mem.vmstat.allocstall_normal,mem.vmstat.allocstall_movable",
    "pcp-pmproxy-proc": ",".join(
        [
            "proc.psinfo.utime", "proc.psinfo.stime", "proc.psinfo.maj_flt", "proc.psinfo.minflt",
            "proc.memory.rss", "proc.io.read_bytes", "proc.io.write_bytes",
        ]
    ),
    "pcp-pmproxy-sockets": "network.persocket",
    "pcp-pmproxy-systemd": "systemd.journal.count",
}


def prometheus_scrape_config(pmproxy: str = "127.0.0.1:44322", host: str = "my-host") -> str:
    """A Prometheus scrape_configs snippet for one host, matching PMPROXY_SCRAPE_JOBS."""
    out = ["scrape_configs:"]
    for job, names in PMPROXY_SCRAPE_JOBS.items():
        out += [
            f"  - job_name: {job}",
            "    metrics_path: /metrics",
            "    params:",
            f'      names: ["{names}"]',
            "    static_configs:",
            f'      - targets: ["{pmproxy}"]',
            "        labels:",
            f"          host: {host}",
        ]
    return "\n".join(out) + "\n"


def write_rules(path: Path) -> None:
    path.write_text(build_rules_yaml(), encoding="utf-8")
