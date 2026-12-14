"""
Shared generator for the good-minute SLO recording and alert rules (Linux and Windows).

Every OS gets the same Two-Lens model (SLI-A1..A7, SLI-B1..B3, 99.5% = 201 bad minutes per
28 days) and the same three-rule shape per SLI, which is what makes the SLO arithmetic hold:

- Every minute state (``unknown_min``, ``good_min``, ``bad_min``) is exactly ONE series per
  reporting host, labelled ``{host}`` plus the rule labels, with value 0 or 1.
  ``(max by(host) (0 * (COND)) + 1)`` is 1 where the condition holds; the fallback
  ``or on(host) (0 * max by(host) (hinv_ncpu))`` is 0 for every other reporting host. A host
  that reports nothing has no series (a gap, never a fabricated 0).
- ``good`` is multiplied by ``(1 - unknown)`` so good + unknown <= 1, and
  ``bad = 1 - good - unknown``: the three always sum to 1 per host and minute.
- Conditions are combined with ``and on(host)``. A term for an optional source is written
  with :func:`optional_term`: it applies where the source reports and is skipped (neither good
  nor bad evidence) where it does not, via ``unless on(host) <presence>``, so absence can never
  rescue a failing source.

An OS supplies a :class:`Dialect`: its SLI conditions, composites, helper rules, names and
header. ``linux_rules.py`` and ``windows_rules.py`` are the two dialects.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

REPORTING = "max by(host) (hinv_ncpu)"
KNOWN_HOSTS = "max by(host) (max_over_time(hinv_ncpu[28d]))"

# (name, sli_id, lens, service, good_cond, unknown) where unknown is ("cond", <condition>) or
# ("alias", <recorded unknown_min name>).
Unknown = Tuple[str, str]
Sli = Tuple[str, str, str, str, str, Unknown]
# (name, slo_id, lens, good_cond, unknown alias)
Composite = Tuple[str, str, str, str, str]


def _h(metric: str) -> str:
    """One value per host for a per-host scalar metric."""
    return f"max by(host) ({metric})"


def missing_input_cond(metric_name: str, window: str = "2m") -> str:
    """True for a host when ``metric_name`` had no sample in ``window``."""
    return f"{_h(f'count_over_time({metric_name}[{window}])')} < 1"


def _indent(text: str, n: int = 2) -> str:
    return textwrap.indent(text.strip("\n"), " " * n)


def minute_state(cond: str) -> str:
    """1 for hosts where ``cond`` returns a series, 0 for every other known host."""
    return f"(max by(host) (0 * (\n{_indent(cond)}\n)) + 1)\nor on(host) (0 * {KNOWN_HOSTS})"


def optional_term(cond: str, presence: str) -> str:
    """``cond`` where ``presence`` reports for the host; skipped (passes) where it does not.

    Used for sources a host may legitimately lack (PSI on Windows, pmdasockets anywhere). The
    term is then neither good nor bad evidence: the SLI is judged on its other terms.
    Wrapped in outer parentheses so higher-precedence ``and on(host)`` never binds inside ``or``.
    """
    return f"(\n  ({cond})\n  or on(host) ({REPORTING} unless on(host) {presence})\n)"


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


@dataclass(frozen=True)
class Dialect:
    """Everything that differs between the Linux and Windows rule files."""

    header: str
    group_prefix: str  # e.g. "pcp_linux" -> pcp_linux_sli_minute_classification, ...
    lens_a: str  # e.g. "slo:pcp_linux_lens_a_availability"
    lens_b: str
    alert_prefix: str  # e.g. "PCPLinux" -> PCPLinuxAvailabilitySLOFastBurn, ...
    dashboard_uid: str
    intent_description: str
    helpers: Sequence[Tuple[str, str]]  # (record, expr) rules evaluated before the SLIs
    slis: Sequence[Sli]
    composites: Sequence[Composite]


def build_rules_yaml(d: Dialect) -> str:
    """Return a complete rules file for dialect ``d`` as YAML text."""
    helpers = [_rule(record, expr) for record, expr in d.helpers]
    sli_rules: List[str] = []
    for sli in d.slis:
        sli_rules += _sli_rules(*sli)
    for name, slo_id, lens, cond, unknown_alias in d.composites:
        labels = {"slo_id": slo_id, "lens": lens}
        sli_rules += [
            _rule(f"{name}:unknown_min", unknown_alias, labels),
            _rule(f"{name}:good_min", f"(\n{_indent(minute_state(cond))}\n)\n* on(host) (1 - {name}:unknown_min)", labels),
            _rule(f"{name}:bad_min", f"clamp_min(1 - {name}:good_min - on(host) {name}:unknown_min, 0)", labels),
        ]

    rolling: List[str] = []
    for lens_name in (d.lens_a, d.lens_b):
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

    a = f"{d.lens_a}:bad_min"
    b = f"{d.lens_b}:bad_min"
    dash = f"http://localhost:3000/d/{d.dashboard_uid}?var-host={{{{ $labels.host }}}}"
    p = d.alert_prefix
    alerts = [
        _alert(
            f"{p}AvailabilitySLOFastBurn",
            f"(sum_over_time({a}[1h]) >= 4)\nand\n(sum_over_time({a}[5m]) >= 1)",
            {"severity": "page", "burn_tier": "fast_burn_14_4x", "lens": "availability"},
            {
                "summary": "Fast SLO burn on {{ $labels.host }} (Lens A: Availability & Resilience)",
                "description": "{{ $value }} bad minutes in the last 1h (>=2% of 201m 28d budget) and active in the last 5m.",
                "dashboard_url": f"{dash}&from=now-3h&to=now",
            },
        ),
        _alert(
            f"{p}IntentSLOFastBurn",
            f"(sum_over_time({b}[1h]) >= 4)\nand\n(sum_over_time({b}[5m]) >= 1)",
            {"severity": "page", "burn_tier": "fast_burn_14_4x", "lens": "intent"},
            {
                "summary": "Fast SLO burn on {{ $labels.host }} (Lens B: Functional Intent & Attribution)",
                "description": d.intent_description,
                "dashboard_url": f"{dash}&from=now-3h&to=now",
            },
        ),
        _alert(
            f"{p}SLOSlowBurn",
            f"((sum_over_time({a}[6h]) >= 10) and (sum_over_time({a}[30m]) >= 1))\n"
            f"or\n((sum_over_time({b}[6h]) >= 10) and (sum_over_time({b}[30m]) >= 1))",
            {"severity": "page", "burn_tier": "slow_burn_6x"},
            {
                "summary": "Slow SLO burn on {{ $labels.host }} (>=5% of 28d error budget consumed in 6h)",
                "dashboard_url": f"{dash}&from=now-6h&to=now",
            },
        ),
        _alert(
            f"{p}SLOBudgetDrift",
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
        (f"{d.group_prefix}_sli_minute_classification", "1m", helpers + sli_rules),
        (f"{d.group_prefix}_slo_rolling_windows", "5m", rolling),
        (f"{d.group_prefix}_slo_burn_rate_alerts", "1m", alerts),
    ]
    body = ["groups:"]
    for gname, interval, rules in groups:
        body += [f"  - name: {gname}", f"    interval: {interval}", "    rules:", "\n\n".join(rules), ""]
    return d.header + "\n" + "\n".join(body).rstrip() + "\n"
