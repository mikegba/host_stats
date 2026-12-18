# grafana

## Overview

Dashboards-as-Code generator, linter, and Prometheus/VictoriaMetrics Good-Minute SLO recording and burn-rate alert rule compiler for both Windows (`pmda_windows` / `pmda_sockets`) and Linux (`pmdalinux` / `pmdaproc` / `pmdasockets` / `pmdasystemd`) Performance Co-Pilot deployments.

## Interface

- **Dashboard Generation & Linting (`generate_dashboard.py`, `linux_dashboard.py`)**:
  - `[generate_dashboard.py:build_dashboard]`: Builds the 9-band, 41-panel Windows Grafana dashboard dictionary (`uid="pcp-win-health-slo"`, `schemaVersion=39`).
  - `[generate_dashboard.py:lint_dashboard]`: Enforces layout and visual invariants across all top-level and nested row panels.
  - `[generate_dashboard.py:RUNBOOK_BASE]`, `[generate_dashboard.py:GLOSSARY_URL]`, `[generate_dashboard.py:PMHOST_UI_URL]`, `[generate_dashboard.py:COLOR_UNKNOWN]`, `[generate_dashboard.py:COLOR_OK]`, `[generate_dashboard.py:COLOR_WATCH]`, `[generate_dashboard.py:COLOR_WARNING]`, `[generate_dashboard.py:COLOR_CRITICAL]`, `[generate_dashboard.py:COLOR_NEUTRAL_1]`, `[generate_dashboard.py:COLOR_NEUTRAL_2]`, `[generate_dashboard.py:COLOR_NEUTRAL_3]`: Canonical URLs and WCAG / Color Vision Deficiency (CVD)-safe severity palette constants.
  - `[linux_dashboard.py:build_linux_dashboard]`: Deep-copies the Windows dashboard and applies `[linux_dashboard.py:PANEL_OVERRIDES]` to produce the Linux dashboard (`uid="pcp-linux-health-slo"`) without mutating the input dictionary.
  - `[linux_dashboard.py:lint_linux_dashboard]`: Rejects any Windows-only PromQL metrics/labels (`[linux_dashboard.py:WINDOWS_ONLY_METRICS]`) or Windows vocabulary (`[linux_dashboard.py:WINDOWS_ONLY_TERMS]`) in the generated Linux dashboard.
  - `[linux_dashboard.py:iter_exprs]`: Yields `(location, expr)` pairs across panel targets, annotations, and template variables.
- **SLO Recording & Burn-Rate Rule Compiler (`slo_rules.py`, `windows_rules.py`, `linux_rules.py`)**:
  - `[slo_rules.py:Dialect]`, `[slo_rules.py:Sli]`, `[slo_rules.py:Composite]`, `[slo_rules.py:Unknown]`: Shared schema for OS-specific SLI/SLO rule generation.
  - `[slo_rules.py:build_rules_yaml]`: Compiles a `[slo_rules.py:Dialect]` into three rule groups (`<prefix>_sli_minute_classification` at `1m`, `<prefix>_slo_rolling_windows` at `5m`, and `<prefix>_slo_burn_rate_alerts` at `1m`).
  - `[slo_rules.py:minute_state]`, `[slo_rules.py:optional_term]`, `[slo_rules.py:missing_input_cond]`, `[slo_rules.py:REPORTING]`, `[slo_rules.py:KNOWN_HOSTS]`: PromQL combinators ensuring per-host 0/1 minute series arithmetic.
  - `[windows_rules.py:WINDOWS]`, `[windows_rules.py:SLIS]`, `[windows_rules.py:COMPOSITES]`, `[windows_rules.py:build_rules_yaml]`, `[windows_rules.py:write_rules]`: Windows dialect and YAML writer for `pcp_windows_slo_recording_and_alert_rules.yml`.
  - `[linux_rules.py:LINUX]`, `[linux_rules.py:SLIS]`, `[linux_rules.py:COMPOSITES]`, `[linux_rules.py:PMPROXY_SCRAPE_JOBS]`, `[linux_rules.py:STEAL_BREACH_PCT]`, `[linux_rules.py:build_rules_yaml]`, `[linux_rules.py:prometheus_scrape_config]`, `[linux_rules.py:write_rules]`: Linux dialect, split `pmproxy` scrape job definitions, and YAML writer for `pcp_linux_slo_recording_and_alert_rules.yml`.

## Invariants

- **Three-State Minute Partition (`good + bad + unknown = 1`)**: In `[slo_rules.py:_sli_rules]` and `[slo_rules.py:build_rules_yaml]`, every SLI and composite records `:unknown_min`, `:good_min` (multiplied by `1 - :unknown_min`), and `:bad_min` (`clamp_min(1 - :good_min - on(host) :unknown_min, 0)`), producing exactly one 0/1 series per reporting host (`[slo_rules.py:minute_state]`) and no series when a host is completely absent.
- **Optional Source Neutrality**: `[slo_rules.py:optional_term]` wraps optional PMDA sources (`kernel.all.pressure.*` on Windows, `network.persocket.*` from `pmdasockets`) with `or on(host) (REPORTING unless on(host) <presence>)` so an absent optional PMDA is skipped rather than failing or rescuing an SLI.
- **Dashboard Lint Gate**: `[generate_dashboard.py:lint_dashboard]` asserts at least 35 top-level panels/rows, forbids `{"piechart", "gauge", "bargauge", "donut"}` widget types, requires `Band 8 Context` (`panel_id=38`) to have `collapsed=True`, requires `"Subtitle:"`, `"Runbook:"`, and drill-down `links` on every `timeseries`, `stat`, and `table` panel, requires `spanNulls=False`, explicit `unit`, and non-null `min` on every `timeseries` panel, and requires `"mean"` in the title of counter-derived latency panels (`panel_id` `22` and `23`).
- **Linux Override Completeness**: `[linux_dashboard.py:build_linux_dashboard]` fails fast with `KeyError` or `AssertionError` if any panel ID, target `refId`, threshold step count, value mapping key, or `"\n\nRunbook:"` description suffix in `[linux_dashboard.py:PANEL_OVERRIDES]` drifts from the Windows base dashboard, and `[linux_dashboard.py:lint_linux_dashboard]` asserts zero matches for `[linux_dashboard.py:WINDOWS_ONLY_METRICS]` and `[linux_dashboard.py:WINDOWS_ONLY_TERMS]`.
- **Committed Artifact Parity**: Running `python grafana/generate_dashboard.py` must leave zero uncommitted diffs (`git diff --exit-code -- grafana/`).

## Side Effects

- Executing `python grafana/generate_dashboard.py` (`[generate_dashboard.py:__main__]`) overwrites four tracked files in `grafana/` with UTF-8 output:
  - `grafana/pcp_windows_host_and_socket_health_dashboard.json`
  - `grafana/pcp_linux_host_and_socket_health_dashboard.json`
  - `grafana/pcp_windows_slo_recording_and_alert_rules.yml` (via `[windows_rules.py:write_rules]`)
  - `grafana/pcp_linux_slo_recording_and_alert_rules.yml` (via `[linux_rules.py:write_rules]`)

## Verification

- Run: `python grafana/generate_dashboard.py`
- Run: `python -m unittest discover -s tests -p "test_*grafana.py" -v`
