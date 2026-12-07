# Multi-Lens Adversarial Review: `host_stats` (App 1 & App 2) and Grafana Dashboards

**Reference Standards Audited Against:**
1. **John O'Shea**, *Building dashboards for operational visibility* (Amazon Builders' Library / AWS Builder Center)
2. **Lachlan Ness / Mike Gigante**, *Host and Platform Health Dashboards: Design and Layout Guide* (Nov 2026) and its **4 Embedded Independent Adversarial Reviews** (Pages 29–62)

---

## Executive Verdict

While the dashboards successfully implement the 9-band impact-first skeleton, dual Local/UTC clocks, 30-second staleness interlock, and time-series-first views with configurable time windows and update rates, a hostile audit across **7 adversarial lenses** identified **3 Critical, 9 Major, and 4 Minor violations** of the reference guide and O'Shea's principles.

The most serious violations were:
1. **Using Mean Latency instead of `P50` + `P95`/`P99` Percentiles, and combining Read and Write modes on a single graph** (violating *"Percentiles, not averages"*, p. 5, and O'Shea's *"Separate graphs for different request types or modes"*, p. 8).
2. **Using Point-Decimation instead of Per-Tier Rollup Statistics (`max`/`p95` for stalls & latency, `sum` for events, `mean` only for context)** when viewing longer time windows (`5m`..`1h`), which can erase short stall spikes (violating Finding 3.2 & S1, p. 22 & p. 33).
3. **Auto-Scaling Impact Y-Axes and Mixing Heterogeneous Units on One Graph** (violating *"Fixed y-axes with overflow markers"*, Finding 3.3 / F8, and *"One metric family and one unit per graph"*, p. 6 & p. 21).

Every finding below has been remediated across `collector.py`, `slo.html`, `index.html`, and `grafana/generate_dashboard.py`.

---

## Detailed Findings & Remediations

| ID | Severity | Lens | Finding | Remediation Applied |
| :--- | :---: | :--- | :--- | :--- |
| **A-01** | **CRITICAL** | Statistical Validity | **Mean used instead of `P50` + `P99` percentiles** for Disk Latency and CPU/DPC core spread. | Computed and plotted **`P50 (Median)` and `P99 (Tail)` together** for Disk Read Latency, Disk Write Latency, Per-Socket TCP RTT (`P50`/`P95`/`P99`), Per-Socket Send-Q (`P50`/`P99`), and Per-Core CPU & DPC/ISR spread (`P50` Median Core vs `P99` Hottest Core). Counter-derived `r_await`/`w_await` is kept strictly as a labelled `(counter mean)` reference. |
| **A-02** | **CRITICAL** | Fidelity to O'Shea | **Read and Write latency plotted on the same graph** (`4.3A`), violating *"Separate graphs for different request types or modes"* (Guide p. 8, p. 17, p. 20). | Split `4.3A` into **Disk Read Latency (`P50` & `P99` ms)** and `4.3B` into **Disk Write Latency (`P50` & `P99` ms)** on identical `0..40ms` axes. |
| **A-03** | **MAJOR** | Measurement Validity | **Point-decimation in `_slice_window()`** drops intermediate spikes on `5m`..`1h` windows (Finding 3.2 & S1). | Implemented bucket rollups in `_slice_window()`: `max` for all pressure, latency, queue, and headroom series; `sum` for event counts; `mean` only for Band 8 context normalisers. |
| **A-04** | **MAJOR** | Measurement Validity | **PSI `.avg` vs `rate(.total)`** on time-series panels (Finding 3.1 / F18). | Subtitles and queries specify `rate(kernel.all.pressure.*.total)` (`% of wall time`), reserving `.avg` for live tiles. |
| **A-05** | **CRITICAL** | One Unit per Graph | **Mixed units on one graph** (`Send-Q KB` + `Retrans/s` in `4.4B`; `Disk Active %` + `Volume Full %` in `index.html`). | Enforced strictly one metric family and one unit per graph across all panels (`4.4B` = `Send-Q P50 & P99 KB`; `4.4C` = `Retransmit Ratio %`). |
| **A-06** | **MAJOR** | Fixed Y-Axes | **Auto-expanding `yMax`** on impact graphs violated the fixed-axis rule (Finding 3.3 / S6 / F8). | Locked all impact axes to fixed ranges and added a high-contrast **`▲ OVERFLOW (Peak: X)` marker** whenever data exceeds `yMax`. |
| **A-07** | **MAJOR** | Demand Normalisation | **Rates shown without ratios/normalisers** (Guide p. 22). | Plotted TCP Retransmit Ratio (`% of segments`) and paired impact panels with demand normaliser subtitles. |
| **A-08** | **MINOR** | Source Attribution | **Distinguish O'Shea vs. SRE Guide additions** (Finding F11). | Explicitly noted O'Shea's principles vs. the Guide's SRE additions in the Glossary drawer. |
| **A-09** | **MAJOR** | SRE / SLO Band 1 | **Panel 1C lacked `Bad Minutes per Window` bars** aligned in time with impact graphs below (Guide p. 3). | Added time-aligned `Bad Minutes` vertical bars (`0..5m`) inside Panel `1C` overlaid with Fast/Slow Burn-Rate lines. |
| **A-10** | **MAJOR** | SRE / SLO Band 1 | **Panel 1B lacked `0m` exhaustion floor** and rolling recovery note (Finding F14, F23). | Added the `0m Exhausted` dashed floor line and documented rolling 28-day recovery and `98.5%..100%` fixed-floor exception. |
| **A-11** | **MAJOR** | HCD / 3 AM Triage | **Healthy subsystem rows in Band 4 defaulted to expanded** (Finding 1.4 & 4.2: 28-graph scroll wall). | Set `autoCollapseHealthy = true` by default so healthy (`OK`) subsystem rows collapse to a 1-line summary bar with inline `P50`/`P99` metrics and a 1-click `"Expand All 4 Rows"` toggle, while any impaired subsystem auto-expands! |
| **A-12** | **MAJOR** | HCD / Subtitles | **Missing direction-of-badness (`▲ High is bad`) and runbook link** in visible subtitles (Finding 1.8). | Added visible subtitle lines with metric name, direction of badness, threshold, and runbook anchor to every panel. |
| **A-13** | **MINOR** | Visual Conventions | **Legends rendered above the plot** instead of below the plot (Guide p. 23). | Moved series legends below the `<svg>` plot on all charts in `slo.html` and `index.html`. |
| **A-14** | **MINOR** | Visual Accessibility | **Degraded and Impaired threshold lines looked identical** (Finding H6). | Styled `Degraded / Watch` lines as dotted amber (`2,3`) and `Impaired / Critical` lines as long-dashed dark amber (`6,3`) with shaded breach zones. |
| **A-15** | **MAJOR** | Anti-Automation-Bias | **Verdict tiles lacked triggering rule ID, raw inputs, and evaluation timestamp** (Finding 2.1 & H5). | Added rule IDs (`PSI-02`, `CPU-02`, `PSI-03`, `SCK-04`), `P50`/`P99` raw values, and `eval: HH:MM:SS` timestamps to every Band 2 Verdict Tile. |
| **A-16** | **MINOR** | Glossary Link | **Header lacked a link to the Glossary** (Guide p. 26, Finding 1.3 & H1). | Added an interactive **Glossary & Runbook Drawer (`#glossary-drawer`)** linked from the Band 0 Header. |
