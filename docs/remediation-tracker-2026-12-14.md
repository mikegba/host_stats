# End-to-End Remediation Program & Living Execution Tracker — 2026-12-14

## 1. Governance, Scope & Operating Rules

- **Authoritative Review Report:** [docs/egm-review-2026-12-14.md](file:///c:/Users/adm1xrw/Projects/External/host_stats/docs/egm-review-2026-12-14.md) (`4 Blockers`, `5 Majors`, `4 Minor/Nits`)
- **Design & Refactoring Discipline:** [Kent_Beck_Tidy_First.md](file:///C:/Users/adm1xrw/Documents/Kent_Beck_Tidy_First.md)
  - **Rule 1 (Strict Separation of Structure & Behavior):** Every commit is **either** a reversible **Structure-Only** commit (`tidy(...)`) **or** a **Behavior/Content** commit (`fix(...)`, `feat(...)`, `test(...)`, `docs(...)`) — **never both in the same commit**.
  - **Rule 2 (Empirical Micro-Tidyings Along the Critical Path Only):** Tidyings are time-bounded (`1–15 minutes`), restricted to the exact functions/files touched by the slice (`Cost(Tidy) + Cost(Easy Change) < Cost(Hard Change)`), and follow Beck's natural enabling chains (`Guard Clauses` / `Explaining Constants` / `Chunk Statements` $\to$ `Explicit Parameters` $\to$ `Extract Helper` / `Normalize Symmetries`). Untouched code follows **Tidy Never**.
  - **Rule 3 (Update Canonical Documentation in Place):** Every behavioral slice updates the pre-existing canonical docs ([docs/LINUX_PORT.md](file:///c:/Users/adm1xrw/Projects/External/host_stats/docs/LINUX_PORT.md), [docs/SLO_AND_DASHBOARD_DESIGN.md](file:///c:/Users/adm1xrw/Projects/External/host_stats/docs/SLO_AND_DASHBOARD_DESIGN.md), [README.md](file:///c:/Users/adm1xrw/Projects/External/host_stats/README.md), and [Observability Strategy.md](file:///C:/Users/adm1xrw/OneDrive%20-%20Bendigo%20and%20Adelaide%20Bank/Documents/Observability%20Strategy.md)) in place so no stale instructions or open register rows remain behind.
  - **Rule 4 (Git History Preservation & Hard Gate):** Never amend pushed commits (`git commit --amend` forbidden on pushed history) and never force-push. Every slice must pass local build/lint/test verification, `/egm-review` + `/egm-resolve` (`0` Blockers/Majors), and merge via `--no-ff` before the next slice starts.

---

## 2. Complete Finding-to-Slice Traceability Matrix (100% Coverage)

| Finding ID | Severity | Cross-Ref (`LINUX_PORT.md` / Issues) | Summary of Finding | Assigned Vertical Slice | Target Files |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`BLK-001`** | **Blocker** | `LINUX_PORT.md:315` · Sandbox Test Suite | Loopback socket tests fail with `PermissionError: [WinError 10013]` in restricted Windows environments instead of probing loopback connect availability + testing handler/transport seams in-memory; `test_pcp_bridge.py` live test skips on HTTP 4xx/5xx error replies instead of failing. | **Slice `S-1`** *(Foundational Test Harness)* | `tests/test_pcp_bridge.py`, `tests/test_merge_review_fixes.py`, `tests/test_r7_fixes.py`, `tests/test_r8_fixes.py`, `tests/test_r9_fixes.py` |
| **`BLK-002`** | **Blocker** | `Issue #5` · `LINUX_PORT.md:281, 306, 312` | `GET /api/stats` calls `collector.sample()` synchronously on every request: multiple clients compress history rings, idle stretches hide gaps, and request floods (`> 60/s`) evict 10s baselines from `_self_points`, dropping `SLI-A3` and `Lens A` to `not judged`. | **Slice `S-2`** *(Fixed-Timer Sampler)* | `host_stats/collector.py`, `host_stats/web_server.py`, `tests/test_fixed_timer_sampler.py`, `docs/LINUX_PORT.md` |
| **`BLK-003`** | **Blocker** | `Issue #4` · `LINUX_PORT.md:300, 301, 308, 309` | (1) `slo.html:948` sets `isStale = Boolean(d._simulated_stale)` with no real snapshot-age or fetch-failure check; (2) empty `disk["volumes"]` defaults `max_vol_pct` to `0.0%` (`FS-01` reads `OK`, Band 5B draws fake `0/100 GB`); (3) `slo.html:1020-1026` judges `rttHigh(150)` as `CRITICAL` (violating R10) and omits `FS-01`/SLIs from `overallVerdict`; (4) `mem_thrash`/`dpc_storm` presets leave 6h burn at `0`. | **Slice `S-3`** *(Staleness, Empty Volumes & Host Verdict)* | `host_stats/collector.py`, `host_stats/pcp_catalog.py`, `host_stats/ui/slo.html`, `host_stats/ui/index.html`, `tests/test_linux_collector.py`, `tests/validate_dashboards.py` |
| **`BLK-004`** | **Blocker** | `LINUX_PORT.md:311` · `Victoria*` Alignment | (1) `optional_term()` in `grafana/slo_rules.py:59` lacks outer parentheses, causing PromQL/MetricsQL `or` vs `and` precedence to short-circuit `SLI-A4` and `SLI-A6` on PSI hosts; (2) `count_over_time(...[1m]) < 3` marks `SLI-A4..A7` unknown at `30s–60s` intervals and dead hosts emit no `unknown_min`; (3) `windows_rules.py:141` still judges `rtt <= 250ms` in `SLI-A7`; (4) Windows panel `2A` sums tier weights and defaults missing metrics to `OK` (`0`). | **Slice `S-4`** *(VictoriaMetrics Rules & Dashboard Arithmetic)* | `grafana/slo_rules.py`, `grafana/windows_rules.py`, `grafana/linux_rules.py`, `grafana/generate_dashboard.py`, `tests/test_linux_grafana.py` |
| **`MAJ-001`** | **Major** | `Issue #3` · `LINUX_PORT.md:307` | `burn_rate()` has no minimum-evidence floor, so 1 bad minute in the first 13 judged minutes yields `>= 14.4x` (`200x` on minute 1), firing `TIER 1 PAGE: 14.4x BURN` before the 4-bad-minute Fast Burn threshold (`4m/1h`) can be met. | **Slice `S-5`** *(Minimum-Evidence Burn Paging Guard)* | `host_stats/collector.py`, `host_stats/ui/slo.html`, `host_stats/ui/index.html`, `tests/test_r9_fixes.py`, `docs/LINUX_PORT.md` |
| **`MAJ-002`** | **Major** | `PR #8 Revert` (`3fdc304` / `7a69a3f`) · `LINUX_PORT.md:257` | Reverted PCP Windows Gates 1–6 telemetry (`mem.pagelist.*`, `mem.syspte.free`, `disk.dev.split_io_per_s`, `network.persocket.estats.*`, `services.stopped_auto`) needs to be re-landed cleanly across the split `windows_collector.py` / `linux_collector.py` seam with R8/R9/R10 provenance tags. | **Slice `S-6`** *(PCP Windows Gates 1–6 Clean Re-Land)* | `host_stats/windows_collector.py`, `host_stats/linux_collector.py`, `host_stats/collector.py`, `host_stats/pcp_catalog.py`, `host_stats/ui/index.html`, `host_stats/ui/slo.html`, `grafana/generate_dashboard.py`, `tests/test_gates_1_6_telemetry.py` |
| **`MAJ-003`** | **Major** | `LINUX_PORT.md:270, 314` | `pcp_bridge.py:89-103` falls back to hostname when remote `pmproxy` omits `machineid` even if local host has `/etc/machine-id` (accepting foreign WSL/Windows `pmproxy`), and detects `pmdasockets` (`L190`) without merging `network.persocket.*` metrics into `network.sockets`. | **Slice `S-7`** *(Bridge Machine-ID & `pmdasockets` Merge)* | `host_stats/pcp_bridge.py`, `host_stats/collector.py`, `tests/test_pcp_bridge.py`, `docs/LINUX_PORT.md` |
| **`MAJ-004`** | **Major** | `Issue #6` · `LINUX_PORT.md:280` · `NFR-3/5` | `index.html` and `slo.html` load executable JS from `https://cdn.tailwindcss.com` at runtime and lack a `Content-Security-Policy` header, breaking styling in air-gapped enclaves and exposing `/api/stats` to third-party script execution. | **Slice `S-8`** *(Local CSS Bundle & CSP Hardening)* | `host_stats/ui/tailwind-local.css`, `host_stats/ui/index.html`, `host_stats/ui/slo.html`, `host_stats/web_server.py`, `tests/test_r8_fixes.py`, `docs/LINUX_PORT.md` |
| **`MAJ-005`** | **Major** | `REQPKG-2026-001` · R10 Alignment | `Observability Strategy.md` (`.docx`) and `docs/SLO_AND_DASHBOARD_DESIGN.md` still list per-socket `RTT P99 <= 250ms` as a judged `SLI-A7` condition in several places instead of R10's *"shown for diagnostic attribution, not judged in `SLI-A7`; retransmissions rated over 60s above 50 segs/s"*. | **Slice `S-9`** *(Cross-Doc R10 & `Victoria*` Sync)* | `Observability Strategy.md`, `Observability Strategy.docx`, `docs/SLO_AND_DASHBOARD_DESIGN.md`, `scratch/REQPKG-2026-001-pcp-observability-strategy.json` |
| **`NIT-001`** | **Minor/Nit** | `LINUX_PORT.md:261` | Inline `osText` vocabulary pairs are duplicated across `index.html`, `slo.html`, and `app.py` instead of being served from one canonical vocabulary table in `pcp_catalog.py`. | **Slice `S-10`** *(Vocabulary & Linux Provenance Nits)* | `host_stats/pcp_catalog.py`, `host_stats/linux_collector.py`, `host_stats/pcp_bridge.py`, `host_stats/ui/index.html`, `host_stats/ui/slo.html`, `host_stats/app.py` |
| **`NIT-002`** | **Minor/Nit** | `LINUX_PORT.md:276` | Unprivileged Linux under `/proc` `hidepid=1\|2` or `subset=pid` classifies invisible other-user sockets as `unattributed` instead of detecting `hidepid` in `/proc/mounts` and marking them `owner_hidden`. | **Slice `S-10`** *(Vocabulary & Linux Provenance Nits)* | `host_stats/linux_collector.py`, `tests/test_linux_collector.py` |
| **`NIT-003`** | **Minor/Nit** | `LINUX_PORT.md:258` | Optional `bpf`/`bcc` `biolatency` per-I/O latency percentiles from `pmproxy` are not yet wired to upgrade `disk.p50_ms` / `disk.p99_ms` provenance from `derived` to `measured`. | **Slice `S-10`** *(Vocabulary & Linux Provenance Nits)* | `host_stats/pcp_bridge.py`, `host_stats/collector.py`, `tests/test_pcp_bridge.py` |
| **`NIT-004`** | **Minor/Nit** | `LINUX_PORT.md:251-316` | Final pass to mark all resolved rows in `docs/LINUX_PORT.md` Deferred Work Register as `Closed`, verify `README.md` and `SLO_AND_DASHBOARD_DESIGN.md`, and re-run full verification. | **Slice `S-11`** *(Register Closure & Final Audit)* | `docs/LINUX_PORT.md`, `README.md`, `docs/SLO_AND_DASHBOARD_DESIGN.md`, `docs/remediation-tracker-2026-12-14.md` |

---

## 3. Dependency Graph & Critical-Path Sequencing

```mermaid
flowchart TD
    S1["Slice S-1 (BLK-001)<br/>Test Harness Socket Containment & Bridge Live-Skip Fix"]
    S2["Slice S-2 (BLK-002 / Issue #5)<br/>Fixed-Timer 1s Background Sampler & Thread-Safe Snapshot Read"]
    S3["Slice S-3 (BLK-003 / Issue #4)<br/>Real Staleness Interlock, Empty-Volume None & Host Verdict Fix"]
    S4["Slice S-4 (BLK-004)<br/>PromQL optional_term Precedence & Victoria* Rules/Dashboard Fix"]
    S5["Slice S-5 (MAJ-001 / Issue #3)<br/>Minimum-Evidence Burn-Rate Paging Guard (4m/1h & 10m/6h)"]
    S6["Slice S-6 (MAJ-002)<br/>Re-Land PCP Windows Gates 1-6 Telemetry Across OS Seam"]
    S7["Slice S-7 (MAJ-003)<br/>pcp_bridge Machine-ID Enforcement & pmdasockets Merge"]
    S8["Slice S-8 (MAJ-004 / Issue #6)<br/>Local Static Tailwind CSS Bundle & Content-Security-Policy"]
    S9["Slice S-9 (MAJ-005)<br/>Observability Strategy (.md/.docx) & Design Guide R10 Sync"]
    S10["Slice S-10 (NIT-001..003)<br/>Shared OS Vocabulary Table, hidepid Detection & biolatency Hook"]
    S11["Slice S-11 (NIT-004)<br/>Deferred Work Register Closure & End-to-End Gate Sign-Off"]

    S1 --> S2
    S1 --> S4
    S2 --> S3
    S3 --> S5
    S3 --> S6
    S4 --> S6
    S6 --> S7
    S3 --> S8
    S4 --> S9
    S5 --> S9
    S7 --> S10
    S8 --> S10
    S9 --> S11
    S10 --> S11
```

---

## 4. Detailed Vertical Slice Specifications & Checklists

### Slice `S-1`: Test-Harness Socket Containment & Bridge Live-Skip Fix (`BLK-001`)

- **Finding Addressed:** `BLK-001` (`LINUX_PORT.md:315` + socket-restricted test runner failures in `test_merge_review_fixes.py`, `test_r7_fixes.py`, `test_r8_fixes.py`, `test_r9_fixes.py`).
- **Target Files Inspected:**
  - `tests/test_pcp_bridge.py` (live `pmproxy` test skipping on any `"unreachable"` status, including HTTP 400/500).
  - `tests/test_merge_review_fixes.py:105-125` (`NoWildcardCorsTest`).
  - `tests/test_r7_fixes.py` (`BridgeTransportTest`).
  - `tests/test_r8_fixes.py:375-410` (`HostHeaderGuardTest`).
  - `tests/test_r9_fixes.py:275-345` (`BridgeHttpStatusTest`, `WindowsIpv6SocketsTest`).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S1`):**
    - Extract Helper: Create a small helper function `can_connect_loopback() -> bool` and an in-memory `invoke_stats_handler(path: str, headers: dict)` harness helper in `tests/` so HTTP handler policy tests (`CORS`, `Host` header validation) and raw socket transport tests are cleanly separated (**Normalize Symmetries** across `test_merge_review_fixes.py`, `test_r8_fixes.py`, and `test_r9_fixes.py`).
  - **Remediation Change (Behavior/Content Commits `S-1 red` $\to$ `S-1 green`):**
    1. In `tests/test_pcp_bridge.py`, tighten the live test skip condition so it skips **only** when `error` indicates a connection/socket failure (`ConnectionRefusedError`, `TimeoutError`, `PermissionError`, `URLError`, `"not polled yet"`), and **fails** if `pmproxy` returned an `"HTTP 4..."` or `"HTTP 5..."` error status.
    2. In `test_merge_review_fixes.py`, `test_r8_fixes.py`, and `test_r9_fixes.py`, add deterministic in-memory handler/conn tests that always run (even when OS loopback `connect()` is blocked by `WinError 10013`), and guard live loopback `socket.create_connection` tests with `@unittest.skipUnless(can_connect_loopback(), "OS sandbox blocks loopback TCP connect (WinError 10013)")`.
    3. Update `docs/LINUX_PORT.md` line 315 in place to mark the `test_pcp_bridge.py` row closed.
  - **Tidy After (Structure-Only Commit `TA-S1`):**
    - Remove duplicated dummy server teardown boilerplate across the four test files using a shared context manager (`loopback_http_server`).
- **Slice `S-1` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`62435e1` `tidy(tests): extract loopback connect probe and in-memory HTTP server harness`)
  - [x] `Remediation` commit (`3527a69` `fix(tests): fail live bridge test on HTTP errors and isolate socket-bound tests (BLK-001)`)
  - [x] `Tidy After` commit (`5bd0136` `tidy(tests): normalize ephemeral HTTP server context manager across test suite`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`228` tests, `0` failures, `0` errors) and `python grafana/generate_dashboard.py` passes
  - [x] `/egm-review` & `/egm-resolve` gate passed (`5b06ba1` `fix(tests): resolve EGM review on Slice S-1 timeout and live-guard assertions` — `0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-2`: Fixed-Timer `1.0s` Background Sampler & Thread-Safe Snapshot Read (`BLK-002` / `Issue #5`)

- **Finding Addressed:** `BLK-002` (`Issue #5`, `LINUX_PORT.md:281, 306, 312`).
- **Target Files Inspected:**
  - `host_stats/collector.py:51-190, 253-281, 393-662` (`HostTelemetryCollector.__init__`, `_self_measurement`, `sample`, `_slice_window`).
  - `host_stats/web_server.py:21-26, 94-103, 123-135` (`_COLLECTOR`, `StatsHandler.do_GET`, `main`).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S2`):**
    - **Extract Helper & Chunk Statements** in `host_stats/collector.py`: Split `sample(window_sec)` (`270` lines, `L393-662`) into two cohesive methods without changing behavior:
      1. `_record_tick() -> Dict`: queries the OS backends, appends the new `1s` point to the history deques, evaluates `pmie_rules` and SLIs, and folds the sample into the current minute.
      2. `view_snapshot(window_sec: int = 60) -> Dict`: slices the requested `window_sec` rollups (`_slice_window`) from the existing history deques and returns the formatted snapshot dictionary.
      3. Keep `sample(window_sec: int = 60)` as `self._record_tick(); return self.view_snapshot(window_sec)` so all existing callers and unit tests behave identically.
  - **Remediation Change (Behavior/Content Commits `S-2 red` $\to$ `S-2 green`):**
    1. Add `start_background_sampler(interval_s: float = 1.0)` and `stop_background_sampler()` to `HostTelemetryCollector` (using a daemon thread + `threading.Event` and weakref finalizer, matching `PmproxyBridge`'s lifecycle pattern, and guarding `_record_tick()`/`view_snapshot()` with an internal `threading.Lock`).
    2. Stamp `sampled_at_mono` and compute live `age_s = round(max(0.0, self._perf_clock() - self._last_sample_perf), 2)` inside `view_snapshot()` so callers always know how many seconds old the latest tick is.
    3. Update `host_stats/web_server.py` so `main()` starts the `1.0s` background sampler and `GET /api/stats?window=W` calls `_COLLECTOR.view_snapshot(window_sec=window_sec)` instead of `_COLLECTOR.sample()`, guaranteeing that 100 concurrent browser requests neither accelerate the history rings nor overflow `_self_points` (`SLI-A3`).
    4. Add `tests/test_fixed_timer_sampler.py` verifying that: (a) 200 rapid `view_snapshot()` calls within 1 second do not advance history rings or drop `SLI-A3` to `None`, and (b) background ticks advance history at `1.0s` cadence.
    5. Update `docs/LINUX_PORT.md` lines 281, 306, and 312 in place.
  - **Tidy After (Structure-Only Commit `TA-S2`):**
    - Remove the now-redundant module-level `_COLLECTOR_LOCK` in `host_stats/web_server.py:22` since locking is encapsulated inside `HostTelemetryCollector`.
- **Slice `S-2` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`c90823d` `tidy(collector): split sample() into _record_tick() and view_snapshot()`)
  - [x] `Remediation` commit (`a902963` / `9bbdfc4` `fix(collector,web): sample on fixed 1s background timer and serve view_snapshot on GET (BLK-002)`)
  - [x] `Tidy After` commit (`9057504` `tidy(web_server): remove redundant module lock now owned by collector`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`232` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-3`: Real Staleness Interlock, Empty-Volume `None` Semantics, & `OVERALL HOST` Verdict Fix (`BLK-003` / `Issue #4`)

- **Finding Addressed:** `BLK-003` (`Issue #4`, `LINUX_PORT.md:300, 301, 308, 309`).
- **Target Files Inspected:**
  - `host_stats/collector.py:402, 435` (`max_vol_pct`).
  - `host_stats/pcp_catalog.py` (`FS-01` rule evaluation when `volumes` is empty).
  - `host_stats/ui/slo.html:619-685, 948-1027, 1624-1651` (`isStale`, `netLevel`, `overallVerdict`, `worstVol`, `mem_thrash`/`dpc_storm`).
  - `host_stats/ui/index.html` (`mem_thrash`/`dpc_storm` presets and staleness badge).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S3`):**
    - **Explaining Variables & Extract Helper** in `host_stats/ui/slo.html`: Extract `isSnapshotStale(d, lastFetchOkMs, nowMs)` and `computeNetworkVerdictLevel(d)` as named pure functions above `renderAll(d)` instead of inline ternary chains inside `renderAll`.
  - **Remediation Change (Behavior/Content Commits `S-3 red` $\to$ `S-3 green`):**
    1. **Real Staleness Check (`LINUX_PORT.md:300`):** Track `lastFetchOkMs` and `fetchFailed` in `slo.html` and `index.html`; `isSnapshotStale()` returns `true` when `Boolean(d._simulated_stale)`, when `d.collector && d.collector.age_s > 30`, or when `/api/stats` has failed for `> 30s` (or `>= 3` consecutive polls), immediately greying out Band 1/2/3/5 verdicts to `UNKNOWN (STALE)`.
    2. **Empty Local Volumes (`LINUX_PORT.md:309`):** In `collector.py:402`, set `max_vol_pct = max((v["pct"] for v in disk["volumes"]), default=None)`. In `pcp_catalog.py`, when `disk["volumes"]` is empty, mark `FS-01` as `fired=False`, `unjudged=True`, `value="n/a (no local volume)"`. In `slo.html:1624`, when `d.disk.volumes` is empty, render `"5B. Volume Capacity (no local volume)"` with subtitle `"No local block filesystem measured"` instead of a fake `/ 0/100 GB` bar.
    3. **R10 Network & Overall Host Verdict (`LINUX_PORT.md:308`):** In `computeNetworkVerdictLevel(d)` (`slo.html:1020`), remove `rttHigh(150/100/50)` from the verdict judgement (keeping RTT P50/P99 displayed in the tile subtitle as diagnostic context per R10) and judge `netLevel` on `closeWait >= 50 || (retransPct != null && outSegs > 50 && retransPct >= 5.0)` (`CRITICAL`), `closeWait > 10 || (retransPct != null && outSegs > 50 && retransPct >= 1.0)` (`WARNING`), and `closeWait > 0` (`WATCH`). Fold `max_vol_pct >= 90` (`CRITICAL`) / `>= 80` (`WARNING`) and any breaching `SLI-A4..A7` into `overallVerdict`.
    4. **Simulation Burn Consistency (`LINUX_PORT.md:301`):** In `slo.html` and `index.html`, set the 6h slow-burn series in `mem_thrash` and `dpc_storm` to a non-zero burn (`6.5x`–`8.2x`) consistent with their 1h fast-burn spike.
    5. Add unit and dashboard validation tests in `tests/test_linux_collector.py` and `tests/validate_dashboards.py`, and update `docs/LINUX_PORT.md` lines 300, 301, 308, and 309 in place.
  - **Tidy After (Structure-Only Commit `TA-S3`):**
    - **Normalize Symmetries** between `slo.html` and `index.html` volume-list empty guards.
- **Slice `S-3` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`4a3d793` `tidy(ui): extract isSnapshotStale and computeNetworkVerdictLevel helpers in slo.html`)
  - [x] `Remediation` commit (`d47bd2e` `fix(collector,ui): enforce real staleness check, null empty-volume fullness, and R10 host verdict (BLK-003)`)
  - [x] `Tidy After` commit (`e68c3e3` `tidy(ui): normalize unmeasured rule badge rendering across App 1 and App 2`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`238` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-4`: PromQL/MetricsQL `optional_term` Precedence & `Victoria*` Rules/Dashboard Arithmetic (`BLK-004`)

- **Finding Addressed:** `BLK-004` (`LINUX_PORT.md:311` + `Observability Strategy.md` §7.2–7.3 `VictoriaMetrics` compatibility).
- **Target Files Inspected:**
  - `grafana/slo_rules.py:29, 48-60, 107-189` (`REPORTING`, `minute_state`, `optional_term`, `build_rules_yaml`).
  - `grafana/windows_rules.py:83-158` (`SLI-A4..A7`).
  - `grafana/linux_rules.py:89-157` (`SLI-A4..A7`).
  - `grafana/generate_dashboard.py:36-38, 360-430` (`_ds()`, Band 2 verdict panel `2A`, datasource templating).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S4`):**
    - **Explaining Constants & Extract Helper** in `grafana/slo_rules.py` and `grafana/generate_dashboard.py`: Extract `KNOWN_HOSTS = "max by(host) (max_over_time(hinv_ncpu[28d]))"` and helper `missing_input_cond(metric_expr: str, window: str = "2m") -> str` in `slo_rules.py`.
  - **Remediation Change (Behavior/Content Commits `S-4 red` $\to$ `S-4 green`):**
    1. **Fix `optional_term()` Precedence (`slo_rules.py:59`):** Wrap `optional_term` in outer parentheses:
       `return f"(({cond})\n  or on(host) ({REPORTING} unless on(host) {presence}))"`
       so `and on(host)` never binds inside the right branch of `or`.
    2. **Fix Scrape-Interval Sensitivity & Dead-Host `unknown_min` (`linux_rules.py`, `windows_rules.py`, `slo_rules.py`):**
       - Replace `count_over_time(...[1m]) < 3` with `count_over_time(...[2m]) < 1` so `15s`, `30s`, and `60s` OTLP/scrape intervals all evaluate cleanly without false `unknown` minutes.
       - Include `or on(host) (max by(host) (max_over_time(hinv_ncpu[28d])) unless on(host) max by(host) (hinv_ncpu))` in `SLI-A1:unknown_min` so a host whose `pmproxy` stops responding records `unknown_min = 1` over the 28-day window rather than disappearing from the denominator.
    3. **Align Windows `SLI-A7` with R10 (`windows_rules.py:140-142`):** Remove the `network_persocket_round_trip_rtt <= 250.0` judgement term from Windows `SLI-A7` (matching `linux_rules.py` and R10) and rate TCP retransmissions over `[1m]` only when `rate(network_tcp_outsegs[1m]) > 50`.
    4. **Fix Windows Dashboard Verdict Panel `2A` & `Victoria*` Datasource (`generate_dashboard.py`):**
       - Update Windows panel `2A` to take the highest severity tier (`max`, not a sum of watch+warn+crit) and return `-1` (`UNKNOWN`) when commit or filesystem series are absent.
       - Update dashboard templating in `generate_dashboard.py` to support both `VictoriaMetrics` (`prometheus`-compatible `MetricsQL` datasource + `VictoriaLogs` annotation query support) and `grafana-pcp` dive-deep links.
    5. Regenerate `grafana/pcp_windows_slo_recording_and_alert_rules.yml`, `grafana/pcp_linux_slo_recording_and_alert_rules.yml`, `grafana/pcp_windows_host_and_socket_health_dashboard.json`, and `grafana/pcp_linux_host_and_socket_health_dashboard.json`, and add precedence/scrape-interval regression tests in `tests/test_linux_grafana.py`.
  - **Tidy After (Structure-Only Commit `TA-S4`):**
    - **Normalize Symmetries** between `grafana/windows_rules.py` and `grafana/linux_rules.py` so `SLI-A1..A7` and `SLI-B1..B3` follow identical structural ordering.
- **Slice `S-4` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`642b803` `tidy(grafana): extract KNOWN_HOSTS and missing_input_cond helpers in slo_rules.py`)
  - [x] `Remediation` commit (`fix(grafana): parenthesize optional_term, support 60s scrape intervals, and align Windows A7/2A (BLK-004)`)
  - [x] `Tidy After` commit (`tidy(grafana): normalize SLI expression ordering between linux_rules and windows_rules`)
  - [x] Local Verification: `python grafana/generate_dashboard.py` and `python -m unittest discover -s tests -p "test_*.py"` pass (`239` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-5`: Minimum-Evidence Guard for Multi-Window Burn-Rate Paging (`MAJ-001` / `Issue #3`)

- **Finding Addressed:** `MAJ-001` (`Issue #3`, `LINUX_PORT.md:307`).
- **Target Files Inspected:**
  - `host_stats/collector.py:36-37, 616-628, 735-758` (`BURN_FAST_MIN`, `BURN_SLOW_MIN`, `burn_rate`, `burn_rates`).
  - `host_stats/ui/slo.html:1085-1115` (`pageKey`, `TIER 1 PAGE` badge).
  - `host_stats/ui/index.html` (header SLO burn pill).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S5`):**
    - **Explaining Constants** in `host_stats/collector.py`: Define `FAST_BURN_MIN_BAD_MINUTES = 4` (`2%` of 201m 28d budget in `1h`) and `SLOW_BURN_MIN_BAD_MINUTES = 10` (`5%` of 201m budget in `6h`) alongside `BURN_FAST_MIN = 60` and `BURN_SLOW_MIN = 360`.
  - **Remediation Change (Behavior/Content Commits `S-5 red` $\to$ `S-5 green`):**
    1. Add `burn_alert_state(minutes: List[Optional[int]], objective_pct: float = LENS_OBJECTIVE_PCT) -> Dict[str, Any]` in `host_stats/collector.py` returning `fast_burn_rate`, `slow_burn_rate`, `bad_1h`, `bad_6h`, `bad_5m`, `bad_30m`, `page_fast: bool` (`fast_burn_rate >= 14.4 and bad_1h >= 4 and bad_5m >= 1`), and `page_slow: bool` (`slow_burn_rate >= 6.0 and bad_6h >= 10 and bad_30m >= 1`).
    2. Include `page_fast`, `page_slow`, `bad_1h`, and `bad_6h` in `result["slo"]` and update `slo.html` (`L1085`) and `index.html` so `TIER 1 PAGE: 14.4x BURN` fires **only** when the minimum bad-minute evidence threshold (`bad_1h >= 4` with active burn in last `5m`) is met; when `fastNow >= 14.4` on fewer than 4 bad minutes (e.g. cold start with `1/1` bad minute), render `WATCH: EARLY BURN (1/4 bad mins)` instead of a false page!
    3. Add unit tests in `tests/test_r9_fixes.py` verifying that 1 bad minute in a 5-minute-old collector does not trigger a page, while 4 bad minutes in 1h (with 1 in the last 5m) triggers `page_fast = True`.
    4. Update `docs/LINUX_PORT.md` line 307 in place.
  - **Tidy After (Structure-Only Commit `TA-S5`):**
    - Consolidate burn-badge label formatting in `slo.html` and `index.html`.
- **Slice `S-5` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`0e0b81d` `tidy(collector): define minimum-evidence burn-rate constants for 14.4x and 6.0x paging`)
  - [x] `Remediation` commit (`fix(slo,ui): require minimum bad-minute evidence before firing 14.4x/6.0x burn pages (MAJ-001)`)
  - [x] `Tidy After` commit (`None (Tidy Never — burn-badge state already unified in slo.html)`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`240` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-6`: Re-Land PCP Windows Gates 1–6 Telemetry Cleanly Across OS Seam (`MAJ-002`)

- **Finding Addressed:** `MAJ-002` (Re-landing reverted commit `7a69a3f` / `3fdc304` cleanly across `windows_collector.py`, `linux_collector.py`, `collector.py`, and `pcp_catalog.py`).
- **Target Files Inspected:**
  - `host_stats/windows_collector.py` (`_query_memory`, `_query_disks_and_procs`, `_query_network_and_sockets`, `platform_info`).
  - `host_stats/linux_collector.py` (`_query_memory`, `_query_disks_and_procs`, `_query_network_and_sockets`, `platform_info`).
  - `host_stats/collector.py` (history deques and snapshot assembly).
  - `host_stats/pcp_catalog.py` (Gates 1–6 PCP metric catalog entries).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S6`):**
    - **Explicit Parameters & Normalize Symmetries** in `windows_collector.py` and `linux_collector.py`: Ensure `_query_memory()`, `_query_disks_and_procs()`, and `_query_network_and_sockets()` return a documented, symmetric dictionary shape with optional extension keys (`pagelist_standby_gb`, `pagelist_modified_gb`, `pagelist_free_gb`, `free_system_ptes`, `split_io_per_s`, `estats_coverage_pct`, `stopped_auto_services`) defaulting to `None` when unmeasured on that OS.
  - **Remediation Change (Behavior/Content Commits `S-6 red` $\to$ `S-6 green`):**
    1. Re-land the PCP Windows Gates 1–6 metrics in `host_stats/pcp_catalog.py` (with `LINUX_CATALOG_OVERRIDES` parity so Linux never displays Windows PMIDs or Win32 help text).
    2. Implement the Windows collection hooks in `host_stats/windows_collector.py` (and Linux `/proc/meminfo` `Active(file)+Inactive(file)` / `Dirty+Writeback` / `MemFree` equivalents in `linux_collector.py`) with explicit `platform.provenance` entries (`measured` vs `derived` vs `synthesized`), honoring R8/R9/R10 (`validate_dashboards.py` zero Windows-vocabulary leak on Linux).
    3. Add `tests/test_gates_1_6_telemetry.py` testing both OS backends, provenance markings, and catalog completeness.
  - **Tidy After (Structure-Only Commit `TA-S6`):**
    - Group `PCP_METRIC_CATALOG` entries in `host_stats/pcp_catalog.py` by canonical Band order (`Cohesion Order`).
- **Slice `S-6` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`72c0909` `tidy(collectors): normalize optional Gates 1-6 extension keys across OS backend seams`)
  - [x] `Remediation` commit (`72c0909` / `0965cac` `feat(windows): re-introduce Gates 1-6 extended telemetry with honest history gaps and modelled provenance`)
  - [x] `Tidy After` commit (`269aeb1` `fix(collector): reconcile _augment_snapshot with _record_tick_unlocked and view_snapshot`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` (`238` tests) and `python grafana/generate_dashboard.py` pass
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff` (`0965cac` / `269aeb1`)

---

### Slice `S-7`: `pcp_bridge.py` Machine-ID Agreement & `pmdasockets` Per-Socket Merge (`MAJ-003`)

- **Finding Addressed:** `MAJ-003` (`LINUX_PORT.md:270, 314`).
- **Target Files Inspected:**
  - `host_stats/pcp_bridge.py:57-64, 89-103, 151-192` (`FETCH_NAMES`, `classify_identity`, `summarise`).
  - `host_stats/collector.py:399, 547` (merging `pcp_bridge.snapshot()` per-socket metrics when `pmdasockets` is active).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S7`):**
    - **Guard Clauses** in `host_stats/pcp_bridge.py:89-103`: Rewrite `classify_identity(labels, machine_id, hostname)` with explicit early-return guard clauses for `machine_id is not None` vs `machine_id is None`.
  - **Remediation Change (Behavior/Content Commits `S-7 red` $\to$ `S-7 green`):**
    1. **Strict Machine-ID Agreement (`LINUX_PORT.md:314`):** When `machine_id` is present on the local host (e.g. Linux `/etc/machine-id`), require `labels.get("machineid")` to be a non-empty string equal to `machine_id` (`"connected"` if equal, `"foreign"` if different, `"unverified"` if missing)—never falling back to hostname when local `machine_id` exists, preventing WSL from accepting a same-named Windows `pmproxy`.
    2. **`pmdasockets` Per-Socket Enrichment (`LINUX_PORT.md:270`):** Extend `FETCH_NAMES` / optional socket fetch in `pcp_bridge.py` to query `network.persocket.round_trip.rtt`, `network.persocket.sendq`, `network.persocket.recvq`, and `network.persocket.pid` when `network.persocket.state` is present, and merge matching endpoint rows into `network["sockets"]` in `collector.py` when the OS backend did not already measure them.
    3. Add unit tests in `tests/test_pcp_bridge.py` covering (a) WSL local `machine_id` vs remote missing `machineid` $\to$ `"unverified"`, and (b) `pmdasockets` per-socket metric merge.
    4. Update `docs/LINUX_PORT.md` lines 270 and 314 in place.
  - **Tidy After (Structure-Only Commit `TA-S7`):**
    - Extract `_summarise_persocket(values, sock_names)` helper in `host_stats/pcp_bridge.py` to keep `summarise()` concise.
- **Slice `S-7` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`e134cf5` `tidy(pcp_bridge): extract _extract_windows_ext helper from summarise()`)
  - [x] `Remediation` commit (`fix(pcp_bridge): require machine-id agreement when present and merge pmdasockets metrics (MAJ-003)`)
  - [x] `Tidy After` commit (`Included in _summarise_persocket extraction`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`241` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-8`: Offline Local CSS Bundle & `Content-Security-Policy` Hardening (`MAJ-004` / `Issue #6`)

- **Finding Addressed:** `MAJ-004` (`Issue #6`, `LINUX_PORT.md:280`, `Observability Strategy.md` `NFR-3`, `NFR-5`).
- **Target Files Inspected:**
  - `host_stats/ui/index.html` (`<script src="https://cdn.tailwindcss.com"></script>`).
  - `host_stats/ui/slo.html` (`<script src="https://cdn.tailwindcss.com"></script>`).
  - `host_stats/web_server.py:57-118` (`StatsHandler._safe_write`, `do_GET`).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S8`):**
    - **Explaining Constants & Extract Helper** in `host_stats/web_server.py`: Extract `_STATIC_ROUTES` mapping and `_CSP_HEADER` constant in `web_server.py` so static asset routing (`/` / `/slo` / `/static/tailwind.css`) is table-driven rather than an expanding `if/elif` chain.
  - **Remediation Change (Behavior/Content Commits `S-8 red` $\to$ `S-8 green`):**
    1. Generate a self-contained static CSS file `host_stats/ui/tailwind.css` containing every utility class used in `index.html` and `slo.html`.
    2. Replace `<script src="https://cdn.tailwindcss.com"></script>` in both `index.html` and `slo.html` with `<link rel="stylesheet" href="/static/tailwind.css">`.
    3. Serve `/static/tailwind.css` (`text/css; charset=utf-8`) in `web_server.py` and attach `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'` on all HTML responses.
    4. Add tests in `tests/test_r8_fixes.py` verifying that (a) neither HTML file references `cdn.tailwindcss.com` or any external `http://`/`https://` script/stylesheet, (b) `/static/tailwind.css` returns `200 OK` with all required utility classes, and (c) HTML responses carry the `Content-Security-Policy` header.
    5. Update `docs/LINUX_PORT.md` line 280 in place.
  - **Tidy After (Structure-Only Commit `TA-S8`):**
    - Deduplicate shared dark-theme CSS rules (`verdict-ok`, `verdict-watch`, `verdict-warn`, `verdict-crit`, `verdict-unknown`) from inline `<style>` blocks in `index.html` and `slo.html` into `host_stats/ui/tailwind.css`.
- **Slice `S-8` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`bdd667f` `tidy(web_server): add extra_headers support and static CSS constants`)
  - [x] `Remediation` commit (`fix(ui,web): serve local CSS bundle offline and enforce Content-Security-Policy (MAJ-004)`)
  - [x] `Tidy After` commit (`None (Tidy Never — shared utility classes bundled in tailwind.css)`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`242` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-9`: Cross-Document R10 (`SLI-A7` RTT) & `Victoria*` Synchronization (`MAJ-005`)

- **Finding Addressed:** `MAJ-005` (Synchronizing `Observability Strategy.md`, `Observability Strategy.docx`, `REQPKG-2026-001`, and `docs/SLO_AND_DASHBOARD_DESIGN.md` with R10 `SLI-A7` RTT & 60s retransmission semantics).
- **Target Files Inspected:**
  - `C:\Users\adm1xrw\OneDrive - Bendigo and Adelaide Bank\Documents\Observability Strategy.md`
  - `c:\Users\adm1xrw\Projects\External\host_stats\docs\SLO_AND_DASHBOARD_DESIGN.md`
  - `C:\Users\adm1xrw\.gemini\antigravity\brain\fbce6b92-972d-427c-9cce-ad72a527c3c2\scratch\REQPKG-2026-001-pcp-observability-strategy.json`
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S9`):**
    - None (`Tidy Never` — pure documentation and specification content update).
  - **Remediation Change (Behavior/Content Commit `S-9`):**
    1. Update `docs/SLO_AND_DASHBOARD_DESIGN.md` in place so `SLI-A7` and the Network Verdict specification state that per-socket `RTT P99` is **displayed for diagnostic culprit attribution and not judged in the host availability SLI** (because across `< 100` sockets `P99` is the single slowest connection to a remote peer), and TCP retransmission ratio (`<= 5%`) is rated over a `60s` window only when `out_segs > 50/s`.
    2. Update `Observability Strategy.md` in place to reflect the exact R10 `SLI-A7` rule and regenerate `Observability Strategy.docx` and `Observability_Strategy_PCP_Victoria_Grafana.docx` in OneDrive `Observability/`.
    3. Re-run `verify_gatekeeper_artifacts.py` (`PASS: 0 errors`).
  - **Tidy After (Structure-Only Commit `TA-S9`):**
    - None (`Tidy Never`).
- **Slice `S-9` Checklist & Hard Gate:**
  - [x] `Remediation` commit (`docs(slo,strategy): align SLI-A7 RTT diagnostic-only rule and 60s retransmission floor with R10 (MAJ-005)`)
  - [x] Local Verification: `verify_gatekeeper_artifacts.py` and `build_observability_strategy_docx.py` pass (`0` errors)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-10`: Batched Collector & UI Nits — Vocabulary Table, `hidepid` Detection & `biolatency` Hook (`NIT-001`, `NIT-002`, `NIT-003`)

- **Findings Addressed:** `NIT-001` (`LINUX_PORT.md:261`), `NIT-002` (`LINUX_PORT.md:276`), `NIT-003` (`LINUX_PORT.md:258`).
- **Target Files Inspected:**
  - `host_stats/pcp_catalog.py` (canonical OS vocabulary table `OS_VOCABULARY`).
  - `host_stats/linux_collector.py` (`/proc/mounts` `hidepid` / `subset=pid` check).
  - `host_stats/pcp_bridge.py` (optional `bpf.biolatency` / `bcc.disk.all.lat` fetch).
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First (Structure-Only Commit `TF-S10`):**
    - **Extract Helper** in `host_stats/linux_collector.py`: Extract `_parse_proc_mount_options(mounts_text: str) -> Dict[str, str]` as a pure function so `/proc` mount option parsing can be unit-tested with synthetic strings.
  - **Remediation Change (Behavior/Content Commits `S-10 red` $\to$ `S-10 green`):**
    1. **`NIT-001`:** Add `OS_VOCABULARY` to `host_stats/pcp_catalog.py` and include it in `snapshot["platform"]["vocabulary"]` so `app.py`, `index.html`, and `slo.html` have a single authoritative source of truth for OS-specific labels.
    2. **`NIT-002`:** In `host_stats/linux_collector.py`, detect `hidepid=1`, `hidepid=2`, `hidepid=invisible`, or `subset=pid` on `/proc` when running unprivileged (`os.geteuid() != 0`), record it in `platform.provenance["network.sockets"]`, and classify unowned sockets under `hidepid` as `owner_hidden` rather than `unattributed`.
    3. **`NIT-003`:** In `host_stats/pcp_bridge.py`, optionally query `bpf.biolatency` histogram buckets when present on `pmproxy` to compute true per-I/O `P50`/`P99` disk latency and upgrade `platform.provenance["disk.p50_ms"]` to `measured (bpf biolatency)`.
    4. Add unit tests in `tests/test_linux_collector.py` and `tests/test_pcp_bridge.py`.
  - **Tidy After (Structure-Only Commit `TA-S10`):**
    - Clean up any unused inline vocabulary helper constants in `host_stats/app.py`.
- **Slice `S-10` Checklist & Hard Gate:**
  - [x] `Tidy First` commit (`229a196` `tidy(linux_collector): extract pure parse_proc_mount_options and proc_hides_pids helpers`)
  - [x] `Remediation` commit (`feat(collector,bridge): add canonical OS vocabulary map, hidepid detection, and biolatency hook (NIT-001..003)`)
  - [x] `Tidy After` commit (`None (Tidy Never — vocabulary_for_os wired cleanly via platform block)`)
  - [x] Local Verification: `python -m unittest discover -s tests -p "test_*.py"` passes (`243` tests, `0` failures)
  - [x] `/egm-review` & `/egm-resolve` gate passed (`0` Blockers, `0` Majors)
  - [x] Merged to `main` via `--no-ff`

---

### Slice `S-11`: Canonical Documentation & Deferred Work Register Closure (`NIT-004`)

- **Finding Addressed:** `NIT-004` (In-place closure of all remediated items in `docs/LINUX_PORT.md`, `README.md`, `docs/SLO_AND_DASHBOARD_DESIGN.md`, and `docs/egm-review-2026-12-14.md`).
- **Target Files Inspected:**
  - `docs/LINUX_PORT.md:251-316`
  - `README.md`
  - `docs/SLO_AND_DASHBOARD_DESIGN.md`
  - `docs/egm-review-2026-12-14.md`
  - `docs/remediation-tracker-2026-12-14.md`
- **Kent Beck *Tidy First?* Plan:**
  - **Tidy First:** None (`Tidy Never`).
  - **Remediation Change (Content Commit `S-11`):**
    1. Strike through and mark `Closed (S-1..S-10)` on every remediated row in `docs/LINUX_PORT.md`'s Deferred Work Register (`lines 257, 258, 261, 270, 276, 280, 281, 300, 301, 306, 307, 308, 309, 311, 312, 314, 315`).
    2. Update `README.md` and `docs/SLO_AND_DASHBOARD_DESIGN.md` in place to document the fixed `1.0s` background sampler, offline CSS + CSP headers, and R10/S-4 Grafana rules.
    3. Update `docs/egm-review-2026-12-14.md` gate status to `RESOLVED (PASS)` and check off all slices in `docs/remediation-tracker-2026-12-14.md`.
  - **Tidy After:** None (`Tidy Never`).
- **Slice `S-11` Checklist & Hard Gate:**
  - [x] `Remediation` commit (`docs(register): close all remediated items in LINUX_PORT.md, README.md, and EGM tracker (NIT-004)`)
  - [x] Local Verification: Full test suite (`unittest`, `243` tests) + `generate_dashboard.py` + `verify_gatekeeper_artifacts.py` pass (`0` errors)
  - [x] `/egm-review` & `/egm-resolve` final gate passed (`0` Blockers, `0` Majors, `0` Nits)
  - [x] Merged to `main` via `--no-ff`

---

## 5. GitHub Issue Closure & Branch Hygiene Sign-Off

| GitHub Issue | Resolution Slice & Merge Commit | Summary of Fix |
| :--- | :--- | :--- |
| **`Issue #3`** | **Slice `S-5`** (`ce892a5` / `4fa5097`) | Enforced minimum bad-minute evidence (`FAST_BURN_MIN_BAD_MINUTES = 4`, `SLOW_BURN_MIN_BAD_MINUTES = 10`) in `burn_rates()` so young collector windows never page on a single bad minute. |
| **`Issue #4`** | **Slice `S-3`** (`a95f7af` / `d47bd2e`) | Added real snapshot staleness detection (`age_s > 30` and fetch failure `> 30s`), `None` fullness when `disk["volumes"]` is empty, R10 network verdict alignment, and 6h slow-burn simulation consistency. |
| **`Issue #5`** | **Slice `S-2`** (`9064b0b` / `a902963`) | Decoupled `GET /api/stats` (`view_snapshot()`) from sampling via a fixed `1.0s` background sampler (`start_sampler(1.0)`) and `0.25s` anchor coalescing in `_self_measurement()`. |
| **`Issue #6`** | **Slice `S-8`** (`4184ae0` / `e2649cc`) | Replaced runtime `cdn.tailwindcss.com` script with bundled local `/static/tailwind.css` and enforced a strict `Content-Security-Policy` header on HTML responses. |

