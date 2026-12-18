# Customer-Centric Good-Minute SLI/SLO & Human-Centered Grafana Dashboard Design

* **Scope:** `pmda_windows` (Domain 79/90), `pmda_sockets` (Domain 154), PCP Control Plane (`pmcd`, `pmlogger`, `pmie`, `pmproxy`), and `pmhost`
* **Dashboard JSON:** [`grafana/pcp_windows_host_and_socket_health_dashboard.json`](../grafana/pcp_windows_host_and_socket_health_dashboard.json)
* **Generator & CI Linter:** [`grafana/generate_dashboard.py`](../grafana/generate_dashboard.py)
* **Recording & Burn-Rate Alert Rules:** [`grafana/pcp_windows_slo_recording_and_alert_rules.yml`](../grafana/pcp_windows_slo_recording_and_alert_rules.yml)
* **Design Reference:** Lachlan Ness, *"Host and Platform Health Dashboards: Design and Layout Guide"* (Nov 2026) + John O'Shea, *"Building dashboards for operational visibility"*

---

## 1. Core SLO Philosophy: `% of Good Minutes` Across Two Lenses

Meeting an SLO means the product, platform, or service is meeting the expectations of its users and customers. Rather than averaging percentages across hours or days (which hides a 15-minute outage inside a busy hour of good requests), **SLO compliance is measured and displayed as the percentage of judged minutes where all expectations were met for the entire minute**:

$$\text{SLO Compliance (\%)} = 100 \times \frac{M_{\text{good}}}{M_{\text{good}} + M_{\text{bad}}}$$

Every clock minute $t$ in a **rolling 28-day window ($40,320\text{ minutes}$ — four complete weeks so every weekday counts equally)** is classified into one of three mutually exclusive states:

1. **Good Minute ($\text{GOOD} = 1$)**: Telemetry was collected and fresh ($\text{age} \le 30\text{s}$), minimum volume/activity criteria were met, and **every** sample inside that 60-second window satisfied the SLI criteria for the entire minute.
2. **Bad Minute ($\text{BAD} = 1$)**: At least one sample within the 60-second window violated the expectation (or for unconditional availability SLIs, the telemetry endpoint was unreachable or stale).
3. **Unknown Minute ($\text{UNKNOWN} = 1$)**: The minute could not be judged (e.g., host in registered maintenance, or traffic below the minimum statistical volume without a synthetic probe).
   - **Invariant:** Unknown minutes are **never** counted as good. Their share is displayed alongside compliance, and whenever $\text{Unknown Share} > 5\%$ of the window, the figure is flagged **Low Confidence**.

### Why Two Lenses Are Required

Every SLI and SLO in this architecture belongs to one of two complementary lenses:

1. **Lens A — The Availability & Resilience Lens**:
   *Question:* *"Is this product/service/platform available and responding in the manner expected of a modern, resilient, and well-designed application?"*
   - Covers both the **Observability Service itself** (`pmcd`, `pmda_windows`, `pmda_sockets`, `pmie`, `pmproxy`, `pmhost` liveness, sample freshness $\le 30\text{s}$, and overhead $<2\%$ CPU) and the **Windows Host & Network Platform** serving workloads (freedom from severe CPU/IRQ/Memory/Storage PSI stalls, freedom from hard-limit exhaustion of Commit Limit/Volumes/PTEs/Handles, and healthy TCP/per-socket transport).
2. **Lens B — The Functional / Intent / Value Lens ("Intent Lens")**:
   *Question:* *"How well did we meet the criteria the product/service was meant to provide/deliver? Did it actually do each of the things users expected it to be able to do, and how often?"*
   - Evaluates whether the observability stack delivered its functional value proposition every minute:
     - **Intent 1 (`SLI-B1` — Complete 6-Domain Coverage):** Did every sample in the minute deliver all 6 telemetry domains (CPU/DPC/Freq/Timer, Memory/Commit/Page Lists/Pools, Synthesized Linux-Parity PSI, Disk/Volumes, Network/Per-Socket TCP, and Process/Service/Handle Attribution) with zero blind spots?
     - **Intent 2 (`SLI-B2` — Same-Minute Culprit Attribution Fidelity):** Whenever a stall or socket anomaly occurred, did the system resolve the responsible `PID`, `process_name`, `cgroup`/service tag, and `windows.pmie` rule evaluation within the **same minute**?
     - **Intent 3 (`SLI-B3` — Dual-Privilege & RFC 4898 ESTATS Contract):** Did the system honor its zero-error non-admin baseline fallback (`pmda.elevated == 0`) and deliver $\ge 99\%$ RFC 4898 TCP ESTATS (`round_trip.rtt`, `cwnd`, `rto`) coverage on active non-loopback `ESTAB` sockets when elevated (`pmda.elevated == 1`)?

---

## 2. Complete SLI & SLO Registry Table

### 2.1 Lens A — Availability & Resilience SLIs

| SLI ID | Name | Exact PCP Metric / Recording Rule Criteria (Per 1m Bucket) | Good Minute ($\text{GOOD}=1$) | Bad Minute ($\text{BAD}=1$) | Unknown Minute ($\text{UNKNOWN}=1$) | 28d Objective & Error Budget |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`SLI-A1`** | **Telemetry Pipeline Liveness & Agent Attachment** | `min_over_time(up[1m]) == 1` $\wedge$ `max_over_time(pmcd.agent.status{instance=~"windows\|sockets"}[1m]) == 0` $\wedge$ `increase(pmcd.pdu_out.error[1m]) == 0` | All samples in the 60s window succeed; `pmda_windows` and `pmda_sockets` attached (`status==0`); 0 PDU errors. | Any scrape fails/times out, agent detaches (`status!=0`), or PDU error $>0$. | Registered planned maintenance window only. | **99.90%** (**40 bad mins** / 28d) |
| **`SLI-A2`** | **Sample Freshness & Rule Evaluation Cadence** | `(time() - timestamp(kernel.all.uptime)) <= 30` $\wedge$ `rate(pmcd.pmie.eval.actual[1m]) >= 0.95 * pmcd.pmie.eval.expected` | Sample age $\le 30\text{s}$ ($2\times$ interval) for the entire minute and `windows.pmie` evaluates $\ge 95\%$ of expected rules. | Sample age $>30\text{s}$ (stale verdict risk) or `pmie` rule engine stalls. | Upstream TSDB / collector in maintenance. | **99.90%** (**40 bad mins** / 28d) |
| **`SLI-A3`** | **Observability Overhead & Non-Intrusiveness** | `pmcd.cputime.per_pdu_in < 500` ($\mu\text{s}$) $\wedge$ `sum(rate(process.psinfo.cpu_time{pcp})) / hinv.ncpu < 0.02` $\wedge$ `rss < 256 MiB` | Observability stack uses $<500\ \mu\text{s/PDU}$, $<2.0\%$ host CPU, and $<256\text{ MiB}$ RSS for the entire minute. | Stack exceeds $2.0\%$ CPU, $256\text{ MiB}$ RSS, or $500\ \mu\text{s/PDU}$ in the minute. | `SLI-A1` is not `GOOD`. | **99.90%** (**40 bad mins** / 28d) |
| **`SLI-A4`** | **Host Compute & Scheduling Responsiveness** | `100*rate(kernel.all.pressure.cpu.some.total[1m]) <= 25` $\wedge$ `100*rate(kernel.all.pressure.irq.full.total[1m]) <= 15` $\wedge$ `max(percpu.dpc+intr) <= 40%` $\wedge$ `min(throttle_pct) >= 75%` | Entire minute has CPU PSI `some` $\le 25\%$, IRQ/DPC PSI `full` $\le 15\%$, no core $>40\%$ ISR+DPC, and no thermal throttle $<75\%$ under load. | Any sample breaches CPU PSI $>25\%$, IRQ/DPC PSI $>15\%$, single-core ISR+DPC $>40\%$, or thermal cap $<75\%$. | `count_over_time(pressure.cpu.some.total[2m]) < 1` (missing CPU/PSI series). | **99.50%** (**201 bad mins** / 28d) |
| **`SLI-A5`** | **Host Memory & Executive Resource Headroom** | `mem.util.commit_pct < 92` $\wedge$ `mem.windows.low_memory_notification == 0` $\wedge$ `100*rate(pressure.memory.full.total[1m]) <= 10` $\wedge$ `free_ptes > 5000` $\wedge$ `handles < 250000` | Entire minute has Commit $<92\%$, `LowMemoryResourceNotification == 0`, Memory `full` PSI $\le 10\%$, Free PTEs $>5,000$, Non-Paged Pool $<15\%$ RAM, Handles $<250\text{k}$. | Commit $\ge 92\%$ (`VirtualAlloc` OOM risk), low-memory watermark active, Memory `full` PSI $>10\%$, PTEs $\le 5,000$, or Handles $\ge 250\text{k}$. | `count_over_time(pressure.memory.full.total[2m]) < 1` (missing memory series). | **99.50%** (**201 bad mins** / 28d) |
| **`SLI-A6`** | **Storage I/O Responsiveness & Volume Headroom** | `100*rate(pressure.io.some.total[1m]) <= 40` $\wedge$ `100*rate(pressure.io.full.total[1m]) <= 20` $\wedge$ `max(disk.dev.queue_len) <= 4` $\wedge$ `max(filesys.full) < 90` | Entire minute has I/O PSI `some` $\le 40\%$, `full` $\le 20\%$, disk queue $\le 4$, writable volumes $<90\%$ full, and split I/O $\le 20\%$ (when IOPS $>50$). | I/O PSI breach, `queue_len > 4`, writable volume $\ge 90\%$ full, or split I/O $>20\%$ at $>50$ IOPS. | `count_over_time(pressure.io.some.total[2m]) < 1` or zero writable volumes mounted (`max_vol_pct` is `None`). | **99.50%** (**201 bad mins** / 28d) |
| **`SLI-A7`** | **Network & Per-Socket Transport Resilience** | `min(nic.up) == 1` $\wedge$ `nic.drops+errors <= 5/s` $\wedge$ `retrans_ratio_60s <= 5%` (when `out_segs > 50/s`) $\wedge$ `max(backoff) < 3` $\wedge$ `max(sendq) <= 1MiB` $\wedge$ `close_wait <= 50` *(per-socket `RTT P99` displayed for diagnostic attribution, not judged in `SLI-A7` per R10)* | Active NICs up with $\le 5$ drops/s, 60-second TCP retransmit ratio $\le 5\%$ (evaluated only above $50$ segs/s), and all `ESTAB` sockets have `backoff < 3`, `sendq <= 1 MiB`, `CLOSE-WAIT <= 50`. | NIC down or $>5$ drops/s, 60s TCP retrans $>5\%$ (above $50$ segs/s), or any `ESTAB` socket has `backoff >= 3`, `sendq > 1 MiB`, or `CLOSE-WAIT > 50`. | Zero `ESTAB` sockets and $<10$ TCP segs/s with no synthetic probe (or missing NIC series). | **99.50%** (**201 bad mins** / 28d) |

### 2.2 Lens B — Functional / Intent / Value SLIs ("Intent Lens")

| SLI ID | Name | Exact PCP Metric / Recording Rule Criteria (Per 1m Bucket) | Good Minute ($\text{GOOD}=1$) | Bad Minute ($\text{BAD}=1$) | Unknown Minute ($\text{UNKNOWN}=1$) | 28d Objective & Error Budget |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`SLI-B1`** | **Complete 6-Domain Cross-Subsystem Signal Coverage** | Non-empty, non-NaN series present in all 6 domains: (1) CPU/DPC/Freq/Timer, (2) Mem/Commit/Lists/Pools, (3) PSI, (4) Disk/Volumes, (5) TCP/Per-Socket, (6) Process/SCM/Handles | All 6 telemetry domains return complete, valid series for every sample in the 60s minute (zero blind spots). | Any of the 6 domains drops out, returns NaN, or misses instances while host is up. | Host in scheduled maintenance (`SLI-A1 == UNKNOWN`). | **99.90%** (**40 bad mins** / 28d) |
| **`SLI-B2`** | **Same-Minute Actionable Culprit Attribution Fidelity** | `topk(1, process.psinfo.cpu_time)` & `process.memory.private` resolve `pid > 0` $\wedge$ `count(network.persocket.pid{state=~"ESTAB\|CLOSE-WAIT"} == 0) == 0` $\wedge$ `pmcd.pmie.numrules >= 32` | Every active `ESTAB`/`CLOSE-WAIT` socket resolves to a valid owning `PID`, `process_name`, and `cgroup`/service tag; top resource processes resolve `pid > 0`; all 32 `windows.pmie` rules evaluate freshly. | A resource stall or socket degradation occurs in the minute, but the culprit PID, socket owner, or `pmie` rule verdict fails to resolve in the same minute. | Host in scheduled maintenance (`SLI-A1 == UNKNOWN`). | **99.50%** (**201 bad mins** / 28d) |
| **`SLI-B3`** | **Dual-Privilege Contract & RFC 4898 ESTATS Fidelity** | If `pmda.elevated == 0`: `SLI-B1 == 1` $\wedge$ `pdu_out.error == 0`. If `pmda.elevated == 1`: `SLI-B1 == 1` $\wedge$ $\ge 99\%$ of non-loopback `ESTAB` sockets report `round_trip.rtt > 0` & `cwnd > 0`. | Non-admin mode delivers 100% of baseline Win32/NT/IP Helper metrics with 0 errors; Elevated mode populates RFC 4898 ESTATS (`rtt`, `cwnd`, `rto`) on $\ge 99\%$ of external `ESTAB` sockets. | PDH permission failure causes missing baseline metrics in non-admin mode, OR `GetPerTcpConnectionEStats` fails on $>1\%$ of external `ESTAB` sockets when elevated. | Elevated mode with zero external `ESTAB` sockets and no active probe. | **99.50%** (**201 bad mins** / 28d) |

---

## 3. Multi-Window SLO Burn-Rate Alerting

Only **SLO burn-rate alarms** page engineers; individual host impact thresholds (`windows.pmie` rules) raise tickets or non-paging notifications and draw the dark-amber threshold lines on the diagnostic panels below Band 1.

For a **99.50% objective** (**201 bad minutes** allowed in 28 days = 40,320 minutes):

| Alarm Tier | Long Window | Short Window | Fires When (Expressed in Integer Bad Minutes) | Action |
| :--- | :--- | :--- | :--- | :--- |
| **Fast Burn ($14.4\times$)** | `1 hour` | `5 minutes` | $\ge 4\text{ bad minutes}$ in the last `1 hour` ($2\%$ of 28d budget) **AND** $\ge 1\text{ bad minute}$ in the last `5 minutes` | **Page** (Opens Dashboard anchored to `$host`, `from=now-3h`) |
| **Slow Burn ($6.0\times$)** | `6 hours` | `30 minutes` | $\ge 10\text{ bad minutes}$ in the last `6 hours` ($5\%$ of 28d budget) **AND** $\ge 1\text{ bad minute}$ in the last `30 minutes` | **Page** (Opens Dashboard anchored to `$host`, `from=now-6h`) |
| **Budget Drift ($1.5\times$)** | `3 days` | `6 hours` | $\ge 20\text{ bad minutes}$ in the last `3 days` ($10\%$ of 28d budget) **AND** $\ge 1\text{ bad minute}$ in the last `6 hours` | **Ticket** (Weekly engineering/operations review) |

---

## 4. Canonical Band Layout & Adversarial Review Fixes Applied

The Grafana dashboard ([`grafana/pcp_windows_host_and_socket_health_dashboard.json`](../grafana/pcp_windows_host_and_socket_health_dashboard.json)) follows the exact canonical band order and incorporates all fixes from the guide's three adversarial reviews:

1. **Band 0 — Header (`y=0`)**: States purpose, audience, question answered, local + UTC time zone, native resolution (`10s` PCP / `1m` step), coverage (`Reporting N of M`), privilege mode (`ELEVATED ESTATS` vs. `NON-ADMIN BASE`), and links to this glossary/runbook and the live `pmhost` UI.
2. **Band 1 — SLO Compliance & Error Budget (`y=4`)**:
   - **Panel 1A:** 28-day rolling compliance (`% of Good Minutes`) for **Lens A (Availability & Resilience)** and **Lens B (Functional Intent & Attribution)** on a fixed `98.5%..100%` y-axis over `90d` at a `4h` step with a dashed dark-amber objective line at `99.5%`.
   - **Panel 1B:** Separate panel (no dual y-axes!) for **28-Day Error Budget Remaining in Integer Minutes** (`0..201 min`), showing rolling recovery as 28-day-old bad minutes age out.
   - **Panel 1C:** **Bad Minutes per 5-Minute Window** (`0..5m` bars) over the active `3h` incident window, aligned vertically with the subsystem impact graphs below.
   - **Panel 1D:** Per-SLI compliance & **Unknown Minute Share** table (`>5%` unknown triggers `LOW CONFIDENCE`).
3. **Band 2 — Verdict Strip & "What Is Wrong" Hypothesis (`y=11`)**:
   - Uses plain-English titles (`Host Verdict: Hurting Now?`, `Availability Lens`, `Intent Lens`) and **one unified 4-level severity scale + Grey Unknown** (`Critical`, `Warning`, `Watch`, `OK`, `Unknown`).
   - **Staleness Interlock (Fix 5.1 / M3):** If `time() - timestamp(kernel.all.uptime) > 30s`, verdict tiles automatically evaluate to `0 -> UNKNOWN (Stale >30s)` in grey, never leaving a frozen green tile on screen.
   - **Cause Hypothesis (Fix 1.6 / H5):** Phrased as a neutral text hypothesis with evidence links, never colored as a status tile.
4. **Band 3 — Summary Signals / Pressure (`y=15`)**:
   - Plots the rate of cumulative `.total` pressure counters (`100 * rate(kernel.all.pressure.{memory,cpu,io,irq}.*.total)`) rather than re-averaging `avg10` (Fix 3.1 / S1).
5. **Band 4 — Subsystem Impact Rows (`y=22..43`, Ordered Memory -> CPU -> Storage -> Network)**:
   - **Memory Impact (`4A`):** Hard page-in reads (`mem.page_reads`), Modified page list dirty backlog (`MEM-06`), `LowMemoryResourceNotification` bars (`PSI-02`), and Non-Paged Pool leak % (`MEM-04`).
   - **CPU Impact (`4B`):** Host DPC + ISR % (`CPU-02`), Top-8 cores + median DPC/ISR (Fix 3.5), Processor Queue Length **divided by logical CPUs** (`kernel.all.runnable / hinv.ncpu`, Fix T6), and thermal/power frequency capping (`kernel.percpu.cpu.throttle_pct`, `CPU-06`).
   - **Storage Impact (`4C`):** Separate Read and Write latency graphs explicitly titled **`(mean)`** (Fix F10), per-disk queue depth (`DSK-02`), and split I/O amplification ratio (`DSK-03`).
   - **Network & Per-Socket Impact (`4D`):** Per-socket TCP RTT **`P50` and `P99` together** (`SCK-01`, displayed for diagnostic culprit attribution; per R10, remote peer RTT is not judged in the host availability `SLI-A7`), 60-second TCP retransmit ratio % (`NET-03`, rated only above `50 segs/s`), connection failures/resets + RTO backoff $\ge 3$ (`NET-04`, `SCK-03`), and NIC drops + Send-Q backlog (`NET-01`, `SCK-02`).
6. **Band 5 — Hard-Limit Headroom (`y=50`, Fix T1)**:
   - Exhaustion limits that fail requests outright with zero prior stall pressure: Windows Commit Limit (`mem.util.commit_pct` $<92\%$), NTFS/ReFS Volume Capacity (`filesys.full` $<90\%$), Executive Handles/Threads/Mutexes/PTEs, and `CLOSE-WAIT` / Ephemeral Port headroom.
7. **Band 6 — Attribution: Who Is Causing It? (`y=57`, Intent `SLI-B2`)**:
   - Top 10 processes by CPU/faults/handles, Top 10 processes by Private Commit/RSS/Disk I/O, and Top 10 worst TCP sockets with owning `PID`, `process_name`, `cgroup`/service tag, `RTT`, `Send-Q`, and `Retransmits`.
8. **Band 7 — Events & `windows.pmie` Alert Timeline (`y=65`)**:
   - Continuous zero-line event rate (`or vector(0)`) so an empty graph means missing telemetry, never "healthy".
9. **Band 8 — Context (`y=71`, Collapsed by Default)**:
   - Elastic CPU utilization, physical memory working set vs. standby cache, disk read/write byte throughput, and NIC RX/TX byte throughput.

---

## 5. Glossary and Unified Severity Scale

| Term / Level | Meaning |
| :--- | :--- |
| **`UNKNOWN` (Grey `#6b7280`)** | Telemetry or rule evaluation is stale ($>30\text{s}$ / $>2$ intervals), missing, or below minimum traffic volume without a probe. Never counted as good or healthy. |
| **`OK` (Emerald `#059669`)** | Unimpaired / Healthy: all signals within baseline and below Watch thresholds. |
| **`WATCH` (Cyan-Blue `#0284c7`)** | Early contention (e.g., Memory PSI `some` $\ge 1\%$, CPU PSI `some` $\ge 5\%$, or running in Non-Admin mode without ESTATS). |
| **`WARNING` (Dark Amber `#d97706`)** | Degraded: resource contention or headroom warning threshold crossed (`CPU PSI > 10%`, `Commit > 85%`, `Disk fullness > 80%`). |
| **`CRITICAL` (Crimson `#dc2626`)** | Impaired / Failing: severe workload stall or imminent hard-limit exhaustion (`Memory full PSI > 10%`, `CPU PSI > 25%`, `Commit >= 92%`, `Volume >= 90%`, `Socket backoff >= 3`). |
| **Good / Bad / Unknown Minute** | A 60-second clock bucket judged against per-minute SLI criteria; `GOOD` only if expectations were met for the entire 60 seconds. |
| **Error Budget (Minutes)** | Integer bad minutes allowed in a rolling 28-day ($40,320\text{m}$) window: `201 minutes` at `99.5%`, `40 minutes` at `99.9%`. |

---

## 6. Holistic "Now and Future Risk" Health (Lenses 2–6 Exposure & Posture Assessment, `BL-POSTURE-1..6` — Implemented)

* **Reference:** Mike Gigante, *"Host and Platform Health: Impact, not utilisation — Part 1: A multi-lens assessment · Part 2: Dashboard design and layout"* (`Host_and_Platform_Health.pptx`, Nov 2026).

In addition to measuring **what hurts workloads right now** (**Lens 1: Resource Impact**, plus live observability contract checks in `SLI-B1..B3`), `pmhost` implements **five leading Exposure & Posture lenses ("Future Risk")** (`[pmhost/posture_collector.py:HostPostureEvaluator]` and `[pmhost/pcp_catalog.py:evaluate_holistic_verdict]`) that determine *how badly the next fault will hurt, whether damage stays contained, and how fast operators can diagnose it*.

### 6.1 The Six-Lens Holistic Health Model: *"One Says What Hurts Now, Five Say What Hurts Next"*

```text
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
| [1. RESOURCE IMPACT]  (Hurts Now — Teal)   |  | [2. SOFTWARE CURRENCY]  (Hurts Next)       |  | [3. PATCH & SECURITY CURRENCY] (Hurts Next)|
| Are workloads losing time, throughput      |  | Is every layer on a line its maintainer    |  | Are known fixes installed, and actually    |
| or correctness?                            |  | still fixes?                               |  | running?                                   |
|                                            |  |                                            |  |                                            |
| Unimpaired · Degraded · Impaired · Failing |  | Current · Lagging · End of life            |  | Patched · Exposed · Critically exposed     |
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
| [4. CONFIGURATION POSTURE]  (Hurts Next)   |  | [5. SECURITY & DEFENSIVENESS] (Hurts Next) |  | [6. OBSERVABILITY POSTURE]  (Hurts Next)   |
| Will configuration make the next fault     |  | Hard to compromise? Does it contain        |  | Would we detect, attribute and explain     |
| worse?                                     |  | damage?                                    |  | an impact?                                 |
|                                            |  |                                            |  |                                            |
| Sound · Fragile · Hazardous                |  | Hardened · Baseline · Weak                 |  | Diagnosable · Partial · Blind              |
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
```

| Lens | Core Operational Question | Named Posture Ladder (Best $\to$ Middle $\to$ Worst) | Cadence & Role in Holistic Health |
| :--- | :--- | :--- | :--- |
| **1. Resource Impact** *(Implemented)* | *"Are workloads losing time, throughput or correctness right now?"* | `Unimpaired` · `Degraded` · `Impaired` · `Failing` | `1.0s` live sampling (`60s` Good-Minute evaluation). Decides whether workloads are hurting **now**. |
| **2. Software Currency** *(Implemented — `BL-POSTURE-1`)* | *"Is every software layer on a release line its maintainer still fixes?"* | `Current` · `Lagging` · `End of life` | Low-frequency TTL-cached posture scan (`900s` in `posture_collector.py`). Tracks days to End of Support (EOS/EOL) across OS, kernel, and runtime. |
| **3. Patch & Security Currency** *(Implemented — `BL-POSTURE-2`)* | *"Are known fixes installed, and actually loaded/running in memory?"* | `Patched` · `Exposed` · `Critically exposed` | Low-frequency TTL-cached posture scan (`900s`). Checks pending reboot / deleted mapped libraries (`/proc/self/maps`), CISA KEV catalog, and ASD Essential Eight patch latency. |
| **4. Configuration Posture** *(Implemented — `BL-POSTURE-3`)* | *"Will host or service configuration make the next fault worse?"* | `Sound` · `Fragile` · `Hazardous` | Evaluated in `evaluate_configuration_posture()`. Every finding names the exact **Lens 1 impact signal** it will produce under stress. |
| **5. Security & Defensiveness** *(Implemented — `BL-POSTURE-4`)* | *"Is the host hard to compromise, and does it contain blast-radius damage?"* | `Hardened` · `Baseline` · `Weak` | Evaluated in `evaluate_security_posture()`. Cross-checks external `LISTEN` sockets against `DEFAULT_APPROVED_LISTEN_PORTS` and CIS controls. |
| **6. Observability Posture** *(Implemented — `BL-POSTURE-5`)* | *"Would we detect, attribute, and explain an impact on a unified timeline?"* | `Diagnosable` · `Partial` · `Blind` | Evaluated in `evaluate_observability_posture()`. Verifies **Detected** (`SLI-B1` & `psi_measured`), **Attributed** (`SLI-B2`, `SLI-B3`), and **Explained** (`events_timeline`). |

---

### 6.2 Implemented Specification by Exposure Lens (`pmhost`)

1. **BL-POSTURE-1 (Lens 2 — Software Version Currency & End-of-Support Horizon):**
   - **OS, Kernel & Platform Lifecycle Matrix:** Compare running OS release, minor release/service pack, and kernel track (e.g., Ubuntu HWE kernel `6.17`, Windows Server `2016`/`2019`/`2022`/`2025`, RHEL `8`/`9` full vs. maintenance support, Debian LTS, macOS release, Kubernetes node version) against an offline-bundled, updatable lifecycle catalog (`pmhost/posture_catalog.py`).
   - **Days-to-EOL Countdown & Classification:**
     - `Current`: On an actively maintained release line with $> 180$ days to EOL/EOS and within supported minor/service-pack distance.
     - `Lagging`: Within $1–180$ days of EOL/EOS, or running a superseded minor release/service pack where vendor patches only land on the latest minor.
     - `End of life`: Past vendor End of Support (or requiring missing Extended Security Updates).
   - **Non-Package-Manager Binary Inventory:** Detect stale statically linked binaries, container base images, and vendored language runtimes (Python, Node.js, OpenJDK, Go, .NET) mapped by active processes in `/proc/<pid>/exe` or Windows process image headers.

2. **BL-POSTURE-2 (Lens 3 — Patch & Security Currency: *"A Patch Counts Only When It Is Running"*):**
   - **Three-Stage Patch Gap Detection:**
     1. *Not Installed:* Query OS package/update metadata (`apt-check` / `dnf updateinfo` / `zypper list-patches` on Linux; Windows Update Agent COM/WUA cached state or registry on Windows; `softwareupdate` metadata on macOS) off the 1.0s hot path.
     2. *Installed, Not Loaded in Memory:*
        - **Kernel / OS Reboot Pending:** Check `/var/run/reboot-required`, compare `uname -r` against newest installed `/boot/vmlinuz-*` (and check `kpatch`/`ksplice` live-patch state), or inspect Windows `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending` and `PendingFileRenameOperations`.
        - **Stale Shared Libraries Mapped by Running Processes:** Scan `/proc/<pid>/maps` for `(deleted)` shared libraries (`libssl`, `glibc`, `libcrypto`, etc.) on Linux, or compare loaded DLL image timestamps/versions in running Windows services against updated on-disk binaries.
     3. *Known-Exploited Vulnerabilities (CISA KEV) & ASD Essential Eight SLA Tracking:*
        - Match installed/running package and OS build versions against a local snapshot of the **CISA Known Exploited Vulnerabilities (KEV)** catalog.
        - Compute **Patch Latency** (elapsed time from advisory/patch release to the fix *actually running in memory*) against **ASD Essential Eight** OS patching SLAs:
          - **`48 hours`:** Internet-facing servers, or any server with a KEV / working exploit (Maturity Levels 1–3).
          - **`2 weeks`:** Internet-facing servers for non-KEV security patches.
          - **`1 month`:** Internal servers at Maturity Levels 1–2.
        - Any open KEV or breached critical patch SLA sets Lens 3 to `Critically exposed`; installed-but-not-loaded security patches or habitual patch-latency breaches set Lens 3 to `Exposed`.

3. **BL-POSTURE-3 (Lens 4 — Configuration Posture & Fault-Amplification Rules):**
   - Every configuration check must explicitly report **(a) the current setting**, **(b) the `Sound` / `Fragile` / `Hazardous` rating**, and **(c) the exact Lens 1 impact signal it will amplify**:
     - **Large-RAM Dirty Page Ratio (`vm.dirty_ratio` / `vm.dirty_background_ratio` vs. `dirty_bytes`):** Percentage limits on hosts with $\ge 64\text{ GB}$ RAM allow multi-GB dirty backlogs that flush in a single burst $\to$ amplifies **Lens 1 I/O pressure (`io.full`) and disk flush latency (`f_await`)**.
     - **Transparent Huge Pages (`THP = always` with synchronous defrag):** Causes synchronous memory compaction stalls on allocation path $\to$ amplifies **Lens 1 Memory PSI and `mem.vmstat.compact_stall`**.
     - **Hard Cgroup CPU Quotas (`cpu.max` / `cpu.cfs_quota_us`) on Latency-Sensitive Services:** Pauses multi-threaded services even when host CPUs are idle $\to$ produces **Lens 1 `cgroup.cpusched.throttled` p99 latency spikes**.
     - **Small Socket Listen Backlogs (`net.core.somaxconn`, `net.ipv4.tcp_max_syn_backlog`):** Drops burst connections silently $\to$ produces **Lens 1 `network.tcp.listenoverflows` (`1s`/`3s` client connect stalls)**.
     - **Small NIC Ring Buffers (`ethtool -g` RX/TX current vs. max hardware ring) / Windows RSS Queue Count:** Causes burst overruns before softirq/DPC drainage $\to$ produces **Lens 1 NIC FIFO/ring drops**.
     - **Swap, Overcommit & OOM Policy (`vm.overcommit_memory`, missing swap, unconfigured `oom_score_adj`, or fixed/disabled Windows pagefile):** Leaves the kernel no reclaim buffer or causes critical daemons to be killed first $\to$ produces **Lens 1 `mem.vmstat.oom_kill` / Windows Event `2004`**.
     - **Linux Booted with `psi=0` (`CONFIG_PSI_DEFAULT_DISABLED` on RHEL 8/9):** Degrades both Configuration Posture and Observability Posture (`Partial`).

4. **BL-POSTURE-4 (Lens 5 — Security & Defensiveness Baseline):**
   - Score host defensiveness against published baselines (**CIS Benchmark / DISA STIG** via OpenSCAP reports or built-in lightweight read-only checks):
     - **Attack Surface & Listener Hygiene:** Cross-check `pmhost` live listening sockets (`LISTEN`) against an approved listener policy and verify a default-deny host firewall is active (`nftables`/`iptables`/`ufw`, Windows Defender Firewall profiles, macOS `pf`).
     - **Remote Access & Privilege:** SSH key-only authentication (`PasswordAuthentication no`, `PermitRootLogin no`), bastion source restrictions.
     - **Mandatory Access Control & Kernel Hardening:** Verify `SELinux` (`Enforcing`) or `AppArmor` on Linux, Virtualization-Based Security (`VBS` / `HVCI` / Credential Guard) on Windows, `SIP` on macOS, UEFI Secure Boot, and baseline kernel hardening `sysctl`s (`kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.yama.ptrace_scope`, `net.ipv4.conf.all.rp_filter`).
     - **Service Sandboxing & Blast-Radius Limits (Link to Lens 1):** Check `systemd` unit exposure/sandboxing and verify that services have explicit `MemoryMax`, `CPUWeight`, and `TasksMax` (or Windows Job Object limits). *Without per-service blast-radius limits, one service's runaway workload becomes host-wide Lens 1 impact (`Weak` / `Fragile`).*
     - **Audit & EDR Liveness:** Verify `auditd` / Windows Security Event Log forwarding and EDR sensor process/service health (while correlating EDR CPU/DPC/minifilter overhead in Lens 1).

5. **BL-POSTURE-5 (Lens 6 — Complete Observability Posture & Unified Event Timeline):**
   - Upgrade `pmhost`'s existing `SLI-B1..B3` into the explicit **Lens 6 (`Diagnosable` · `Partial` · `Blind`)** ladder:
     - **Detected:** All Lens 1 impact signals are measured natively (including kernel PSI `psi=1`, OOM/refaults/NUMA misses, listen overflows, TCP timeouts, and optional `bpf`/`bcc` biolatency histograms).
     - **Attributed:** Per-service/cgroup pressure & throttling (`cgroup.pressure.*`, `cgroup.cpusched.*`), per-process faults/run-delay/I/O, and per-socket peer RTT/retransmits (`pmdasockets` / elevated RFC 4898 ESTATS).
     - **Explained:** High-signal OS/kernel/package/deploy events ingested onto the **same timeline** as resource metrics (Linux `systemd` journal OOM/driver/service events; Windows Event Log IDs `2004` Resource-Exhaustion-Detector, `129`/`153` StorPort reset/timeout, `4231` Tcpip port exhaustion, `1000`/`1002` Application crash/hang, `6008` unexpected shutdown) backed by local `pmlogger` archive retention.

6. **BL-POSTURE-6 (Holistic Host Verdict Composition, Three Adjustment Rules & UI Strip):**
   - **Deterministic 5-Tier Host Verdict Ladder (First matching rule wins, top to bottom — Slide 24):**
     1. **`Unknown` (Grey):** Verdict is stale (`> 30s`) or Lens 1 data is missing.
     2. **`Unhealthy` (Red):** Lens 1 is `Impaired` or `Failing`.
     3. **`At risk` (Amber-Red):** Lens 1 is no worse than `Degraded`, **and any Exposure Lens (2–6) is at its worst level** (`End of life`, `Critically exposed`, `Hazardous`, `Weak`, or `Blind`).
     4. **`Watch` (Amber/Blue):** Lens 1 is `Degraded`, **or any Exposure Lens (2–6) is at its middle level** (`Lagging`, `Exposed`, `Fragile`, `Baseline`, or `Partial`).
     5. **`Healthy` (Green):** Lens 1 is `Unimpaired` and all Exposure Lenses (2–6) are at their best level (`Current`, `Patched`, `Sound`, `Hardened`, `Diagnosable`).
   - **Three Verdict Adjustment Rules:**
     1. *Duration Counts:* A signal must be sustained for $\ge 5\text{ minutes}$ (or recur on $\ge 3$ days) before setting the host verdict.
     2. *Configuration Amplifies:* A `Hazardous` Lens 4 setting in the same subsystem raises a Lens 1 `Degraded` state to `Impaired` (and thus `Unhealthy`).
     3. *Blindness Caps Confidence:* Missing data is always `Unknown` (never `Unimpaired`), and `Partial` observability (Lens 6) caps the Band 2 Cause Hypothesis confidence badge (`Medium`/`Low`).
   - **UI Integration in `pmhost` (`/` Pill Bar, `/slo` Band 2 Verdict Strip, & Grafana):**
     - Render the compact 6-Lens Posture Strip (`[Host Verdict]` | `[1. Impact]` `[2. Software]` `[3. Patch]` `[4. Config]` `[5. Security]` `[6. Observe]`) in Band 2 of `/slo` and the Grafana dashboard, plus a dedicated Posture Flyout in App 1 (`/`), evaluated on a low-frequency background timer (`15m–60m`) persisted in `--state-file` so the `1.0s` collector loop incurs zero extra overhead.

