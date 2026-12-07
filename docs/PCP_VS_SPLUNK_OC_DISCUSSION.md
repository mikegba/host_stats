# Beyond Resource Utilization: How Unified Windows & Linux Performance Co-Pilot (PCP) Transforms Triage Compared to Default Splunk Observability Cloud

## Executive Summary

When an on-call engineer is paged at 3:00 AM because a customer-facing service is timing out, the first question they must answer is not *"How busy is the CPU?"* or *"How much RAM is allocated?"* The real operational questions are: **Is our service meeting customer expectations right now? Which host or dependency is impaired? Which subsystem is stalling workloads, and which specific process, thread pool, or TCP socket is responsible?**

Out-of-the-box infrastructure monitoring in **Splunk Observability Cloud (Splunk OC)**—delivered through the default OpenTelemetry Collector `hostmetrics` receiver—was designed primarily to answer capacity and utilization questions. It streams coarse, host-level resource consumption averages (CPU busy percentage, physical memory percentage, aggregate disk IOPS, and network interface byte counters) to a cloud backend at 10-to-60-second intervals. While that model suffices for fleet inventory and high-level capacity trends, it routinely leaves operators blind during complex production incidents: high cardinality series (such as per-socket TCP telemetry or per-core interrupt breakdowns) are omitted or cost-prohibitive under Metric Time Series (MTS) licensing; Windows hosts speak a completely different metric language than Linux hosts; network outages sever the very telemetry stream needed to diagnose them; and utilization graphs show *how much resource is held* rather than *whether workloads are actually waiting*.

The **Windows & Linux PCP Modernization, Per-Socket Telemetry (`pmda_sockets`), Local Archive Curation (`pmlogger`), Inference Engine (`pmie`), and Good-Minute SLO Dashboard effort** addresses these gaps directly. Rather than replacing central observability platforms, it upgrades the host and platform telemetry foundation from passive utilization reporting into a **high-resolution, impact-first diagnostic and black-box flight-recorder architecture** that operates identically across Linux and Windows.

---

## 1. Workload Impact Over Resource Consumption: Bringing PSI to Windows

The most consequential shift in modern systems observability is moving from **resource consumption** to **resource pressure (stall time)**.

In default Splunk OC Infrastructure Navigator views, host health is represented through utilization gauges and color-coded heatmaps of CPU percentage, memory percentage, and disk throughput. In practice, elastic resource consumption is a famously misleading proxy for customer impact:
- A batch compute node running at **92% CPU utilization** with zero runnable thread queue delay and zero interrupt preemption is doing exactly what it was bought to do; paging or colouring a tile red on that number trains engineers to ignore alerts.
- Conversely, a Windows application server at **30% aggregate CPU utilization** can suffer severe tail-latency stalls because a storage or network driver is pinning a single logical processor in Deferred Procedure Calls (`DPCs`) and hardware Interrupt Service Routines (`ISRs`), or because threads are blocking synchronously on hard page-in reads while total CPU looks idle.

On Linux, the kernel's **Pressure Stall Information (PSI)** (`/proc/pressure/{cpu,memory,io,irq}`) solved this by measuring the exact percentage of wall-clock time that runnable tasks are delayed waiting for a resource (`some`) or that all non-idle tasks are completely stalled (`full`). Until now, Windows hosts had no equivalent: operators were forced to mentally correlate raw Windows Performance Data Helper (`PDH`) counters with Linux PSI graphs.

Our `pmda_windows` uplift eliminates this divide by synthesizing full Linux-parity PSI metrics (`kernel.all.pressure.{cpu,memory,io,irq}.{some,full}.{avg,total}`) directly from native Windows NT executive and scheduler signals:
- **CPU & Interrupt Pressure (`kernel.all.pressure.cpu.some.*`, `kernel.all.pressure.irq.full.*`)**: Synthesized from runnable dispatcher queue depth (`kernel.all.runnable`) relative to logical processor count (`hinv.ncpu`) and per-core hardware ISR + DPC preemption (`NtQuerySystemInformation`).
- **Memory Pressure (`kernel.all.pressure.memory.{some,full}.*`)**: Synthesized from synchronous hard page-in reads (`mem.page_reads`), working-set trim activity, system commit charge against the hard commit limit (`mem.util.commit_pct`), and the Windows kernel's native `LowMemoryResourceNotification` executive watermark (`CreateMemoryResourceNotification`).
- **Storage I/O Pressure (`kernel.all.pressure.io.{some,full}.*`)**: Synthesized from physical disk request queue backlogs (`disk.dev.queue_len`) and read/write wait times.

Alongside these PSI counters, `pmda_windows` exposes deep Windows-native diagnostics that default Splunk OC `hostmetrics` never captures: the full **Windows Memory Page List anatomy** (*Standby Core/Normal/Reserve*, *Modified dirty page backlog*, and *Free/Zero page lists*), **Free System Page Table Entries (`mem.system.free_ptes`)**, **Kernel Non-Paged and Paged Pool resident bytes**, **Executive Handle/Mutex/Semaphore counts**, **per-core MHz clock frequencies and thermal/power-plan throttling (`CallNtPowerInformation`)**, and **Windows kernel timer tick resolution (`NtQueryTimerResolution`)**.

---

## 2. Per-Socket TCP Telemetry & RFC 4898 ESTATS vs. Aggregate Interface Counters

When a distributed application experiences intermittent timeouts or tail-latency spikes, the network row in default Splunk OC shows only two things: **interface throughput/errors** (`system.network.io`, `system.network.errors`) and **aggregate host-wide TCP state counts** (`system.network.connections`). If one downstream database peer is dropping packets over a congested WAN link, or if a local service has stopped calling `close()` and leaked 80 sockets in `CLOSE-WAIT`, aggregate interface bandwidth looks completely flat.

Our **Windows Per-Socket PMDA (`pmda_sockets` / Domain 154)** brings 1-to-1 metric parity with Linux `ss -t -i -e -m` (`pmda_sockets` on Linux) to Windows using `GetExtendedTcpTable` and **RFC 4898 TCP Extended Statistics (`GetPerTcpConnectionEStats`)**. Every active IPv4 and IPv6 connection is exposed under the unified `network.persocket.*` namespace with over 60 per-connection metrics:

1. **Process & Service Attribution on Every Socket**:
   Every socket instance (`local_ip:port -> remote_ip:port`) is automatically mapped to its owning **`PID` (`network.persocket.pid`)**, **executable name (`process_name`)**, **user SID (`uid`)**, and **Windows Session / Service tag (`network.persocket.cgroup`)**.
2. **Transport Latency & Congestion Internals (RFC 4898 ESTATS)**:
   Instead of guessing whether a slow request is caused by the network or the remote application, operators can inspect per-connection **Smoothed Round-Trip Time (`network.persocket.round_trip.rtt`)**, **RTT variance (`rttvar`)**, **Minimum RTT (`minrtt`)**, **Retransmission Timeout (`rto`)**, **Exponential RTO Backoff count (`backoff`)**, **Congestion Window (`cwnd`)**, **Slow-Start Threshold (`ssthresh`)**, and **Retransmitted Bytes/Segments (`bytes_retrans`, `retrans`)**.
3. **Buffer Bottleneck Isolation (`Send-Q`, `Recv-Q`, Window Limits)**:
   By inspecting `network.persocket.sendq`, `recvq`, `rwnd_limited`, and `sndbuf_limited`, an engineer can immediately tell whether a connection is stalled because the remote peer's receive window is closed, the local socket send buffer is full (`SCK-02: sendq > 1 MiB`), or the local process is blocked and not draining its receive queue.

In Splunk OC, exporting 60 metrics per active TCP socket across a fleet to the cloud every 10 seconds would cause an immediate **Metric Time Series (MTS) cardinality explosion**. With PCP, those per-socket metrics are evaluated locally by `pmie`, recorded at full fidelity in local `pmlogger` archives for forensic drill-down, and only the top-N offending sockets and summary percentiles (`P50` and `P99` RTT) are exported to central dashboards.

---

## 3. Autonomous Local Flight-Recorder Archiving (`pmlogger`) vs. Cloud-Only Streaming

A fundamental architectural vulnerability of cloud-only SaaS collectors like Splunk OC's default OTel pipeline is that **the monitoring plane shares fate with the network and infrastructure it monitors**:
- If a host suffers a routing blackhole, firewall misconfiguration, DNS failure, or severe CPU/memory thrashing that stalls the OTel collector's HTTP exporter, telemetry stops arriving in Splunk OC during the exact minutes of the outage.
- To control SaaS ingestion and MTS licensing costs, organizations routinely downsample collection intervals to 30 or 60 seconds and strip per-process and per-socket dimensions at the collector. When a post-incident review (PIR) asks *"What happened in the 20 seconds before the service crashed?"*, the high-resolution evidence simply does not exist.

Our Windows PCP uplift enables **full local `pmlogger` archive recording and the complete 12-tool archive curation suite on Windows**:

```
+-----------------------------------------------------------------------------------+
| Windows / Linux Host                                                              |
|                                                                                   |
|  [pmda_windows] + [pmda_sockets] + [pmda_pmcd]                                    |
|         |                                                                         |
|         v (1s - 10s High-Resolution Local IPC)                                    |
|      [pmcd] -------------------> [pmie] (1s Local Rule Engine: 32 Rules & Verdicts)|
|         |                                                                         |
|         +----------------------> [pmlogger] (Local Black-Box Flight Recorder)     |
|         |                           |  • 10s forensic archives (.xz compressed)   |
|         |                           |  • Automated rotation & retention           |
|         |                           |  • pmlogreduce -> 1m / 1h historical rollups|
|         |                           |  • pmlogextract / pmlogsummary / pmlogcheck |
|         v                           v                                             |
|     [pmproxy] (/metrics OpenMetrics, PMWEBAPI, pcp2opentelemetry)                 |
+---------+-------------------------------------------------------------------------+
          | (Curated Host Rollups, Top-N Attribution, & Pre-Computed SLO States)
          v
   [Grafana / VictoriaMetrics / Central OTel or Splunk Pipeline]
```

This hybrid **Local Flight Recorder + Curated Central Export** pattern resolves the classic observability trade-off between **forensic fidelity** and **ingestion cost**:
- **Zero-Loss Outage Recording**: Even if the host is completely disconnected from the network, `pmlogger` continues recording 10-second per-CPU, per-process, per-disk, and per-socket telemetry to local disk. Once connectivity returns, `pmlogextract` and `pmlogdump` allow engineers to replay the exact second-by-second sequence of events.
- **Automated Curation, Summarization, and Compression**: Using `pmlogreduce`, `pmlogrewrite`, `pmlogextract`, `pmlogsummary`, `pmlogmv`, and `pmlogcheck` (all built natively for 64-bit Windows in this effort), recent days are retained at 10-second resolution while older archives are automatically summarized into compact 1-minute or 1-hour volumes and compressed with `.xz` (`libpcp_archive` + `liblzma`).
- **Deterministic Incident Replay for Usability & Regression Testing**: Archived `.0`/`.meta`/`.index` volumes from real production incidents can be replayed into test dashboards or `pmie` rules to verify that alerts and visual layouts pinpoint the root cause within seconds.

---

## 4. Uniform Cross-Platform Linux & Windows Observability (`PCP` + `pmie`)

In most enterprises using Splunk OC or mixed monitoring tools, Linux and Windows are treated as separate worlds:
- Linux engineers look at `loadavg`, `/proc/pressure/*`, `mem.util.available`, `softirq`, and `ss` socket metrics.
- Windows engineers look at `\System\Processor Queue Length`, `\Processor(*)\% DPC Time`, `\Memory\Committed Bytes`, and `\LogicalDisk(*)\Avg. Disk sec/Read`.
- Alert rules, runbooks, and dashboards must be written and maintained twice—and often drift apart.

By introducing **`windows-derived.conf`** and **`sockets-derived.conf`** alongside our `pmda_windows` and `pmda_sockets` uplift, Windows and Linux now share a **single canonical metric vocabulary and inference engine**:
- `kernel.all.load` (`1m`, `5m`, `15m` EWMA load average), `kernel.all.pressure.{cpu,memory,io,irq}.*`, `kernel.all.cpu.irq.{hard,soft}`, `mem.util.available`, `mem.util.cached`, `disk.dev.queuelen`, and `network.persocket.*` work identically whether the target host is Red Hat Enterprise Linux, Ubuntu, or Windows Server / Windows 11.
- **`pmie` (Performance Metrics Inference Engine)** runs the production 32-rule [`windows.pmie`](../host_stats/pcp_catalog.py) catalog locally at 1-second resolution (`CPU-01..06`, `MEM-01..06`, `DSK-01..03`, `NET-01..04`, `SCK-01..04`, `PRC-01..03`, `SVC-01`, `EVT-01`, `PSI-01..04`). Rather than waiting for a cloud polling loop to evaluate single-metric thresholds, `pmie` evaluates compound multi-metric expressions locally on the host and emits pre-computed verdicts so dashboards, tickets, and weekly audits never disagree.
- **Dual-Privilege Accessibility**: Unlike legacy agents that fail outright without LocalSystem/Administrator rights, our MSI installer (`pcp-7.2.4-1.msi`) and PMDAs support both **Elevated System-Wide installation** (unlocking RFC 4898 TCP ESTATS and Security Event Log telemetry) and **Non-Admin Per-User installation** (automatically falling back to unprivileged `NtQuerySystemInformation`, `GetPerformanceInfo`, `CallNtPowerInformation`, `GetIfTable2`, and `GetExtendedTcpTable` APIs with zero configuration changes).

---

## 5. Human-Centered, Good-Minute SLO Dashboards vs. Default Utilization Screens

Default Splunk OC built-in host dashboards are organized by *component inventory* (a CPU tab, a Memory tab, a Disk tab, a Network tab) and dominated by raw utilization lines and single-value gauges. During a high-stress incident at 3:00 AM, an operator must click across multiple tabs and mentally translate resource utilization into customer impact.

Our new **Grafana Health Dashboard ([`pcp_windows_host_and_socket_health_dashboard.json`](../grafana/pcp_windows_host_and_socket_health_dashboard.json))** and companion **[`host_stats`](../README.md)** monitor apply human-centered design principles (John O'Shea's operational visibility framework and Lachlan Ness's *Host and Platform Health Dashboards: Design and Layout Guide*):

1. **Customer-Centric `% of Good Minutes` SLOs Sit Above Everything Else (Band 1)**:
   - Instead of leading with CPU %, Band 1 measures whether the system met user expectations for the **entire minute** across a rolling 28-day (`40,320`-minute) window, showing integer minutes of remaining error budget (`201m` at `99.5%`) and `Bad Minutes per 5m` bars aligned vertically with the subsystem impact graphs below.
   - Compliance is tracked across two explicit lenses:
     - **Lens A (Availability & Resilience):** Are the telemetry pipeline and the Windows host/network platform available, fresh ($\le 30\text{s}$), low-overhead ($<2\%$ CPU), and free of severe resource stalls or hard-limit exhaustion?
     - **Lens B (Functional Intent & Value):** Did the observability system actually deliver all 6 telemetry domains with zero blind spots (`SLI-B1`), attribute every stall or socket degradation within the **same minute** to the responsible `PID`, process, and socket (`SLI-B2`), and fulfill its dual-privilege ESTATS contract (`SLI-B3`)?
2. **Staleness-Interlocked Verdict Strip & Hypothesis Framing (Band 2)**:
   - Verdict tiles use one shared 4-level severity vocabulary (`Critical`, `Warning`, `Watch`, `OK`) plus a mandatory **Grey `UNKNOWN` interlock** whenever telemetry or rule evaluation is older than two evaluation intervals ($>30\text{s}$) or `Unknown Share > 5%`. A stopped collector or dead rule engine can never leave a misleading green tile on screen.
   - Inferred cause classes (*unsupportable workload*, *insufficient resource*, *transient fault*) are presented as neutral text hypotheses with links to the evidence bands below, preventing automation bias.
3. **Strict Separation of Stall Impact (Bands 3–4), Hard-Limit Headroom (Band 5), Attribution (Band 6), and Elastic Context (Band 8)**:
   - Panels are titled with the **plain-English question they answer** (*"Are tasks stalling for memory?"*, *"Will VirtualAlloc fail from Windows Commit Limit exhaustion?"*, *"Which TCP sockets and owning PIDs have the highest RTT, Send-Q, or Retransmits?"*), with fixed y-axes, dark-amber threshold lines, and shaded breach regions so an operator from any team can tell within ten seconds whether the host is healthy, what is hurting, since when, and who owns the offending workload.
   - Elastic consumption metrics (CPU %, RAM used, disk/network byte throughput) are demoted to a **collapsed Context row (Band 8)** at the bottom of the dashboard—available when needed as demand normalisers, but never cluttering the first screen.

---

## 6. Side-by-Side Capability Summary: Default Splunk OC vs. Uplifted PCP + `host_stats`

| Capability Dimension | Default Splunk Observability Cloud (`OTel hostmetrics`) | Uplifted PCP (`pmda_windows` + `pmda_sockets`) + `host_stats` + Good-Minute SLO Dashboard |
| :--- | :--- | :--- |
| **Primary Triage Signal** | Elastic resource utilization (% CPU busy, % RAM used, Disk IOPS, NIC bytes). | **Workload stall impact (PSI `some` & `full` % of wall time)** + **Hard-Limit Headroom** (`Commit %`, `filesys.full`, `Free PTEs`, `Handles`). |
| **SLO Model & First Screen** | Host infrastructure navigator shows utilization heatmaps; SLOs (if any) live in separate APM views. | **Band 1 Good-Minute SLOs (`% of judged minutes where expectations held for the entire minute`)** across **Lens A (Availability)** & **Lens B (Functional Intent)**, with integer-minute error budgets and `Unknown %` confidence gates. |
| **Per-Socket TCP & Network Visibility** | Aggregate host TCP state counts and NIC byte/error counters only. | **60+ Per-Socket TCP metrics (`network.persocket.*`)** with owning `PID`, `process_name`, service/`cgroup` tag, plus **RFC 4898 ESTATS (`RTT P50/P99`, `cwnd`, `rto`, `backoff`, `sendq`, `retrans`)**. |
| **Windows Kernel Deep Diagnostics** | Basic PerfMon CPU, Memory, Paging, Disk, and Network counters. | **Standby/Modified/Free Page Lists**, **`LowMemoryResourceNotification` watermark**, **Free System PTEs**, **Non-Paged/Paged Pool leaks**, **Per-Core DPC/ISR pinning**, **Thermal/Power MHz throttling**, and **Timer Tick resolution (`100ns`)**. |
| **Cross-Platform Linux / Windows Parity** | Divergent metric names and semantics between Linux and Windows hosts. | **Unified PMNS hierarchy & derived metrics (`windows-derived.conf`, `sockets-derived.conf`)** — identical metric names, units, and dashboards across Linux and Windows. |
| **Local Flight-Recorder Archiving** | None by default; streaming-only. Outages that break network egress create telemetry blackouts. | **Autonomous local `pmlogger` black-box flight recorder** (`10s` forensic `.xz`-compressed archives) + full **12-tool Windows curation suite (`pmlogreduce`, `pmlogextract`, `pmlogsummary`, `pmlogcheck`)**. |
| **Local Rule Evaluation Engine** | Cloud-side detector evaluation subject to ingest delay and MTS cost limits. | **1-second local `pmie` evaluation (`windows.pmie`, 32 rules)** evaluating compound multi-metric predicates on-host with zero cloud round-trip lag. |
| **Privilege & Deployment Flexibility** | Typically requires Administrator / LocalSystem service installation and PDH access. | **Dual-Privilege WiX MSI (`pcp-7.2.4-1.msi`) & Native Win32/NT Fallbacks** — runs either Elevated (full ESTATS + Security EventLog) or as a Standard Unprivileged User (`MSIINSTALLPERUSER=1`). |
| **Staleness & Missing-Data Safety** | Stopped collectors can leave last-known values or unflagged gaps on charts. | **30s Staleness Interlock (`UNKNOWN` grey tiles)**, **Continuous Zero-Line Event Plots**, and **`>5% Unknown Minute` Low-Confidence Badges**. |
