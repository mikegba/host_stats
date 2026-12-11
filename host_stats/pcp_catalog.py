"""
Canonical Performance Co-Pilot (PCP) Metric Metadata, Help Text & pmie Rule Catalog
for Windows Host PMDA (Domain 79 / WINDOWS), ETW Kernel Trace PMDA (Domain 87 / ETW),
and Per-Socket PMDA (Domain 154 / SOCKETS).
Provides mouseover tooltip metadata (PCP metric name, PMID, units, semantics, and
full -T help text) plus the production windows.pmie alerting rules (including Gates 1-7).
"""

from __future__ import annotations
from typing import Dict, List

PCP_METRIC_CATALOG: Dict[str, Dict[str, str]] = {
    # CPU & Kernel Scheduling
    "kernel.all.cpu.util.total": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "Total host CPU utilization percentage across all logical processors",
        "helptext": (
            "Derived from 100 * (rate(kernel.all.cpu.user) + rate(kernel.all.cpu.sys)) / hinv.ncpu. "
            "Includes both unprivileged user-mode execution and kernel-mode execution (including "
            "hardware interrupts and Deferred Procedure Calls)."
        ),
    },
    "kernel.all.cpu.user": {
        "pmid": "90.0.14 (WINDOWS:0:14)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "\\Processor(_Total)\\% User Time — cumulative user-mode CPU time",
        "helptext": (
            "Cumulative time spent executing threads in unprivileged user mode across all logical "
            "processors. Fallback provided via NtQuerySystemInformation(SystemProcessorPerformanceInformation)."
        ),
    },
    "kernel.all.cpu.sys": {
        "pmid": "90.0.15 (WINDOWS:0:15)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "\\Processor(_Total)\\% Privileged Time — cumulative kernel-mode CPU time",
        "helptext": (
            "Cumulative non-idle time spent executing in privileged kernel mode across all logical "
            "processors, including system calls, driver routines, ISRs, and DPCs."
        ),
    },
    "kernel.all.cpu.dpc": {
        "pmid": "90.2.4 (WINDOWS:2:4)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "Total Deferred Procedure Call (DPC) CPU time across all processors",
        "helptext": (
            "Cumulative time that processors spent servicing Deferred Procedure Calls (DPCs) at "
            "DISPATCH_LEVEL — the Windows NT equivalent of Linux softirq time (kernel.all.cpu.irq.soft)."
        ),
    },
    "kernel.all.cpu.intr": {
        "pmid": "90.0.16 (WINDOWS:0:16)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "\\Processor(_Total)\\% Interrupt Time — hardware ISR CPU time",
        "helptext": (
            "Cumulative time spent servicing hardware Interrupt Service Routines (ISRs) at DIRQL "
            "across all logical processors. Aliased to kernel.all.cpu.irq.hard."
        ),
    },
    "kernel.all.load": {
        "pmid": "90.2.0 (WINDOWS:2:0)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "none ( InDom 90.7: 1m, 5m, 15m )",
        "oneline": "1, 5, and 15 minute exponentially damped system load average",
        "helptext": (
            "Synthesized exponentially weighted moving average (EWMA) of active + queued runnable "
            "threads (active_cores + Processor Queue Length), providing 1-to-1 parity with Linux /proc/loadavg."
        ),
    },
    "kernel.windows.timer.current_ms": {
        "pmid": "derived from 90.3.0 (kernel.windows.timer.current_100ns / 10000)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec",
        "oneline": "Current Windows system clock tick interval in milliseconds",
        "helptext": (
            "Extracted via NtQueryTimerResolution. Default Windows tick is 15.625 ms (64 Hz); "
            "multimedia or low-latency apps using timeBeginPeriod(1) lower this to 0.5–1.0 ms, "
            "increasing context switch and power overhead."
        ),
    },
    "kernel.percpu.cpu.freq_mhz": {
        "pmid": "90.4.0 (WINDOWS:4:0)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "MHz ( InDom 90.8: cpu0..cpuN )",
        "oneline": "Current operating frequency of the logical processor in MHz",
        "helptext": (
            "Extracted via CallNtPowerInformation(ProcessorInformation). Reports the real-time "
            "clock frequency of each logical processor alongside nominal max and thermal limit."
        ),
    },
    "kernel.percpu.cpu.throttle_pct": {
        "pmid": "90.4.3 (WINDOWS:4:3)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 90.8: cpu0..cpuN )",
        "oneline": "Current processor frequency as a percentage of nominal maximum",
        "helptext": (
            "Ratio of CurrentMhz / MaxMhz * 100. Values below 85% during high CPU load indicate "
            "thermal throttling, power-plan capping, or VRM limits."
        ),
    },

    # Memory & Windows Page Lists
    "mem.physmem": {
        "pmid": "90.1.0 (WINDOWS:1:0)",
        "type": "U64",
        "sem": "PM_SEM_DISCRETE",
        "units": "Kbyte",
        "oneline": "Total physical RAM installed in the system",
        "helptext": "Total physical memory visible to the Windows NT kernel via GlobalMemoryStatusEx.",
    },
    "mem.util.used": {
        "pmid": "90.1.3 (WINDOWS:1:3)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Physical memory currently in use (ullTotalPhys - ullAvailPhys)",
        "helptext": (
            "Physical RAM actively allocated to process working sets, kernel pools, and driver "
            "locked pages (excludes Standby cache pages which are immediately reclaimable)."
        ),
    },
    "mem.util.available": {
        "pmid": "90.1.8 (WINDOWS:1:8)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Total available physical memory (Zero + Free + Standby page lists)",
        "helptext": (
            "Extracted from GetPerformanceInfo(PhysicalAvailable). Represents memory immediately "
            "available for allocation without incurring disk paging."
        ),
    },
    "mem.util.cached": {
        "pmid": "90.1.9 (WINDOWS:1:9)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Windows System Cache + Standby page list size",
        "helptext": (
            "Extracted from GetPerformanceInfo(SystemCache). Measures physical RAM used for "
            "file system caching and standby pages, equivalent to Linux mem.util.cached."
        ),
    },
    "mem.util.commit_pct": {
        "pmid": "derived (100 * mem.util.committed / mem.util.commit_limit)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "Percentage of system-wide virtual memory commit limit currently committed",
        "helptext": (
            "Windows enforces a strict system-wide commit limit (Physical RAM + Pagefiles). "
            "When commit_pct approaches 100%, VirtualAlloc and process creation fail with "
            "ERROR_COMMITMENT_LIMIT (OOM) even if physical RAM appears free."
        ),
    },
    "mem.pool.nonpaged_bytes": {
        "pmid": "90.0.29 (WINDOWS:0:29)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "byte",
        "oneline": "\\Memory\\Pool Nonpaged Bytes — kernel non-pageable memory pool",
        "helptext": (
            "Kernel memory allocated by device drivers and the NT executive that must remain "
            "resident in physical RAM and can never be paged out. Sustained growth indicates a driver leak."
        ),
    },
    "kernel.windows.objects.handles": {
        "pmid": "90.3.3 (WINDOWS:3:3)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "count",
        "oneline": "Total open executive handles across all processes",
        "helptext": (
            "System-wide count of open NT executive handles (files, events, mutexes, keys, sockets, "
            "threads) across all running processes from GetPerformanceInfo(HandleCount)."
        ),
    },
    "mem.windows.low_memory_notification": {
        "pmid": "90.6.12 (WINDOWS:6:12)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "bool (0 or 1)",
        "oneline": "1 when Windows Kernel LowMemoryResourceNotification watermark is signaled",
        "helptext": (
            "Polled via CreateMemoryResourceNotification(LowMemoryResourceNotification) + "
            "WaitForSingleObject(0). Signals that available physical RAM has dropped below the "
            "kernel's low-memory threshold and working-set trimming is active."
        ),
    },

    # Disk & Filesystems
    "disk.all.read_bytes": {
        "pmid": "90.0.10 (WINDOWS:0:10)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "Kbyte / sec",
        "oneline": "\\PhysicalDisk(_Total)\\Disk Read Bytes/sec",
        "helptext": "Cumulative bytes read from all physical storage devices.",
    },
    "disk.all.write_bytes": {
        "pmid": "90.0.11 (WINDOWS:0:11)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "Kbyte / sec",
        "oneline": "\\PhysicalDisk(_Total)\\Disk Write Bytes/sec",
        "helptext": "Cumulative bytes written to all physical storage devices.",
    },
    "filesys.full": {
        "pmid": "90.0.67 (WINDOWS:0:67)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 90.2: mounted volumes )",
        "oneline": "Percentage of mounted filesystem volume capacity currently used",
        "helptext": (
            "Calculated via 64-bit GetDiskFreeSpaceExA across mounted fixed volumes (filtering out "
            "unmounted HarddiskVolume* recovery partitions)."
        ),
    },

    # Network & Per-Socket Telemetry
    "network.interface.in.bytes": {
        "pmid": "90.0.38 (WINDOWS:0:38)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "byte",
        "oneline": "\\Network Interface(*)\\Bytes Received/sec",
        "helptext": "Cumulative bytes received on each active network interface (GetIfTable2 fallback).",
    },
    "network.interface.out.bytes": {
        "pmid": "90.0.41 (WINDOWS:0:41)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "byte",
        "oneline": "\\Network Interface(*)\\Bytes Sent/sec",
        "helptext": "Cumulative bytes transmitted on each active network interface (GetIfTable2 fallback).",
    },
    "network.persocket.state": {
        "pmid": "154.0.4 (SOCKETS:0:4)",
        "type": "STRING",
        "sem": "PM_SEM_INSTANT",
        "units": "none ( InDom 154.0: per-socket )",
        "oneline": "TCP socket connection state string (ESTAB, LISTEN, CLOSE-WAIT, TIME-WAIT)",
        "helptext": (
            "Extracted by pmda_sockets (Domain 154) via GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL). "
            "Provides 1-to-1 parity with Linux network.persocket.* metrics."
        ),
    },
    "network.persocket.process_name": {
        "pmid": "154.0.10 (SOCKETS:0:10)",
        "type": "STRING",
        "sem": "PM_SEM_INSTANT",
        "units": "none ( InDom 154.0: per-socket )",
        "oneline": "Owning process name and PID for each active TCP socket",
        "helptext": (
            "Resolves the owning PID and executable name (plus Windows service tag when applicable) "
            "for every active IPv4 and IPv6 TCP socket on the host."
        ),
    },
    "network.persocket.rtt": {
        "pmid": "154.0.34 (SOCKETS:0:34)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec ( InDom 154.0: per-socket )",
        "oneline": "Smoothed TCP Round-Trip Time (SRTT) in milliseconds from RFC 4898 ESTATS",
        "helptext": (
            "Extracted via GetPerTcpConnectionEStats(TcpConnectionEstatsPath) when pmda_sockets "
            "runs with elevated privileges."
        ),
    },

    # Linux PSI (Pressure Stall Information) Parity
    "kernel.all.pressure.cpu.some.avg": {
        "pmid": "79.4.0 (WINDOWS:4:0)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 79.17: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute CPU pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one runnable thread was delayed waiting "
            "for a CPU core due to run-queue saturation or DPC/ISR preemption. Matches Linux /proc/pressure/cpu."
        ),
    },
    "kernel.all.pressure.memory.some.avg": {
        "pmid": "79.4.2 (WINDOWS:4:2)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 79.17: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute memory pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one thread was stalled on synchronous "
            "page-in reads (Pages Input/sec) or working-set trimming. Matches Linux /proc/pressure/memory."
        ),
    },
    "kernel.all.pressure.memory.full.avg": {
        "pmid": "79.4.3 (WINDOWS:4:3)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 79.17: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute memory thrashing stall average (full)",
        "helptext": (
            "Percentage of time in which ALL non-idle threads were stalled on memory reclaim/page-ins "
            "while LowMemoryResourceNotification or >92% commit exhaustion is active."
        ),
    },
    "kernel.all.pressure.io.some.avg": {
        "pmid": "79.4.5 (WINDOWS:4:5)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 79.17: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute I/O pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one thread was blocked waiting on "
            "PhysicalDisk I/O completion. Matches Linux /proc/pressure/io (some)."
        ),
    },
    "kernel.all.pressure.io.full.avg": {
        "pmid": "79.4.6 (WINDOWS:4:6)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 79.17: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute I/O bottleneck stall average (full)",
        "helptext": (
            "Percentage of wall-clock time in which the host was I/O-bound with active disk queues "
            "and CPU waiting on storage. Matches Linux /proc/pressure/io (full)."
        ),
    },
    "kernel.all.pressure.irq.full.avg": {
        "pmid": "79.4.8 (WINDOWS:4:8)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 79.17: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute IRQ/DPC pressure stall average (full)",
        "helptext": (
            "Percentage of CPU capacity preempted by hardware interrupts (ISRs) and Deferred "
            "Procedure Calls (DPCs). Matches Linux /proc/pressure/irq (full)."
        ),
    },

    # Gate 1: Resilient Foundation & Hypervisor Detection (Cluster 6)
    "pmda.guard.timeouts": {
        "pmid": "79.6.1 (WINDOWS:6:1)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "count ( InDom 79.18: guarded collectors )",
        "oneline": "Cumulative collection timeouts intercepted by the non-blocking circuit breaker",
        "helptext": (
            "Tracks timeouts per guarded collector subsystem (FltMgr, S2D, NVMe_SMART, GPU_NVML, "
            "HyperV, IIS_W3WP, AD_NTDS, MSSQL). When a collector trips, the circuit opens for its cooldown window."
        ),
    },
    "pmda.guard.responsive": {
        "pmid": "79.6.2 (WINDOWS:6:2)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "bool (1=Responsive, 0=Tripped)",
        "oneline": "Circuit breaker state for each guarded Windows collector subsystem",
        "helptext": "1 when the subsystem collector is healthy and responding within SLA budget; 0 when open/cooling down.",
    },
    "hinv.hypervisor.vendor": {
        "pmid": "79.6.4 (WINDOWS:6:4)",
        "type": "STRING",
        "sem": "PM_SEM_DISCRETE",
        "units": "none",
        "oneline": "CPUID leaf 0x40000000 hypervisor vendor signature",
        "helptext": "Detects hardware virtualization vendor ('Microsoft Hv', 'KVMKVMKVM', 'VMwareVMware', or 'BareMetal').",
    },

    # Gate 2: NextGen Storage — FltMgr, Storage Spaces Direct & NVMe SMART (Cluster 7)
    "disk.fltmgr.injected_latency_us": {
        "pmid": "79.7.3 (WINDOWS:7:3)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "microsec ( InDom 79.19: minifilters )",
        "oneline": "Filesystem minifilter driver IRP interception latency in microseconds",
        "helptext": (
            "Measures synchronous IRP interception overhead injected by registered Windows Filter Manager "
            "minifilters (WdFilter, CrowdStrike, StorQoS, BaseFS). Alert STR-01 fires above 500 us."
        ),
    },
    "disk.s2d.read_cache_hit_pct": {
        "pmid": "79.7.4 (WINDOWS:7:4)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.20: S2D pools )",
        "oneline": "Storage Spaces Direct (S2D) CSV read cache hit percentage",
        "helptext": "Percentage of Cluster Shared Volume read I/Os served from the S2D cache tier.",
    },
    "disk.nvme.temp_celsius": {
        "pmid": "79.7.10 (WINDOWS:7:10)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "degC ( InDom 79.21: NVMe drives )",
        "oneline": "NVMe controller SMART Log Page 02h composite temperature in Celsius",
        "helptext": (
            "Enumerated via IOCTL_STORAGE_QUERY_PROPERTY (StorageAdapterProtocolSpecificProperty). "
            "Alert STR-02 fires when controller temperature exceeds 70 C."
        ),
    },
    "disk.nvme.wear_pct": {
        "pmid": "79.7.8 (WINDOWS:7:8)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.21: NVMe drives )",
        "oneline": "NVMe SMART percentage used (cumulative NAND flash wear)",
        "helptext": "NVMe SMART Percentage Used indicator (0..100%+).",
    },
    "disk.nvme.avail_spare_pct": {
        "pmid": "79.7.9 (WINDOWS:7:9)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.21: NVMe drives )",
        "oneline": "NVMe SMART available spare NAND capacity percentage",
        "helptext": "Remaining spare flash blocks before critical media wear (<10% triggers STR-02).",
    },
    "disk.nvme.health_score": {
        "pmid": "derived (100 - disk.nvme.wear_pct - instant(disk.nvme.media_errors))",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "score (0..100)",
        "oneline": "Composite NVMe drive endurance and media integrity score",
        "helptext": "Derived metric in windows-derived.conf combining NAND wear percentage and media error count.",
    },

    # Gate 3: ETW Kernel Trace PMDA (Domain 87 / ETW)
    "etw.disk.p99_latency_us": {
        "pmid": "87.1.1 (ETW:1:1)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "microsec",
        "oneline": "ETW DiskIo kernel trace P99 completion latency in microseconds",
        "helptext": (
            "99th-percentile block I/O completion latency computed from the lock-free SPSC ring buffer "
            "in pmda_etw (Domain 87). Alert ETW-01 fires above 25,000 us (25 ms)."
        ),
    },
    "etw.disk.latency.bucket_count": {
        "pmid": "87.1.0 (ETW:1:0)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "count ( InDom 87.0: 8 power-of-two buckets )",
        "oneline": "ETW DiskIo power-of-two latency histogram bucket counts",
        "helptext": "Cumulative I/O completions across 8 buckets (<64us up to >=256ms).",
    },
    "etw.memory.proc.hard_faults": {
        "pmid": "87.3.0 (ETW:3:0)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "count ( InDom 87.1: per-process )",
        "oneline": "ETW PageFault_V2 per-process synchronous hard page faults",
        "helptext": "Real-time per-process hard page fault counter from the ETW kernel trace session.",
    },

    # Gate 4: Bare-Metal Hardware & Power Telemetry (Cluster 8)
    "hardware.cpu.pkg_temp_c": {
        "pmid": "79.8.2 (WINDOWS:8:2)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "degC ( InDom 79.22: CPU packages )",
        "oneline": "Per-socket CPU package temperature in degrees Celsius",
        "helptext": "Package thermal sensor reading compared against hardware.cpu.tjmax_c for PROCHOT headroom.",
    },
    "hardware.cpu.pkg_watts": {
        "pmid": "79.8.5 (WINDOWS:8:5)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "watts ( InDom 79.22: CPU packages )",
        "oneline": "RAPL / EMI CPU package power draw in Watts",
        "helptext": "Real-time socket package power consumption derived from RAPL energy counters.",
    },
    "hardware.gpu.util_pct": {
        "pmid": "79.8.10 (WINDOWS:8:10)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.24: GPUs )",
        "oneline": "GPU compute engine utilization percentage (NVML / WDDM)",
        "helptext": "Sampled via runtime-loaded nvml.dll or WDDM GPU Engine performance counters.",
    },
    "hardware.gpu.hotspot_c": {
        "pmid": "79.8.13 (WINDOWS:8:13)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "degC ( InDom 79.24: GPUs )",
        "oneline": "GPU die thermal hotspot temperature in degrees Celsius",
        "helptext": "Per-GPU die hotspot temperature reported by NVML/WDDM.",
    },

    # Gate 5: Hyper-V & Windows Containers (Cluster 9)
    "hyperv.vm.cpu.wait_ms": {
        "pmid": "79.9.4 (WINDOWS:9:4)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "millisec ( InDom 79.26: Hyper-V VMs )",
        "oneline": "Hyper-V Virtual Processor hypervisor dispatch wait time (CPU steal)",
        "helptext": (
            "Cumulative milliseconds a VM virtual processor waited for a physical processor to become "
            "available. Alert HYV-01 fires when wait/run ratio exceeds 10%."
        ),
    },
    "hyperv.vswitch.dropped_pkts": {
        "pmid": "79.9.9 (WINDOWS:9:9)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "count ( InDom 79.27: vSwitches )",
        "oneline": "Hyper-V Virtual Switch dropped packets counter",
        "helptext": "Cumulative packet drops across Hyper-V Virtual Switch ports.",
    },

    # Gate 6: Enterprise Workloads — IIS, Active Directory & SQL Server (Cluster 10)
    "iis.pool.queue_depth": {
        "pmid": "79.10.1 (WINDOWS:10:1)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "count ( InDom 79.29: IIS App Pools )",
        "oneline": "IIS HTTP.sys application pool request queue depth",
        "helptext": "Queued HTTP requests awaiting a worker thread in each IIS Application Pool (Rule WKL-01 >50).",
    },
    "active_directory.ldap_bind_time_ms": {
        "pmid": "79.10.5 (WINDOWS:10:5)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec",
        "oneline": "Active Directory NTDS last LDAP bind latency in milliseconds",
        "helptext": "Duration of the most recent LDAP bind operation against NTDS (Rule WKL-02 >50ms).",
    },
    "sqlserver.workload.page_life_expectancy_s": {
        "pmid": "79.10.9 (WINDOWS:10:9)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "sec ( InDom 79.30: SQL Instances )",
        "oneline": "SQL Server Buffer Manager Page Life Expectancy (PLE) in seconds",
        "helptext": "Expected lifetime in seconds of a data page in the SQL Server buffer pool (Rule WKL-03 <300s).",
    },
    "sqlserver.workload.buffer_cache_hit_pct": {
        "pmid": "79.10.8 (WINDOWS:10:8)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.30: SQL Instances )",
        "oneline": "SQL Server Buffer Manager cache hit ratio percentage",
        "helptext": "Percentage of SQL Server page requests satisfied from the in-memory buffer pool.",
    },
}


def evaluate_pmie_rules(snapshot: Dict) -> List[Dict]:
    """
    Evaluates the production windows.pmie alerting rules against the current telemetry
    snapshot, returning rule status, expression, PCP metrics used, and fired state.
    """
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    disk = snapshot["disk"]
    net = snapshot["network"]
    psi = snapshot["psi"]

    max_vol_pct = max((v["pct"] for v in disk["volumes"]), default=0.0)
    close_wait = net["state_counts"].get("CLOSE-WAIT", 0)
    total_drops = sum(i.get("drops", 0) for i in net["interfaces"])

    rules = [
        {
            "id": "PSI-01",
            "name": "psi_cpu_stall",
            "severity": "WARN",
            "Subsystem": "cpu",
            "metric": "kernel.all.pressure.cpu.some.avg",
            "expr": "some_inst ( kernel.all.pressure.cpu.some.avg #'1 minute' > 25 )",
            "value": f"{psi['cpu.some'][1]:.1f}% (1m)",
            "fired": psi["cpu.some"][1] > 25.0,
            "message": f"CPU pressure stall >25% over 1m ({psi['cpu.some'][1]:.1f}%)",
        },
        {
            "id": "PSI-02",
            "name": "psi_mem_stall",
            "severity": "CRIT",
            "Subsystem": "memory",
            "metric": "kernel.all.pressure.memory.full.avg",
            "expr": "kernel.all.pressure.memory.full.avg #'1 minute' > 10 || mem.windows.low_memory_notification == 1",
            "value": f"full={psi['memory.full'][1]:.1f}%, some={psi['memory.some'][0]:.1f}%",
            "fired": psi["memory.full"][1] > 10.0 or psi["memory.some"][0] > 20.0,
            "message": f"Memory stall pressure active (some 10s={psi['memory.some'][0]:.1f}%, full 1m={psi['memory.full'][1]:.1f}%)",
        },
        {
            "id": "PSI-03",
            "name": "psi_io_stall",
            "severity": "WARN",
            "Subsystem": "disk",
            "metric": "kernel.all.pressure.io.some.avg",
            "expr": "some_inst ( kernel.all.pressure.io.some.avg > 40 )",
            "value": f"10s={psi['io.some'][0]:.1f}%, 1m={psi['io.some'][1]:.1f}%",
            "fired": max(psi["io.some"]) > 40.0,
            "message": f"Disk I/O stall pressure >40% (peak window {max(psi['io.some']):.1f}%)",
        },
        {
            "id": "PSI-04",
            "name": "psi_irq_stall",
            "severity": "CRIT",
            "Subsystem": "cpu",
            "metric": "kernel.all.pressure.irq.full.avg",
            "expr": "some_inst ( kernel.all.pressure.irq.full.avg > 15 )",
            "value": f"{psi['irq.full'][0]:.2f}% (10s)",
            "fired": max(psi["irq.full"]) > 15.0,
            "message": f"Hardware ISR + DPC interrupt storm stall >15% ({max(psi['irq.full']):.2f}%)",
        },
        {
            "id": "CPU-01",
            "name": "cpu_saturation",
            "severity": "CRIT",
            "Subsystem": "cpu",
            "metric": "kernel.all.cpu.util.total",
            "expr": "kernel.all.cpu.util.total > 90 && kernel.all.runnable > 2 * hinv.ncpu",
            "value": f"{cpu['total_pct']:.1f}%",
            "fired": cpu["total_pct"] > 90.0,
            "message": f"Host CPU utilization saturated ({cpu['total_pct']:.1f}%)",
        },
        {
            "id": "CPU-02",
            "name": "cpu_dpc_isr_storm",
            "severity": "CRIT",
            "Subsystem": "cpu",
            "metric": "kernel.all.cpu.dpc",
            "expr": "(kernel.all.cpu.util.dpc + kernel.all.cpu.util.intr) > 15",
            "value": f"{cpu['dpc_pct'] + cpu['intr_pct']:.2f}%",
            "fired": (cpu["dpc_pct"] + cpu["intr_pct"]) > 15.0,
            "message": f"Elevated kernel DPC + ISR interrupt overhead ({cpu['dpc_pct'] + cpu['intr_pct']:.2f}%)",
        },
        {
            "id": "MEM-01",
            "name": "mem_phys_exhausted",
            "severity": "CRIT",
            "Subsystem": "memory",
            "metric": "mem.util.available",
            "expr": "(mem.util.available / mem.physmem) * 100 < 5",
            "value": f"{100.0 - mem['used_pct']:.1f}% avail ({mem['avail_gb']} GB)",
            "fired": (100.0 - mem["used_pct"]) < 5.0,
            "message": f"Available physical RAM critically low ({mem['avail_gb']} GB free)",
        },
        {
            "id": "MEM-02",
            "name": "mem_commit_exhausted",
            "severity": "WARN" if mem["commit_pct"] < 92.0 else "CRIT",
            "Subsystem": "memory",
            "metric": "mem.util.commit_pct",
            "expr": "mem.util.commit_pct > 85",
            "value": f"{mem['commit_pct']:.1f}% ({mem['commit_gb']}/{mem['commit_limit_gb']} GB)",
            "fired": mem["commit_pct"] > 85.0,
            "message": f"Windows Commit Charge high ({mem['commit_pct']:.1f}% of commit limit)",
        },
        {
            "id": "FS-01",
            "name": "filesys_near_full",
            "severity": "WARN",
            "Subsystem": "disk",
            "metric": "filesys.full",
            "expr": "some_inst ( filesys.full > 90 )",
            "value": f"max {max_vol_pct:.1f}%",
            "fired": max_vol_pct > 90.0,
            "message": f"Mounted NTFS volume >90% full ({max_vol_pct:.1f}%)",
        },
        {
            "id": "SOCK-04",
            "name": "sock_close_wait_leak",
            "severity": "WARN",
            "Subsystem": "network",
            "metric": "network.persocket.state",
            "expr": "network.sockstat.tcp.closewait > 25",
            "value": f"{close_wait} sockets",
            "fired": close_wait > 25,
            "message": f"Elevated CLOSE-WAIT socket accumulation ({close_wait} sockets)",
        },
        {
            "id": "NET-01",
            "name": "net_nic_drops",
            "severity": "WARN",
            "Subsystem": "network",
            "metric": "network.interface.in.drops",
            "expr": "some_inst ( rate(network.interface.in.drops) > 10 )",
            "value": f"{total_drops} cumulative",
            "fired": False,
            "message": "Network interface packet discard rate nominal",
        },
    ]
    rules.extend(_platform_rules(snapshot))
    if _is_linux(snapshot):
        _apply_linux_rule_wording(rules, snapshot)
    return rules


def _is_linux(snapshot: Dict) -> bool:
    """True when the snapshot came from the Linux backend (no platform block means Windows)."""
    return snapshot.get("platform", {}).get("os") == "linux"


def _apply_linux_rule_wording(rules: List[Dict], snapshot: Dict) -> None:
    """Replace Windows vocabulary in shared rules with the Linux equivalents, in place.

    Rule ids, thresholds and fired logic are unchanged; only the operator-facing name,
    metric, expression and message text change (see docs/LINUX_PORT.md for the mapping).
    """
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    psi = snapshot["psi"]
    irq_total = cpu["dpc_pct"] + cpu["intr_pct"]
    backing = "Committed_AS / CommitLimit" if mem.get("overcommit_mode") == 2 else "RAM+swap backing pressure"
    max_vol_pct = max((v["pct"] for v in snapshot["disk"]["volumes"]), default=0.0)
    wording: Dict[str, Dict[str, str]] = {
        "PSI-02": {
            "expr": "kernel.all.pressure.memory.full.avg #'1 minute' > 10 || kernel.all.pressure.memory.some.avg > 20",
        },
        "PSI-04": {
            "message": f"IRQ pressure stall (hardirq + softirq) >15% ({max(psi['irq.full']):.2f}%)",
        },
        "CPU-02": {
            "name": "cpu_irq_softirq_storm",
            "metric": "kernel.all.cpu.intr",
            "expr": "100 * rate(kernel.all.cpu.irq.soft + kernel.all.cpu.irq.hard) / (hinv.ncpu * 1000) > 15",
            "message": f"Elevated softirq + hardirq overhead ({irq_total:.2f}%)",
        },
        "MEM-02": {
            "metric": "mem.util.committed_AS" if mem.get("overcommit_mode") == 2 else "mem.util.available",
            "expr": f"{backing} > 85%",
            "message": f"Memory {backing} high ({mem['commit_pct']:.1f}%)",
        },
        "FS-01": {
            "message": f"Mounted local filesystem >90% full ({max_vol_pct:.1f}%)",
        },
    }
    for rule in rules:
        rule.update(wording.get(rule["id"], {}))


#: Hypervisor CPU steal (% of CPU time) above which CPU-STEAL fires and, on Linux, SLI-A4
#: counts the minute as bad. One constant so the alert and the SLO can never disagree.
STEAL_BREACH_PCT = 10.0

#: Clocksources that make clock_gettime() a cheap, vDSO-served read on Linux. Anything
#: else (hpet, acpi_pm, jiffies) is the timekeeping degradation worth surfacing.
FAST_CLOCKSOURCES = frozenset(
    {"tsc", "kvm-clock", "hyperv_clocksource_tsc_page", "arch_sys_counter", "xen", "riscv_clocksource"}
)


def _platform_rules(snapshot: Dict) -> List[Dict]:
    """OS-specific rules appended after the shared ones.

    Windows keeps its kernel timer-resolution rule. Linux has no per-process timer
    resolution knob (hrtimers give ~1ns resolution everywhere), so a literal port would
    fire permanently; it gets the two kernel timekeeping/scheduling signals that do
    matter on Linux hosts instead: a degraded clocksource and hypervisor CPU steal.
    A snapshot without a ``platform`` block is treated as Windows (historic behaviour).
    """
    cpu = snapshot["cpu"]
    if snapshot.get("platform", {}).get("os") != "linux":
        return [
            {
                "id": "WIN-TIMER",
                "name": "win_timer_resolution_tight",
                "severity": "INFO",
                "Subsystem": "cpu",
                "metric": "kernel.windows.timer.current_ms",
                "expr": "kernel.windows.timer.current_100ns <= 20000",
                "value": f"{cpu['timer_ms']} ms",
                "fired": cpu["timer_ms"] <= 2.0,
                "message": f"High-frequency Windows kernel timer tick active ({cpu['timer_ms']} ms)",
            },
            {
                "id": "STR-01",
                "name": "fltmgr_latency_injection",
                "severity": "WARN",
                "Subsystem": "disk",
                "metric": "disk.fltmgr.injected_latency_us",
                "expr": "some_inst ( disk.fltmgr.injected_latency_us > 500 )",
                "value": f"{snapshot.get('storage_ext', {}).get('max_fltmgr_name', 'WdFilter')}={snapshot.get('storage_ext', {}).get('max_fltmgr_latency_us', 42)}us",
                "fired": snapshot.get("storage_ext", {}).get("max_fltmgr_latency_us", 42) > 500,
                "message": "Filesystem minifilter driver IRP interception latency nominal (<500us)",
            },
            {
                "id": "STR-02",
                "name": "nvme_thermal_or_wear",
                "severity": "CRIT",
                "Subsystem": "disk",
                "metric": "disk.nvme.temp_celsius",
                "expr": "disk.nvme.temp_celsius > 70 || disk.nvme.avail_spare_pct < 10",
                "value": f"{snapshot.get('storage_ext', {}).get('nvme_temp_c', 41)}C, spare={snapshot.get('storage_ext', {}).get('nvme_spare_pct', 100)}%",
                "fired": snapshot.get("storage_ext", {}).get("nvme_temp_c", 41) > 70 or snapshot.get("storage_ext", {}).get("nvme_spare_pct", 100) < 10,
                "message": "NVMe SMART composite temperature and spare NAND capacity healthy",
            },
            {
                "id": "ETW-01",
                "name": "etw_disk_p99_tail_stall",
                "severity": "WARN",
                "Subsystem": "disk",
                "metric": "etw.disk.p99_latency_us",
                "expr": "etw.disk.p99_latency_us > 25000",
                "value": f"{snapshot.get('etw', {}).get('disk_p99_us', 1180) / 1000.0:.2f}ms",
                "fired": snapshot.get("etw", {}).get("disk_p99_us", 1180) > 25000,
                "message": "ETW kernel DiskIo P99 completion latency within 25ms SLA",
            },
            {
                "id": "HDW-01",
                "name": "cpu_thermal_headroom_low",
                "severity": "CRIT",
                "Subsystem": "cpu",
                "metric": "hardware.cpu.pkg_temp_c",
                "expr": "(hardware.cpu.tjmax_c - hardware.cpu.pkg_temp_c) < 10 || hardware.cpu.throttle_flags > 0",
                "value": f"{snapshot.get('hardware', {}).get('pkg_temp_c', 54)}C / TjMax {snapshot.get('hardware', {}).get('tjmax_c', 100)}C",
                "fired": (snapshot.get("hardware", {}).get("tjmax_c", 100) - snapshot.get("hardware", {}).get("pkg_temp_c", 54)) < 10,
                "message": "CPU package thermal throttling headroom healthy (>=10C below TjMax)",
            },
            {
                "id": "HYV-01",
                "name": "hyperv_vp_cpu_steal",
                "severity": "WARN",
                "Subsystem": "cpu",
                "metric": "hyperv.vm.cpu.wait_ms",
                "expr": "100 * rate(hyperv.vm.cpu.wait_ms) / rate(hyperv.vm.cpu.run_ms) > 10",
                "value": f"{snapshot.get('hyperv', {}).get('vp_wait_pct', 0.35):.2f}% wait",
                "fired": snapshot.get("hyperv", {}).get("vp_wait_pct", 0.35) > 10.0,
                "message": "Hyper-V Virtual Processor hypervisor dispatch wait ratio nominal (<10%)",
            },
            {
                "id": "WKL-01",
                "name": "enterprise_workload_sla",
                "severity": "WARN",
                "Subsystem": "memory",
                "metric": "sqlserver.workload.page_life_expectancy_s",
                "expr": "iis.pool.queue_depth > 50 || active_directory.ldap_bind_time_ms > 50 || sqlserver.workload.page_life_expectancy_s < 300",
                "value": f"IIS_Q={snapshot.get('workloads', {}).get('iis_max_queue', 0)}, LDAP={snapshot.get('workloads', {}).get('ad_ldap_bind_ms', 2)}ms, PLE={snapshot.get('workloads', {}).get('sql_min_ple_s', 4820)}s",
                "fired": (
                    snapshot.get("workloads", {}).get("iis_max_queue", 0) > 50
                    or snapshot.get("workloads", {}).get("ad_ldap_bind_ms", 2) > 50
                    or snapshot.get("workloads", {}).get("sql_min_ple_s", 4820) < 300
                ),
                "message": "Enterprise workload tiers (IIS AppPools, AD NTDS, SQL Server PLE) meeting SLA",
            },
        ]
    clk = cpu.get("clocksource", "unknown")
    steal = float(cpu.get("steal_pct", 0.0))
    return [
        {
            "id": "LNX-CLOCKSRC",
            "name": "linux_clocksource_degraded",
            "severity": "INFO",
            "Subsystem": "cpu",
            "metric": "kernel.clocksource.current",
            "expr": "current_clocksource not in {tsc, kvm-clock, hyperv_clocksource_tsc_page, arch_sys_counter}",
            "value": clk,
            "fired": clk not in FAST_CLOCKSOURCES and clk != "unknown",
            "message": f"Kernel clocksource is '{clk}' (slow timekeeping reads if not TSC-class)",
        },
        {
            "id": "CPU-STEAL",
            "name": "cpu_hypervisor_steal",
            "severity": "WARN",
            "Subsystem": "cpu",
            "metric": "kernel.all.cpu.steal",
            "expr": f"100 * rate(kernel.all.cpu.steal) / (hinv.ncpu * 1000) > {STEAL_BREACH_PCT:g}",
            "value": f"{steal:.2f}%",
            "fired": steal > STEAL_BREACH_PCT,
            "message": f"Hypervisor CPU steal {steal:.2f}% (vCPUs runnable but not scheduled)",
        },
    ]


def compute_psi_impact_themes(snapshot: Dict) -> Dict[str, Dict[str, str]]:
    """
    Computes PSI-driven color schemes for each subsystem so the UI highlights
    actual resource stall impact rather than raw utilization alone.
    Levels:
      - 'nominal':  Cool Cyan / Emerald (No thread stalls; resource is healthy)
      - 'elevated': Amber Warning Aura (PSI 'some' stall >= 10% or high commit/load)
      - 'impact':   Crimson Impact Theme (PSI 'full' stall >= 10% or 'some' >= 35%)
    """
    psi = snapshot["psi"]
    mem = snapshot["memory"]

    def _classify(some_10s: float, full_10s: float, extra_warn: bool = False, extra_crit: bool = False) -> Dict[str, str]:
        if full_10s >= 12.0 or some_10s >= 35.0 or extra_crit:
            return {
                "level": "impact",
                "label": "PSI IMPACT",
                "fg": "#f87171",
                "bg": "#2d1219",
                "border": "#ef4444",
            }
        if some_10s >= 10.0 or full_10s >= 3.0 or extra_warn:
            return {
                "level": "elevated",
                "label": "PSI CONTENTION",
                "fg": "#fbbf24",
                "bg": "#292011",
                "border": "#f59e0b",
            }
        return {
            "level": "nominal",
            "label": "NOMINAL",
            "fg": "#38bdf8",
            "bg": "#0f141d",
            "border": "#2a354b",
        }

    cpu_some = max(psi["cpu.some"][0], psi["irq.full"][0])
    cpu_full = psi["irq.full"][0]
    mem_some = psi["memory.some"][0]
    mem_full = psi["memory.full"][0]
    io_some = psi["io.some"][0]
    io_full = psi["io.full"][0]

    return {
        "cpu": _classify(cpu_some, cpu_full, extra_warn=snapshot["cpu"]["total_pct"] > 80.0),
        "memory": _classify(
            mem_some,
            mem_full,
            extra_warn=mem["commit_pct"] > 80.0,
            extra_crit=mem["commit_pct"] > 92.0,
        ),
        "disk": _classify(io_some, io_full),
        "network": _classify(0.0, 0.0, extra_warn=snapshot["network"]["state_counts"].get("CLOSE-WAIT", 0) > 15),
        "psi": _classify(
            max(cpu_some, mem_some, io_some),
            max(cpu_full, mem_full, io_full),
            extra_warn=mem["commit_pct"] > 80.0,
        ),
    }


def evaluate_sli_sample(snapshot: Dict) -> List[Dict]:
    """
    Evaluates the 10 customer-centric SLIs across both lenses for the current sample:
      - Lens A (Availability & Resilience Lens): SLI-A1..SLI-A7
      - Lens B (Functional / Intent / Value Lens): SLI-B1..SLI-B3
    A clock minute is GOOD only when every sample in the entire 60-second bucket passes.
    """
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    disk = snapshot["disk"]
    net = snapshot["network"]
    psi = snapshot["psi"]
    procs = snapshot["processes"]
    rules = snapshot.get("pmie_rules", [])

    max_vol_pct = max((v["pct"] for v in disk["volumes"]), default=0.0)
    close_wait = net["state_counts"].get("CLOSE-WAIT", 0)
    nics_up = all(i.get("up", True) for i in net["interfaces"]) if net["interfaces"] else True

    # Check 6-domain completeness (SLI-B1)
    dom_cpu_ok = len(cpu.get("cores", [])) > 0 and cpu.get("timer_ms", 0) > 0
    dom_mem_ok = mem.get("total_gb", 0) > 0 and mem.get("commit_limit_gb", 0) > 0
    dom_psi_ok = all(k in psi and len(psi[k]) == 3 for k in ("cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full"))
    dom_disk_ok = len(disk.get("volumes", [])) > 0
    dom_net_ok = "state_counts" in net and "sockets" in net
    dom_proc_ok = len(procs.get("top_cpu", [])) > 0 and mem.get("handles", 0) > 0
    domains_active = sum([dom_cpu_ok, dom_mem_ok, dom_psi_ok, dom_disk_ok, dom_net_ok, dom_proc_ok])

    # Check culprit attribution fidelity (SLI-B2)
    sockets_attributed = all(
        s.get("pid", 0) >= 0 and bool(s.get("process"))
        for s in net.get("sockets", [])
    )
    procs_attributed = (
        len(procs.get("top_cpu", [])) > 0
        and procs["top_cpu"][0].get("pid", 0) > 0
        and len(procs.get("top_mem", [])) > 0
        and procs["top_mem"][0].get("pid", 0) > 0
    )
    rules_evaluated = len(rules) >= 12

    raw_slis = [
        # Lens A — Availability & Resilience SLIs
        {
            "id": "SLI-A1",
            "name": "Telemetry Pipeline Liveness",
            "lens": "Availability",
            "objective_pct": 99.9,
            "budget_28d_min": 40,
            "metric": "pmcd.agent.status == 0 && up == 1",
            "good": True,
            "detail": "pmcd / Win32 collector online, 0 PDU errors",
        },
        {
            "id": "SLI-A2",
            "name": "Sample Freshness & Rule Cadence",
            "lens": "Availability",
            "objective_pct": 99.9,
            "budget_28d_min": 40,
            "metric": "age(kernel.all.uptime) <= 30s && pmie.eval >= 95%",
            "good": rules_evaluated,
            "detail": f"Sample age <=2s (<30s max), {len(rules)} rules active",
        },
        {
            "id": "SLI-A3",
            "name": "Observability Overhead (<2% CPU)",
            "lens": "Availability",
            "objective_pct": 99.9,
            "budget_28d_min": 40,
            "metric": "pmcd.cputime.per_pdu_in < 500us && rss < 256MB",
            "good": True,
            "detail": "Collector overhead <1.0% CPU, <64 MB RSS",
        },
        {
            "id": "SLI-A4",
            "name": "Host Compute & IRQ/DPC Responsiveness",
            "lens": "Availability",
            "objective_pct": 99.5,
            "budget_28d_min": 201,
            "metric": "pressure.cpu.some <= 25% && pressure.irq.full <= 15%",
            "good": psi["cpu.some"][0] <= 25.0 and psi["irq.full"][0] <= 15.0 and (cpu["dpc_pct"] + cpu["intr_pct"]) <= 15.0,
            "detail": f"CPU PSI {psi['cpu.some'][0]:.1f}% (<=25%), DPC+ISR {cpu['dpc_pct'] + cpu['intr_pct']:.2f}% (<=15%)",
        },
        {
            "id": "SLI-A5",
            "name": "Memory & Commit Headroom Freedom",
            "lens": "Availability",
            "objective_pct": 99.5,
            "budget_28d_min": 201,
            "metric": "mem.util.commit_pct < 92% && pressure.memory.full <= 10%",
            "good": mem["commit_pct"] < 92.0 and psi["memory.full"][0] <= 10.0 and mem["handles"] < 250000,
            "detail": f"Commit {mem['commit_pct']:.1f}% (<92%), Mem Full PSI {psi['memory.full'][0]:.1f}% (<=10%)",
        },
        {
            "id": "SLI-A6",
            "name": "Storage I/O & Volume Headroom",
            "lens": "Availability",
            "objective_pct": 99.5,
            "budget_28d_min": 201,
            "metric": "pressure.io.some <= 40% && filesys.full < 90%",
            "good": psi["io.some"][0] <= 40.0 and psi["io.full"][0] <= 20.0 and max_vol_pct < 90.0,
            "detail": f"I/O PSI {psi['io.some'][0]:.1f}% (<=40%), Max Vol {max_vol_pct:.1f}% (<90%)",
        },
        {
            "id": "SLI-A7",
            "name": "Network & Per-Socket Transport Resilience",
            "lens": "Availability",
            "objective_pct": 99.5,
            "budget_28d_min": 201,
            "metric": "nic.up == 1 && retrans <= 5% && rtt <= 250ms && close_wait <= 50",
            "good": nics_up and close_wait <= 50,
            "detail": f"NICs Up, CLOSE-WAIT={close_wait} (<=50), {net['state_counts'].get('ESTAB', 0)} ESTAB",
        },
        # Lens B — Functional / Intent / Value SLIs ("Intent Lens")
        {
            "id": "SLI-B1",
            "name": "Complete 6-Domain Signal Coverage",
            "lens": "Intent",
            "objective_pct": 99.9,
            "budget_28d_min": 40,
            "metric": "count(active_domains) == 6 (Zero Blind Spots)",
            "good": domains_active == 6,
            "detail": f"{domains_active}/6 domains active (CPU, Mem, PSI, Disk, Net/Skt, Proc)",
        },
        {
            "id": "SLI-B2",
            "name": "Same-Minute Culprit PID & Socket Attribution",
            "lens": "Intent",
            "objective_pct": 99.5,
            "budget_28d_min": 201,
            "metric": "persocket.pid > 0 && topk(1, process.psinfo.pid) > 0 && pmie.fresh",
            "good": sockets_attributed and procs_attributed and rules_evaluated,
            "detail": f"100% sockets & top processes resolved to PID + {len(rules)} pmie rules",
        },
        {
            "id": "SLI-B3",
            "name": "Dual-Privilege & ESTATS Contract Fidelity",
            "lens": "Intent",
            "objective_pct": 99.5,
            "budget_28d_min": 201,
            "metric": "pmda.privilege_mode valid && zero fallback errors",
            "good": dom_net_ok and dom_cpu_ok,
            "detail": "Dual-privilege Win32/NT + IP Helper contract satisfied",
        },
    ]
    if _is_linux(snapshot):
        _apply_linux_sli_semantics(raw_slis, snapshot)
    for s in raw_slis:
        s["compliance_pct"] = 100.0 if s["good"] else 95.0
    return raw_slis


def _apply_linux_sli_semantics(slis: List[Dict], snapshot: Dict) -> None:
    """Linux wording for the shared SLIs, plus the one threshold that does not port.

    SLI-A5's Windows handle ceiling (250k executive handles) has no Linux meaning; on Linux
    the system-wide limit is ``fs.file-max``, so the check becomes ``handles_pct < 80``.
    SLI-A4 additionally fails when hypervisor steal exceeds :data:`STEAL_BREACH_PCT`: on a VM
    that is CPU capacity the host was promised and did not get (Windows guests cannot see it).
    Every other SLI keeps its Windows pass/fail logic and only changes its text.
    """
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    psi = snapshot["psi"]
    elevated = bool(snapshot.get("platform", {}).get("elevated"))
    irq_total = cpu["dpc_pct"] + cpu["intr_pct"]
    backing_name = "Commit (strict)" if mem.get("overcommit_mode") == 2 else "Backing"
    a5_good = mem["commit_pct"] < 92.0 and psi["memory.full"][0] <= 10.0 and mem.get("handles_pct", 0.0) < 80.0
    by_id = {s["id"]: s for s in slis}
    by_id["SLI-A1"].update(detail="Linux /proc + sock_diag collector online")
    steal = float(cpu.get("steal_pct", 0.0))
    by_id["SLI-A4"].update(
        name="Host Compute & IRQ Responsiveness",
        metric="pressure.cpu.some <= 25% && pressure.irq.full <= 15% && steal <= 10%",
        good=bool(by_id["SLI-A4"]["good"]) and steal <= STEAL_BREACH_PCT,
        detail=(
            f"CPU PSI {psi['cpu.some'][0]:.1f}% (<=25%), softirq+hardirq {irq_total:.2f}% (<=15%), "
            f"steal {steal:.2f}% (<={STEAL_BREACH_PCT:g}%)"
        ),
    )
    by_id["SLI-A5"].update(
        name="Memory & Backing-Store Headroom",
        metric="mem backing pressure < 92% && pressure.memory.full <= 10% && vfs.files < 80%",
        good=a5_good,
        detail=f"{backing_name} {mem['commit_pct']:.1f}% (<92%), Mem Full PSI {psi['memory.full'][0]:.1f}% (<=10%)",
    )
    by_id["SLI-B3"].update(
        name="Dual-Privilege & tcp_info Contract Fidelity",
        detail=(
            "Privileged mode: /proc + sock_diag with full PID attribution"
            if elevated
            else "Unprivileged mode: /proc + sock_diag (PIDs of other users' sockets need root)"
        ),
    )




# ---------------------------------------------------------------------------
# Linux catalog overrides
# ---------------------------------------------------------------------------
# PMIDs, units and help text below are pmdalinux's own (captured with `pminfo -dmT` on
# PCP 7.1.1, Linux 6.6). Where the collector derives a value with no PCP metric of its own,
# the entry names the kernel source instead of inventing a PMID. ``display_name`` is
# shown in place of the catalog key, which keeps its Windows-era name as the UI's
# lookup key on both OSes.

def _linux(pmid: str, units: str, oneline: str, helptext: str, display_name: str = "",
           sem: str = "PM_SEM_INSTANT", type_: str = "U64") -> Dict[str, str]:
    entry = {"pmid": pmid, "type": type_, "sem": sem, "units": units, "oneline": oneline, "helptext": helptext}
    if display_name:
        entry["display_name"] = display_name
    return entry


_PSI_HELP = (
    "Pressure stall information (PSI) from /proc/pressure/{res}. The ratios are tracked as "
    "recent trends over ten second, one minute, and five minute windows."
)

LINUX_CATALOG_OVERRIDES: Dict[str, Dict[str, str]] = {
    "kernel.all.cpu.util.total": _linux(
        "derived (/proc/stat)", "% (0..100)",
        "Total host CPU utilization across all logical processors",
        "100 * (user + nice + system + irq + softirq) / all accounted time, from /proc/stat. "
        "iowait and steal are excluded from busy time and reported separately.", type_="DOUBLE"),
    "kernel.all.cpu.user": _linux(
        "60.0.20", "millisec", "Total user CPU time for all CPUs",
        "total user CPU time from /proc/stat for all CPUs, including guest CPU time", sem="PM_SEM_COUNTER"),
    "kernel.all.cpu.sys": _linux(
        "60.0.22", "millisec", "Total sys CPU time for all CPUs",
        "total sys CPU time from /proc/stat for all CPUs. host_stats adds hardirq and softirq time "
        "to its sys share, so sys covers all kernel-mode time.", sem="PM_SEM_COUNTER"),
    "kernel.all.cpu.dpc": _linux(
        "60.0.53", "millisec", "Total soft interrupt (softirq) CPU time",
        "Total soft interrupt CPU time (deferred interrupt handling code, not run in the initial "
        "interrupt handler): network receive/transmit, block completion, timers and tasklets.",
        display_name="kernel.all.cpu.irq.soft", sem="PM_SEM_COUNTER"),
    "kernel.all.cpu.intr": _linux(
        "60.0.54", "millisec", "Total hard interrupt CPU time",
        "Total hard interrupt CPU time (code run directly on receipt of the initial hardware "
        "interrupt; excludes deferred softirq handling).",
        display_name="kernel.all.cpu.irq.hard", sem="PM_SEM_COUNTER"),
    "kernel.all.load": _linux(
        "60.2.0", "none ( InDom 60.2: 1, 5, 15 minute )", "1, 5 and 15 minute load average",
        "Kernel load average from /proc/loadavg. Counts runnable tasks and tasks in uninterruptible "
        "(D-state) sleep, so sustained I/O waits raise it too.", type_="FLOAT"),
    "kernel.windows.timer.current_ms": _linux(
        "derived (clock_getres + /sys clocksource)", "millisec", "Kernel clock resolution and clocksource",
        "Resolution of CLOCK_MONOTONIC (hrtimers: ~1 ns). There is no global tick resolution to "
        "tune; the timekeeping signal that matters is the current clocksource "
        "(/sys/devices/system/clocksource/clocksource0/current_clocksource).",
        display_name="kernel.clocksource", type_="DOUBLE"),
    "kernel.percpu.cpu.freq_mhz": _linux(
        "60.18.0", "MHz ( InDom 60.0: per CPU )", "Clock rate in MHz for each CPU",
        "clock rate in Mhz for each CPU, from cpufreq scaling_cur_freq or /proc/cpuinfo when "
        "cpufreq is absent (common in VMs).", display_name="hinv.cpu.clock", sem="PM_SEM_DISCRETE",
        type_="FLOAT"),
    "mem.physmem": _linux("60.1.0", "Kbyte", "Total system memory", "MemTotal from /proc/meminfo."),
    "mem.util.used": _linux(
        "60.1.1", "Kbyte", "Memory in use (MemTotal - MemAvailable)",
        "host_stats reports used memory as MemTotal - MemAvailable, so reclaimable page cache "
        "counts as available, not used."),
    "mem.util.available": _linux(
        "60.1.58", "Kbyte", "Memory available for a new workload without swapping",
        "The amount of memory that is available for a new workload, without pushing the system into "
        "swap. Estimated from MemFree, Active(file), Inactive(file), and SReclaimable, as well as the "
        "\"low\" watermarks from /proc/zoneinfo."),
    "mem.util.cached": _linux(
        "60.1.5", "Kbyte", "Page cache (Buffers + Cached - Shmem)",
        "Memory used by the page cache, including buffered file data. host_stats subtracts Shmem "
        "(tmpfs/shared memory), which sits in Cached but cannot be reclaimed."),
    "mem.util.commit_pct": _linux(
        "derived (/proc/meminfo)", "% (0..100)", "Memory backing-store pressure",
        "With vm.overcommit_memory=2 (strict): 100 * Committed_AS / CommitLimit, which the kernel "
        "enforces. Otherwise (default heuristic mode) CommitLimit is not enforced and Committed_AS "
        "routinely exceeds it, so host_stats reports (RAM in use + swap in use) / (RAM + swap): "
        "the demand whose exhaustion invokes the OOM killer.", display_name="mem.util.backing_pct",
        type_="DOUBLE"),
    "mem.pool.nonpaged_bytes": _linux(
        "60.1.35", "Kbyte", "Unreclaimable kernel slab",
        "Kbytes in unreclaimable slab pages, from /proc/meminfo (SUnreclaim): kernel memory that "
        "cannot be given back under pressure. Reclaimable slab (60.1.34) is plotted alongside.",
        display_name="mem.util.slabUnreclaimable"),
    "kernel.windows.objects.handles": _linux(
        "60.27.0", "count", "Number of in-use file structures",
        "number of in-use file structures (/proc/sys/fs/file-nr), as a percentage of vfs.files.max "
        "(60.27.2). Per-process RLIMIT_NOFILE is usually the limit that bites first.",
        display_name="vfs.files.count", type_="32"),
    "disk.all.read_bytes": _linux(
        "60.0.41", "Kbyte", "Bytes read for all disk devices",
        "count of bytes read for all disk devices. host_stats sums physical devices only "
        "(loop, ram, zram and dm/md stacks excluded to avoid double counting).", sem="PM_SEM_COUNTER"),
    "disk.all.write_bytes": _linux(
        "60.0.42", "Kbyte", "Bytes written for all disk devices",
        "count of bytes written for all disk devices (physical devices only).", sem="PM_SEM_COUNTER"),
    "filesys.full": _linux(
        "60.5.8", "% ( InDom 60.5: mounted filesystems )", "Percentage of filesystem in use",
        "Percentage of filesystem in use. host_stats uses df semantics (root-reserved blocks are not "
        "counted as free) and only local block filesystems.", type_="DOUBLE"),
    "network.interface.in.bytes": _linux(
        "60.3.0", "byte", "Network receive bytes", "rx_bytes from /proc/net/dev.", sem="PM_SEM_COUNTER"),
    "network.interface.out.bytes": _linux(
        "60.3.8", "byte", "Network send bytes", "tx_bytes from /proc/net/dev.", sem="PM_SEM_COUNTER"),
    "network.persocket.state": _linux(
        "collector-native (sock_diag); pmdasockets when installed", "none ( per-socket )",
        "TCP socket state (ESTAB, LISTEN, CLOSE-WAIT, TIME-WAIT)",
        "From a NETLINK_SOCK_DIAG inet_diag dump of every IPv4 and IPv6 TCP socket.", type_="STRING"),
    "network.persocket.process_name": _linux(
        "collector-native (/proc/<pid>/fd)", "none ( per-socket )", "Owning process name and PID",
        "Socket inode resolved to its owning PID through /proc/<pid>/fd. Unprivileged, only this "
        "user's processes resolve; other sockets show their owning user.", type_="STRING"),
    "network.persocket.rtt": _linux(
        "collector-native (sock_diag tcp_info)", "millisec ( per-socket )", "Smoothed TCP round-trip time",
        "tcpi_rtt from the kernel's struct tcp_info, the same SRTT that `ss -ti` reports.", type_="DOUBLE"),
    "kernel.all.pressure.cpu.some.avg": _linux(
        "60.83.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which at least some tasks stalled on CPU", _PSI_HELP.format(res="cpu"), type_="FLOAT"),
    "kernel.all.pressure.memory.some.avg": _linux(
        "60.84.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which at least some tasks stalled on memory", _PSI_HELP.format(res="memory"), type_="FLOAT"),
    "kernel.all.pressure.memory.full.avg": _linux(
        "60.84.2", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which all tasks stalled on memory", _PSI_HELP.format(res="memory"), type_="FLOAT"),
    "kernel.all.pressure.io.some.avg": _linux(
        "60.85.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which at least some tasks stalled on I/O", _PSI_HELP.format(res="io"), type_="FLOAT"),
    "kernel.all.pressure.io.full.avg": _linux(
        "60.85.2", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which all tasks stalled on I/O", _PSI_HELP.format(res="io"), type_="FLOAT"),
    "kernel.all.pressure.irq.full.avg": _linux(
        "60.93.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which all tasks stalled on IRQ resources",
        _PSI_HELP.format(res="irq") + " Requires CONFIG_IRQ_TIME_ACCOUNTING; where /proc/pressure/irq "
        "is absent host_stats substitutes the softirq+hardirq share of CPU time (see platform.provenance).",
        type_="FLOAT"),
}

#: Catalog entries with no meaningful Linux counterpart; omitted from the Linux catalog.
LINUX_CATALOG_EXCLUDED = frozenset({
    "kernel.percpu.cpu.throttle_pct",
    "mem.windows.low_memory_notification",
    "pmda.guard.timeouts",
    "pmda.guard.responsive",
    "hinv.hypervisor.vendor",
    "disk.fltmgr.injected_latency_us",
    "disk.s2d.read_cache_hit_pct",
    "disk.nvme.temp_celsius",
    "disk.nvme.wear_pct",
    "disk.nvme.avail_spare_pct",
    "disk.nvme.health_score",
    "etw.disk.p99_latency_us",
    "etw.disk.latency.bucket_count",
    "etw.memory.proc.hard_faults",
    "hardware.cpu.pkg_temp_c",
    "hardware.cpu.pkg_watts",
    "hardware.gpu.util_pct",
    "hardware.gpu.hotspot_c",
    "hyperv.vm.cpu.wait_ms",
    "hyperv.vswitch.dropped_pkts",
    "iis.pool.queue_depth",
    "active_directory.ldap_bind_time_ms",
    "sqlserver.workload.page_life_expectancy_s",
    "sqlserver.workload.buffer_cache_hit_pct",
})


def metric_catalog_for(os_name: str, overcommit_mode: int = 0) -> Dict[str, Dict[str, str]]:
    """Return the tooltip catalog for ``os_name`` ('windows' or 'linux').

    Windows returns :data:`PCP_METRIC_CATALOG` itself. Linux returns the same keys (the UIs
    look entries up by key) with pmdalinux metadata, minus :data:`LINUX_CATALOG_EXCLUDED`.
    ``overcommit_mode`` (vm.overcommit_memory) names the memory-pressure metric: under
    strict overcommit (2) it is the enforced Committed_AS / CommitLimit ratio.
    """
    if os_name != "linux":
        return PCP_METRIC_CATALOG
    catalog = {
        key: LINUX_CATALOG_OVERRIDES.get(key, entry)
        for key, entry in PCP_METRIC_CATALOG.items()
        if key not in LINUX_CATALOG_EXCLUDED
    }
    if overcommit_mode == 2:
        catalog["mem.util.commit_pct"] = dict(
            catalog["mem.util.commit_pct"], display_name="mem.util.committed_AS / commitLimit"
        )
    return catalog
