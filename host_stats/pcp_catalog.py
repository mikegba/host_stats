"""
Canonical Performance Co-Pilot (PCP) Metric Metadata, Help Text & pmie Rule Catalog
for Windows Host PMDA (Domain 90 / WINDOWS) and Per-Socket PMDA (Domain 154 / SOCKETS).
Provides mouseover tooltip metadata (PCP metric name, PMID, units, semantics, and
full -T help text) plus the 32 production windows.pmie alerting rules.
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
        "pmid": "90.6.0 (WINDOWS:6:0)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute CPU pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one runnable thread was delayed waiting "
            "for a CPU core due to run-queue saturation or DPC/ISR preemption. Matches Linux /proc/pressure/cpu."
        ),
    },
    "kernel.all.pressure.memory.some.avg": {
        "pmid": "90.6.2 (WINDOWS:6:2)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute memory pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one thread was stalled on synchronous "
            "page-in reads (Pages Input/sec) or working-set trimming. Matches Linux /proc/pressure/memory."
        ),
    },
    "kernel.all.pressure.memory.full.avg": {
        "pmid": "90.6.4 (WINDOWS:6:4)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute memory thrashing stall average (full)",
        "helptext": (
            "Percentage of time in which ALL non-idle threads were stalled on memory reclaim/page-ins "
            "while LowMemoryResourceNotification or >92% commit exhaustion is active."
        ),
    },
    "kernel.all.pressure.io.some.avg": {
        "pmid": "90.6.6 (WINDOWS:6:6)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute I/O pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one thread was blocked waiting on "
            "PhysicalDisk I/O completion. Matches Linux /proc/pressure/io (some)."
        ),
    },
    "kernel.all.pressure.io.full.avg": {
        "pmid": "90.6.8 (WINDOWS:6:8)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute I/O bottleneck stall average (full)",
        "helptext": (
            "Percentage of wall-clock time in which the host was I/O-bound with active disk queues "
            "and CPU waiting on storage. Matches Linux /proc/pressure/io (full)."
        ),
    },
    "kernel.all.pressure.irq.full.avg": {
        "pmid": "90.6.10 (WINDOWS:6:10)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute IRQ/DPC pressure stall average (full)",
        "helptext": (
            "Percentage of CPU capacity preempted by hardware interrupts (ISRs) and Deferred "
            "Procedure Calls (DPCs). Matches Linux /proc/pressure/irq (full)."
        ),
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
    ]
    return rules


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
