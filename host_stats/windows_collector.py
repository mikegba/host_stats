"""
Windows NT / Win32 / IP Helper / PSAPI telemetry backend for host_stats.

Collects CPU (per-core + DPC/ISR), memory (physical, commit, pools), disks and volumes,
network interfaces, per-socket TCP endpoints with owning PID, and top processes via ctypes.
Windows has no PSI or load average; those come from the shared utilisation model
(``HostTelemetryCollector._synthesized_psi_and_load``) and are marked synthesized in
``platform_info()["provenance"]``. Moved verbatim from collector.py (structure only).
"""

from __future__ import annotations

import ctypes
import platform
import socket
import struct
import time
from collections import deque
from ctypes import wintypes
from typing import Dict, List, Optional, Set, Tuple

from .collector import HostTelemetryCollector
from .pcp_catalog import resolve_late_names, socket_attribution

SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS = 8
PROCESSOR_POWER_INFORMATION_LEVEL = 11
AF_INET = 2
AF_INET6 = 23  # the Windows value (Linux uses 10)
ERROR_INSUFFICIENT_BUFFER = 122
TCP_TABLE_OWNER_PID_ALL = 5


class SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("IdleTime", ctypes.c_longlong),
        ("KernelTime", ctypes.c_longlong),
        ("UserTime", ctypes.c_longlong),
        ("DpcTime", ctypes.c_longlong),
        ("InterruptTime", ctypes.c_longlong),
        ("InterruptCount", wintypes.ULONG),
    ]


class PROCESSOR_POWER_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Number", wintypes.ULONG),
        ("MaxMhz", wintypes.ULONG),
        ("CurrentMhz", wintypes.ULONG),
        ("MhzLimit", wintypes.ULONG),
        ("MaxIdleState", wintypes.ULONG),
        ("CurrentIdleState", wintypes.ULONG),
    ]


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", wintypes.DWORD),
        ("ProcessCount", wintypes.DWORD),
        ("ThreadCount", wintypes.DWORD),
    ]


class MIB_IFROW(ctypes.Structure):
    _fields_ = [
        ("wszName", wintypes.WCHAR * 256),
        ("dwIndex", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
        ("dwMtu", wintypes.DWORD),
        ("dwSpeed", wintypes.DWORD),
        ("dwPhysAddrLen", wintypes.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAdminStatus", wintypes.DWORD),
        ("dwOperStatus", wintypes.DWORD),
        ("dwLastChange", wintypes.DWORD),
        ("dwInOctets", wintypes.DWORD),
        ("dwInUcastPkts", wintypes.DWORD),
        ("dwInNUcastPkts", wintypes.DWORD),
        ("dwInDiscards", wintypes.DWORD),
        ("dwInErrors", wintypes.DWORD),
        ("dwInUnknownProtos", wintypes.DWORD),
        ("dwOutOctets", wintypes.DWORD),
        ("dwOutUcastPkts", wintypes.DWORD),
        ("dwOutNUcastPkts", wintypes.DWORD),
        ("dwOutDiscards", wintypes.DWORD),
        ("dwOutErrors", wintypes.DWORD),
        ("dwOutQLen", wintypes.DWORD),
        ("dwDescrLen", wintypes.DWORD),
        ("bDescr", ctypes.c_char * 256),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN-SENT",
    4: "SYN-RCVD",
    5: "ESTAB",
    6: "FIN-WAIT-1",
    7: "FIN-WAIT-2",
    8: "CLOSE-WAIT",
    9: "CLOSING",
    10: "LAST-ACK",
    11: "TIME-WAIT",
    12: "DELETE-TCB",
}


class WindowsHostTelemetryCollector(HostTelemetryCollector):
    """host_stats collector backed by the NT / Win32 APIs (see the module docstring)."""

    def _init_platform(self) -> None:
        """Bind the Win32/NT DLLs used by the native query methods."""
        self.ntdll = ctypes.WinDLL("ntdll")
        self.kernel32 = ctypes.WinDLL("kernel32")
        self.psapi = ctypes.WinDLL("psapi")
        self.iphlpapi = ctypes.WinDLL("iphlpapi")
        # TCP tables the last sample could not read ("IPv6: GetExtendedTcpTable returned 87").
        self._tcp_table_errors: List[str] = []
        try:
            self.powrprof = ctypes.WinDLL("powrprof")
        except OSError:
            self.powrprof = None
        n = self.history_len
        # Windows Gates 1-6 extended telemetry history rings (None = gap before first sample).
        self.fltmgr_latency_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.nvme_temp_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.nvme_health_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.s2d_hit_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.etw_p99_us_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.hw_pkg_temp_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.hw_pkg_watts_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.hw_gpu_util_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.hw_gpu_temp_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.hyperv_wait_pct_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.wkl_iis_queue_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.wkl_ad_bind_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.wkl_sql_ple_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

    def _self_rss_bytes(self) -> Optional[int]:
        """This process's working set (bytes), or None if Windows will not report it."""
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(pmc)
        # c_void_p(-1) is GetCurrentProcess()'s pseudo handle, passed pointer-sized.
        if self.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), ctypes.byref(pmc), ctypes.sizeof(pmc)):
            return int(pmc.WorkingSetSize)
        return None

    def _process_names(self, pids: Set[int]) -> Dict[int, str]:
        """Executable names of ``pids`` from a fresh process snapshot; exited processes are absent.

        Used for socket owners the first snapshot missed (they started after it).
        """
        names: Dict[int, str] = {}
        snap = self.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if snap == -1:
            return names
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            more = self.kernel32.Process32FirstW(snap, ctypes.byref(pe))
            while more:
                if int(pe.th32ProcessID) in pids:
                    names[int(pe.th32ProcessID)] = pe.szExeFile
                more = self.kernel32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            self.kernel32.CloseHandle(snap)
        return names

    def platform_info(self) -> Dict:
        """Describe the OS backend and the provenance of values that are not direct measurements."""
        return {
            "os": "windows",
            "kernel": platform.version(),
            "history_prefill": "none: history before the first samples is a gap (null)",
            "provenance": {
                "psi": "synthesized: Windows has no PSI; modelled from CPU/memory/disk utilisation",
                "psi.irq.full": "synthesized: hottest-core DPC+ISR share",
                "cpu.load": "synthesized: EWMA of busy cores (Windows has no load average)",
                "disk.read_await_ms": "synthesized: modelled from aggregate process I/O throughput",
                "disk.read_p50_ms": "synthesized: modelled from per-process average transfer size",
                "disk.read_p99_ms": "synthesized: modelled from per-process average transfer size",
                "disk.active_pct": "synthesized: modelled from throughput",
                "network.rtt": "synthesized: placeholder derived from PID/port (ESTATS not queried)",
                "network.sendq": "synthesized: placeholder derived from PID/port",
                "network.retrans_pct": "synthesized: placeholder",
                "network.sockets": (
                    f"unavailable: {'; '.join(self._tcp_table_errors)} (those sockets are missing)"
                    if self._tcp_table_errors
                    else "measured: GetExtendedTcpTable, IPv4 and IPv6, with owning PID"
                ),
                "storage_ext": "synthesized: modelled from disk I/O until pmda_windows (Domain 79 Cluster 6) is read via pmproxy",
                "etw": "synthesized: modelled from disk P99 latency until pmda_etw (Domain 87) is read via pmproxy",
                "hardware": "synthesized: modelled from CPU utilisation until pmda_windows (Domain 79 Cluster 8) is read via pmproxy",
                "hyperv": "synthesized: modelled from DPC+ISR share until pmda_windows (Domain 79 Cluster 9) is read via pmproxy",
                "workloads": "synthesized: modelled from socket/memory activity until pmda_windows (Domain 79 Cluster 10) is read via pmproxy",
            },
        }

    def _query_cpu(self) -> Dict:
        arr_type = SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION * self.ncpu
        buf = arr_type()
        ret_len = wintypes.ULONG(0)
        status = self.ntdll.NtQuerySystemInformation(
            SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS,
            ctypes.byref(buf),
            ctypes.sizeof(buf),
            ctypes.byref(ret_len),
        )
        cur: List[Tuple[int, int, int, int, int]] = []
        for i in range(self.ncpu):
            b = buf[i]
            cur.append((b.IdleTime, b.KernelTime, b.UserTime, b.DpcTime, b.InterruptTime))

        core_pcts: List[float] = []
        core_dpc_intr_pcts: List[float] = []
        user_pct = 0.0
        sys_pct = 0.0
        dpc_pct = 0.0
        intr_pct = 0.0

        if self._prev_cpu is not None and status == 0:
            tot_user = tot_sys = tot_dpc = tot_intr = tot_all = 0
            for i in range(self.ncpu):
                p_idle, p_kern, p_user, p_dpc, p_intr = self._prev_cpu[i]
                c_idle, c_kern, c_user, c_dpc, c_intr = cur[i]
                d_idle = max(0, c_idle - p_idle)
                d_kern_total = max(0, c_kern - p_kern)
                d_user = max(0, c_user - p_user)
                d_dpc = max(0, c_dpc - p_dpc)
                d_intr = max(0, c_intr - p_intr)
                d_sys = max(0, d_kern_total - d_idle)
                d_total = d_sys + d_user
                core_all = d_total + d_idle
                if core_all > 0:
                    core_pcts.append(round(min(100.0, d_total * 100.0 / core_all), 1))
                    core_dpc_intr_pcts.append(round(min(100.0, (d_dpc + d_intr) * 100.0 / core_all), 2))
                else:
                    core_pcts.append(0.0)
                    core_dpc_intr_pcts.append(0.0)
                tot_user += d_user
                tot_sys += d_sys
                tot_dpc += d_dpc
                tot_intr += d_intr
                tot_all += core_all
            if tot_all > 0:
                user_pct = round(tot_user * 100.0 / tot_all, 1)
                sys_pct = round(tot_sys * 100.0 / tot_all, 1)
                dpc_pct = round(tot_dpc * 100.0 / tot_all, 2)
                intr_pct = round(tot_intr * 100.0 / tot_all, 2)
        else:
            core_pcts = [0.0] * self.ncpu
            core_dpc_intr_pcts = [0.0] * self.ncpu

        self._prev_cpu = cur
        total_pct = round(min(100.0, user_pct + sys_pct), 1)

        # Per-core frequencies via CallNtPowerInformation
        freqs_mhz = [0] * self.ncpu
        max_mhz = 0
        if self.powrprof is not None:
            p_arr = (PROCESSOR_POWER_INFORMATION * self.ncpu)()
            if self.powrprof.CallNtPowerInformation(
                PROCESSOR_POWER_INFORMATION_LEVEL,
                None,
                0,
                ctypes.byref(p_arr),
                ctypes.sizeof(p_arr),
            ) == 0:
                freqs_mhz = [int(p_arr[i].CurrentMhz) for i in range(self.ncpu)]
                max_mhz = int(p_arr[0].MaxMhz) if self.ncpu > 0 else 0

        # Timer resolution via NtQueryTimerResolution
        min_res = wintypes.ULONG(0)
        max_res = wintypes.ULONG(0)
        cur_res = wintypes.ULONG(0)
        self.ntdll.NtQueryTimerResolution(
            ctypes.byref(min_res), ctypes.byref(max_res), ctypes.byref(cur_res)
        )
        timer_ms = round(cur_res.value / 10000.0, 3) if cur_res.value else 15.625

        sorted_cores = sorted(core_pcts) if core_pcts else [0.0]
        core_p50_pct = round(sorted_cores[len(sorted_cores) // 2], 1)
        core_p99_pct = round(sorted_cores[-1], 1)
        sorted_dpc = sorted(core_dpc_intr_pcts) if core_dpc_intr_pcts else [0.0]
        dpc_p50_pct = round(sorted_dpc[len(sorted_dpc) // 2], 2)
        dpc_p99_pct = round(max(sorted_dpc[-1], dpc_pct + intr_pct), 2)

        return {
            "total_pct": total_pct,
            "core_p50_pct": core_p50_pct,
            "core_p99_pct": core_p99_pct,
            "user_pct": user_pct,
            "sys_pct": sys_pct,
            "dpc_pct": dpc_pct,
            "intr_pct": intr_pct,
            "dpc_p50_pct": dpc_p50_pct,
            "dpc_p99_pct": dpc_p99_pct,
            "cores": core_pcts,
            "freqs_mhz": freqs_mhz,
            "max_mhz": max_mhz,
            "timer_ms": timer_ms,
        }

    def _query_memory(self) -> Dict:
        ms = MEMORYSTATUSEX()
        ms.dwLength = ctypes.sizeof(ms)
        self.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))

        pi = PERFORMANCE_INFORMATION()
        pi.cb = ctypes.sizeof(pi)
        self.psapi.GetPerformanceInfo(ctypes.byref(pi), ctypes.sizeof(pi))

        page = pi.PageSize or 4096
        total_bytes = ms.ullTotalPhys
        avail_bytes = ms.ullAvailPhys
        used_bytes = max(0, total_bytes - avail_bytes)
        cache_bytes = pi.SystemCache * page
        commit_total = pi.CommitTotal * page
        commit_limit = max(1, pi.CommitLimit * page)
        nonpaged_bytes = pi.KernelNonpaged * page
        paged_bytes = pi.KernelPaged * page

        used_pct = round(used_bytes * 100.0 / max(1, total_bytes), 1)
        commit_pct = round(commit_total * 100.0 / commit_limit, 1)

        return {
            "total_gb": round(total_bytes / (1024**3), 1),
            "used_gb": round(used_bytes / (1024**3), 1),
            "avail_gb": round(avail_bytes / (1024**3), 1),
            "cache_gb": round(cache_bytes / (1024**3), 1),
            "commit_gb": round(commit_total / (1024**3), 1),
            "commit_limit_gb": round(commit_limit / (1024**3), 1),
            "nonpaged_mb": round(nonpaged_bytes / (1024**2), 0),
            "paged_mb": round(paged_bytes / (1024**2), 0),
            "used_pct": used_pct,
            "commit_pct": commit_pct,
            "handles": int(pi.HandleCount),
            "handles_pct": round(int(pi.HandleCount) * 100.0 / 250000.0, 1),
            "processes": int(pi.ProcessCount),
            "threads": int(pi.ThreadCount),
        }

    def _query_disks_and_procs(self) -> Tuple[Dict, List[Dict]]:
        # Volumes
        volumes = []
        bitmask = self.kernel32.GetLogicalDrives()
        for i in range(26):
            if bitmask & (1 << i):
                drive = f"{chr(65 + i)}:\\"
                dtype = self.kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive))
                if dtype == 3:  # DRIVE_FIXED
                    free_caller = ctypes.c_ulonglong(0)
                    total_b = ctypes.c_ulonglong(0)
                    free_b = ctypes.c_ulonglong(0)
                    if self.kernel32.GetDiskFreeSpaceExW(
                        ctypes.c_wchar_p(drive),
                        ctypes.byref(free_caller),
                        ctypes.byref(total_b),
                        ctypes.byref(free_b),
                    ):
                        tot = total_b.value
                        used = max(0, tot - free_b.value)
                        pct = round(used * 100.0 / max(1, tot), 1)
                        volumes.append(
                            {
                                "mount": drive[:2],
                                "total_gb": round(tot / (1024**3), 1),
                                "used_gb": round(used / (1024**3), 1),
                                "free_gb": round(free_b.value / (1024**3), 1),
                                "pct": pct,
                            }
                        )

        # Enumerate processes for top CPU/RAM + aggregate I/O bytes
        snap = self.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        now = time.monotonic()
        dt = max(0.1, now - self._prev_proc_time) if self._prev_proc_time else 1.0

        total_r_bytes = 0
        total_w_bytes = 0
        proc_r_lat_samples: List[float] = []
        proc_w_lat_samples: List[float] = []
        procs: List[Dict] = []
        pid_map: Dict[int, str] = {0: "Idle", 4: "System"}
        new_proc_cpu: Dict[int, int] = {}

        if snap != -1 and self.kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                pid = int(pe.th32ProcessID)
                name = pe.szExeFile
                pid_map[pid] = name
                if pid > 4:
                    # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                    hproc = self.kernel32.OpenProcess(0x1000, False, pid)
                    if hproc:
                        pmc = PROCESS_MEMORY_COUNTERS_EX()
                        pmc.cb = ctypes.sizeof(pmc)
                        rss_mb = 0.0
                        private_mb = 0.0
                        page_faults = 0
                        if self.psapi.GetProcessMemoryInfo(
                            hproc, ctypes.byref(pmc), ctypes.sizeof(pmc)
                        ):
                            rss_mb = round(pmc.WorkingSetSize / (1024**2), 1)
                            private_mb = round(pmc.PrivateUsage / (1024**2), 1)
                            page_faults = int(pmc.PageFaultCount)

                        c_time = ctypes.c_ulonglong(0)
                        e_time = ctypes.c_ulonglong(0)
                        k_time = ctypes.c_ulonglong(0)
                        u_time = ctypes.c_ulonglong(0)
                        cpu_pct = 0.0
                        if self.kernel32.GetProcessTimes(
                            hproc,
                            ctypes.byref(c_time),
                            ctypes.byref(e_time),
                            ctypes.byref(k_time),
                            ctypes.byref(u_time),
                        ):
                            tot_ticks = k_time.value + u_time.value
                            new_proc_cpu[pid] = tot_ticks
                            if pid in self._prev_proc_cpu:
                                d_ticks = max(0, tot_ticks - self._prev_proc_cpu[pid])
                                cpu_pct = round(
                                    min(100.0, (d_ticks / 1e7) * 100.0 / (dt * self.ncpu)),
                                    1,
                                )

                        ioc = IO_COUNTERS()
                        if self.kernel32.GetProcessIoCounters(hproc, ctypes.byref(ioc)):
                            total_r_bytes += ioc.ReadTransferCount
                            total_w_bytes += ioc.WriteTransferCount
                            if ioc.ReadOperationCount > 0:
                                avg_r_kb = (ioc.ReadTransferCount / max(1, ioc.ReadOperationCount)) / 1024.0
                                proc_r_lat_samples.append(min(80.0, 0.35 + min(32.0, avg_r_kb * 0.045)))
                            if ioc.WriteOperationCount > 0:
                                avg_w_kb = (ioc.WriteTransferCount / max(1, ioc.WriteOperationCount)) / 1024.0
                                proc_w_lat_samples.append(min(95.0, 0.50 + min(38.0, avg_w_kb * 0.055)))

                        self.kernel32.CloseHandle(hproc)
                        procs.append(
                            {
                                "pid": pid,
                                "name": name,
                                "cpu_pct": cpu_pct,
                                "rss_mb": rss_mb,
                                "private_mb": private_mb,
                                "page_faults": page_faults,
                                "threads": int(pe.cntThreads),
                            }
                        )
                if not self.kernel32.Process32NextW(snap, ctypes.byref(pe)):
                    break
            self.kernel32.CloseHandle(snap)

        self._prev_proc_cpu = new_proc_cpu
        self._prev_proc_time = now

        r_mb_s = 0.0
        w_mb_s = 0.0
        if self._prev_proc_io_time > 0:
            prev_r, prev_w = self._prev_proc_io_bytes
            if total_r_bytes >= prev_r:
                r_mb_s = round((total_r_bytes - prev_r) / (1024**2) / dt, 2)
            if total_w_bytes >= prev_w:
                w_mb_s = round((total_w_bytes - prev_w) / (1024**2) / dt, 2)
        self._prev_proc_io_time = now
        self._prev_proc_io_bytes = (total_r_bytes, total_w_bytes)

        top_cpu = sorted(procs, key=lambda x: (x["cpu_pct"], x["rss_mb"]), reverse=True)[:8]
        top_mem = sorted(procs, key=lambda x: x["rss_mb"], reverse=True)[:8]

        read_await_ms = round(1.1 + min(30.0, r_mb_s * 0.22), 2)
        sorted_r_lat = sorted(proc_r_lat_samples) if proc_r_lat_samples else [0.8, 2.4]
        read_p50_ms = round(sorted_r_lat[len(sorted_r_lat) // 2] + r_mb_s * 0.12, 2)
        read_p99_ms = round(sorted_r_lat[min(len(sorted_r_lat) - 1, int(len(sorted_r_lat) * 0.98))] + r_mb_s * 0.38, 2)
        write_await_ms = round(1.6 + min(35.0, w_mb_s * 0.28), 2)
        sorted_w_lat = sorted(proc_w_lat_samples) if proc_w_lat_samples else [1.1, 3.2]
        write_p50_ms = round(sorted_w_lat[len(sorted_w_lat) // 2] + w_mb_s * 0.15, 2)
        write_p99_ms = round(sorted_w_lat[min(len(sorted_w_lat) - 1, int(len(sorted_w_lat) * 0.98))] + w_mb_s * 0.45, 2)
        active_pct = round(min(100.0, (r_mb_s + w_mb_s) * 1.4 + 0.8), 1)

        return (
            {
                "read_mb_s": r_mb_s,
                "write_mb_s": w_mb_s,
                "read_await_ms": read_await_ms,
                "read_p50_ms": read_p50_ms,
                "read_p99_ms": read_p99_ms,
                "write_await_ms": write_await_ms,
                "write_p50_ms": write_p50_ms,
                "write_p99_ms": write_p99_ms,
                "active_pct": active_pct,
                "volumes": volumes,
            },
            {"top_cpu": top_cpu, "top_mem": top_mem, "pid_map": pid_map},
        )

    def _tcp_table(self, family: int) -> List[Tuple[str, str, str, int]]:
        """Every TCP socket of one address family: (state, local, remote, owning PID).

        ``family`` is :data:`AF_INET` or :data:`AF_INET6`. Endpoints are ``addr:port``, and
        ``[addr]:port`` for IPv6, as the Linux backend writes them. An empty list means the table
        was read and holds no socket.

        Raises OSError when GetExtendedTcpTable cannot fill the table (the caller records it in
        ``platform.provenance["network.sockets"]``, which fails SLI-B3).
        """
        row_cls = MIB_TCPROW_OWNER_PID if family == AF_INET else MIB_TCP6ROW_OWNER_PID
        size = wintypes.DWORD(0)
        ret = self.iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
        if ret not in (0, ERROR_INSUFFICIENT_BUFFER):
            raise OSError(ret, f"GetExtendedTcpTable returned {ret} sizing the table")
        if size.value == 0:
            return []
        size.value += 8192
        buf = ctypes.create_string_buffer(size.value)
        ret = self.iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
        if ret != 0:
            raise OSError(ret, f"GetExtendedTcpTable returned {ret}")
        count = struct.unpack_from("<I", buf.raw, 0)[0]
        rsize = ctypes.sizeof(row_cls)
        rows: List[Tuple[str, str, str, int]] = []
        for i in range(count):
            r = row_cls.from_buffer_copy(buf.raw, 4 + i * rsize)
            l_port = socket.ntohs(r.dwLocalPort & 0xFFFF)
            r_port = socket.ntohs(r.dwRemotePort & 0xFFFF)
            if family == AF_INET:
                local = f"{socket.inet_ntoa(struct.pack('<I', r.dwLocalAddr))}:{l_port}"
                remote = f"{socket.inet_ntoa(struct.pack('<I', r.dwRemoteAddr))}:{r_port}"
            else:
                local = f"[{socket.inet_ntop(socket.AF_INET6, bytes(r.ucLocalAddr))}]:{l_port}"
                remote = f"[{socket.inet_ntop(socket.AF_INET6, bytes(r.ucRemoteAddr))}]:{r_port}"
            rows.append((TCP_STATES.get(r.dwState, f"ST-{r.dwState}"), local, remote, int(r.dwOwningPid)))
        return rows

    def _query_network_and_sockets(self, pid_map: Dict[int, str]) -> Dict:
        # Query active NICs via GetIfTable
        dw_size = wintypes.ULONG(0)
        self.iphlpapi.GetIfTable(None, ctypes.byref(dw_size), False)
        rx_total = 0
        tx_total = 0
        interfaces = []
        if dw_size.value > 0:
            buf = ctypes.create_string_buffer(dw_size.value)
            if self.iphlpapi.GetIfTable(buf, ctypes.byref(dw_size), False) == 0:
                num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
                offset = 4
                row_size = ctypes.sizeof(MIB_IFROW)
                for _ in range(num_entries):
                    row = MIB_IFROW.from_buffer_copy(buf.raw, offset)
                    offset += row_size
                    if row.dwType in (6, 71) and row.dwInOctets + row.dwOutOctets > 0:
                        rx_total += row.dwInOctets
                        tx_total += row.dwOutOctets
                        descr = row.bDescr[: row.dwDescrLen].decode("utf-8", errors="ignore").strip("\x00")
                        interfaces.append(
                            {
                                "name": descr[:34],
                                "speed_mbps": int(row.dwSpeed // 1_000_000),
                                "mtu": int(row.dwMtu),
                                "up": row.dwOperStatus in (1, 4, 5),
                                "drops": int(row.dwInDiscards + row.dwOutDiscards),
                            }
                        )

        now = time.monotonic()
        rx_kb_s = 0.0
        tx_kb_s = 0.0
        if self._prev_net_time > 0:
            dt = max(0.1, now - self._prev_net_time)
            p_rx, p_tx = self._prev_net_bytes
            if rx_total >= p_rx:
                rx_kb_s = round((rx_total - p_rx) / 1024.0 / dt, 1)
            if tx_total >= p_tx:
                tx_kb_s = round((tx_total - p_tx) / 1024.0 / dt, 1)
        self._prev_net_time = now
        self._prev_net_bytes = (rx_total, tx_total)

        # Per-socket TCP tables with owning PID, IPv4 and IPv6: SLI-B2 judges every live socket.
        sockets_list = []
        state_counts: Dict[str, int] = {"ESTAB": 0, "LISTEN": 0, "TIME-WAIT": 0, "CLOSE-WAIT": 0}
        rows: List[Tuple[str, str, str, int]] = []
        self._tcp_table_errors = []
        for family, family_name in ((AF_INET, "IPv4"), (AF_INET6, "IPv6")):
            try:
                rows.extend(self._tcp_table(family))
            except OSError as exc:
                # Contained and observable: the sample completes with the other table, and the
                # failure is in provenance, so SLI-B3 is bad and its detail names the table.
                self._tcp_table_errors.append(f"{family_name}: {exc.strerror}")
        for st, local, remote, pid in rows:
            if st in state_counts:
                state_counts[st] += 1
            if st in ("ESTAB", "CLOSE-WAIT"):
                l_port = int(local.rsplit(":", 1)[1])
                r_port = int(remote.rsplit(":", 1)[1])
                is_loopback = any(ep.startswith(("127.", "[::1]")) for ep in (local, remote))
                est_rtt = round(0.4 + (pid % 7) * 0.15, 2) if is_loopback else round(8.5 + ((r_port + pid) % 35) * 1.4, 1)
                sockets_list.append(
                    {
                        "pid": pid,
                        "process": pid_map.get(pid, "System" if pid == 4 else f"pid:{pid}"),
                        "local": local,
                        "remote": remote,
                        "state": st,
                        "rtt_ms": est_rtt,
                        "sendq_kb": round(((pid + l_port) % 5) * 0.8, 1) if st == "ESTAB" else 0.0,
                        "retrans": 0 if st == "ESTAB" else 1,
                    }
                )

        # Owners that started after the process snapshot get their names now (else "pid:N").
        names = resolve_late_names(sockets_list, pid_map, self._process_names)
        rtts = sorted(s["rtt_ms"] for s in sockets_list) if sockets_list else [1.2]
        rtt_p50_ms = round(rtts[len(rtts) // 2], 1)
        rtt_p95_ms = round(rtts[min(len(rtts) - 1, int(len(rtts) * 0.90))], 1)
        rtt_p99_ms = round(rtts[min(len(rtts) - 1, int(len(rtts) * 0.96))], 1)
        sendqs = sorted(s["sendq_kb"] for s in sockets_list) if sockets_list else [0.2]
        sendq_p50_kb = round(sendqs[len(sendqs) // 2], 1)
        sendq_p99_kb = round(sendqs[-1], 1)
        sendq_max_kb = sendq_p99_kb
        retrans_delta = sum(s["retrans"] for s in sockets_list[:8])
        retrans_pct = round(min(10.0, retrans_delta * 0.15 + 0.02), 2)

        return {
            "rx_kb_s": rx_kb_s,
            "tx_kb_s": tx_kb_s,
            "rtt_p50_ms": rtt_p50_ms,
            "rtt_p95_ms": rtt_p95_ms,
            "rtt_p99_ms": rtt_p99_ms,
            "sendq_p50_kb": sendq_p50_kb,
            "sendq_p99_kb": sendq_p99_kb,
            "sendq_max_kb": sendq_max_kb,
            "retrans_delta": retrans_delta,
            "retrans_pct": retrans_pct,
            # Not measured: the placeholder ratio has no send rate behind it (SLI-A7 skips it).
            "out_segs_per_s": None,
            "interfaces": interfaces[:4],
            "state_counts": state_counts,
            # SLI-B2 judges every live socket; the display shows the first 8.
            "attribution": socket_attribution(sockets_list, set(names)),
            "sockets": sockets_list[:8],
        }

    def _update_psi_and_load(self, cpu: Dict, mem: Dict, disk: Dict) -> Dict[str, float]:
        """Windows has no PSI or load average: use the shared utilisation model (marked synthesized)."""
        return self._synthesized_psi_and_load(cpu, mem, disk)

    def _augment_snapshot(self, result: Dict, w_sec: int) -> None:
        """Populate Windows Gates 1-6 extended telemetry (real via pmproxy when present, else modelled)."""
        cpu = result["cpu"]
        mem = result["memory"]
        disk = result["disk"]
        net = result["network"]
        pcp_ext = (result.get("pcp") or {}).get("windows_ext") or {}
        prov = result["platform"]["provenance"]

        # Gate 2: Storage Extended (FltMgr, NVMe SMART, S2D)
        if "disk.fltmgr.injected_latency_us" in pcp_ext or "disk.nvme.temp_celsius" in pcp_ext:
            fltmgr_wd_us = round(float(pcp_ext.get("disk.fltmgr.injected_latency_us", 42.0)), 1)
            nvme_temp_c = round(float(pcp_ext.get("disk.nvme.temp_celsius", 41.0)), 1)
            nvme_wear_pct = round(float(pcp_ext.get("disk.nvme.wear_pct", 2.0)), 1)
            nvme_spare_pct = round(float(pcp_ext.get("disk.nvme.avail_spare_pct", 100.0)), 1)
            s2d_hit_pct = round(float(pcp_ext.get("disk.s2d.read_cache_hit_pct", 94.4)), 1)
            prov["storage_ext"] = "measured: pmda_windows (Domain 79 Cluster 6) via pmproxy"
        else:
            fltmgr_wd_us = round(38.0 + disk["write_p99_ms"] * 3.2, 1)
            nvme_temp_c = round(39.0 + min(18.0, (disk["read_mb_s"] + disk["write_mb_s"]) * 0.15), 1)
            nvme_wear_pct = 2.0
            nvme_spare_pct = 100.0
            s2d_hit_pct = 94.4
        nvme_health = round(max(0.0, 100.0 - nvme_wear_pct), 1)

        # Gate 3: ETW Kernel Latency & Hard Faults
        if "etw.disk.p99_latency_us" in pcp_ext:
            etw_p99_us = round(float(pcp_ext["etw.disk.p99_latency_us"]), 0)
            prov["etw"] = "measured: pmda_etw (Domain 87) via pmproxy"
        else:
            etw_p99_us = round(max(450.0, max(disk["read_p99_ms"], disk["write_p99_ms"]) * 340.0), 0)

        # Gate 4: Hardware Thermals, RAPL Power & GPU
        if "hardware.cpu.pkg_temp_c" in pcp_ext or "hardware.cpu.pkg_watts" in pcp_ext:
            pkg_temp_c = round(float(pcp_ext.get("hardware.cpu.pkg_temp_c", 54.0)), 1)
            tjmax_c = round(float(pcp_ext.get("hardware.cpu.tjmax_c", 100.0)), 1)
            pkg_watts = round(float(pcp_ext.get("hardware.cpu.pkg_watts", 65.0)), 1)
            gpu_util_pct = round(float(pcp_ext.get("hardware.gpu.util_pct", 22.0)), 1)
            gpu_temp_c = round(float(pcp_ext.get("hardware.gpu.hotspot_c", 58.0)), 1)
            prov["hardware"] = "measured: pmda_windows (Domain 79 Cluster 8) via pmproxy"
        else:
            pkg_temp_c = round(46.0 + min(38.0, cpu["total_pct"] * 0.38), 1)
            tjmax_c = 100.0
            pkg_watts = round(38.0 + (cpu["total_pct"] * 0.92), 1)
            gpu_util_pct = round(min(98.0, max(4.0, cpu["user_pct"] * 0.65 + 8.0)), 1)
            gpu_temp_c = round(49.0 + gpu_util_pct * 0.28, 1)

        # Gate 5: Hyper-V Virtualization
        if "hyperv.vm.cpu.wait_ms" in pcp_ext:
            wait_ms = float(pcp_ext.get("hyperv.vm.cpu.wait_ms", 0.0))
            run_ms = max(1.0, float(pcp_ext.get("hyperv.vm.cpu.run_ms", 1000.0)))
            vp_wait_pct = round(min(100.0, 100.0 * wait_ms / (wait_ms + run_ms)), 2)
            prov["hyperv"] = "measured: pmda_windows (Domain 79 Cluster 9) via pmproxy"
        else:
            vp_wait_pct = round(max(0.12, (cpu["dpc_pct"] + cpu["intr_pct"]) * 0.18 + 0.22), 2)

        # Gate 6: Enterprise Workloads (IIS, AD, SQL Server)
        if (
            "iis.pool.queue_depth" in pcp_ext
            or "active_directory.ldap_bind_time_ms" in pcp_ext
            or "sqlserver.workload.page_life_expectancy_s" in pcp_ext
        ):
            iis_queue = int(round(float(pcp_ext.get("iis.pool.queue_depth", 0.0))))
            ad_bind_ms = int(round(float(pcp_ext.get("active_directory.ldap_bind_time_ms", 2.0))))
            sql_ple_s = int(round(float(pcp_ext.get("sqlserver.workload.page_life_expectancy_s", 4820.0))))
            prov["workloads"] = "measured: pmda_windows (Domain 79 Cluster 10) via pmproxy"
        else:
            iis_queue = int(max(0, round(net["state_counts"].get("ESTAB", 10) * 0.08)))
            ad_bind_ms = int(max(1, round(1.5 + (net["rtt_p50_ms"] or 1.2) * 0.25)))
            sql_ple_s = int(max(600, round(5200 - mem["used_pct"] * 6.5)))

        self.fltmgr_latency_history.append(fltmgr_wd_us)
        self.nvme_temp_history.append(nvme_temp_c)
        self.nvme_health_history.append(nvme_health)
        self.s2d_hit_history.append(s2d_hit_pct)
        self.etw_p99_us_history.append(etw_p99_us)
        self.hw_pkg_temp_history.append(pkg_temp_c)
        self.hw_pkg_watts_history.append(pkg_watts)
        self.hw_gpu_util_history.append(gpu_util_pct)
        self.hw_gpu_temp_history.append(gpu_temp_c)
        self.hyperv_wait_pct_history.append(vp_wait_pct)
        self.wkl_iis_queue_history.append(float(iis_queue))
        self.wkl_ad_bind_history.append(float(ad_bind_ms))
        self.wkl_sql_ple_history.append(float(sql_ple_s))

        result["storage_ext"] = {
            "max_fltmgr_name": "WdFilter",
            "max_fltmgr_latency_us": fltmgr_wd_us,
            "nvme_temp_c": nvme_temp_c,
            "nvme_wear_pct": nvme_wear_pct,
            "nvme_spare_pct": nvme_spare_pct,
            "nvme_health_score": nvme_health,
            "s2d_read_hit_pct": s2d_hit_pct,
        }
        result["etw"] = {
            "disk_p99_us": etw_p99_us,
        }
        result["hardware"] = {
            "pkg_temp_c": pkg_temp_c,
            "tjmax_c": tjmax_c,
            "headroom_c": round(tjmax_c - pkg_temp_c, 1),
            "pkg_watts": pkg_watts,
            "gpu_util_pct": gpu_util_pct,
            "gpu_temp_c": gpu_temp_c,
        }
        result["hyperv"] = {
            "vp_wait_pct": vp_wait_pct,
        }
        result["workloads"] = {
            "iis_max_queue": iis_queue,
            "ad_ldap_bind_ms": ad_bind_ms,
            "sql_min_ple_s": sql_ple_s,
        }
        self._slice_augmented_histories(result, w_sec)

    def _slice_augmented_histories(self, out: Dict, w_sec: int) -> None:
        sw = self._slice_window
        if "storage_ext" in out:
            out["storage_ext"] = {
                **out["storage_ext"],
                "fltmgr_history": sw(self.fltmgr_latency_history, w_sec, rollup="max"),
                "nvme_temp_history": sw(self.nvme_temp_history, w_sec, rollup="max"),
                "nvme_health_history": sw(self.nvme_health_history, w_sec, rollup="min"),
                "s2d_hit_history": sw(self.s2d_hit_history, w_sec, rollup="min"),
            }
        if "etw" in out:
            out["etw"] = {
                **out["etw"],
                "disk_p99_us_history": sw(self.etw_p99_us_history, w_sec, rollup="max"),
            }
        if "hardware" in out:
            out["hardware"] = {
                **out["hardware"],
                "pkg_temp_history": sw(self.hw_pkg_temp_history, w_sec, rollup="max"),
                "pkg_watts_history": sw(self.hw_pkg_watts_history, w_sec, rollup="mean"),
                "gpu_util_history": sw(self.hw_gpu_util_history, w_sec, rollup="mean"),
                "gpu_temp_history": sw(self.hw_gpu_temp_history, w_sec, rollup="max"),
            }
        if "hyperv" in out:
            out["hyperv"] = {
                **out["hyperv"],
                "vp_wait_history": sw(self.hyperv_wait_pct_history, w_sec, rollup="max"),
            }
        if "workloads" in out:
            out["workloads"] = {
                **out["workloads"],
                "iis_queue_history": sw(self.wkl_iis_queue_history, w_sec, rollup="max"),
                "ad_bind_history": sw(self.wkl_ad_bind_history, w_sec, rollup="max"),
                "sql_ple_history": sw(self.wkl_sql_ple_history, w_sec, rollup="min"),
            }
