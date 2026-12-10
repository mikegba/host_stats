# host_stats on Linux — Windows→Linux Signal Mapping

`host_stats` runs on Windows and Linux from one code base. `collector.create_collector()`
returns the backend for the running OS:

| OS | Backend | Source of truth |
| :--- | :--- | :--- |
| Windows 10/11 | `collector.HostTelemetryCollector` | NT/Win32 APIs via `ctypes` |
| Linux | `linux_collector.LinuxHostTelemetryCollector` | `/proc`, `/sys`, `NETLINK_SOCK_DIAG` |

Both emit the **same snapshot schema** (`/api/stats`), so the pmie rules, SLI/SLO engine,
both web apps and the `tkinter` pill are shared. Every snapshot carries a `platform` block
(`os`, `kernel`, and a `provenance` map) stating, per signal, whether the value is
*measured*, an *equivalent*, a *proxy*, *derived* or *synthesized* on that OS.

## Running on Linux

```bash
python3 -m host_stats.web_server --port 8765      # App 1 at /, App 2 at /slo, JSON at /api/stats
python3 -m host_stats.slo_app                      # starts the server if needed and opens /slo
python3 -m host_stats.app                          # native tkinter pill (needs an X11/Wayland display)
python3 -m unittest discover -s tests -p "test_*.py"
python3 tests/validate_dashboards.py               # needs: pip install playwright && playwright install chromium
```

No root is needed. Running as root additionally resolves the owning PID of *every* socket
(unprivileged, sockets of other users' processes are attributed to the owning user).

## Signal mapping and the reasoning behind each choice

| Snapshot key | Windows source | Linux source | Fidelity on Linux |
| :--- | :--- | :--- | :--- |
| `cpu.user_pct` / `sys_pct` | `NtQuerySystemInformation` user / kernel−idle | `/proc/stat` user+nice / system+irq+softirq | measured; same partition (kernel time includes interrupt time on both) |
| `cpu.dpc_pct` | DPC time | **softirq** time | equivalent: both are deferred interrupt work run at raised priority after the ISR |
| `cpu.intr_pct` | ISR time | **hardirq** time | equivalent |
| `cpu.iowait_pct`, `cpu.steal_pct` | — | `/proc/stat` | Linux-only additions; steal is the main VM signal Windows guests cannot see |
| `cpu.load` | synthetic EWMA of busy cores | `/proc/loadavg` | measured (and includes D-state tasks blocked on I/O) |
| `cpu.timer_ms` | `NtQueryTimerResolution` | `clock_getres(CLOCK_MONOTONIC)` | equivalent, but meaningless: hrtimers give ~1 ns everywhere |
| `cpu.clocksource` | — | `/sys/.../current_clocksource` | Linux-only; the timekeeping signal that does matter |
| `memory.avail_gb` | `ullAvailPhys` | `MemAvailable` | measured |
| `memory.commit_pct` | Commit Charge / Commit Limit | see below | equivalent |
| `memory.cache_gb` | System cache | `Buffers + Cached − Shmem` | measured (tmpfs/shm is not reclaimable, so it is excluded) |
| `memory.nonpaged_mb` | Nonpaged pool | `SUnreclaim` | equivalent: kernel memory that cannot be reclaimed |
| `memory.paged_mb` | Paged pool | `SReclaimable` | equivalent: kernel memory the kernel can give back |
| `memory.handles` | system handle count | allocated file handles (`file-nr`) | equivalent (see open decision 3) |
| `psi.*` | **synthesized** from utilisation | `/proc/pressure/{cpu,memory,io}` | **measured**: PSI is a native Linux signal |
| `psi["irq.full"]` | synthesized from DPC share | `/proc/pressure/irq` if present, else irq+softirq share | measured or proxy (shown in provenance) |
| `disk.*_mb_s` | sum of per-process I/O counters | `/proc/diskstats` on physical devices | measured (Windows also counts pipe/network I/O through processes) |
| `disk.*_await_ms` | **synthesized** | worst device `Δticks/Δios` | measured |
| `disk.*_p50_ms` / `*_p99_ms` | **synthesized** | temporal percentile of 1 s await over 60 s | derived (true per-I/O percentiles need eBPF; see deferred work) |
| `disk.active_pct` | synthesized | worst device `io_ticks` (%util) | measured |
| `disk.volumes` | `DRIVE_FIXED` letters | `statvfs` of local block filesystems, one per device | measured; `df` semantics (reserved blocks not free); 9p/network/overlay excluded |
| `network.interfaces` | `GetIfTable` Ethernet/Wi-Fi rows | `/proc/net/dev` + `/sys/class/net` (device-backed, admin-up) | measured; admin-down NICs excluded like disabled adapters |
| `network.rtt_*` | **synthesized** placeholder | `tcp_info.tcpi_rtt` via sock_diag | **measured** per socket |
| `network.sendq_*` | **synthesized** placeholder | sock_diag send-queue bytes | **measured** |
| `network.retrans_*` | **synthesized** placeholder | `Δ RetransSegs / Δ OutSegs` (`/proc/net/snmp`) | **measured** |
| `network.sockets[].pid` | `GetExtendedTcpTable` owner PID | inode → `/proc/<pid>/fd` | measured for own processes; all when root |

### Commit charge is the one mapping that would have produced false incidents

Windows enforces a commit limit (RAM + page file): when commit charge reaches it,
allocations fail. Linux enforces the equivalent **only** under strict overcommit
(`vm.overcommit_memory=2`). In the default heuristic mode, `Committed_AS` routinely exceeds
`CommitLimit` and nothing fails. On the development host it read 89.6%, which would have fired
`MEM-02` and failed SLI-A5 every minute.

So `commit_pct` is:
- `overcommit_memory=2`: `Committed_AS / CommitLimit`, the exact Windows semantics.
- otherwise: `(RAM in use + swap in use) / (RAM + swap)`. That is demand against the backing
  store, whose exhaustion is what leads to the OOM killer on Linux.

### pmie rules

The rules are shared except for one. `WIN-TIMER` (high-resolution timer active) would fire
permanently on Linux, so Linux evaluates two kernel signals that matter there instead:
`LNX-CLOCKSRC` (INFO: clocksource fell back from TSC-class to hpet/acpi_pm) and
`CPU-STEAL` (WARN: hypervisor steal > 10%). Linux therefore evaluates 13 rules, Windows 12.

## Presentation on Linux

Both web apps and the `tkinter` pill choose their wording from the snapshot's `platform.os`.
Each OS-specific string is written `osText("<Windows literal>", "<Linux text>")` (the pill uses
`_os_text`), so Windows renders its original literal unchanged. The Linux wording:

| Windows | Linux |
| :--- | :--- |
| "PCP Windows Host & Per-Socket Health" | "PCP Linux Host & Per-Socket Health" |
| DPC / DPC+ISR | softirq / softirq+hardirq ("IRQ") |
| Commit Charge %, Commit Limit Trajectory | Backing Pressure %, RAM + Swap Backing Trajectory (Commit (strict) under `overcommit_memory=2`) |
| Standby Cache | Page Cache |
| Kernel Nonpaged & Paged Pool | Kernel Slab: Unreclaimable & Reclaimable |
| Executive Handles (% of 250k) | Open File Handles (% of `fs.file-max`) |
| `windows.pmie`, fixed "12 rules" | `linux.pmie`, the evaluated rule count |
| `WINDOWS:x:y` PMIDs and Win32 help text | pmdalinux PMIDs and help text (`pcp_catalog.LINUX_CATALOG_OVERRIDES`) |

The rule messages and SLI names and details come from `pcp_catalog.py` in Linux wording. Rule IDs,
thresholds and pass/fail logic are shared. The one exception is SLI-A5's handle ceiling, which uses
`handles_pct < 80` (of `fs.file-max`) on Linux instead of the Windows 250k executive-handle limit.

**CPU verdict (App 2, Band 2).** On Linux the verdict is PSI-led: CRITICAL at `cpu.some >= 25%` or
`irq.full >= 15%`, WARNING at 10% / 8%, WATCH at `cpu.some >= 5%`. Per-core softirq share stays on the
Band 4.2 charts as a diagnostic. Network receive softirq is often pinned to one core by IRQ affinity
by design; under the Windows per-core DPC ceiling a 36 MB/s download made the tile CRITICAL while
CPU PSI was 0.6%.

### How the Windows rendering is proven unchanged

The same frozen snapshot is rendered by the HEAD-of-`main` UI and the changed UI with
`platform.os=windows`. The page text of App 2 and App 1 must be identical, across the live view,
every simulation preset and every App 1 popover. `tests/validate_dashboards.py` checks the reverse
on every run: on Linux no Windows-only term may appear in either app, and on Windows the original
wording must be present. `tests/test_linux_collector.py` checks the Linux catalog, rule and SLI text
the same way.

### Approved, not yet done

1. **Grafana generator:** emit a Linux dashboard and rules (pmdalinux metric names) alongside the
   Windows one.
2. **Steal in SLI-A4:** count hypervisor steal above 10% as a CPU availability breach on VMs.
3. **PCP `pmproxy` bridge:** implement the source the README already claims, and read Linux values
   from `pmcd` where it runs. This is its own slice.

## Deferred Work Register

| Item | Reason deferred | Follow-up |
| :--- | :--- | :--- |
| History is pre-seeded at start-up (Windows: synthetic wave, Linux: flat first sample) | The UIs need full-length arrays; rendering gaps needs UI changes | Return `null` for unmeasured points and render gaps; or backfill from pmlogger |
| Windows backend not split into its own module | Kept the Windows diff minimal because Windows cannot be exercised locally | Do it once the `windows-latest` CI job is green on the seam |
| Windows signals marked `synthesized` in provenance (PSI, disk latency, socket RTT/send-Q/retrans) | Pre-existing; outside this slice | Real sources: ETW/PDH disk latency, `GetPerTcpConnectionEStats` |
| Disk P50/P99 are temporal, not per-I/O | Per-I/O latency distributions need eBPF (biolatency) | Optional eBPF/PCP `bpf` PMDA source |
| Hard-coded SLIs: A1, A3 always good; per-SLI `compliance_pct` is 100/95 | Pre-existing, shared by both OSes | Measure collector liveness and overhead |
| README's "PCP pmproxy bridge" is not implemented (`urllib` is imported but unused) | Pre-existing documentation fiction | Implement the bridge (see open decision 4) or correct the README |
| Two copies of the OS-specific UI text (inline `osText` pairs in each HTML file and in the pill) | Kept inline so the Windows literal stays visibly unchanged at the point of use | Move both OS vocabularies to one served table if a third OS is added |
| Pill's pmie popover shows the first 10 rules only, so Linux's `LNX-CLOCKSRC` and `CPU-STEAL` (rules 12-13) are not visible there | Pre-existing cap (Windows' `WIN-TIMER` is hidden the same way) | Paginate the list or prioritise fired rules |
| Process names on Linux come from `comm` (15 chars, renamable by threads, e.g. `MainThread`) | Matches Windows' image name in cost | Prefer the `/proc/<pid>/exe` basename or `cmdline[0]` |

| FS-01 fires at `> 90%` but SLI-A6 fails at `>= 90%`: at exactly 90.0% the SLO burns while "What Is Wrong Now" shows 0 signals (seen live on 2026-12-10) | Pre-existing boundary mismatch in the shared catalog, same on both OSes | Align the rule and SLI boundaries (one comparison, one constant) with a boundary test at exactly 90.0 |
