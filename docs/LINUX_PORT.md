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

## Open decisions (presentation layer, not yet changed)

The UIs, the `tkinter` pill and the Grafana generator still use Windows vocabulary on both
OSes. Proposed Linux wording, driven by `platform.os` so Windows text is unchanged:

| Shown today | On Linux, show |
| :--- | :--- |
| "PCP Windows Host & Per-Socket Health" | "PCP Linux Host & Per-Socket Health" (or OS-neutral "Host & Per-Socket Health") |
| DPC / DPC+ISR | softirq / softirq+hardirq |
| Commit Charge %, Commit Limit Trajectory | Memory backing pressure % (or Commit % when strict overcommit) |
| Standby Cache | Page cache (reclaimable) |
| Kernel Nonpaged & Paged Pool | Kernel slab: unreclaimable / reclaimable |
| Executive Handles (% of 250k) | Open file handles (% of fs.file-max) |
| `windows.pmie`, "12 rules", `WINDOWS:x:y` PMIDs | `linux.pmie`, the evaluated rule count, Linux PMDA names |
| "C:" default volume | "/" |

Semantic questions that are more than a rename:

1. **Per-core softirq is judged against the Windows DPC ceiling (15%).** On Linux, network
   receive softirq is often pinned to one core by IRQ affinity, by design. On the
   development host a 36 MB/s download put one core at 21.7% softirq, and the CPU verdict
   tile showed CRITICAL while CPU PSI was 0.6%. Proposal: on Linux, use `irq.full`/`cpu.some`
   PSI for the verdict and keep per-core softirq as a diagnostic.
2. **SLI-A4 ignores steal.** On a VM, steal above 10% is lost capacity, and it is
   arguably an availability breach.
3. **Handle exhaustion.** On Linux the limit that bites is per-process (`RLIMIT_NOFILE`), not
   system-wide `file-max`. A per-process top-N headroom would be the faithful signal.
4. **The Linux-native PCP path.** PCP runs natively on Linux (`pmcd`/`pmproxy` are live on the
   development host). The collector could read `pmproxy` rather than `/proc`, which would make
   the dashboard and Grafana use one source.

## Deferred Work Register

| Item | Reason deferred | Follow-up |
| :--- | :--- | :--- |
| History is pre-seeded at start-up (Windows: synthetic wave, Linux: flat first sample) | The UIs need full-length arrays; rendering gaps needs UI changes | Return `null` for unmeasured points and render gaps; or backfill from pmlogger |
| Windows backend not split into its own module | Kept the Windows diff minimal because Windows cannot be exercised locally | Do it once the `windows-latest` CI job is green on the seam |
| Windows signals marked `synthesized` in provenance (PSI, disk latency, socket RTT/send-Q/retrans) | Pre-existing; outside this slice | Real sources: ETW/PDH disk latency, `GetPerTcpConnectionEStats` |
| Disk P50/P99 are temporal, not per-I/O | Per-I/O latency distributions need eBPF (biolatency) | Optional eBPF/PCP `bpf` PMDA source |
| Hard-coded SLIs: A1, A3 always good; per-SLI `compliance_pct` is 100/95 | Pre-existing, shared by both OSes | Measure collector liveness and overhead |
| README's "PCP pmproxy bridge" is not implemented (`urllib` is imported but unused) | Pre-existing documentation fiction | Implement the bridge (see open decision 4) or correct the README |
