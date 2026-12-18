# pmhost on Linux — Windows→Linux Signal Mapping

`pmhost` runs on Windows and Linux from one code base. `collector.create_collector()`
returns the backend for the running OS:

| OS | Backend | Source of truth |
| :--- | :--- | :--- |
| Windows 10/11 | `windows_collector.WindowsHostTelemetryCollector` | NT/Win32 APIs via `ctypes` |
| Linux | `linux_collector.LinuxHostTelemetryCollector` | `/proc`, `/sys`, `NETLINK_SOCK_DIAG` |

Both emit the **same snapshot schema** (`/api/stats`), so the pmie rules, SLI/SLO engine,
both web apps and the `tkinter` pill are shared. Every snapshot carries a `platform` block
(`os`, `kernel`, and a `provenance` map) stating, per signal, whether the value is
*measured*, an *equivalent*, a *proxy*, *derived* or *synthesized* on that OS.

## Running on Linux

```bash
python3 -m pmhost.web_server --port 8765      # App 1 at /, App 2 at /slo, JSON at /api/stats
python3 -m pmhost.slo_app                      # starts the server if needed and opens /slo
python3 -m pmhost.app                          # native tkinter pill (needs an X11/Wayland display)
python3 -m unittest discover -s tests -p "test_*.py"
python3 tests/validate_dashboards.py               # needs: pip install playwright && playwright install chromium
```

No root is needed. Running as root (or with CAP_DAC_READ_SEARCH) additionally resolves the owning
PID of *every* socket. Unprivileged, a socket whose owning process refused the collector its
`/proc/<pid>/fd` (another user's, or a non-dumpable process of our own) is attributed to the owning
user and marked `owner_hidden`.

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
| `psi["irq.full"]` | synthesized from DPC share | `/proc/pressure/irq` if present, else irq+softirq share; the model's value when the kernel has no PSI at all | measured, proxy or synthesized (shown in provenance) |
| `disk.*_mb_s` | sum of per-process I/O counters | `/proc/diskstats` on physical devices | measured (Windows also counts pipe/network I/O through processes) |
| `disk.*_await_ms` | **synthesized** | worst device `Δticks/Δios` | measured |
| `disk.*_p50_ms` / `*_p99_ms` | **synthesized** | temporal percentile of 1 s await over 60 s | derived (true per-I/O percentiles need eBPF; see deferred work) |
| `disk.active_pct` | synthesized | worst device `io_ticks` (%util) | measured |
| `disk.volumes` | `DRIVE_FIXED` letters | `statvfs` of local block filesystems, one per device | measured; `df` semantics (reserved blocks not free); 9p/network/overlay excluded |
| `network.interfaces` | `GetIfTable` Ethernet/Wi-Fi rows | `/proc/net/dev` + `/sys/class/net` (device-backed, admin-up) | measured; admin-down NICs excluded like disabled adapters |
| `network.rtt_*` | **synthesized** placeholder | `tcp_info.tcpi_rtt` via sock_diag | **measured** per socket |
| `network.sendq_*` | **synthesized** placeholder | sock_diag send-queue bytes | **measured** |
| `network.retrans_*` | **synthesized** placeholder | `Δ RetransSegs / Δ OutSegs` (`/proc/net/snmp`) | **measured** |
| `network.sockets[].pid` | `GetExtendedTcpTable` owner PID | inode → `/proc/<pid>/fd` | measured where `/proc/<pid>/fd` is readable (all when root; not for other users' or non-dumpable processes when unprivileged); a socket whose owner was refused is marked `owner_hidden` |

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
thresholds and pass/fail logic are shared, with two Linux exceptions:
- SLI-A5's handle ceiling uses `handles_pct < 80` (of `fs.file-max`) instead of the Windows 250k
  executive-handle limit.
- SLI-A4 also fails when hypervisor steal exceeds `pcp_catalog.STEAL_BREACH_PCT` (10%), the same
  constant the `CPU-STEAL` rule fires on, so the alert and the SLO cannot disagree at the boundary.
  Windows guests cannot see steal.

**CPU verdict (App 2, Band 2).** On Linux the verdict is PSI-led: CRITICAL at `cpu.some >= 25%` or
`irq.full >= 15%`, WARNING at 10% / 8%, WATCH at `cpu.some >= 5%`. Per-core softirq share stays on the
Band 4.2 charts as a diagnostic. Network receive softirq is often pinned to one core by IRQ affinity
by design; under the Windows per-core DPC ceiling a 36 MB/s download made the tile CRITICAL while
CPU PSI was 0.6%.

### How the Windows rendering was kept unchanged by the port, and what PR #2 changes

When the Linux text was introduced (PR #1), a one-off harness rendered the same frozen snapshot
with the HEAD-of-`main` UI and the changed UI with `platform.os=windows` and required identical
page text across the live view, every simulation preset and every App 1 popover. CI does not
repeat that comparison. PR #2 then changes Windows text deliberately, where the old text was
untrue (accepted by the owner, 2026-12-10):

- the SLO window and budget labels (24 h in memory, 7.2-minute budget, not 28 days);
- the NOT JUDGED and unknown-share states, and UNKNOWN (STALE) on stale data;
- the PSI "not measured" details where PSI is synthesized, and SLI-B1's name ("every measured
  domain") and lens B's subtitle;
- SLI-A1..A3 names, metrics and details (they measure the collector), and SLI-B2's detail;
- FS-01's expression and message (`>= 90`);
- the burn-rate legends ("last 1h" / "last 6h"), the page badge (from the burn rate), Band 1D's
  column ("THIS SAMPLE") and summary, and Band 2's OVERALL HOST and COVERAGE & FRESHNESS tiles;
- a Windows socket with owning PID 0 counts as unattributed;
- modelled PSI is labelled (R8): rules PSI-01..04 add "(modelled)" to their value and message, App 1's
  PSI module reads "PSI (MODEL)" and its flyout "Modelled PSI (not kernel PSI)" (was "Linux PSI
  Parity"), App 2's Band 3 charts carry a MODELLED chip and its tiles and hypotheses say "modelled",
  and the pill reads "PSI (model)" and "Modelled PSI";
- the Unknown Share reads "of the 24h window" (R8), and SLI-B2's detail counts sockets "held by no
  process";
- where PSI is modelled (R9), the PSI badges read "MODEL PSI IMPACT", "MODEL PSI CONTENTION" or
  "MODEL NOMINAL" (App 1's CPU, RAM, DISK and PSI flyouts, the pill's popovers), and App 2's STORAGE
  I/O and OVERALL HOST tiles start "modelled PSI •";
- App 2's COVERAGE & FRESHNESS tile reads "X% of held Unk" and judges the minutes held (R9);
- SLI-A7's metric reads `nic.up == 1 && (retrans <= 5% || out_segs <= 50/s) && close_wait <= 50`
  (R10; R9 had added `rtt_p99 <= 250ms`), and its detail adds the retransmission and RTT text
  ("retrans modelled, not judged, RTT modelled" on Windows; "RTT P99 …ms (shown, not judged)" on
  Linux); an RTT that was not read shows as "n/a" (App 2) or "RTT n/a" (App 1's socket rows), and a
  retransmission ratio not yet measured as "Retrans=n/a" (R10);
- SLI-B3 reads "Socket table not read: …" when Windows cannot read a TCP table (R10).

`tests/validate_dashboards.py` checks the reverse
on every run: on Linux no Windows-only term may appear in either app (live views, App 1 popovers
and App 2 simulations; App 1's simulation buttons are not clicked), and on Windows one marker
phrase of the original wording must be present in each app. `tests/test_linux_collector.py` checks the Linux catalog, rule and SLI text
the same way.

### PCP pmproxy bridge (slice 4)

`pmhost/pcp_bridge.py` enriches each snapshot with a `pcp` block from pmproxy's REST API: PMDA
health, real pmie activity, and whether pmdasockets is present. It uses nothing from a pmproxy whose
`machineid` (else `hostname`) label does not match this host. It never blocks `sample()`. The UIs now
call pmhost' own Python rules "pmhost rules" (they were labelled `windows.pmie` and
`linux.pmie`, but they are not pmie), and show the real pmie line beside them.

## Grafana on Linux

`python grafana/generate_dashboard.py` writes four files: the Windows dashboard and its generated
SLO rules, and the Linux dashboard and its rules.

| File | What it is |
| :--- | :--- |
| `pcp_linux_host_and_socket_health_dashboard.json` | The same 41-panel, 9-band layout (`uid` `pcp-linux-health-slo`), built from the Windows dashboard by the per-panel overrides in `grafana/linux_dashboard.py` |
| `pcp_linux_slo_recording_and_alert_rules.yml` | SLI-A1..A7, SLI-B1..B3, the composites, 28d windows and burn-rate alerts, generated by `grafana/linux_rules.py` (`pcp_linux_` record names) |

**How it was checked.** All 81 dashboard queries were evaluated against a throwaway Prometheus
(v3.13.2) scraping this host's pmproxy (PCP 7.1.1, Linux 6.6) with the generated scrape config and
rules. All were also rendered in Grafana 13.1.3.
- 65 queries returned live data. None failed to parse or execute.
- 13 were empty only because pmdasockets and pmdasystemd are not installed and pmdaproc does not
  serve anonymous clients.
- One (5C open files) is empty by design: `fs.file-max` is unbounded here.
- The two `label_values` variable queries are Grafana functions, not PromQL.
- Grafana reported no panel errors.
- Every SLI and SLO produced exactly one series per host, with good + bad + unknown = 1. The live
  verdicts matched the host: storage bad (`/` at 90.6%), coverage and attribution bad (no
  pmdasockets, proc access withheld), overhead unknown (unmeasurable without proc data), all
  others good.

### Deploying

- **PMDAs:** pmdalinux and pmcd are required. pmdaproc (per-process panels and SLI-A3/B1/B2) must
  grant access to the scraping client; pmproxy is unauthenticated. pmdasockets (per-socket panels and
  SLI-B3) and pmdasystemd (journal rate) are optional and are installed with their `./Install`.
- **Scrape config:** use one Prometheus job per source and request only the metrics used, through
  pmproxy's `names=` parameter. `linux_rules.prometheus_scrape_config(host=...)` prints the snippet.
  Two pmproxy behaviours force this:
  - a full `/metrics` walk took about 40 s on a 20-CPU host, against about 1.2 s for the used set;
  - one name unknown to the running PMDAs makes pmproxy reject the whole request with HTTP 400. A
    missing optional PMDA therefore fails only its own job, never `pcp-pmproxy`, the job SLI-A1
    watches.
  - Configure only the optional jobs whose PMDAs are installed. With the sockets and systemd jobs
    failing every 15 s, the core job was up only 94.7% of a 10-minute window (observed; the cause,
    probably concurrent failing requests in pmproxy, is not proven).
- **`host` label:** set it as a target label, so it also lands on `up`. pmproxy itself labels hosts
  `hostname` and instances `instname`. Prometheus reserves `instance` for the scrape target.

### Linux semantics that differ from the Windows rules

| Signal | Linux rule | Why |
| :--- | :--- | :--- |
| PSI | `rate(kernel_all_pressure_*_total) / 1e4` | The counters are microseconds (checked against `/proc/pressure/cpu`) |
| CPU shares | `rate(kernel_all_cpu_*) / 10 / ncpu` | The counters are milliseconds |
| SLI-A4 | `cpu.some` and `irq.full` PSI, plus hypervisor steal `<= 10%`. Where irq PSI is absent, the irq+softirq share stands in, applied with `unless` so it can never rescue a failing irq PSI | Per-core softirq pinning is a diagnostic (panel 4B.2), as in the pmhost verdict. Steal is CPU capacity a VM was promised and did not get; panel 4B.1 charts it |
| SLI-A5 | RAM + swap backing pressure. `vfs.files.max <= 0` means no ceiling | CommitLimit is unenforced in heuristic overcommit. `vfs.files.max` is 32-bit and wraps to -1 at the LONG_MAX default |
| SLI-A1 | No `pmcd.pdu_out.error` term | pmcd answers every no-value request with an error PDU, about 700 a minute on a healthy host |
| SLI-A7 | Fails only on NICs that are admin-up but not running | `network.interface.up` is the admin flag. Disabled NICs (WSL mirrors them from Windows) would fail every minute |
| SLI-B2/B3 | Socket attribution by uid/cgroup. "tcp_info fidelity" replaces "ESTATS" | pmdasockets has no PID. tcp_info is open to every user, so there is no privilege tier |
| Host verdict (panel 2A) | The highest tier wins | The Windows sum needs watch, warn and crit together before it reads CRITICAL |

## Local pmie rules that evaluate to unknown

The Grafana SLI-A2 counts a minute bad if any pmie rule evaluated to *unknown* in it. pmie reports
unknown when a rule's metrics have no value, for example a rule on `kernel.all.pressure.irq` on a
kernel without IRQ PSI, or on a PMDA that is not installed. To find the offending rules on a host,
without changing anything:

```
pminfo -f pmcd.pmie.configfile pmcd.pmie.eval.unknown   # which pmie instances, and their unknown counts
pmie -C -c <configfile>                                # parse check only: prints nothing, exit status 0 if valid
# A config's own "delta = 2 min;" overrides -t, and a rule is unknown until it has the samples it
# needs: a rule on a counter over `@0..N` is unknown for its first N+1 evaluations. Evaluate a
# copy with a short delta (and -t for a config with no delta line), long enough for the config's
# longest window plus 5 more evaluations,
# and judge each rule only by its last 3 evaluations:
N=$(grep -oE '@0\.\.[0-9]+' <configfile> | sed 's/@0\.\.//' | sort -n | tail -1)
sed -E 's/^(\s*delta\s*=).*/\1 5 sec;/' <configfile> > /path/to/short.cf
pmie -v -t 5sec -c /path/to/short.cf -T $(( (${N:-0} + 5) * 5 ))sec > /path/to/pmie-v.log
awk -F': *' 'NF==2 && $2 ~ /^(true|false|unknown)$/ { seq[$1] = seq[$1] substr($2,1,1) }
             END { for (r in seq) if (substr(seq[r], length(seq[r]) - 2) == "uuu") print r, seq[r] }' /path/to/pmie-v.log
```

The last command lists the rules unknown on all of their last 3 evaluations, with each rule's whole
sequence (`u` unknown, `t` true, `f` false). On the reference host (PCP 7.1.1, `config.default`,
33 rules, longest window `@0..9`, so a 70 s run, 15 evaluations per rule): only
`per_netif.util uuuuuuuuuuuuuuu`. `memory.exhausted` (`@0..9` on a counter) reads
`uuuuuuuuuufffff`: unknown for its 10 warm-up evaluations, then known; a shorter run would
have reported it as broken.

Fix the rule, or install the PMDA it needs. To disable it: a rule inside the config's
`START GENERATED SECTION` ... `END GENERATED SECTION` block is managed by pmieconf
(`pmieconf -f <configfile> modify <rule> enabled no`; `pmieconf -f <configfile> list <rule>` shows
whether pmieconf knows it). A rule below that block is hand-maintained: pmieconf reports "no group
or rule names match" for it, so edit or comment it out in the file. pmhost deliberately does not
relax SLI-A2: an unknown evaluation is a rule that cannot see what it was written to watch.

## Deferred Work Register

| Item | Reason deferred | Follow-up |
| :--- | :--- | :--- |
| ~~History is pre-seeded at start-up (Windows: synthetic wave, Linux: flat first sample; 60 pre-seeded good SLO minutes; hard-coded burn rates)~~ Resolved (P3): history rings start as None and rollups keep all-gap buckets as None; the web apps and the pill draw gaps as breaks, never zeros. SLO minutes start empty; minutes with no sample are unknown (excluded from compliance, reported as `unknown_pct` and per-SLI `unknown_minutes`); burn rates are the bad fraction of judged minutes over 1h/6h divided by the 0.5% budget fraction | — | Closed |
| ~~Windows backend not split into its own module~~ Resolved (P4): `collector.py` is the OS-independent engine (its per-OS seam fails fast with NotImplementedError); the NT/Win32 code lives in `windows_collector.py`, moved verbatim (every moved method byte-identical, checked against the previous revision); the utilisation-based PSI model is the shared `_synthesized_psi_and_load`, used by Windows and by Linux kernels without PSI | — | Closed |
| ~~Windows signals marked `synthesized` in provenance (PSI, disk latency, socket RTT/send-Q/retrans)~~ Resolved (Slice S-6 & Slice S-7): `windows_collector.py` re-lands Gates 1–6 extended telemetry with explicit `platform.provenance` tags (`measured` vs `modelled`/`synthesized`) and `_merge_pcp_persocket()` upgrades `network.rtt` to `measured: pmdasockets` when `pmproxy` supplies RFC 4898 `network.persocket.round_trip.rtt` | — | Closed |
| ~~Disk P50/P99 are temporal, not per-I/O~~ Resolved (Slice S-10): `pcp_bridge.py` queries optional `bpf.biolatency` / `bcc.disk.all.lat` metrics and `collector.py` upgrades `disk.read_p50_ms` / `disk.read_p99_ms` and their `platform.provenance` to `measured: PCP bpf/bcc biolatency histogram` when present | — | Closed |
| ~~Hard-coded SLIs A2/A3 and per-SLI `compliance_pct` 100/95~~ Resolved (P1): A2/A3 are measured from the collector's own `collector` block (collection time, host CPU share, RSS), missing measurements are not good, and each SLI's compliance comes from its own minute history. A1 stays good per sample by construction and says so; minutes with no sample at all are counted as unknown minutes (P3) | — | Closed |
| ~~README's "PCP pmproxy bridge" is not implemented~~ Resolved in slice 4 (`pcp_bridge.py`); the README now describes what it does | — | Closed |
| ~~Two copies of the OS-specific UI text (inline `osText` pairs in each HTML file and in the pill)~~ Resolved (Slice S-10): canonical `OS_VOCABULARY` and `vocabulary_for_os()` defined in `pmhost/pcp_catalog.py` and served in `snapshot["platform"]["vocabulary"]` | — | Closed |
| ~~Pill's rules popover shows the first 10 rules only~~ Resolved (P1): `order_rules_for_display()` puts fired rules first (CRIT, WARN, INFO), so a fired rule is never hidden behind a quiet one (if more rules fire than the cap of 10, the lowest-severity fired rules are cut) | — | Closed |
| ~~Process names on Linux come from `comm`~~ Resolved (P1): `process_display_name()` uses `/proc/<pid>/cmdline` (argv[0] basename, plus the module or script for interpreters, rewritten titles kept), falling back to `comm` for kernel threads | — | Closed |
| ~~FS-01 fires at `> 90%` but SLI-A6 fails at `>= 90%`~~ Resolved (P1): one constant `FS_FULL_PCT` and one comparison (`>=`); a test checks both agree at 89.9, 90.0 and 90.1 | — | Closed |
| ~~Windows rules could not produce correct SLO arithmetic~~ Resolved (P2): generated by `grafana/windows_rules.py` on the shared `slo_rules.py` shape (one 0/1 series per host, good + bad + unknown = 1). Checked against four synthetic Windows hosts in Prometheus: all states matched expectations written beforehand, where the old rules recorded the PSI and commit values as "good" minutes, emitted host-less series and produced nothing for hosts without PSI; all 95 queried Windows metric names verified against `tests/fixtures/windows_pcp_metric_names.txt` (`pmda_windows` + `windows-derived.conf` + `pmdasockets` + `pmcd`) in `tests/test_windows_grafana.py` | — | Closed |
| ~~Windows dashboard: verdicts multiplied by sample age, summed tiers, `instance` labels, unexported label filters, `or vector(0)`~~ Resolved (P2): `<= bool 30` with `on(host)`, highest-tier verdict with absent-source terms counting 0, `instname`, RTT `> 0` and numeric CLOSE-WAIT (8) instead of `state=` filters, reporting-host zeros only where zero is normal, read-only filesystems excluded like SLI-A6. All 83 queries ran without error against synthetic Windows data | — | Closed |
| ~~Windows PSI: stock PCP-for-Windows exports no `kernel.all.pressure.*`; the dashboard's `100 * rate(...)` is a percentage only if a Windows PMDA exports seconds~~ Resolved: verified in `pcp/src/pmdas/windows/pmda.c` (Cluster 6 `PMDA_PMID(6,1..11)`) and `native.c` (`win_psi_t.total`) that `pmda_windows` exports `kernel.all.pressure.*.total` in `PM_TIME_USEC` (microseconds, matching `pmdalinux`), so `windows_rules.py` and `generate_dashboard.py` Panels 11..13 use `rate(kernel_all_pressure_*_total[...]) / 1e4` (`% of wall time`) while keeping every PSI term wrapped in `optional_term()` for stock PCP-for-Windows | — | Closed |
| PCP upstream: pmproxy truncates chunked `/metrics` responses for `Connection: close` clients, and `vfs.files.max` wraps to -1 | Upstream (performancecopilot/pcp) | Drafted with reproduction and evidence in `docs/UPSTREAM_PCP_ISSUES.md`, for the owner to file |
| A host's own pmie configuration can have rules that evaluate to unknown, which makes the Grafana SLI-A2 (freshness, `pmcd.pmie.eval.unknown`) read bad | Site configuration, deliberately left as is (owner decision): the SLI is right to flag it | See "Local pmie rules that evaluate to unknown" above |
| ~~Bridge: per-socket values from pmdasockets are detected (`pmdasockets: true/false`) but not merged into the socket table~~ Resolved (Slice S-7): `_summarise_persocket()` in `pcp_bridge.py` extracts `network.persocket.{state,round_trip.rtt,sendq,recvq,pid}` and `_merge_pcp_persocket()` in `collector.py` merges them into `network.sockets` and upgrades `network.rtt` provenance when `pmdasockets` is active | — | Closed |
| ~~Slice 4b web UI not checked in a browser~~ Resolved: PR #1's CI ran the Playwright suite on windows-latest and ubuntu-latest, including the per-OS vocabulary checks | — | Closed |
| ~~PR #2 review (R1): SLI-A3's CPU share was taken over the time since the previous request (back-to-back requests read 4.98% vs 0.14% at 1 s), and each start-up recorded an invented bad minute~~ Resolved (R1): the share is averaged over a rolling 10..60 s window and is None (not judged) before that; an SLI sample is good, bad or not judged (`null`) when an input was not measured (A3 before its window, A6 with no volumes, A7 with no interfaces), and a minute with only unjudged samples is unknown. A bad sample is never hidden by unjudged ones | — | Closed |
| ~~PR #2 review (R1): the apps showed fixed or 28-day figures for an in-memory 24 h window (Unknown Share 0.0%, "28d" budget of 201 min, Coverage tile always OK, page badge from the current minute, invented fallbacks)~~ Resolved (R1): budget is (1 - 99.5%) x 1,440 = 7.2 min, a constant over the in-memory window's capacity (not over the minutes actually held, as R1's commit message says); the Unknown Share, the Coverage tile (from SLI-A2/B1) and the page badge (fast burn >= 14.4x) are computed; burn legends say 1 h / 6 h; unjudged verdicts render as NOT JUDGED; the pill draws a lone point as a dot | — | Closed |
| ~~R1 gate review: a wall-clock step back merged every real minute until the clock caught up into one (R1's `idx > cur` guard)~~ Resolved (R2): minutes are aligned to the wall clock once at start-up and then advance with monotonic time, so wall steps neither merge nor invent minutes; tests drive monotonic time with the wall clock stepped back 30 min and forward 3 h | — | Closed |
| ~~R3 gate review: the in-memory window held 1,441 minutes (1,440 finished plus the current one); per-SLI unknown minutes left out an unjudged current minute; App 2's SLI summary and page badge read OK from stale data; unjudged states had three labels; App 1's simulations left the breaching SLI at 100% compliance; a test stepped a clock by exactly the 60 s window limit, so float rounding made it fail at random~~ Resolved (R4): history keeps 1,439 finished minutes plus the current one; unknown minutes count an unjudged current minute; App 2's SLI summary and page badge read UNKNOWN (STALE) when the snapshot is flagged stale (only the simulation sets that flag today; see the staleness row); unjudged states read NOT JUDGED (R5 made the SLI summary's wording match); the simulations set the breaching SLI's compliance; the test clocks are exact | — | Closed |
| ~~Socket owner hiding is tracked per uid, not per process: while any process of a uid refuses this collector its `/proc/<pid>/fd` (the reference host has non-dumpable processes of its own uid), every unmatched socket of that uid counts as hidden. With /proc mounted `hidepid=2` (or systemd `ProtectProc=invisible`) other users' processes are absent rather than refusing, so their sockets read as unattributed~~ Resolved (Slice S-10): `linux_collector.py` parses `/proc/mounts` via `parse_proc_mount_options()` / `proc_hides_pids()` when unprivileged, classifies other-uid sockets under `hidepid` / `subset=pid` as `owner_hidden`, and notes `hidepid` in `platform.provenance["network.sockets"]` | — | Closed |
| ~~Whole-PR merge review: process names (40-character command lines since P1), mount points and other `/api/stats` strings went into `innerHTML` unescaped in both web UIs (a process named `<img src=x onerror=...>` ran script in every viewer's browser)~~ Resolved (R6): each page HTML-escapes every string (and key) of the API response once, on arrival; inline handlers read API values from `data-*` attributes; `tests/validate_dashboards.py` serves both pages a snapshot whose every string is an injection payload and fails if it runs or an element is injected | — | Closed |
| ~~Whole-PR merge review: `/api/stats` sent `Access-Control-Allow-Origin: *`, so any web page could read it from the user's browser~~ Resolved (R6): the header is gone (both UIs are same-origin); a test checks the API sends none. R6's commit message (a6e7de0) says other web pages then cannot read the API; a page that rebinds its own name to 127.0.0.1 (DNS rebinding) still could until R8's Host-header guard, next row | — | Closed |
| ~~Whole-PR review after R7 (pre-existing): the server did not check the `Host` header, so a DNS-rebinding page read `/api/stats` as same-origin~~ Resolved (R8): `web_server` and `slo_app` refuse (403) a request whose Host is not loopback, the bound address, or a name given with `--allow-host`; a request with no Host header (HTTP/1.0, no browser) is served | — | Closed |
| ~~Both web pages load Tailwind from `cdn.tailwindcss.com` at run time: a third-party script runs in the pages' origin (and can read `/api/stats`), and offline the pages are unstyled~~ Resolved (Slice S-8): bundled offline `/static/tailwind.css` served locally by `web_server.py`, removed `cdn.tailwindcss.com` from both HTML files, and added a strict `Content-Security-Policy` header on HTML responses | — | Closed |
| ~~`GET /api/stats` takes a sample, so request rate drives history and the SLI-A3 window, and a flood of requests (from any local client) can push A3 to not judged~~ Resolved (Slice S-2): `HostTelemetryCollector.start_sampler(1.0)` samples on a fixed `1.0 s` background timer, while `GET /api/stats` calls `view_snapshot(window_sec=...)` to slice the existing history rings without triggering a sample; `_self_measurement()` also throttles anchor points to `>= 0.25 s` spacing and retains the reference anchor across gaps `> 50 s` | — | Closed |
| ~~Whole-PR merge review: Linux booted with psi=0 (or CONFIG_PSI_DEFAULT_DISABLED) crashed at start-up (`KeyError: 'memory.some'`): /proc/pressure exists but cannot be read~~ Resolved (R6): PSI counts as present only if /proc/pressure/cpu can be read; otherwise the model is used and marked synthesized | — | Closed |
| ~~Whole-PR merge review: SLI-B2 judged only the 8 displayed sockets, and a PID with no resolved process name ("pid:N") passed as attributed~~ Resolved (R6): both backends summarise attribution over every live socket (`socket_attribution()`), where a socket is attributed only with a PID > 0 found in the process map; the display still shows 8 | — | Closed |
| ~~Whole-PR merge review: the constructor's first warm-up sample recorded unmeasured 0.0 rates into history and judged SLI-A4 on them; at a minute boundary during start-up the lens histories recorded a minute the SLI histories did not~~ Resolved (R6): the first warm-up reading only primes the counter baselines (`_prime_baselines()`), and no minute is recorded before a sample has been folded into one | — | Closed |
| ~~Whole-PR merge review: App 2's mini sparklines dropped a lone measured point; the simulated stale state left the Coverage tile and the Band 7 badge reading live status; two strings still said only this user's socket owners resolve~~ Resolved (R6) | — | Closed |
| ~~Whole-PR re-review after R6: a start-up across a minute boundary left the minute index behind, so the next sample split the first real minute in two (R6 bug)~~ Resolved (R7): a new minute always advances the index; a finished minute is recorded only once a sample was folded into the record; the test now takes a second sample in the same minute | — | Closed |
| ~~Whole-PR re-review after R6: /proc/pressure masked to /dev/null (containers) or partly unreadable still crashed start-up; SLI-B3 read good when sock_diag failed; the warm-up test passed with a no-op priming step~~ Resolved (R7): PSI is used only if the cpu, memory and io files all parse; SLI-B3 is bad (with the reason) when the socket source fell back; the warm-up test counts the priming reading | — | Closed |
| ~~Whole-PR review after R7: a connection waiting in a listener's accept queue (and any kernel-owned socket) has inode 0 and no process, yet counted as unattributed, so SLI-B2 and the Lens B minute went bad on ordinary connection churn (pre-existing on main; R4's row above was closed without it)~~ Resolved (R8): such a socket is `unowned` (Linux: inode 0), counted and shown, not judged, like a hidden one | — | Closed |
| ~~Whole-PR review after R7: a process that started between the process scan and the socket scan showed as "pid:N" and made SLI-B2 bad (R6's rule)~~ Resolved (R8): both backends look up the names of socket PIDs the scan missed (`resolve_late_names()`: Linux reads /proc, Windows walks a fresh process snapshot); a process that exited before its name could be read stays unattributed | — | Closed |
| ~~Whole-PR review after R7: modelled PSI (Windows; Linux without kernel PSI) was shown as kernel PSI in App 1, App 2, the pill and the PSI rules~~ Resolved (R8): rules PSI-01..04 carry `modelled` and say "(modelled)"; App 2's Band 3 charts carry a MODELLED chip and its tiles and hypotheses say "modelled"; App 1's PSI module reads "PSI (MODEL)" and its flyout "Modelled PSI (not kernel PSI)"; the pill likewise. All read `platform.provenance`. Incomplete: the review after R8 found PSI-driven verdicts still unlabelled (row below, R9) | — | Closed |
| ~~Whole-PR review after R7: Unknown Share was a share of the minutes held since start-up (0% green two minutes in); no test locked the lens rule for an unjudged SLI; `PmproxyBridge.stop()` raised when the collector was freed on the poller thread; the bridge passed non-numeric pmproxy values on and `describe()` raised; the bridge docstring omitted "error"~~ Resolved (R8): Unknown Share is over the 1,440-minute window (minutes before start-up count unknown, so it reads high for the first day); a test; `stop()` never joins its own thread; values must be finite numbers, rule counts and PMDA status whole numbers in their PCP types' ranges, else status "error"; docstring and unused imports fixed | — | Closed |
| ~~Whole-PR review after R8: modelled PSI still drove unlabelled verdicts: App 2's STORAGE I/O and OVERALL HOST tiles, and the "PSI IMPACT" / "PSI CONTENTION" badges of App 1's flyouts and the pill's popovers (R8's row above claimed every surface)~~ Resolved (R9): `compute_psi_impact_themes()` prefixes "MODEL " to every PSI-driven label (cpu, memory, disk, psi; not network, which takes no PSI) where `platform.provenance["psi"]` is synthesized, and both tiles start "modelled PSI •"; the pill's badge box grows with its label | — | Closed |
| ~~Whole-PR review after R8: since R8's whole-window Unknown Share, App 2's COVERAGE & FRESHNESS tile read WATCH for about 23 hours after every start, with both SLIs it reports good~~ Resolved (R9): each lens also publishes `unknown_held_pct` (the unknown share of the minutes held, None before the first), and the tile judges that; the Unknown Share badge still reports the whole window. Minutes skipped while nothing sampled are held as unknown, so gaps in request-driven sampling still show (issue #5) | — | Closed |
| ~~Whole-PR review after R8 (pre-existing on main): SLI-A7's metric named retransmissions and RTT but judged only NICs and CLOSE-WAIT, and with the `/proc/net/tcp` fallback the RTT percentiles were published as a measured 0.0 (histories drew the best possible RTT)~~ Resolved (R9): A7 judges all four terms (R10 took RTT back out of the judgement: row below). A modelled input (the Windows RTT and retransmission placeholders) is skipped, as modelled PSI is (owner decision 2026-12-11), so Windows A7 is judged on NIC state and CLOSE-WAIT; an RTT the socket source could not read makes A7 not judged; no established socket means no slow one. The RTT percentiles and per-socket RTT are null when none was read, histories hold a gap, and both pages show "n/a" (App 2's network level leaves a null RTT out instead of reading it as 0). The fallback's send-queue provenance now says it is measured from `/proc/net/tcp` | — | Closed |
| ~~Whole-PR review after R8: behaviours a mutation could remove with the suite still passing: each SLI's own minute history, SLI-A4's softirq+hardirq term, SLI-A2's rule count, SLI-A3's per-CPU normalisation, the 1 h and 6 h burn windows, the bridge's HTTP status check; and on the pages the 14.4x page badge, the Unknown Share badge, the SLI table under stale telemetry and App 1's lens-card "met" rule~~ Resolved (R9): unit tests for each engine behaviour (the burn windows through a new `burn_rates()` helper), and `tests/validate_dashboards.py` renders crafted snapshots and reads each page value | — | Closed |
| ~~Whole-PR review after R8: on Windows SLI-B2 judged IPv4 sockets only (`GetExtendedTcpTable` with `AF_INET`), so IPv6 connections, `::1` included, were neither shown nor counted~~ Resolved (R9): `_tcp_table()` reads `AF_INET` and `AF_INET6` (`MIB_TCP6ROW_OWNER_PID`, endpoints `[addr]:port` as on Linux); a Windows-only test reads a live `::1` connection with its owning PID. Checked in Windows CI only, which also checks that a connection still in the accept queue is owned by the listening process, not PID 0 (PID 0 counts as unattributed on Windows) | — | Closed |
| ~~Whole-PR review after R9: SLI-A7's RTT term (P99 <= 250 ms) is in practice the slowest open connection (nearest rank, fewer than 100 sockets), so one connection to a distant peer made every Lens A minute bad; and its retransmission ratio covered only the time since the previous request, so on a quiet host one retransmitted segment could exceed 5%, while the first sample claimed a measured 0%~~ Resolved (R10, owner decisions 2026-12-11): RTT is shown and not judged (it measures the distance to one peer, not this host). Retransmissions are rated over up to the last 60 s (`windowed_retrans()`, `out_segs_per_s` published beside `retrans_pct`) and judged only above 50 segments/s, the floor `docs/SLO_AND_DASHBOARD_DESIGN.md` and the Prometheus rules already had; below it the term is good. With no earlier reading in the window the ratio is null and A7 not judged; App 2 shows "Retrans=n/a" | — | Closed |
| ~~Whole-PR review after R9: on Windows a TCP table `GetExtendedTcpTable` could not read was returned as empty, so its sockets vanished and SLI-B2 and SLI-B3 still passed (IPv4 before R9; R9 added IPv6 with the same behaviour)~~ Resolved (R10): `_tcp_table()` raises `OSError` on a failed sizing or fill call (an empty list now means the table was read and is empty); the sample completes with the other table, `platform.provenance["network.sockets"]` names the failure, and SLI-B3 is bad with "Socket table not read: …". SLI-B2 still judges the sockets that were read, as on Linux's fallback. Tested on every OS with a fake IP Helper | — | Closed |
| ~~Whole-PR review after R9: checks that still passed with the behaviour broken: `tests/validate_dashboards.py` listened for uncaught page errors only, but both pages catch a failed render (App 1 discarded it silently), so a page that threw part-way still passed; no test showed that an unjudged SLI leaves the lens minute unjudged on a real collector; A7's unmeasured-retransmission branch; the pill's badge box~~ Resolved (R10): every page the validator opens fails on console errors as well as page errors, and App 1 logs a failed render; a collector test drives whole minutes with one SLI unjudged, good and bad; A7's unmeasured branch is tested; `popover_badge_width()` is tested, and where a display exists (not CI's Linux runner) each PSI badge label is measured in the badge font against its box | — | Closed |
| ~~App 2 has no real staleness check: `isStale` is set only by the "Stale" simulation, so a wedged collector or failing `/api/stats` leaves the last snapshot shown as current~~ Resolved (Slice S-3): `isSnapshotStale(d)` in `slo.html` checks `d.collector.age_s > 30` and consecutive `/api/stats` fetch failures exceeding `30 s`, transitioning the UI to `UNKNOWN (STALE)` automatically | — | Closed |
| ~~The mem_thrash and dpc_storm simulations raise the 1 h burn rate but leave the 6 h rate at 0~~ Resolved (Slice S-3): both simulation presets in `slo.html` and `index.html` now set consistent 6 h slow-burn rates (`7.2x` and `6.4x`) | — | Closed |
| ~~R1 gate review: synthesized PSI was shown beside its limit as a passed check, and SLI-B1 counted the modelled PSI domain as coverage~~ Resolved (R2): the detail says "not measured (synthesized here, not judged)"; SLI-B1 counts the measured domains only (5/5 where PSI is synthesized), and a real missing domain is still a breach | — | Closed |
| ~~R1 gate review: unprivileged Linux, another user's socket made SLI-B2 bad~~ Resolved (R4; R2's fix failed open, R3's inferred hiding from uids): the owner scan (`scan_socket_owners()`) records the uids of processes whose `/proc/<pid>/fd` refused this collector, and a socket is `owner_hidden` only when its owner was not found, it has a real inode, and a process of its uid refused us. That covers other users' processes and our own non-dumpable ones (the reference host refuses some of its own uid's), and excuses nothing where nothing was refused (root, CAP_DAC_READ_SEARCH). B2 counts hidden sockets without judging them; every other socket needs a PID > 0 and a process name (a Windows socket with owning PID 0, "Idle", is unattributed); all hidden -> not judged | — | Closed |
| ~~R1 gate review: per-SLI `budget_28d_min` still in the API; simulations wrote 28-day-scale budget history; unmeasured lens drawn green; SLO % tile showed one lens alone~~ Resolved in R2 for App 2 and the API, and in R3 for App 1, which R2 had missed | — | Closed |
| R1's and R2's commit messages overstated their red-first counts (R1: "13 red"; R2: "12" for R1 and "every new R2 test"). The R2 gate's Record-integrity reviewer re-derived them with the old behaviour patched back in: 11 of R1's 17 new engine tests and 7 of R2's 8 new tests fail behaviourally; the others are fail-open guards or failed only because a new function did not exist | Recorded so the counts are not repeated (lessons log, 2026-12-10) | From R3 on, each count in a commit message is printed by a command named beside it |
| ~~SLI-A3's CPU window cannot fill above 60 samples/s (600-point buffer), and after a gap of more than 50 s it can fall back to not measured for up to 10 s (the window keeps no reading older than 60 s and needs one at least 10 s old); either leaves A3 and Lens A not judged. The start-up priming samples count toward the SLO~~ Resolved (Slice S-2): `_self_measurement()` coalesces anchor points within `0.25 s` (so `600` points span at least `150 s` regardless of sample rate) and retains `points[0]` across `> 50 s` gaps until `points[1]` is `>= 10 s` old; `GET /api/stats` reads `view_snapshot()` without sampling | — | Closed |
| ~~Page badge pages on few judged minutes (1 bad among 13 or fewer judged minutes is >= 14.4x; a bad first minute is 200x)~~ Resolved (Slice S-5): `burn_rates()` in `collector.py` applies `FAST_BURN_MIN_DENOM = 55` and `SLOW_BURN_MIN_DENOM = 330` on live collector windows so a young window cannot cross `14.4x` with fewer than `4` bad minutes (`2%` of 28d budget) or `6.0x` with fewer than `10` bad minutes (`5%` of 28d budget) | — | Closed |
| ~~App 2's OVERALL HOST verdict takes only the mem/cpu/io/net levels, not the SLIs, and the net level reads RTT P99 >= 150 ms as CRITICAL, so one distant peer makes NETWORK and OVERALL HOST critical (the reason R10 took RTT out of SLI-A7). (Its `rttP99 ... \|\| 0`, which turned an unmeasured RTT into OK, is gone: R9 row below)~~ Resolved (Slice S-3): `computeNetworkVerdictLevel()` in `slo.html` removes RTT P99 from the verdict (keeping RTT displayed as diagnostic context per R10) and judges NIC state, TCP retransmissions above `50 segs/s`, and `CLOSE-WAIT`; `overallVerdict` also incorporates volume fullness (`>=90%`/`>=80%`) and any breaching Availability SLI | — | Closed |
| ~~With no local volume measured, the collector still records 0.0% volume fullness, FS-01 reports "OK (max 0.0%)", and App 2's Band 5B draws a placeholder "/ 0/100 GB" volume as if measured (SLI-A6 itself is not judged)~~ Resolved (Slice S-3): `collector.py` records `None` when `disk["volumes"]` is empty, `FS-01` reports `"not measured"`, and Band 5B renders `"5B. Volume Capacity (no local volume)"` (`"not measured"`) | — | Closed |
| ~~PR #2 review (R1): Windows Python SLIs judged synthesized PSI while the Windows rules skip it~~ Resolved (R1): a PSI term is skipped where `platform.provenance` marks it synthesized (owner rule "mark them, don't guess"); the SLI's other terms still decide it. Linux kernels without PSI get the same treatment; R3 fixed the one gap, where the IRQ term's provenance still said "proxy" although the model had produced it, so SLI-A4 judged a modelled value | — | Closed |
| ~~Prometheus/VictoriaMetrics rules and the `prometheus` Grafana datasource, including the PR #2 review findings on them (Windows `optional_term` precedence makes A4/A6 good on PSI hosts; A4..A7 always unknown at scrape intervals over ~20 s; a pmproxy outage records no bad minutes; Windows verdict reads OK when commit/filesystem data are missing; Windows B2/A7 socket scope changed; Python and rules define SLI-A1..A3 differently)~~ Resolved (Slice S-4): `optional_term()` in `grafana/slo_rules.py` is wrapped in outer parentheses so `and on(host)` never binds inside `or`; `SLI-A4..A7` `unknown_min` uses `count_over_time(...[2m]) < 1` (supporting `15s–60s` scrape/OTLP intervals); `SLI-A1:unknown_min` and `minute_state()` use `max_over_time(hinv_ncpu[28d])` so a dead `pmproxy` records `unknown_min = 1`; `SLI-A7` removes the `round_trip_rtt <= 250.0` judgement on both OSes per R10; and Windows panel `2A` requires `mem_util_commit_pct` and writable `filesys_full` to be present (else `0` = `UNKNOWN`) | — | Closed |
| ~~History rings advance once per request, not per second: with two clients a "1m" window covers about 30 s, and an idle stretch closes up with no gap~~ Resolved (Slice S-2): `start_sampler(1.0)` advances history rings on a steady `1.0 s` monotonic timer and `view_snapshot()` serves the latest snapshot to all clients without advancing the rings | — | Closed |
| ~~Bridge: a malformed or truncated pmproxy reply (ValueError, http.client.IncompleteRead) escaped `poll_once` and killed the poller while the published status stayed "connected"~~ Resolved (R7): pmproxy is read over http.client without `Connection: close`, which pmproxy 7.1.1 answers in full (urllib's `Connection: close` got replies cut at the first chunk, about 4 KB, which this host's fetch now exceeds); every per-poll failure is published as "unreachable" or "error" with its reason; a connected block older than 3 polls reads "stale"; `collector.close()` (also run when a collector is garbage-collected) stops the poller | — | Closed |
| ~~Bridge (pre-existing): the hostname fallback accepts a same-named Windows pmproxy from WSL when the remote has no machine id~~ Resolved (Slice S-7): `classify_identity()` in `pcp_bridge.py` requires `machineid` agreement whenever the local host has a `machine_id` (returning `"unverified"` if the remote omits `machineid`) | — | Closed |
| ~~`tests/test_pcp_bridge.py` live test skips on any "unreachable" status, an HTTP error reply included (an intermittent "HTTP Error 400" was seen in R1; since R7 the bridge no longer uses urllib and the test passes against the reference host's pmproxy, and with PMHOST_PMPROXY=off it skips as "disabled")~~ Resolved (Slice S-1): `is_connection_failure()` in `tests/_http_harness.py` skips only on transport/connect failure (`ConnectionRefusedError`, `TimeoutError`, `PermissionError`, `OSError`) and fails the test when `pmproxy` returns an HTTP error status (`HTTP 4xx/5xx`) or malformed reply; loopback HTTP tests also include an in-memory socket fallback when the OS sandbox blocks TCP `connect()` (`WinError 10013`) | — | Closed |
| ~~**Holistic "Now and Future Risk" Health — Exposure & Posture Lenses 2–6 (`Host_and_Platform_Health.pptx`):** Extend `pmhost` beyond live Lens 1 (Resource Impact) and baseline Lens 6 checks to evaluate the non-live / slow-moving Exposure Lenses on a low-frequency background cadence (`15m–60m`, persisted in `--state-file`): **Lens 2 Software Currency** (`Current` · `Lagging` · `End of life`, days to EOS/EOL across OS, kernel, and vendored/statically-linked runtimes), **Lens 3 Patch & Security Currency** (`Patched` · `Exposed` · `Critically exposed`, checking pending updates, reboot-pending / deleted shared libraries still mapped in memory, CISA KEV catalog, and ASD Essential Eight `48h`/`2w`/`1m` patch latency SLAs), **Lens 4 Configuration Posture** (`Sound` · `Fragile` · `Hazardous`, linking dirty limits, THP sync defrag, hard cgroup CPU quotas, small listen backlogs, small NIC rings, and missing swap/OOM policy to their downstream Lens 1 impact signals), **Lens 5 Security & Defensiveness** (`Hardened` · `Baseline` · `Weak`, CIS/STIG baseline, approved listeners, MAC/SELinux/AppArmor/VBS, EDR liveness, and per-service cgroup/Job Object blast-radius limits), **Lens 6 Observability Posture** (`Diagnosable` · `Partial` · `Blind`, including Linux journal / Windows Event Log IDs `2004, 129, 153, 4231, 1000, 1002, 6008` on a unified timeline), and the **5-tier Holistic Host Verdict ladder** (`Unknown` $\to$ `Unhealthy` $\to$ `At risk` $\to$ `Watch` $\to$ `Healthy` with the 3 adjustment rules: duration counts, hazardous config amplifies Degraded to Impaired, and blindness caps confidence)~~ Resolved (`BL-POSTURE-1..6`): implemented in `pmhost/posture_collector.py` (`HostPostureEvaluator` with 900 s TTL cache), `pmhost/pcp_catalog.py` (`evaluate_holistic_verdict` with 5-tier ladder and 3 adjustment rules), `pmhost/collector.py` (`result["posture"]`, `result["holistic"]`, stale re-evaluation), and `pmhost/ui/slo.html` (`#holistic-six-lens-strip`) | — | Closed |

