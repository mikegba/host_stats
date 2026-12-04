# host_stats — Glanceable Windows System & Socket Telemetry

`host_stats` is a lightweight, high-density system monitor for Windows 10/11 inspired by the visual philosophy of glanceable menu-bar micro-widgets and click-to-expand diagnostic popovers—purpose-built from scratch for the Windows NT kernel and Performance Co-Pilot (PCP).

> **Clean-Room Implementation:** `host_stats` is 100% original code written specifically for Windows (`ntdll`, `iphlpapi`, `psapi`, `powrprof`, `pdh`, and optional PCP `pmproxy` integration). It shares zero code with `exelban/stats`.

---

## Visual Philosophy & Architecture

Windows 11 lacks a native equivalent to macOS menu-bar micro-widgets because classic `IDeskBand` taskbar bands were removed in Windows 11 and system tray icons are constrained to `16x16` squares hidden in an overflow flyout. `host_stats` solves this with a **Two-Tier Progressive Disclosure UI**:

1. **Tier 1 — Glanceable Micro-Widget Strip (Always-on-Top Dockable Pill):**
   A compact, borderless, draggable dark pill (`36px` tall) that docks at the top-right screen edge or above the Windows 11 taskbar, displaying 5 independent visual primitives:
   - **CPU:** Mini rolling sparkline + per-core vertical bar equalizer + utilization `%`.
   - **RAM:** Circular arc ring gauge + physical memory `%` + commit pressure dot.
   - **Disk:** Activity bar + stacked `R` / `W` throughput (`KB/s` or `MB/s`).
   - **Net:** Dual directional arrows (`▼ RX` / `▲ TX`) + live packet activity sparkline.
   - **PSI (Pressure):** 4-bar stall equalizer (`CPU`, `MEM`, `I/O`, `IRQ`) + kernel health badge.

2. **Tier 2 — Click-to-Expand Diagnostic Popover Flyouts:**
   Clicking any module in the strip opens an anchored diagnostic card (`380px` wide) tailored to that subsystem:
   - **CPU Flyout:** User / Kernel / DPC+ISR breakdown, 60s rolling area chart, per-logical-core load + MHz clock bars, kernel timer resolution (`100ns`), load averages (`1m / 5m / 15m`), and Top CPU processes.
   - **Memory Flyout:** Physical vs. Commit charge rings, Windows Memory Page List breakdown (*In-Use*, *Standby Cache*, *Modified*, *Free*), Non-Paged/Paged Pool usage, Kernel Memory Resource Notification watermarks, and Top RSS processes.
   - **Disk Flyout:** Read/Write 60s throughput chart, mounted volume capacity bars (`NTFS`/`ReFS`), and I/O stall latency.
   - **Network & Sockets Flyout:** RX/TX 60s throughput chart, active NIC link speed/MTU/drops, and a **live Per-Socket TCP table** (owning process, PID, local/remote endpoint, TCP state, and RFC 4898 ESTATS RTT when elevated).
   - **PSI Pressure Flyout:** Full Linux-equivalent Pressure Stall Information (`10s`, `1m`, `5m` EWMA stall percentages for `cpu.some`, `memory.some`, `memory.full`, `io.some`, `io.full`, `irq.full`) + live health diagnostics.

---

## Dual-Engine Telemetry Backend

`host_stats` uses a hybrid collector (`host_stats/collector.py`):
- **Standalone Native Win32/NT Engine (Zero Dependencies):** Calls `NtQuerySystemInformation` (`SystemProcessorPerformanceInformation`, `SystemPerformanceInformation`), `NtQueryTimerResolution`, `GlobalMemoryStatusEx`, `GetPerformanceInfo`, `CallNtPowerInformation`, `GetDiskFreeSpaceExW`, `GetIfTable2`, and `GetExtendedTcpTable` directly via `ctypes`. Works out-of-the-box with zero external services required.
- **PCP `pmproxy` Bridge (Automatic Enrichment):** When local PCP `pmproxy` (`http://127.0.0.1:44322`) is reachable, `host_stats` automatically enriches its dataset with `pmda_windows` (Domain 90) and `pmda_sockets` (Domain 154) metrics, including per-socket RFC 4898 TCP ESTATS and `pmie` alert status.

---

## Quick Start

### 1. Launch the Native Desktop Pill & Flyout App (`tkinter`)
```powershell
python -m host_stats.app
```
- **Click any module** (`CPU`, `RAM`, `DISK`, `NET`, `PSI`) on the pill bar to open/close its diagnostic popover.
- **Drag the grip (`⋮⋮`)** on the left edge of the pill to reposition it anywhere on screen.
- **Right-click** the pill to toggle Always-on-Top, switch between Top-Right / Bottom-Right docking presets, or exit.

### 2. Launch the Local Web Dashboard + JSON Telemetry Server
```powershell
python -m host_stats.web_server --port 8765
```
Open `http://127.0.0.1:8765` in any browser (or launch as a frameless Edge/Chrome `--app=http://127.0.0.1:8765` window).
