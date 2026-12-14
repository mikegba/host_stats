# Starting host_stats automatically on Windows

[`Register-HostStatsTask.ps1`](Register-HostStatsTask.ps1) registers and starts the `host_stats` web server as a Windows Scheduled Task. It serves both apps on `http://127.0.0.1:8765` (`/` and `/slo`), starts automatically at user sign-in (or at system boot with `-AtStartup`), and restarts up to 5 times if the server exits unexpectedly.

## Requirements

- Windows 10 / Windows 11 or Windows Server 2019+.
- Python 3.12 or later on `PATH` (or passed via `-PythonExe`). `host_stats` uses only the Python standard library.
- Optional: Performance Co-Pilot for Windows (`pcp-7.2.x-1.msi`) if you want `pmproxy` enrichment (`http://127.0.0.1:44322`) and `pmda_windows` / `pmda_etw` / `pmda_sockets` live PMDA metrics.

## Install

Like the Linux systemd unit (`deploy/linux/host-stats.service`), the scheduled task runs a dedicated checkout at `$env:LOCALAPPDATA\host-stats\app`, not your active development working tree, so a branch switch or an unfinished edit never reaches the running dashboards.

Either clone the repository there:

```powershell
git clone https://github.com/mikegba/host_stats.git "$env:LOCALAPPDATA\host-stats\app"
```

or, from an existing clone, add a detached worktree fixed at `main`:

```powershell
git worktree add --detach "$env:LOCALAPPDATA\host-stats\app" main
```

Then register and start the task (no administrator privileges required for the default per-user `@AtLogOn` trigger):

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\Register-HostStatsTask.ps1
```

To register the task to start at system boot before sign-in (and optionally enable and start the PCP `pmcd`, `pmlogger`, `pmie`, and `pmproxy` Windows services), run from an elevated PowerShell prompt:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\Register-HostStatsTask.ps1 -AtStartup -WithPcpServices
```

Check that it is serving:

```powershell
Get-ScheduledTask -TaskName host_stats | Get-ScheduledTaskInfo
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/api/stats).StatusCode   # 200
```

## Operate

- **Status & Last Run Result:** `Get-ScheduledTask -TaskName host_stats | Get-ScheduledTaskInfo`
- **Restart after updating `$env:LOCALAPPDATA\host-stats\app`:**
  ```powershell
  git -C "$env:LOCALAPPDATA\host-stats\app" fetch origin
  git -C "$env:LOCALAPPDATA\host-stats\app" checkout --detach origin/main
  Stop-ScheduledTask -TaskName host_stats
  Start-ScheduledTask -TaskName host_stats
  ```
- **Stop and unregister:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\deploy\windows\Register-HostStatsTask.ps1 -Unregister
  ```

The SLO history is held in memory. A restart or reboot starts the 24-hour window empty, and the Unknown Share reads high until the window has filled.
