# Starting host_stats automatically on Windows

## Overview

[`Register-HostStatsTask.ps1`](./Register-HostStatsTask.ps1) registers, starts, or removes the `host_stats` web server as a Windows Scheduled Task. It serves both apps on `http://127.0.0.1:8765` (`/` and `/slo`), starts automatically at user sign-in (or at system boot with `-AtStartup`), and restarts up to 5 times if the server exits unexpectedly.

## Interface

- `[Register-HostStatsTask.ps1:$TaskName]` (`[string]`, default `"host_stats"`): Scheduled Task name to register, start, or unregister.
- `[Register-HostStatsTask.ps1:$AppDir]` (`[string]`, default `Join-Path $env:LOCALAPPDATA "host-stats\app"`): Dedicated checkout directory containing `host_stats\web_server.py`.
- `[Register-HostStatsTask.ps1:$PythonExe]` (`[string]`, default first `python` on `PATH`): Absolute path to the Python interpreter executable.
- `[Register-HostStatsTask.ps1:$BindHost]` (`[string]`, default `"127.0.0.1"`): Bind address passed to `host_stats.web_server --host`.
- `[Register-HostStatsTask.ps1:$Port]` (`[int]`, default `8765`): TCP port passed to `host_stats.web_server --port`.
- `[Register-HostStatsTask.ps1:$AtStartup]` (`[switch]`): Uses `New-ScheduledTaskTrigger -AtStartup` instead of the default per-user `-AtLogOn -User $env:USERNAME` trigger.
- `[Register-HostStatsTask.ps1:$WithPcpServices]` (`[switch]`): Sets `StartupType = Automatic` and starts installed PCP Windows services (`pmcd`, `pmlogger`, `pmie`, `pmproxy`).
- `[Register-HostStatsTask.ps1:$Unregister]` (`[switch]`): Stops and unregisters `$TaskName` without requiring `$PythonExe` or `$AppDir`.

## Invariants

- `[Register-HostStatsTask.ps1:$ErrorActionPreference]` is set to `"Stop"` so any failed precondition terminates before modifying scheduled tasks or services.
- When `[Register-HostStatsTask.ps1:$Unregister]` is not set, `[Register-HostStatsTask.ps1:$PythonExe]` and `[Register-HostStatsTask.ps1:$WebServerModule]` (`$AppDir\host_stats\web_server.py`) must exist on disk (`Test-Path -LiteralPath`) or the script throws.
- `[Register-HostStatsTask.ps1:$ArgList]` invokes Python with `-u -m host_stats.web_server --host $BindHost --port $Port` from `-WorkingDirectory $AppDir`.
- `[Register-HostStatsTask.ps1:$Settings]` enforces `-AllowStartIfOnBatteries`, `-DontStopIfGoingOnBatteries`, `-StartWhenAvailable`, `-RestartCount 5`, `-RestartInterval (New-TimeSpan -Minutes 1)`, and `-ExecutionTimeLimit ([TimeSpan]::Zero)`.

## Side Effects

- Creates `$env:LOCALAPPDATA\host-stats\logs` (`[Register-HostStatsTask.ps1:$LogDir]`) via `New-Item -ItemType Directory -Force`.
- Mutates Windows Task Scheduler state via `Register-ScheduledTask -Force` and `Start-ScheduledTask` (or `Stop-ScheduledTask` and `Unregister-ScheduledTask -Confirm:$false` under `[Register-HostStatsTask.ps1:$Unregister]`).
- Mutates Windows Service Control Manager state via `Set-Service -StartupType Automatic` and `Start-Service` for `pmcd`, `pmlogger`, `pmie`, and `pmproxy` when `[Register-HostStatsTask.ps1:$WithPcpServices]` is enabled.

## Verification

- Run: `python -m unittest discover -s tests -p "test_*.py" -v`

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
