# deploy

## Overview

OS service and task registration manifests for running the `host_stats` dual-app web server (`host_stats.web_server`) automatically from an isolated checkout on Windows and Linux.

## Subdirectories & Boundaries

- **windows**: [`./windows/README.md`](./windows/README.md) — PowerShell installer (`[windows/Register-HostStatsTask.ps1:$TaskName]`, `[windows/Register-HostStatsTask.ps1:$AppDir]`, `[windows/Register-HostStatsTask.ps1:$BindHost]`, `[windows/Register-HostStatsTask.ps1:$Port]`, `[windows/Register-HostStatsTask.ps1:$AtStartup]`, `[windows/Register-HostStatsTask.ps1:$WithPcpServices]`, `[windows/Register-HostStatsTask.ps1:$Unregister]`) that registers or removes the `host_stats` Windows Scheduled Task and optionally starts PCP Windows services.
- **linux**: [`./linux/README.md`](./linux/README.md) — `systemd --user` unit (`[linux/host-stats.service:ExecStart]`, `[linux/host-stats.service:WorkingDirectory]`) that runs `/usr/bin/python3 -m host_stats.web_server --host 127.0.0.1 --port 8765` from `%h/.local/share/host-stats/app`.

## Invariants

- Both deployment targets run from a dedicated checkout (`$env:LOCALAPPDATA\host-stats\app` via `[windows/Register-HostStatsTask.ps1:$AppDir]` on Windows; `%h/.local/share/host-stats/app` via `[linux/host-stats.service:WorkingDirectory]` on Linux) rather than an active development working tree.
- Both deployment targets bind strictly to loopback `127.0.0.1:8765` by default (`[windows/Register-HostStatsTask.ps1:$BindHost]`, `[windows/Register-HostStatsTask.ps1:$Port]`, `[linux/host-stats.service:ExecStart]`) with unbuffered Python output (`-u` in `[windows/Register-HostStatsTask.ps1:$ArgList]`, `Environment=PYTHONUNBUFFERED=1` in `[linux/host-stats.service:Environment]`) and bounded restart-on-failure (`-RestartCount 5` in `[windows/Register-HostStatsTask.ps1:$Settings]`, `StartLimitBurst=5` in `[linux/host-stats.service:StartLimitBurst]`).

## Side Effects

- Windows deployment creates `$env:LOCALAPPDATA\host-stats\logs` (`[windows/Register-HostStatsTask.ps1:$LogDir]`), registers/starts or removes the `host_stats` Windows Scheduled Task, and optionally configures `pmcd`, `pmlogger`, `pmie`, and `pmproxy` Windows services when `[windows/Register-HostStatsTask.ps1:$WithPcpServices]` is set.
- Linux deployment runs `host_stats.web_server` under the user's `systemd` instance (`WantedBy=default.target` in `[linux/host-stats.service:WantedBy]`).

## Verification

- Run: `python -m unittest discover -s tests -p "test_*.py" -v`
