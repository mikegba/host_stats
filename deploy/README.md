# deploy

## Overview

OS service and task registration manifests for running the `pmhost` dual-app web server (`pmhost.web_server`) automatically from an isolated checkout on Windows and Linux.

## Subdirectories & Boundaries

- **windows**: [`./windows/README.md`](./windows/README.md) — PowerShell installer (`[windows/Register-PmhostTask.ps1:$TaskName]`, `[windows/Register-PmhostTask.ps1:$AppDir]`, `[windows/Register-PmhostTask.ps1:$BindHost]`, `[windows/Register-PmhostTask.ps1:$Port]`, `[windows/Register-PmhostTask.ps1:$AtStartup]`, `[windows/Register-PmhostTask.ps1:$WithPcpServices]`, `[windows/Register-PmhostTask.ps1:$Unregister]`) that registers or removes the `pmhost` Windows Scheduled Task and optionally starts PCP Windows services.
- **linux**: [`./linux/README.md`](./linux/README.md) — `systemd --user` unit (`[linux/pmhost.service:ExecStart]`, `[linux/pmhost.service:WorkingDirectory]`) that runs `/usr/bin/python3 -m pmhost.web_server --host 127.0.0.1 --port 8765` from `%h/.local/share/pmhost/app`.

## Invariants

- Both deployment targets run from a dedicated checkout (`git clone https://github.com/mikegba/pmhost.git` into `$env:LOCALAPPDATA\pmhost\app` via `[windows/Register-PmhostTask.ps1:$AppDir]` on Windows, or into `~/.local/share/pmhost/app` via `[linux/pmhost.service:WorkingDirectory]` on Linux, as step-by-step documented in [`./windows/README.md`](./windows/README.md) and [`./linux/README.md`](./linux/README.md)) rather than an active development working tree.
- Both deployment targets bind strictly to loopback `127.0.0.1:8765` by default (`[windows/Register-PmhostTask.ps1:$BindHost]`, `[windows/Register-PmhostTask.ps1:$Port]`, `[linux/pmhost.service:ExecStart]`) with unbuffered Python output (`-u` in `[windows/Register-PmhostTask.ps1:$ArgList]`, `Environment=PYTHONUNBUFFERED=1` in `[linux/pmhost.service:Environment]`) and bounded restart-on-failure (`-RestartCount 5` in `[windows/Register-PmhostTask.ps1:$Settings]`, `StartLimitBurst=5` in `[linux/pmhost.service:StartLimitBurst]`).

## Side Effects

- Windows deployment creates `$env:LOCALAPPDATA\pmhost\logs` (`[windows/Register-PmhostTask.ps1:$LogDir]`), registers/starts or removes the `pmhost` Windows Scheduled Task, and optionally configures `pmcd`, `pmlogger`, `pmie`, and `pmproxy` Windows services when `[windows/Register-PmhostTask.ps1:$WithPcpServices]` is set.
- Linux deployment runs `pmhost.web_server` under the user's `systemd` instance (`WantedBy=default.target` in `[linux/pmhost.service:WantedBy]`).

## Verification

- Run: `python -m unittest discover -s tests -p "test_*.py" -v`
