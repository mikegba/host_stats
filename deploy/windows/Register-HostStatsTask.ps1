<#
.SYNOPSIS
    Registers or removes the host_stats Windows Scheduled Task (and optional PCP services)
    so the host_stats web server (http://127.0.0.1:8765/) starts automatically at sign-in / boot.

.DESCRIPTION
    Mirrors deploy/linux/host-stats.service on Windows:
    - Runs from an isolated checkout ($env:LOCALAPPDATA\host-stats\app by default), not a
      development working tree, so branch switches or unfinished edits never reach the
      running dashboards.
    - Binds strictly to 127.0.0.1:8765 (or -BindHost / -Port) with PYTHONUNBUFFERED=1.
    - Configures Task Scheduler restart-on-failure (up to 5 retries, 1-minute interval).
    - Optionally enables and starts installed Performance Co-Pilot Windows services
      (pmcd, pmlogger, pmie, pmproxy) when -WithPcpServices is specified.
#>
[CmdletBinding()]
param(
    [string]$TaskName = "host_stats",
    [string]$AppDir = (Join-Path $env:LOCALAPPDATA "host-stats\app"),
    [string]$PythonExe = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1),
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8765,
    [switch]$AtStartup,
    [switch]$WithPcpServices,
    [switch]$Unregister
)

$ErrorActionPreference = "Stop"

if ($Unregister) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'."
    } else {
        Write-Host "Scheduled task '$TaskName' is not registered."
    }
    return
}

if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe)) {
    throw "Python executable not found. Pass -PythonExe C:\path\to\python.exe."
}

$WebServerModule = Join-Path $AppDir "host_stats\web_server.py"
if (-not (Test-Path -LiteralPath $WebServerModule)) {
    throw "Checkout not found at '$AppDir' (expected '$WebServerModule'). See deploy/windows/README.md."
}

$LogDir = Join-Path $env:LOCALAPPDATA "host-stats\logs"
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

$ArgList = "-u -m host_stats.web_server --host $BindHost --port $Port"
$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument $ArgList -WorkingDirectory $AppDir
$Trigger = if ($AtStartup) {
    New-ScheduledTaskTrigger -AtStartup
} else {
    New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
}
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 5 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "host_stats host health and SLO dashboards (http://${BindHost}:${Port})" `
    -Force | Out-Null

if ($WithPcpServices) {
    foreach ($svc in @("pmcd", "pmlogger", "pmie", "pmproxy")) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Set-Service -Name $svc -StartupType Automatic
            if ($s.Status -ne "Running") {
                Start-Service -Name $svc
            }
            Write-Host "Enabled and started PCP service '$svc'."
        }
    }
}

Start-ScheduledTask -TaskName $TaskName
Write-Host "Registered and started scheduled task '$TaskName' -> http://${BindHost}:${Port}/ (checkout: $AppDir)"
