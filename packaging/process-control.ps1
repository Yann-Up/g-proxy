<#
.SYNOPSIS
Stops only gpui-proxy UI or mihomo processes located under specific install/core directories.

.DESCRIPTION
Used by the NSIS current-user installer and uninstaller. StopUi asks matching gpui-proxy.exe windows
to close so the app can run its normal shutdown (stopping the core and restoring system proxy per
design sections 10.1, 10.2 and 14.2). It never force-kills a non-responsive UI; it exits with code 10
so NSIS can prompt the user to quit from the tray. StopCore terminates orphaned mihomo.exe processes
under the given core directories only. Never touches services or P3 privileged components.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('StopUi', 'StopCore')][string]$Action,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$CoreDir,
    [ValidateRange(1, 120)][int]$GracefulTimeoutSec = 15
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-IsUnderDirectory([string]$CandidatePath, [string]$RootDir) {
    if ([string]::IsNullOrWhiteSpace($CandidatePath) -or [string]::IsNullOrWhiteSpace($RootDir)) {
        return $false
    }
    try {
        $rootFull = [System.IO.Path]::GetFullPath($RootDir)
        if (-not $rootFull.EndsWith('\')) { $rootFull += '\' }
        $candidateFull = [System.IO.Path]::GetFullPath($CandidatePath)
        return $candidateFull.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)
    } catch {
        return $false
    }
}

function Get-MatchingProcesses([string]$ImageName) {
    $installFull = [System.IO.Path]::GetFullPath($InstallDir)
    $coreFull = [System.IO.Path]::GetFullPath($CoreDir)
    $bundledCoreDir = Join-Path $installFull 'resources\core'
    $rows = Get-CimInstance -ClassName Win32_Process -Filter "Name = '$ImageName'" -ErrorAction Stop
    $matched = @()
    foreach ($row in $rows) {
        $exe = $row.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($exe)) { continue }
        if ($ImageName -ieq 'gpui-proxy.exe') {
            if (Test-IsUnderDirectory $exe $installFull) { $matched += $row }
        } else {
            if ((Test-IsUnderDirectory $exe $coreFull) -or (Test-IsUnderDirectory $exe $bundledCoreDir)) {
                $matched += $row
            }
        }
    }
    return $matched
}

$exitCode = 0
try {
    if ($Action -eq 'StopUi') {
        $initial = @(Get-MatchingProcesses 'gpui-proxy.exe')
        foreach ($row in $initial) {
            try {
                $p = Get-Process -Id $row.ProcessId -ErrorAction Stop
                [void]$p.CloseMainWindow()
            } catch {
                # Process may have already exited; polling below re-checks actual state.
            }
        }

        $deadline = (Get-Date).AddSeconds($GracefulTimeoutSec)
        $remaining = @(Get-MatchingProcesses 'gpui-proxy.exe')
        while ($remaining.Count -gt 0 -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
            $remaining = @(Get-MatchingProcesses 'gpui-proxy.exe')
        }

        if ($remaining.Count -gt 0) {
            [Console]::Error.WriteLine("UI_STILL_RUNNING count=$($remaining.Count) installDir=$InstallDir")
            $exitCode = 10
        } else {
            [Console]::Out.WriteLine("PROCESS_CONTROL_OK action=StopUi requested=$($initial.Count)")
        }
    } else {
        $targets = @(Get-MatchingProcesses 'mihomo.exe')
        foreach ($row in $targets) {
            try {
                Stop-Process -Id $row.ProcessId -Force -ErrorAction Stop
            } catch {
                # Re-check by path after stop attempts below.
            }
        }
        $deadline = (Get-Date).AddSeconds(5)
        $remaining = @(Get-MatchingProcesses 'mihomo.exe')
        while ($remaining.Count -gt 0 -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 200
            $remaining = @(Get-MatchingProcesses 'mihomo.exe')
        }
        if ($remaining.Count -gt 0) {
            [Console]::Error.WriteLine("CORE_STILL_RUNNING count=$($remaining.Count)")
            $exitCode = 11
        } else {
            [Console]::Out.WriteLine("PROCESS_CONTROL_OK action=StopCore requested=$($targets.Count)")
        }
    }
} catch {
    [Console]::Error.WriteLine("PROCESS_CONTROL_ERROR $($_.Exception.Message)")
    $exitCode = 1
}

exit $exitCode
