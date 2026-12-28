<#
.SYNOPSIS
Stops only gpui-proxy UI or mihomo processes located under specific install/core directories.

.DESCRIPTION
Used by the NSIS current-user installer and uninstaller. StopUi runs gpui-proxy.exe --exit so the
running app (including a windowless window minimized to the tray) can stop its core and restore
system proxy settings per design sections 10.1, 10.2 and 14.2. It polls the original UI processes
until they exit or GracefulTimeoutSec elapses; it never sends window-close messages and never force-kills
the main UI. -PreviousInstallDir (and the HKCU InstallDir registry value) extend matching to the
previous installation directory before an upgrade changes it. Executable paths are resolved via
Win32_Process, Get-Process and QueryFullProcessImageNameW so elevated same-user processes can be
matched. Same-session gpui-proxy.exe processes whose path remains unresolvable block StopUi with
exit 10 after the --exit attempt rather than being silently ignored. StopCore terminates orphaned
mihomo.exe processes under the given core directories (plus install/core and install/resources\core
for current/previous install dirs) only and never touches services or P3 privileged component paths.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('StopUi', 'StopCore')][string]$Action,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$CoreDir,
    [string]$PreviousInstallDir = '',
    [string]$ExitExePath = '',
    [ValidateRange(1, 120)][int]$GracefulTimeoutSec = 15
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not ('ProcControlNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class ProcControlNative {
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder text, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public static string QueryImagePath(uint processId) {
        uint[] rights = new uint[] { 0x1000, 0x0400 };
        foreach (uint access in rights) {
            IntPtr h = OpenProcess(access, false, processId);
            if (h == IntPtr.Zero) continue;
            try {
                StringBuilder sb = new StringBuilder(32768);
                uint len = (uint)sb.Capacity;
                if (QueryFullProcessImageNameW(h, 0, sb, ref len) && len > 0) {
                    return sb.ToString();
                }
            } finally {
                CloseHandle(h);
            }
        }
        return "";
    }
}
'@
}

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

function Get-NormalizedRootList([string[]]$Paths) {
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Paths) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        try {
            $full = [System.IO.Path]::GetFullPath($p)
            if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
            if (-not ($list | Where-Object { $_.Equals($full, [System.StringComparison]::OrdinalIgnoreCase) })) {
                $list.Add($full)
            }
        } catch { }
    }
    return $list.ToArray()
}

function Get-PreviousInstallDirFromRegistry {
    try {
        $val = [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\gpui-proxy', 'InstallDir', $null)
        if ($val -is [string] -and -not [string]::IsNullOrWhiteSpace([string]$val)) { return [string]$val }
    } catch { }
    return ''
}

function Resolve-ProcessImagePath($Row) {
    $pidValue = [int]$Row.ProcessId
    if ($Row.ExecutablePath -and -not [string]::IsNullOrWhiteSpace([string]$Row.ExecutablePath)) {
        return [string]$Row.ExecutablePath
    }
    try {
        $gp = Get-Process -Id $pidValue -ErrorAction Stop
        if ($gp.Path -and -not [string]::IsNullOrWhiteSpace([string]$gp.Path)) { return [string]$gp.Path }
    } catch { }
    try {
        $nativePath = [ProcControlNative]::QueryImagePath([uint32]$pidValue)
        if ($nativePath) { return $nativePath }
    } catch { }
    return ''
}

$script:InstallRoots = Get-NormalizedRootList @($InstallDir, $PreviousInstallDir, (Get-PreviousInstallDirFromRegistry))
$script:CoreRoots = Get-NormalizedRootList @($CoreDir)
foreach ($r in $script:InstallRoots) {
    $script:CoreRoots = Get-NormalizedRootList (@($script:CoreRoots) + (Join-Path $r 'resources\core') + (Join-Path $r 'core'))
}
$script:CurrentSessionId = (Get-Process -Id $PID).SessionId

function Get-MatchingProcesses([string]$ImageName) {
    $rows = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$ImageName'" -ErrorAction Stop)
    $matched = @()
    foreach ($row in $rows) {
        $exe = Resolve-ProcessImagePath $row
        if ([string]::IsNullOrWhiteSpace($exe)) {
            if ($ImageName -ieq 'gpui-proxy.exe' -and [int]$row.SessionId -eq $script:CurrentSessionId) {
                $matched += [pscustomobject]@{ ProcessId = [int]$row.ProcessId; Path = ''; PathUnresolved = $true }
            }
            continue
        }
        $inScope = $false
        if ($ImageName -ieq 'gpui-proxy.exe') {
            foreach ($r in $script:InstallRoots) {
                if (Test-IsUnderDirectory $exe $r) { $inScope = $true; break }
            }
        } else {
            foreach ($r in $script:CoreRoots) {
                if (Test-IsUnderDirectory $exe $r) { $inScope = $true; break }
            }
        }
        if ($inScope) {
            $matched += [pscustomobject]@{ ProcessId = [int]$row.ProcessId; Path = $exe; PathUnresolved = $false }
        }
    }
    return $matched
}

function Invoke-UiExitCommand([string[]]$PreferredLaunchers, [int]$HelperWaitMs = 15000) {
    $tried = @()
    $lastExit = $null
    $sawSuccess = $false
    $waitMs = [Math]::Min(15000, [Math]::Max(2000, $HelperWaitMs))
    foreach ($launcher in $PreferredLaunchers) {
        if ($tried.Count -ge 6) { break }
        if ([string]::IsNullOrWhiteSpace($launcher)) { continue }
        if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) { continue }
        $full = [System.IO.Path]::GetFullPath($launcher)
        if ($tried | Where-Object { $_.Equals($full, [System.StringComparison]::OrdinalIgnoreCase) }) { continue }
        $tried += $full
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $full
            $psi.Arguments = '--exit'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            try {
                [void]$proc.Start()
                if (-not $proc.WaitForExit($waitMs)) {
                    [Console]::Error.WriteLine("EXIT_COMMAND_TIMEOUT launcher=$full; terminating only the helper process.")
                    try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch { }
                    $lastExit = 1
                } else {
                    $lastExit = [int]$proc.ExitCode
                    if ($lastExit -eq 0) { $sawSuccess = $true } else {
                        [Console]::Error.WriteLine("EXIT_COMMAND_NONZERO launcher=$full exitCode=$lastExit")
                    }
                }
            } finally {
                $proc.Dispose()
            }
        } catch {
            [Console]::Error.WriteLine("EXIT_COMMAND_LAUNCH_FAILED launcher=$full error=$($_.Exception.Message)")
        }
    }
    if ($sawSuccess) { return 0 }
    if ($null -eq $lastExit) { return 1 }
    return $lastExit
}

$exitCode = 0
try {
    if ($Action -eq 'StopUi') {
        $initial = @(Get-MatchingProcesses 'gpui-proxy.exe')
        $exitCmdCode = 0
        if ($initial.Count -gt 0) {
            $launchers = New-Object System.Collections.Generic.List[string]
            foreach ($item in $initial) { if ($item.Path) { $launchers.Add($item.Path) } }
            if ($ExitExePath) { $launchers.Add($ExitExePath) }
            if (-not [string]::IsNullOrWhiteSpace($InstallDir)) { $launchers.Add((Join-Path $InstallDir 'gpui-proxy.exe')) }
            foreach ($r in $script:InstallRoots) { $launchers.Add((Join-Path $r 'gpui-proxy.exe')) }
            $exitCmdCode = Invoke-UiExitCommand $launchers.ToArray() ($GracefulTimeoutSec * 1000)
        }

        $deadline = (Get-Date).AddSeconds($GracefulTimeoutSec)
        $remaining = @(Get-MatchingProcesses 'gpui-proxy.exe')
        while ($remaining.Count -gt 0 -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
            $remaining = @(Get-MatchingProcesses 'gpui-proxy.exe')
        }

        if ($remaining.Count -gt 0) {
            $unresolvedCount = @($remaining | Where-Object { $_.PathUnresolved }).Count
            [Console]::Error.WriteLine("UI_STILL_RUNNING count=$($remaining.Count) unresolvedPath=$unresolvedCount exitCommandExit=$exitCmdCode installDir=$InstallDir")
            $exitCode = 10
        } else {
            [Console]::Out.WriteLine("PROCESS_CONTROL_OK action=StopUi requested=$($initial.Count) exitCommandExit=$exitCmdCode")
        }
    } else {
        $targets = @(Get-MatchingProcesses 'mihomo.exe')
        foreach ($row in $targets) {
            try {
                Stop-Process -Id $row.ProcessId -Force -ErrorAction Stop
            } catch {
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
