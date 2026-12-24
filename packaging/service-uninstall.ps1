<#
.SYNOPSIS
Non-elevated helper used by the per-user NSIS uninstaller to coordinate privileged service removal.

.DESCRIPTION
QueryService performs a read-only SCM query for gpui-proxy-service:
  exit 0 = service present (state printed), exit 3 = not installed, exit 2 = query failed.

InvokeServiceSetup optionally launches an elevated install/upgrade verb for NSIS opt-in setup.
InvokeUninstall launches sibling gpui-proxy-service-setup.exe --uninstall-service via
Start-Process -Verb RunAs -Wait and verifies both the child exit code and actual SCM removal:
  exit 0    = child exited 0 AND service confirmed absent in SCM
  exit 1223 = UAC elevation cancelled (distinct; service still installed, NOT a complete uninstall)
  exit 25   = elevation launch failed for another reason
  exit 26   = elevated process ran but failed or service is still present in SCM
  exit 64   = invalid installer path (no UAC prompt was invoked)

Never deletes files itself and never claims a complete uninstall when the service remains installed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('QueryService', 'InvokeUninstall', 'InvokeServiceSetup')][string]$Action,
    [string]$InstallerPath = '',
    [ValidateSet('install', 'upgrade')][string]$ServiceVerb = 'upgrade',
    [string]$InstallDir = '',
    [string]$CoreDir = '',
    [switch]$TestMode,
    [ValidateRange(0, 65535)][int]$SimulatedLaunchError = 0,
    [ValidateRange(0, 65535)][int]$SimulatedChildExit = 0,
    [ValidateSet('', 'true', 'false')][string]$SimulatedServiceAfter = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ServiceName = 'gpui-proxy-service'

if (-not ('SvcQueryNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;

public static class SvcQueryNative {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    public static string QueryStateText(string name) {
        IntPtr scm = OpenSCManagerW(null, null, 1);
        if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenServiceW(scm, name, 4);
            if (svc == IntPtr.Zero) return "ERROR:" + Marshal.GetLastWin32Error();
            return "PRESENT";
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }
}
'@
}

function Query-GpService {
    if ($TestMode) { return 'PRESENT' }
    try {
        $r = [SvcQueryNative]::QueryStateText($ServiceName)
        if ($r -eq 'PRESENT') { return 'PRESENT' }
        if ($r -eq 'ERROR:1060') { return 'ABSENT' }
        return 'ERROR:' + $r
    } catch {
        return 'ERROR:' + $_.Exception.Message
    }
}

function Get-GpServiceDetails {
    if ($TestMode) { return [pscustomobject]@{ State = 'Running'; BinaryPath = '' } }
    try {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = '$ServiceName'" -ErrorAction Stop
        if ($null -eq $svc) { return [pscustomobject]@{ State = 'Unknown'; BinaryPath = '' } }
        $bin = [string]$svc.PathName
        if ([string]::IsNullOrWhiteSpace($bin)) { $bin = 'unknown' }
        return [pscustomobject]@{ State = [string]$svc.State; BinaryPath = $bin }
    } catch {
        return [pscustomobject]@{ State = 'Unknown'; BinaryPath = 'unavailable' }
    }
}

function Test-UacCancelException($ErrorRecord) {
    $cur = $ErrorRecord.Exception
    $depth = 0
    while ($null -ne $cur -and $depth -lt 8) {
        if ($cur.PSObject.Properties['NativeErrorCode'] -and [int]$cur.NativeErrorCode -eq 1223) { return $true }
        if (($cur.HResult -band 0xFFFF) -eq 1223) { return $true }
        $cur = $cur.InnerException
        $depth++
    }
    return $false
}

function Test-PathUnderDirectory([string]$Candidate, [string]$Root) {
    if ([string]::IsNullOrWhiteSpace($Candidate) -or [string]::IsNullOrWhiteSpace($Root)) { return $false }
    try {
        $r = [IO.Path]::GetFullPath($Root)
        if (-not $r.EndsWith('\')) { $r += '\' }
        $c = [IO.Path]::GetFullPath($Candidate)
        return $c.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)
    } catch { return $false }
}

if (-not $TestMode -and ($SimulatedLaunchError -ne 0 -or $SimulatedChildExit -ne 0 -or $SimulatedServiceAfter -ne '')) {
    [Console]::Error.WriteLine('Simulated launch parameters are only valid in -TestMode.')
    exit 64
}

if ($Action -eq 'QueryService') {
    $q = Query-GpService
    if ($q -eq 'PRESENT') {
        $details = Get-GpServiceDetails
        [Console]::Out.WriteLine("SERVICE_QUERY present=true state=$($details.State) binaryPath=$($details.BinaryPath)")
        $svcExe = [string]$details.BinaryPath
        if ($svcExe -match '^"([^"]+)"') { $svcExe = $Matches[1] } elseif ($svcExe -match '^(\S+)') { $svcExe = $Matches[1] }
        if ((Test-PathUnderDirectory $svcExe $InstallDir) -or (Test-PathUnderDirectory $svcExe $CoreDir)) {
            [Console]::Error.WriteLine("SERVICE_QUERY_UNSAFE_PATH binaryPath=$svcExe")
            exit 4
        }
        exit 0
    }
    if ($q -eq 'ABSENT') { [Console]::Out.WriteLine('SERVICE_QUERY present=false'); exit 3 }
    [Console]::Error.WriteLine("SERVICE_QUERY_ERROR $q")
    exit 2
}

if ($Action -eq 'InvokeServiceSetup') {
    if (-not $TestMode) {
        if ([string]::IsNullOrWhiteSpace($InstallerPath) -or -not [IO.Path]::IsPathRooted($InstallerPath)) {
            [Console]::Error.WriteLine('InstallerPath must be an absolute path to gpui-proxy-service-setup.exe.')
            exit 64
        }
        $full = [IO.Path]::GetFullPath($InstallerPath)
        if ($full -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFileName($full) -ine 'gpui-proxy-service-setup.exe' -or -not (Test-Path -LiteralPath $full -PathType Leaf)) {
            [Console]::Error.WriteLine("InstallerPath is invalid or missing: $InstallerPath")
            exit 64
        }
        $item = Get-Item -LiteralPath $full -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 64 }
    }
    try {
        if ($TestMode) {
            if ($SimulatedLaunchError -ne 0) { throw (New-Object System.ComponentModel.Win32Exception($SimulatedLaunchError)) }
            $childExit = $SimulatedChildExit
        } else {
            $verbFlag = if ($ServiceVerb -eq 'install') { '--install-service' } else { '--upgrade-service' }
            $p = Start-Process -FilePath $full -ArgumentList @($verbFlag) -Verb RunAs -Wait -PassThru -ErrorAction Stop
            $childExit = [int]$p.ExitCode
        }
    } catch {
        if (Test-UacCancelException $_) { exit 1223 }
        exit 25
    }
    if ($TestMode) { if ($childExit -eq 0) { exit 0 } else { exit 26 } }
    $after = Query-GpService
    if ($childExit -eq 0 -and $after -eq 'PRESENT') { exit 0 }
    exit 26
}

if (-not $TestMode) {
    if ($SimulatedLaunchError -ne 0 -or $SimulatedChildExit -ne 0 -or $SimulatedServiceAfter -ne '') {
        [Console]::Error.WriteLine('Simulated launch parameters are only valid in -TestMode.')
        exit 64
    }
    if ([string]::IsNullOrWhiteSpace($InstallerPath) -or -not [IO.Path]::IsPathRooted($InstallerPath)) {
        [Console]::Error.WriteLine('InstallerPath must be an absolute path to gpui-proxy-service-setup.exe.')
        exit 64
    }
    $full = [IO.Path]::GetFullPath($InstallerPath)
    if (-not $full -or $full -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFileName($full) -ine 'gpui-proxy-service-setup.exe') {
        [Console]::Error.WriteLine("InstallerPath must point to a file named gpui-proxy-service-setup.exe: $full")
        exit 64
    }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        [Console]::Error.WriteLine("gpui-proxy-service-setup.exe not found at $full; service removal not attempted.")
        exit 64
    }
    $item = Get-Item -LiteralPath $full -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        [Console]::Error.WriteLine("InstallerPath is a reparse point and is rejected: $full")
        exit 64
    }
}

if (-not $TestMode) {
    $before = Query-GpService
    if ($before -eq 'ABSENT') {
        [Console]::Out.WriteLine('SERVICE_UNINSTALL_ALREADY_ABSENT servicePresent=false')
        exit 0
    }
    if ($before -ne 'PRESENT') {
        [Console]::Error.WriteLine("SERVICE_UNINSTALL_QUERY_FAILED $before; refusing to claim service removal.")
        exit 26
    }
}

try {
    if ($TestMode) {
        if ($SimulatedLaunchError -ne 0) { throw (New-Object System.ComponentModel.Win32Exception($SimulatedLaunchError)) }
        $childExit = $SimulatedChildExit
        $presentAfter = ($SimulatedServiceAfter -eq 'true')
    } else {
        $p = Start-Process -FilePath $full -ArgumentList @('--uninstall-service') -Verb RunAs -Wait -PassThru -ErrorAction Stop
        $childExit = [int]$p.ExitCode
        $afterQuery = Query-GpService
        if ($afterQuery -eq 'ABSENT') { $presentAfter = $false } elseif ($afterQuery -eq 'PRESENT') { $presentAfter = $true } else { $presentAfter = $true }
    }
} catch {
    if (Test-UacCancelException $_) {
        [Console]::Out.WriteLine('SERVICE_UNINSTALL_UAC_CANCELLED userCancelled=true servicePresent=true completeUninstall=false')
        exit 1223
    }
    [Console]::Error.WriteLine("SERVICE_UNINSTALL_LAUNCH_FAILED completeUninstall=false servicePresent=true error=$($_.Exception.Message)")
    exit 25
}

if ($childExit -eq 0 -and -not $presentAfter) {
    [Console]::Out.WriteLine('SERVICE_UNINSTALL_VERIFIED childExit=0 servicePresent=false completeUninstall=true')
    exit 0
}

if ($childExit -eq 1223) {
    [Console]::Out.WriteLine('SERVICE_UNINSTALL_UAC_CANCELLED childExit=1223 servicePresent=true completeUninstall=false')
    exit 1223
}

[Console]::Error.WriteLine("SERVICE_UNINSTALL_INCOMPLETE childExit=$childExit servicePresent=$($presentAfter.ToString().ToLowerInvariant()) completeUninstall=false; service or binaries remain installed.")
exit 26
