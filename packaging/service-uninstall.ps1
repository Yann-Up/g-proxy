<#
.SYNOPSIS
Non-elevated helper used by the per-user NSIS uninstaller to coordinate privileged service removal.

.DESCRIPTION
QueryService performs a read-only SCM query for gpui-proxy-service (via QueryServiceConfigW):
  exit 0 = service present and binary path resolved outside InstallDir/CoreDir, exit 3 = not installed,
  exit 2 = SCM/config query failed or binary path missing/unparseable (fail closed),
  exit 4 = service binary path resolves under InstallDir/CoreDir (unsafe user-writable location).

InvokeServiceSetup optionally launches an elevated install/upgrade verb for NSIS opt-in setup.
It resolves the pre-elevation user's SID first and passes --authorized-user-sid <SID> with
CommandLineToArgvW-safe quoting so an Over-The-Shoulder (OTS) admin logon never replaces the user.
InvokeUninstall launches sibling gpui-proxy-service-setup.exe --uninstall-service via
Start-Process -Verb RunAs -Wait and verifies both the child exit code and actual SCM removal:
  exit 0    = child exited 0 AND service confirmed absent in SCM
  exit 1223 = UAC elevation cancelled (distinct; service still installed, NOT a complete uninstall)
  exit 25   = elevation launch failed for another reason
  exit 26   = elevated process ran but failed or service is still present in SCM
  exit 27   = pre-elevation user SID could not be resolved (no UAC prompt was invoked)
  exit 64   = invalid installer path or test-only parameter outside -TestMode (no UAC prompt was invoked)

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
    [ValidateSet('', 'true', 'false')][string]$SimulatedServiceAfter = '',
    [string]$SimulatedBinaryPath = $null,
    [switch]$SimulatedConfigQueryFail,
    [string]$SimulatedUserSid = $null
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

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct QUERY_SERVICE_CONFIG {
        public uint dwServiceType;
        public uint dwStartType;
        public uint dwErrorControl;
        public IntPtr lpBinaryPathName;
        public IntPtr lpLoadOrderGroup;
        public uint dwTagId;
        public IntPtr lpDependencies;
        public IntPtr lpServiceStartName;
        public IntPtr lpDisplayName;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryServiceConfigW(IntPtr service, IntPtr buf, uint cbBufSize, out uint bytesNeeded);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr service, uint level, IntPtr buf, uint cbBufSize, out uint bytesNeeded);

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

    private static string StateName(uint state) {
        switch (state) {
            case 1: return "Stopped";
            case 2: return "StartPending";
            case 3: return "StopPending";
            case 4: return "Running";
            case 5: return "ContinuePending";
            case 6: return "PausePending";
            case 7: return "Paused";
            default: return "Unknown(" + state + ")";
        }
    }

    public static string QueryBinaryPathAndState(string name, out string stateText) {
        stateText = "Unknown";
        IntPtr scm = OpenSCManagerW(null, null, 1);
        if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr svc = IntPtr.Zero;
        IntPtr cfgBuf = IntPtr.Zero;
        IntPtr stBuf = IntPtr.Zero;
        try {
            svc = OpenServiceW(scm, name, 0x0001 | 0x0004);
            if (svc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());

            stBuf = Marshal.AllocHGlobal(64);
            for (int i = 0; i < 64; i++) Marshal.WriteByte(stBuf, i, 0);
            uint neededStatus = 0;
            if (!QueryServiceStatusEx(svc, 0, stBuf, 64, out neededStatus)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            stateText = StateName((uint)Marshal.ReadInt32(stBuf, 4));

            uint neededCfg = 0;
            QueryServiceConfigW(svc, IntPtr.Zero, 0, out neededCfg);
            uint firstErr = (uint)Marshal.GetLastWin32Error();
            if (neededCfg == 0) {
                if (firstErr != 122) throw new Win32Exception((int)firstErr);
                neededCfg = 4096;
            }
            uint bufSize = neededCfg;
            cfgBuf = Marshal.AllocHGlobal((int)bufSize);
            if (!QueryServiceConfigW(svc, cfgBuf, bufSize, out neededCfg)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            QUERY_SERVICE_CONFIG cfg = (QUERY_SERVICE_CONFIG)Marshal.PtrToStructure(cfgBuf, typeof(QUERY_SERVICE_CONFIG));
            if (cfg.lpBinaryPathName == IntPtr.Zero) return "";
            string bin = Marshal.PtrToStringUni(cfg.lpBinaryPathName);
            return bin == null ? "" : bin;
        } finally {
            if (stBuf != IntPtr.Zero) Marshal.FreeHGlobal(stBuf);
            if (cfgBuf != IntPtr.Zero) Marshal.FreeHGlobal(cfgBuf);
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
    if ($TestMode) {
        if ($SimulatedConfigQueryFail) {
            return [pscustomobject]@{ State = 'Unknown'; RawBinaryPath = ''; QueryFailed = $true }
        }
        if ($null -ne $SimulatedBinaryPath) {
            return [pscustomobject]@{ State = 'Running'; RawBinaryPath = [string]$SimulatedBinaryPath; QueryFailed = $false }
        }
        return [pscustomobject]@{ State = 'Running'; RawBinaryPath = 'C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe'; QueryFailed = $false }
    }
    try {
        $stateText = ''
        $rawBin = [SvcQueryNative]::QueryBinaryPathAndState($ServiceName, [ref]$stateText)
        return [pscustomobject]@{ State = $stateText; RawBinaryPath = [string]$rawBin; QueryFailed = $false }
    } catch {
        return [pscustomobject]@{ State = 'Unknown'; RawBinaryPath = ''; QueryFailed = $true }
    }
}

function Resolve-ServiceExecutablePath([string]$RawBinaryPath) {
    try {
        if ([string]::IsNullOrWhiteSpace($RawBinaryPath)) { return $null }
        $s = $RawBinaryPath.Trim()
        $candidate = $null
        if ($s.StartsWith('"')) {
            $endQuote = $s.IndexOf('"', 1)
            if ($endQuote -lt 2) { return $null }
            $candidate = $s.Substring(1, $endQuote - 1).Trim()
        } else {
            $bounds = @([regex]::Matches($s, '(?i)\.exe(?=\s|$)'))
            if ($bounds.Count -ne 1) { return $null }
            $candidate = $s.Substring(0, $bounds[0].Index + 4).Trim()
        }
        if ([string]::IsNullOrWhiteSpace($candidate) -or $candidate.Contains('"')) { return $null }

        $fqPattern = '^(?:(?:[A-Za-z]:[\\/])|(?:\\\\[^\\/\s"]+\\[^\\/"]+[\\/]))[^"]+$'
        if ($candidate -notmatch $fqPattern) { return $null }
        if ($candidate.StartsWith('\\?\') -or $candidate.StartsWith('\\.\')) { return $null }
        $full = [IO.Path]::GetFullPath($candidate)
        if ([string]::IsNullOrWhiteSpace($full) -or $full -notmatch $fqPattern) { return $null }
        return $full
    } catch {
        return $null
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

function Format-WindowsQuotedArg([string]$Value) {
    if ($null -eq $Value) { return '""' }
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq '\') {
            $backslashes++
            continue
        }
        if ($ch -eq '"') {
            [void]$sb.Append(('\' * ($backslashes * 2 + 1)))
            [void]$sb.Append('"')
        } else {
            if ($backslashes -gt 0) { [void]$sb.Append(('\' * $backslashes)) }
            [void]$sb.Append($ch)
        }
        $backslashes = 0
    }
    if ($backslashes -gt 0) { [void]$sb.Append(('\' * ($backslashes * 2))) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Format-WindowsArgLine([string[]]$ArgumentList) {
    return (($ArgumentList | ForEach-Object { Format-WindowsQuotedArg ([string]$_) }) -join ' ')
}

function Get-PreElevationUserSid {
    try {
        $raw = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier($raw)
        if ($null -eq $sidObj -or [string]::IsNullOrWhiteSpace($sidObj.Value)) { return $null }
        return [string]$sidObj.Value
    } catch {
        return $null
    }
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

if (-not $TestMode -and ($SimulatedLaunchError -ne 0 -or $SimulatedChildExit -ne 0 -or $SimulatedServiceAfter -ne '' -or $SimulatedConfigQueryFail -or $PSBoundParameters.ContainsKey('SimulatedBinaryPath') -or $PSBoundParameters.ContainsKey('SimulatedUserSid'))) {
    [Console]::Error.WriteLine('Simulated parameters are only valid in -TestMode.')
    exit 64
}

if ($Action -eq 'QueryService') {
    $q = Query-GpService
    if ($q -eq 'PRESENT') {
        $details = Get-GpServiceDetails
        if ($null -eq $details -or $details.QueryFailed) {
            [Console]::Error.WriteLine('SERVICE_QUERY_CONFIG_FAILED present=true; refusing to assume service binary path is outside user directories (fail closed).')
            exit 2
        }
        $svcExe = Resolve-ServiceExecutablePath ([string]$details.RawBinaryPath)
        if ([string]::IsNullOrWhiteSpace($svcExe)) {
            [Console]::Error.WriteLine("SERVICE_QUERY_PATH_PARSE_FAILED present=true; binary path missing or cannot be parsed unambiguously (fail closed).")
            exit 2
        }
        [Console]::Out.WriteLine("SERVICE_QUERY present=true state=$($details.State) binaryPath=$svcExe")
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
    $userSid = Get-PreElevationUserSid
    if ($TestMode -and $PSBoundParameters.ContainsKey('SimulatedUserSid')) {
        $userSid = $SimulatedUserSid
    }
    if ([string]::IsNullOrWhiteSpace($userSid)) {
        [Console]::Error.WriteLine('PRE_ELEVATION_SID_RESOLVE_FAILED refusing to launch service setup without --authorized-user-sid.')
        exit 27
    }
    $verbFlag = if ($ServiceVerb -eq 'install') { '--install-service' } else { '--upgrade-service' }
    $setupArgLine = Format-WindowsArgLine @($verbFlag, '--authorized-user-sid', $userSid)
    if ($TestMode) {
        [Console]::Out.WriteLine("SERVICE_SETUP_PLAN verb=$verbFlag userSid=$userSid argsLine=$setupArgLine")
    }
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
            $p = Start-Process -FilePath $full -ArgumentList $setupArgLine -Verb RunAs -Wait -PassThru -ErrorAction Stop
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
