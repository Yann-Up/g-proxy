<#
.SYNOPSIS
Elevated P3 service/core installer engine invoked by gpui-proxy-service-setup.exe.

.DESCRIPTION
Installs or upgrades gpui-proxy-service.exe and its pinned mihomo.exe into the fixed ProgramFiles
location and protected ProgramData runtime state, with SHA-256 verification against the packaged
manifest, strict DACL/owner/reparse verification, staged same-volume commit and verified rollback.

Service SCM registration always uses the exact quoted fixed binary path
("...gpui-proxy-service.exe") as SERVICE_WIN32_OWN_PROCESS. The UI contract actions are Install,
Repair and Upgrade; Uninstall performs graceful SCM stop (service core + TUN cleanup), verifies the
service core exited and confirms SCM removal before deleting binaries, preserving runtime/user data
by default.

Never run this script non-elevated outside -TestMode. -TestMode requires ProgramFilesRoot,
ProgramDataRoot and MockScmStatePath under the current user's temp directory and never touches real SCM.

Exit codes (also written to -ResultPath as compact JSON and SERVICE_SETUP_RESULT on stdout):
  0    requested action verified complete
  1    unexpected failure before verified success
  20   manifest/payload SHA-256 or size mismatch (nothing touched)
  21   SCM registration has a foreign binary path or non-OWN_PROCESS type (refused on install/repair/upgrade/uninstall)
  22   path/root/ProgramFiles mismatch
  24   concurrent service-setup lock timeout
  30   service stop failed/timed out (binaries unchanged)
  31   service mihomo still running after stop (binaries unchanged)
  40   staging/commit aborted before binary commit; prior state kept
  41   failure after commit with verified rollback to prior state
  42   failure after commit and rollback NOT fully verified (partial state, recovery dirs reported)
  43   aborted before commit but prior running service failed to restart
  50   uninstall: service stop or TUN/core exit cleanup could not be confirmed; service kept
  53   uninstall: DeleteService failed or still pending in SCM after wait; binaries kept
  54   uninstall: service removed from SCM but binary removal incomplete
  64   invalid/test-only parameters rejected (no changes)
  70   not elevated (or non-64-bit PowerShell); nothing touched
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Install', 'Repair', 'Upgrade', 'Uninstall', 'VerifyAcl')]
    [string]$Action,
    [string]$PayloadDir = '',
    [string]$ManifestPath = '',
    [string]$CoreSourceDir = '',
    [string]$FetchCoreScriptPath = '',
    [string]$ProgramFilesRoot = '',
    [string]$ProgramDataRoot = '',
    [string]$AuthorizedUserSid = '',
    [string]$ResultPath = '',
    [string]$MockScmStatePath = '',
    [string]$TargetPath = '',
    [ValidateSet('BinaryDir', 'BinaryFile', 'RuntimeDir', 'RuntimeFile')][string]$AclKind = 'BinaryFile',
    [ValidateRange(1, 300)][int]$StopTimeoutSec = 45,
    [ValidateRange(1, 300)][int]$StartTimeoutSec = 45,
    [ValidateRange(1, 120)][int]$DeleteTimeoutSec = 20,
    [switch]$RemoveServiceData,
    [switch]$TestMode,
    [ValidateSet('None', 'AfterStaging', 'AfterBinaryCommit', 'AfterSettingsCommit', 'AfterScmRegister', 'BeforeServiceStart')]
    [string]$FailAt = 'None'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:ExitCode = 1
$script:Result = $null
$script:IsTestMode = [bool]$TestMode
$script:ServiceName = 'gpui-proxy-service'
$script:ServiceDisplayName = 'gpui-proxy TUN Service'
$script:ServiceExeName = 'gpui-proxy-service.exe'
$script:CoreExeName = 'mihomo.exe'
$script:TrustedWriterSids = @('S-1-5-18', 'S-1-5-32-544')
$script:TestOwnerSid = ''
$script:TrustedOwnerSids = @('S-1-5-18', 'S-1-5-32-544')
$script:LogsDirForResult = ''

$Script:WriteAccessMask = [uint32]0x500D0156
$Script:AncestorUnsafeMask = [uint32]0x50130046

if (-not ('SvcSetupAclNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Text;

public static class SvcSetupAclNative {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor, uint SDRevision, out IntPtr SecurityDescriptor, out uint SecurityDescriptorSize);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint SetNamedSecurityInfoW(
        string pObjectName, uint ObjectType, uint SecurityInfo,
        IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorOwner(
        IntPtr pSecurityDescriptor, out IntPtr pOwner, out bool lpbOwnerDefaulted);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorDacl(
        IntPtr pSecurityDescriptor, out bool lpbDaclPresent, out IntPtr pDacl, out bool lpbDaclDefaulted);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static void ApplySddl(string path, string sddl, bool applyOwner) {
        IntPtr sd = IntPtr.Zero;
        uint size = 0;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out size) || sd == IntPtr.Zero) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSecurityDescriptorToSecurityDescriptor failed");
        }
        try {
            IntPtr owner = IntPtr.Zero;
            bool ownerDefaulted = false;
            bool daclPresent = false;
            IntPtr dacl = IntPtr.Zero;
            bool daclDefaulted = false;
            if (!GetSecurityDescriptorOwner(sd, out owner, out ownerDefaulted)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSecurityDescriptorOwner failed");
            }
            if (!GetSecurityDescriptorDacl(sd, out daclPresent, out dacl, out daclDefaulted)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSecurityDescriptorDacl failed");
            }
            if (!daclPresent || dacl == IntPtr.Zero) {
                throw new InvalidOperationException("Refusing to apply an SDDL without an explicit DACL");
            }
            uint info = 4u | 0x80000000u;
            IntPtr ownerPtr = owner;
            if (applyOwner) {
                info |= 1u;
            } else {
                ownerPtr = IntPtr.Zero;
            }
            uint rc = SetNamedSecurityInfoW(path, 1, info, ownerPtr, IntPtr.Zero, dacl, IntPtr.Zero);
            if (rc != 0) {
                throw new Win32Exception((int)rc, "SetNamedSecurityInfo failed (Win32 " + rc + ") for " + path);
            }
        } finally {
            LocalFree(sd);
        }
    }

    public static void EnablePrivileges() {
        string[] names = new string[] { "SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeSecurityPrivilege" };
        foreach (string name in names) { TryEnable(name); }
    }

    private static void TryEnable(string name) {
        IntPtr token = IntPtr.Zero;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0028, out token)) return;
        try {
            LUID luid;
            if (!LookupPrivilegeValueW(null, name, out luid)) return;
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
            tp.PrivilegeCount = 1;
            tp.Luid = luid;
            tp.Attributes = 2;
            AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        } finally {
            CloseHandle(token);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}

public static class GpScmNative {
    public const uint SC_MANAGER_CONNECT = 0x0001;
    public const uint SC_MANAGER_CREATE_SERVICE = 0x0002;
    public const uint SERVICE_QUERY_CONFIG = 0x0001;
    public const uint SERVICE_CHANGE_CONFIG = 0x0002;
    public const uint SERVICE_QUERY_STATUS = 0x0004;
    public const uint SERVICE_START = 0x0010;
    public const uint SERVICE_STOP = 0x0020;
    public const uint DELETE = 0x00010000;
    public const uint SERVICE_WIN32_OWN_PROCESS = 0x10;
    public const uint SERVICE_AUTO_START = 0x2;
    public const uint SERVICE_ERROR_NORMAL = 0x1;
    public const uint SERVICE_ALL_ACCESS = 0xF01FF;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct QUERY_SERVICE_CONFIGW {
        public uint dwServiceType;
        public uint dwStartType;
        public uint dwErrorControl;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpBinaryPathName;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpLoadOrderGroup;
        public uint dwTagId;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpDependencies;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpServiceStartName;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpDisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SERVICE_STATUS {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SERVICE_STATUS_PROCESS {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint dwDesiredAccess);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateServiceW(
        IntPtr hSCManager, string lpServiceName, string lpDisplayName, uint dwDesiredAccess,
        uint dwServiceType, uint dwStartType, uint dwErrorControl, string lpBinaryPathName,
        string lpLoadOrderGroup, IntPtr lpdwTagId, string lpDependencies,
        string lpServiceStartName, string lpPassword);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ChangeServiceConfigW(
        IntPtr hService, uint dwServiceType, uint dwStartType, uint dwErrorControl,
        string lpBinaryPathName, string lpLoadOrderGroup, IntPtr lpdwTagId,
        string lpDependencies, string lpServiceStartName, string lpPassword, string lpDisplayName);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryServiceConfigW(IntPtr hService, IntPtr lpServiceConfig, uint cbBufSize, out uint pcbBytesNeeded);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr hService, uint InfoLevel, IntPtr lpBuffer, uint cbBufSize, out uint pcbBytesNeeded);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ControlService(IntPtr hService, uint dwControl, ref SERVICE_STATUS lpServiceStatus);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool StartServiceW(IntPtr hService, uint dwNumServiceArgs, IntPtr lpServiceArgVectors);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DeleteService(IntPtr hService);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    private static IntPtr OpenScm(uint access) {
        IntPtr h = OpenSCManagerW(null, null, access);
        if (h == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManagerW failed");
        return h;
    }

    private static IntPtr OpenSvc(IntPtr scm, string name, uint access) {
        IntPtr h = OpenServiceW(scm, name, access);
        if (h == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenServiceW failed");
        return h;
    }

    public static void CreateServiceFixed(string name, string displayName, string quotedBinaryPath, uint startType) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = CreateServiceW(scm, name, displayName, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, startType, SERVICE_ERROR_NORMAL, quotedBinaryPath, null, IntPtr.Zero, null, null, null);
            if (svc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateServiceW failed");
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static void ChangeServiceBinaryPath(string name, string quotedBinaryPath, uint startType) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenSvc(scm, name, SERVICE_CHANGE_CONFIG);
            if (!ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, startType, 0xFFFFFFFFu, quotedBinaryPath, null, IntPtr.Zero, null, null, null, null)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfigW failed");
            }
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static object[] QueryConfig(string name) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenSvc(scm, name, SERVICE_QUERY_CONFIG);
            uint needed = 0;
            QueryServiceConfigW(svc, IntPtr.Zero, 0, out needed);
            if (needed == 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceConfigW size query failed");
            IntPtr buf = Marshal.AllocHGlobal((int)needed);
            try {
                uint needed2 = 0;
                if (!QueryServiceConfigW(svc, buf, needed, out needed2)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceConfigW failed");
                }
                QUERY_SERVICE_CONFIGW cfg = (QUERY_SERVICE_CONFIGW)Marshal.PtrToStructure(buf, typeof(QUERY_SERVICE_CONFIGW));
                return new object[] { cfg.lpBinaryPathName ?? "", cfg.dwServiceType, cfg.dwStartType };
            } finally {
                Marshal.FreeHGlobal(buf);
            }
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static object[] QueryStatus(string name) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenSvc(scm, name, SERVICE_QUERY_STATUS);
            uint needed = 0;
            IntPtr buf = Marshal.AllocHGlobal(64);
            try {
                if (!QueryServiceStatusEx(svc, 0, buf, 64, out needed)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceStatusEx failed");
                }
                SERVICE_STATUS_PROCESS st = (SERVICE_STATUS_PROCESS)Marshal.PtrToStructure(buf, typeof(SERVICE_STATUS_PROCESS));
                return new object[] { st.dwCurrentState, st.dwProcessId, st.dwWin32ExitCode };
            } finally {
                Marshal.FreeHGlobal(buf);
            }
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static void Stop(string name) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenSvc(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS);
            SERVICE_STATUS st = new SERVICE_STATUS();
            if (!ControlService(svc, 1, ref st)) throw new Win32Exception(Marshal.GetLastWin32Error(), "ControlService(STOP) failed");
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static void Start(string name) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenSvc(scm, name, SERVICE_START | SERVICE_QUERY_STATUS);
            if (!StartServiceW(svc, 0, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(), "StartServiceW failed");
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static void Delete(string name) {
        IntPtr scm = OpenScm(SC_MANAGER_CONNECT);
        IntPtr svc = IntPtr.Zero;
        try {
            svc = OpenSvc(scm, name, DELETE);
            if (!DeleteService(svc)) throw new Win32Exception(Marshal.GetLastWin32Error(), "DeleteService failed");
        } finally {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }
}
'@ -ReferencedAssemblies @('System.dll', 'System.Core.dll')
}

if (-not ('SvcSetupConsoleSession' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class SvcSetupConsoleSession {
    [DllImport("kernel32.dll")]
    public static extern uint WTSGetActiveConsoleSessionId();
}
'@
}

function Get-Win32ErrorCode($ErrorRecord) {
    $cur = $ErrorRecord.Exception
    $depth = 0
    while ($null -ne $cur -and $depth -lt 8) {
        if ($cur.PSObject.Properties['NativeErrorCode']) {
            return [int]$cur.NativeErrorCode
        }
        $hr = [int]$cur.HResult
        if ((($hr -band 0xFFFF0000) -eq 0x80070000)) { return ($hr -band 0xFFFF) }
        $cur = $cur.InnerException
        $depth++
    }
    return -1
}

function Read-MockField($Obj, [string]$Name, $Default) {
    if ($null -ne $Obj -and $Obj.PSObject.Properties[$Name] -and $null -ne $Obj.$Name) { return $Obj.$Name }
    return $Default
}

function Read-MockState {
    $path = [IO.Path]::GetFullPath($MockScmStatePath)
    if (-not [IO.File]::Exists($path)) {
        return [ordered]@{
            exists = $false; binaryPath = ''; serviceType = 0; startType = 0
            state = 'Stopped'; processId = 0
            failStop = $false; failStart = $false; failStartOnce = $false; failCreate = $false; failChangeConfig = $false
            failDelete = $false; failDeletePending = $false; failRollbackRestore = $false
        }
    }
    $raw = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8) | ConvertFrom-Json
    return [ordered]@{
        exists = [bool](Read-MockField $raw 'exists' $false)
        binaryPath = [string](Read-MockField $raw 'binaryPath' '')
        serviceType = [int](Read-MockField $raw 'serviceType' 0)
        startType = [int](Read-MockField $raw 'startType' 0)
        state = [string](Read-MockField $raw 'state' 'Stopped')
        processId = [int](Read-MockField $raw 'processId' 0)
        failStop = [bool](Read-MockField $raw 'failStop' $false)
        failStart = [bool](Read-MockField $raw 'failStart' $false)
        failStartOnce = [bool](Read-MockField $raw 'failStartOnce' $false)
        failCreate = [bool](Read-MockField $raw 'failCreate' $false)
        failChangeConfig = [bool](Read-MockField $raw 'failChangeConfig' $false)
        failDelete = [bool](Read-MockField $raw 'failDelete' $false)
        failDeletePending = [bool](Read-MockField $raw 'failDeletePending' $false)
        failRollbackRestore = [bool](Read-MockField $raw 'failRollbackRestore' $false)
    }
}

function Write-MockState($State) {
    $path = [IO.Path]::GetFullPath($MockScmStatePath)
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = Join-Path $dir ('.mock-' + [guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($tmp, ($State | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $path -Force
}

function Convert-ServiceStateText([uint32]$Code) {
    switch ($Code) {
        1 { return 'Stopped' }
        2 { return 'StartPending' }
        3 { return 'StopPending' }
        4 { return 'Running' }
        5 { return 'ContinuePending' }
        6 { return 'PausePending' }
        7 { return 'Paused' }
        default { return "Other:$Code" }
    }
}

function Get-ScmInfo {
    if ($script:IsTestMode) {
        $m = Read-MockState
        if (-not $m.exists) {
            return [pscustomobject]@{ Exists = $false; BinaryPath = ''; ServiceType = [uint32]0; StartType = [uint32]0; State = 'NotInstalled'; ProcessId = [uint32]0 }
        }
        return [pscustomobject]@{
            Exists = $true
            BinaryPath = [string]$m.binaryPath
            ServiceType = [uint32]$m.serviceType
            StartType = [uint32]$m.startType
            State = [string]$m.state
            ProcessId = [uint32]$m.processId
        }
    }
    try {
        $cfg = [GpScmNative]::QueryConfig($script:ServiceName)
    } catch {
        $code = Get-Win32ErrorCode $_
        if ($code -eq 1060) {
            return [pscustomobject]@{ Exists = $false; BinaryPath = ''; ServiceType = [uint32]0; StartType = [uint32]0; State = 'NotInstalled'; ProcessId = [uint32]0 }
        }
        throw "QueryServiceConfigW failed (Win32 $code): $($_.Exception.Message)"
    }
    $st = [GpScmNative]::QueryStatus($script:ServiceName)
    return [pscustomobject]@{
        Exists = $true
        BinaryPath = [string]$cfg[0]
        ServiceType = [uint32]$cfg[1]
        StartType = [uint32]$cfg[2]
        State = (Convert-ServiceStateText ([uint32]$st[0]))
        ProcessId = [uint32]$st[1]
    }
}

function Invoke-ScmCreate([string]$QuotedPath) {
    if ($script:IsTestMode) {
        $m = Read-MockState
        if ($m.failCreate) { throw 'mock CreateServiceW failure' }
        if (-not $m.exists) {
            $m.exists = $true; $m.binaryPath = $QuotedPath; $m.serviceType = 16; $m.startType = 2
            $m.state = 'Stopped'; $m.processId = 0
            Write-MockState $m
        }
        return
    }
    try {
        [GpScmNative]::CreateServiceFixed($script:ServiceName, $script:ServiceDisplayName, $QuotedPath, 2)
    } catch {
        $code = Get-Win32ErrorCode $_
        if ($code -ne 1073) { throw }
    }
}

function Invoke-ScmSetConfig([string]$QuotedPath, [uint32]$StartType = 2) {
    if ($script:IsTestMode) {
        $m = Read-MockState
        if (-not $m.exists) { throw 'mock ChangeServiceConfigW on missing service' }
        if ($m.failChangeConfig) { throw 'mock ChangeServiceConfigW failure' }
        $m.binaryPath = $QuotedPath; $m.serviceType = 16; $m.startType = [int]$StartType
        Write-MockState $m
        return
    }
    try {
        [GpScmNative]::ChangeServiceBinaryPath($script:ServiceName, $QuotedPath, $StartType)
    } catch {
        if ((Get-Win32ErrorCode $_) -ne 0) { throw }
    }
}

function Invoke-ScmStart {
    if ($script:IsTestMode) {
        $m = Read-MockState
        if (-not $m.exists) { throw 'mock StartServiceW on missing service' }
        if ($m.failStart -or $m.failStartOnce) {
            $m.state = 'Stopped'
            if ($m.failStartOnce) { $m.failStartOnce = $false }
            Write-MockState $m
            throw 'mock StartServiceW failure'
        }
        if ($m.state -ne 'Running') { $m.state = 'Running'; $m.processId = 4242; Write-MockState $m }
        return
    }
    try {
        [GpScmNative]::Start($script:ServiceName)
    } catch {
        if ((Get-Win32ErrorCode $_) -ne 1056) { throw }
    }
}

function Invoke-ScmStop {
    if ($script:IsTestMode) {
        $m = Read-MockState
        if (-not $m.exists) { return }
        if ($m.state -eq 'Stopped') { return }
        if ($m.failStop) { throw 'mock ControlService(STOP) failure' }
        $m.state = 'Stopped'; $m.processId = 0
        Write-MockState $m
        return
    }
    try {
        [GpScmNative]::Stop($script:ServiceName)
    } catch {
        $code = Get-Win32ErrorCode $_
        if ($code -ne 1062 -and $code -ne 1061) { throw }
    }
}

function Invoke-ScmDelete {
    if ($script:IsTestMode) {
        $m = Read-MockState
        if (-not $m.exists) { return }
        if ($m.failDelete) { throw 'mock DeleteService failure' }
        if (-not $m.failDeletePending) {
            $m.exists = $false; $m.binaryPath = ''; $m.serviceType = 0; $m.startType = 0; $m.state = 'NotInstalled'; $m.processId = 0
        }
        Write-MockState $m
        return
    }
    try {
        [GpScmNative]::Delete($script:ServiceName)
    } catch {
        $code = Get-Win32ErrorCode $_
        if ($code -ne 1072 -and $code -ne 1060) { throw }
    }
}

function Wait-ScmState([string]$Desired, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ($true) {
        $info = Get-ScmInfo
        if ($Desired -eq 'Absent') {
            if (-not $info.Exists) { return $true }
        } elseif ($info.Exists -and $info.State -eq $Desired) {
            return $true
        }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 200
    }
}

function Test-StrictSid([string]$Sid) {
    if ([string]::IsNullOrWhiteSpace($Sid) -or $Sid.Length -gt 128 -or -not $Sid.StartsWith('S-1-')) { return $false }
    if ($Sid -notmatch '^S-1-[0-9]+(-[0-9]+)+$') { return $false }
    foreach ($part in $Sid.Substring(4).Split('-')) {
        if ($part.Length -gt 1 -and $part.StartsWith('0')) { return $false }
        [uint64]$v = 0
        if (-not [uint64]::TryParse($part, [ref]$v)) { return $false }
        if ($v -gt [uint64][uint32]::MaxValue) { return $false }
    }
    return $true
}

function Test-IsUnderDirectory([string]$Candidate, [string]$RootDir) {
    $c = [IO.Path]::GetFullPath($Candidate).TrimEnd('\')
    $r = [IO.Path]::GetFullPath($RootDir).TrimEnd('\') + '\'
    return $c.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-SafeFixedPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Contains('"') -or $Path.Contains([char]0)) {
        throw "Unsafe path (empty, quote or NUL): $Path"
    }
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path -notmatch '^[A-Za-z]:\\') {
        throw "Path is not an absolute local drive path: $Path"
    }
    if ($Path -match '(^|[\\/])\.\.([\\/]|$)') { throw "Path contains '..': $Path" }
    foreach ($seg in $Path.Substring(3).Split('\')) {
        if ($seg.Length -gt 0 -and ($seg.EndsWith('.') -or $seg.EndsWith(' '))) {
            throw "Path segment has trailing dot or space: $seg"
        }
    }
    $full = [IO.Path]::GetFullPath($Path)
    $norm = $Path.TrimEnd('\')
    if (-not $full.TrimEnd('\').Equals($norm, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path is not canonical: $Path -> $full"
    }
    return $full
}

function Assert-NoReparseChain([string]$Path) {
    $full = Assert-SafeFixedPath $Path
    $root = [IO.Path]::GetPathRoot($full)
    $cur = $root
    $segments = $full.Substring($root.Length).Split('\', [StringSplitOptions]::RemoveEmptyEntries)
    foreach ($seg in $segments) {
        $cur = Join-Path $cur $seg
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse point is not allowed: $cur"
            }
        }
    }
    return $full
}

function Test-UserWritableLocation([string]$Path) {
    $key = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    foreach ($name in @('APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'TEMP', 'TMP')) {
        $v = [Environment]::GetEnvironmentVariable($name)
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        try {
            $r = [IO.Path]::GetFullPath($v).TrimEnd('\')
            if ($key.Equals($r, [StringComparison]::OrdinalIgnoreCase) -or $key.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        } catch { }
    }
    return $false
}

function Get-TrustedOwnerSddlSid {
    if ($script:IsTestMode) { return $script:TestOwnerSid }
    return 'S-1-5-32-544'
}

function Get-SddlForKind([string]$Kind) {
    $owner = Get-TrustedOwnerSddlSid
    $t = if ($script:IsTestMode) { $script:TestOwnerSid } else { $null }
    $dacl = ''
    $inherit = ''
    switch ($Kind) {
        'BinaryDir' {
            $inherit = ';OICI'
            $dacl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)'
        }
        'BinaryFile' { $dacl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)' }
        'RuntimeDir' {
            $inherit = ';OICI'
            $dacl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        }
        'RuntimeFile' { $dacl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)' }
        default { throw "Unknown ACL kind: $Kind" }
    }
    if ($t) {
        $testAce = if ($inherit) { '(A;OICI;FA;;;' + $t + ')' } else { '(A;;FA;;;' + $t + ')' }
        $dacl += $testAce
    }
    return ('O:' + $owner + $dacl)
}

function Apply-ProtectedSddl([string]$Path, [string]$Kind) {
    $isDir = $Kind.EndsWith('Dir')
    if ($isDir) {
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) { New-Item -ItemType Directory -Force -Path $Path | Out-Null }
    } elseif (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Cannot apply file ACL to missing file: $Path"
    }
    [SvcSetupAclNative]::ApplySddl($Path, (Get-SddlForKind $Kind), (-not $script:IsTestMode))
}

function Assert-ProtectedAcl([string]$Path, [string]$Kind) {
    $full = Assert-NoReparseChain $Path
    if (-not (Test-Path -LiteralPath $full)) { throw "ACL target does not exist: $full" }
    $acl = Get-Acl -LiteralPath $full
    $rsd = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.Sddl)
    $flags = [int]$rsd.ControlFlags
    if (($flags -band 0x1000) -eq 0) { throw "ACL is not protected (inherits parent ACEs): $full" }
    if (($flags -band 0x0004) -eq 0 -or $null -eq $rsd.DiscretionaryAcl) { throw "DACL missing or null: $full" }
    $ownerSid = if ($null -ne $rsd.Owner) { $rsd.Owner.Value } else { $null }
    if ([string]::IsNullOrWhiteSpace($ownerSid) -or $script:TrustedOwnerSids -notcontains $ownerSid) {
        throw "Untrusted or missing owner '$ownerSid' on $full"
    }
    foreach ($ace in $rsd.DiscretionaryAcl) {
        $type = [int]$ace.AceType
        if ($type -eq 1 -or $type -eq 2) { continue }
        if (-not ($ace -is [System.Security.AccessControl.CommonAce])) {
            throw "Unsupported non-standard allow ACE type $type on $full"
        }
        $mask = [uint64]$ace.AccessMask -band 0xFFFFFFFFL
        if (($mask -band [uint64]$Script:WriteAccessMask) -eq 0) { continue }
        if ($Kind.EndsWith('File') -and (([int]$ace.AceFlags -band 8) -ne 0)) { continue }
        if ($type -ne 0) { throw "Callback/compound allow ACE with write access on $full" }
        $sid = $ace.SecurityIdentifier.Value
        if ($script:TrustedWriterSids -notcontains $sid) {
            throw "Principal $sid has write-capable access (mask 0x$($mask.ToString('X8')) ) on $full"
        }
    }
    return $true
}

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Get-TextSha256Hex([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Assert-FileHashAndSize([string]$Path, [string]$ExpectedSha256, [int64]$ExpectedSize) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Required file missing: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point file not allowed: $Path" }
    if ($item.Length -ne $ExpectedSize) { throw "Size mismatch for $Path`: expected $ExpectedSize, got $($item.Length)" }
    $actual = Get-Sha256Hex $Path
    if ($actual -ne $ExpectedSha256.ToLowerInvariant()) { throw "SHA-256 mismatch for $Path`: expected $ExpectedSha256, got $actual" }
}

function Move-FileAtomicReplace([string]$Source, [string]$Destination) {
    if ([IO.File]::Exists($Destination)) {
        [IO.File]::Replace($Source, $Destination, [NullString]::Value)
    } else {
        [IO.File]::Move($Source, $Destination)
    }
}

function Write-BytesAtomicProtected([string]$Path, [byte[]]$Bytes, [string]$Kind) {
    $dir = Split-Path -Parent $Path
    $tmp = Join-Path $dir ('.tmp-' + [guid]::NewGuid().ToString('N'))
    try {
        $fs = [IO.FileStream]::new($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
        Apply-ProtectedSddl $tmp $Kind
        Move-FileAtomicReplace $tmp $Path
        Apply-ProtectedSddl $Path $Kind
        Assert-ProtectedAcl $Path $Kind | Out-Null
    } finally {
        if ([IO.File]::Exists($tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Assert-StrictSidOrThrow([string]$Sid) {
    if (-not (Test-StrictSid $Sid)) { throw "Invalid or non-strict SID: '$Sid'" }
}

function Get-TrustedPreservedSid {
    if ($Action -ne 'Repair' -and $Action -ne 'Upgrade') { return $null }
    if ($script:SettingsPath -and (Test-Path -LiteralPath $script:SettingsPath -PathType Leaf)) {
        try {
            Assert-NoReparseChain $script:SettingsPath | Out-Null
            Assert-ProtectedAcl $script:SettingsPath 'RuntimeFile' | Out-Null
            $obj = [IO.File]::ReadAllText($script:SettingsPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $names = @($obj.PSObject.Properties | ForEach-Object { $_.Name })
            $allowed = @('version', 'authorized_user_sid', 'service_version', 'core_sha256')
            if ($names.Count -ne 4) { return $null }
            foreach ($n in $names) { if ($allowed -notcontains $n) { return $null } }
            if ([int]$obj.version -ne 1) { return $null }
            if (-not (Test-StrictSid ([string]$obj.authorized_user_sid))) { return $null }
            if ($null -ne $obj.core_sha256 -and ([string]$obj.core_sha256).ToLowerInvariant() -notmatch '^[0-9a-f]{64}$') { return $null }
            if ($null -eq $obj.service_version -or [string]::IsNullOrWhiteSpace([string]$obj.service_version)) { return $null }
            return [string]$obj.authorized_user_sid
        } catch {
            Write-Warning "Existing settings.json failed path/reparse/ACL/schema validation; refusing to trust its SID ($($_.Exception.Message))."
            return $null
        }
    }
    return $null
}

function Resolve-InteractiveSid {
    if ($AuthorizedUserSid) {
        Assert-StrictSidOrThrow $AuthorizedUserSid
        return $AuthorizedUserSid
    }
    $preserved = Get-TrustedPreservedSid
    if ($preserved) { return $preserved }
    if (-not $script:IsTestMode) {
        try {
            $activeSession = [SvcSetupConsoleSession]::WTSGetActiveConsoleSessionId()
            $explorers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction Stop | Sort-Object { [int]($_.SessionId -ne $activeSession) })
            foreach ($p in $explorers) {
                $r = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop
                if ($r -and $r.PSObject.Properties['Sid'] -and (Test-StrictSid ([string]$r.Sid))) { return [string]$r.Sid }
            }
        } catch {
            Write-Warning "Could not resolve interactive explorer SID ($($_.Exception.Message)); falling back to elevated token SID."
        }
    }
    $cur = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Assert-StrictSidOrThrow $cur
    return $cur
}

function Read-ServiceManifest {
    if ([string]::IsNullOrWhiteSpace($PayloadDir)) { $script:PayloadDir = $PSScriptRoot }
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) { $script:ManifestPath = Join-Path $PayloadDir 'service-manifest.json' }
    if (-not (Test-Path -LiteralPath $script:ManifestPath -PathType Leaf)) { throw "Service manifest not found: $script:ManifestPath" }
    $raw = [IO.File]::ReadAllText([IO.Path]::GetFullPath($script:ManifestPath), [Text.Encoding]::UTF8)
    $m = $raw | ConvertFrom-Json
    if ([int]$m.schemaVersion -ne 1) { throw "Unsupported service manifest schemaVersion: $($m.schemaVersion)" }
    $sv = [string]$m.serviceVersion
    if ([string]::IsNullOrWhiteSpace($sv)) { throw 'Manifest serviceVersion is empty' }
    $pin = ([string]$m.pinnedCoreSha256).ToLowerInvariant()
    if ($pin -notmatch '^[0-9a-f]{64}$') { throw 'Manifest pinnedCoreSha256 is not 64 hex chars' }
    $files = $m.files
    if ($null -eq $files -or $null -eq $files.PSObject.Properties[$script:ServiceExeName] -or $null -eq $files.PSObject.Properties[$script:CoreExeName]) {
        throw "Manifest files must contain $($script:ServiceExeName) and $($script:CoreExeName)"
    }
    $svc = $files.PSObject.Properties[$script:ServiceExeName].Value
    $core = $files.PSObject.Properties[$script:CoreExeName].Value
    $svcSha = ([string]$svc.sha256).ToLowerInvariant()
    $coreSha = ([string]$core.sha256).ToLowerInvariant()
    if ($svcSha -notmatch '^[0-9a-f]{64}$' -or $coreSha -notmatch '^[0-9a-f]{64}$') { throw 'Manifest binary sha256 format invalid' }
    if ($coreSha -ne $pin) { throw "Manifest mihomo.exe sha256 ($coreSha) differs from pinnedCoreSha256 ($pin)" }
    [int64]$svcSize = [int64]$svc.size
    [int64]$coreSize = [int64]$core.size
    if ($svcSize -le 0 -or $coreSize -le 0) { throw 'Manifest binary sizes must be positive' }
    return [pscustomobject]@{
        ServiceVersion = $sv
        CoreSha256 = $coreSha
        CoreSize = $coreSize
        PinnedCoreSha256 = $pin
        MimoVersion = $(if ($m.PSObject.Properties['mihomoVersion']) { [string]$m.mihomoVersion } else { '' })
        ServiceSha256 = $svcSha
        ServiceSize = $svcSize
        Raw = $m
    }
}

function Resolve-VerifiedPayload([object]$Manifest) {
    $svcSrc = Join-Path ([IO.Path]::GetFullPath($PayloadDir)) $script:ServiceExeName
    Assert-FileHashAndSize $svcSrc $Manifest.ServiceSha256 $Manifest.ServiceSize

    $candidates = New-Object System.Collections.ArrayList
    if ($CoreSourceDir) { [void]$candidates.Add((Join-Path $CoreSourceDir $script:CoreExeName)) }
    [void]$candidates.Add((Join-Path ([IO.Path]::GetFullPath($PayloadDir)) $script:CoreExeName))
    if ($CoreSourceDir) {
        $parent = Split-Path -Parent ([IO.Path]::GetFullPath($CoreSourceDir))
        if ($parent) { [void]$candidates.Add((Join-Path $parent $script:CoreExeName)) }
    }
    $coreSrc = $null
    $mismatchNotes = New-Object System.Collections.ArrayList
    foreach ($cand in $candidates) {
        if ([string]::IsNullOrWhiteSpace($cand) -or -not (Test-Path -LiteralPath $cand -PathType Leaf)) { continue }
        try {
            Assert-FileHashAndSize $cand $Manifest.CoreSha256 $Manifest.CoreSize
            $coreSrc = [IO.Path]::GetFullPath($cand)
            break
        } catch {
            [void]$mismatchNotes.Add("$cand -> $($_.Exception.Message)")
        }
    }
    if (-not $coreSrc) {
        if (-not $FetchCoreScriptPath -or -not (Test-Path -LiteralPath $FetchCoreScriptPath -PathType Leaf)) {
            throw "No verified $($script:CoreExeName) found in payload/core source and no fetch-core script available. $($mismatchNotes -join '; ')"
        }
        $fetchDir = Join-Path ([IO.Path]::GetTempPath()) ('gpui-proxy-service-core-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $fetchDir | Out-Null
        try {
            $psExe = (Get-Process -Id $PID).Path
            if ([string]::IsNullOrWhiteSpace($psExe)) { $psExe = 'powershell.exe' }
            $proc = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $FetchCoreScriptPath, '-OutputDir', $fetchDir, '-SkipGeoData', '-TimeoutSec', '300') -Wait -PassThru -WindowStyle Hidden
            if ($proc.ExitCode -ne 0) { throw "fetch-core.ps1 failed with exit code $($proc.ExitCode)" }
            $fetched = Join-Path $fetchDir $script:CoreExeName
            Assert-FileHashAndSize $fetched $Manifest.CoreSha256 $Manifest.CoreSize
            $coreSrc = $fetched
        } finally {
            Remove-Item -LiteralPath $fetchDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return [pscustomobject]@{ ServiceExe = $svcSrc; CoreExe = $coreSrc }
}

function New-ServiceSettingsBytes([string]$Sid, [string]$ServiceVersion, [string]$CoreSha) {
    $obj = [ordered]@{
        version = 1
        authorized_user_sid = $Sid
        service_version = $ServiceVersion
        core_sha256 = $CoreSha
    }
    $json = $obj | ConvertTo-Json -Compress
    return [Text.Encoding]::UTF8.GetBytes($json)
}

function Assert-SettingsFile([string]$Path, [string]$ExpectedSid, [string]$ExpectedVersion, [string]$ExpectedCoreSha) {
    Assert-ProtectedAcl $Path 'RuntimeFile' | Out-Null
    $obj = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
    $names = @($obj.PSObject.Properties | ForEach-Object { $_.Name })
    $allowed = @('version', 'authorized_user_sid', 'service_version', 'core_sha256')
    if ($names.Count -ne 4) { throw "settings.json must have exactly 4 fields, got $($names -join ',')" }
    foreach ($n in $names) { if ($allowed -notcontains $n) { throw "Unexpected field in settings.json: $n" } }
    if ([int]$obj.version -ne 1) { throw 'settings.json version != 1' }
    if ([string]$obj.authorized_user_sid -ne $ExpectedSid) { throw 'settings.json authorized_user_sid mismatch' }
    if ([string]$obj.service_version -ne $ExpectedVersion) { throw 'settings.json service_version mismatch' }
    if (([string]$obj.core_sha256).ToLowerInvariant() -ne $ExpectedCoreSha.ToLowerInvariant()) { throw 'settings.json core_sha256 mismatch' }
}

function Get-ServiceCoreProcessIds {
    $ids = @()
    try {
        $rows = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'mihomo.exe'" -ErrorAction Stop)
        foreach ($row in $rows) {
            $exe = [string]$row.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { continue }
            try {
                if ([IO.Path]::GetFullPath($exe).Equals($script:TargetCorePath, [StringComparison]::OrdinalIgnoreCase)) {
                    $ids += [int]$row.ProcessId
                }
            } catch { }
        }
    } catch {
        throw "Could not enumerate mihomo processes to confirm service core/TUN shutdown: $($_.Exception.Message)"
    }
    return $ids
}

function Wait-ServiceCoreExit([int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ($true) {
        $ids = @(Get-ServiceCoreProcessIds)
        if ($ids.Count -eq 0) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 200
    }
}

function Restore-PreviousState([object]$Before, [hashtable]$BeforeFiles, [byte[]]$BeforeSettingsBytes, [bool]$HadBeforeSettings) {
    $errors = New-Object System.Collections.ArrayList
    $mockFailRestore = $false
    if ($script:IsTestMode) { $mockFailRestore = [bool](Read-MockState).failRollbackRestore }

    try {
        $cur = Get-ScmInfo
        if ($cur.Exists -and $cur.State -eq 'Running') {
            Invoke-ScmStop
            [void](Wait-ScmState 'Stopped' $StopTimeoutSec)
        }
    } catch { [void]$errors.Add("stop new service: $($_.Exception.Message)") }

    if ($mockFailRestore) {
        [void]$errors.Add('injected mock rollback restore failure')
    } else {
        foreach ($name in @($script:ServiceExeName, $script:CoreExeName)) {
            try {
                $target = Join-Path $script:InstallDir $name
                $info = $BeforeFiles[$name]
                if ($info.Existed) {
                    $bak = Join-Path $script:BackupDir $name
                    Assert-FileHashAndSize $bak $info.Sha256 $info.Size
                    $tmp = Join-Path $script:InstallDir ('.restore-' + [guid]::NewGuid().ToString('N') + '.tmp')
                    Copy-Item -LiteralPath $bak -Destination $tmp -Force
                    Apply-ProtectedSddl $tmp 'BinaryFile'
                    Move-FileAtomicReplace $tmp $target
                    Apply-ProtectedSddl $target 'BinaryFile'
                    Assert-ProtectedAcl $target 'BinaryFile' | Out-Null
                    Assert-FileHashAndSize $target $info.Sha256 $info.Size
                } elseif (Test-Path -LiteralPath $target -PathType Leaf) {
                    Remove-Item -LiteralPath $target -Force
                }
            } catch { [void]$errors.Add("restore $name`: $($_.Exception.Message)") }
        }
        try {
            if ($HadBeforeSettings) {
                Write-BytesAtomicProtected $script:SettingsPath $BeforeSettingsBytes 'RuntimeFile'
            } elseif (Test-Path -LiteralPath $script:SettingsPath -PathType Leaf) {
                Remove-Item -LiteralPath $script:SettingsPath -Force
            }
        } catch { [void]$errors.Add("restore settings.json: $($_.Exception.Message)") }

        try {
            if ($Before.Exists) {
                Invoke-ScmSetConfig ([string]$Before.BinaryPath) ([uint32]$Before.StartType)
            } else {
                Invoke-ScmDelete
                if (-not (Wait-ScmState 'Absent' $DeleteTimeoutSec)) { throw 'SCM service still present after rollback delete' }
            }
        } catch { [void]$errors.Add("restore SCM config: $($_.Exception.Message)") }

        try {
            if ($Before.Exists -and $Before.State -eq 'Running') {
                Invoke-ScmStart
                if (-not (Wait-ScmState 'Running' $StartTimeoutSec)) { throw 'prior running service did not restart' }
            } elseif ($Before.Exists) {
                $s = Get-ScmInfo
                if ($s.Exists -and $s.State -eq 'Running') { Invoke-ScmStop; [void](Wait-ScmState 'Stopped' $StopTimeoutSec) }
            }
        } catch { [void]$errors.Add("restore prior running state: $($_.Exception.Message)") }
    }

    if ($errors.Count -gt 0) { return ($errors -join '; ') }
    return ''
}

function Assert-FinalServiceState([string]$ExpectedQuoted, [object]$Manifest, [string]$Sid) {
    $scm = Get-ScmInfo
    if (-not $scm.Exists) { throw 'Final verification: service is not registered in SCM' }
    if ($scm.BinaryPath -cne $ExpectedQuoted) { throw "Final verification: SCM binaryPath '$($scm.BinaryPath)' != expected '$ExpectedQuoted'" }
    if ($scm.ServiceType -ne 16) { throw "Final verification: SCM serviceType $($scm.ServiceType) != 16 (OWN_PROCESS)" }
    if ($scm.State -ne 'Running') { throw "Final verification: service state '$($scm.State)' is not Running" }
    Assert-ProtectedAcl $script:AppDir 'BinaryDir' | Out-Null
    Assert-ProtectedAcl $script:InstallDir 'BinaryDir' | Out-Null
    Assert-ProtectedAcl $script:TargetServicePath 'BinaryFile' | Out-Null
    Assert-ProtectedAcl $script:TargetCorePath 'BinaryFile' | Out-Null
    Assert-FileHashAndSize $script:TargetServicePath $Manifest.ServiceSha256 $Manifest.ServiceSize
    Assert-FileHashAndSize $script:TargetCorePath $Manifest.CoreSha256 $Manifest.CoreSize
    Assert-ProtectedAcl $script:DataDir 'RuntimeDir' | Out-Null
    Assert-ProtectedAcl (Join-Path $script:DataDir 'runtime') 'RuntimeDir' | Out-Null
    Assert-ProtectedAcl (Join-Path $script:DataDir 'providers') 'RuntimeDir' | Out-Null
    Assert-ProtectedAcl (Join-Path $script:DataDir 'logs') 'RuntimeDir' | Out-Null
    Assert-SettingsFile $script:SettingsPath $Sid $Manifest.ServiceVersion $Manifest.CoreSha256
}

function Invoke-ServiceUninstall {
    $scm = Get-ScmInfo
    if ($scm.Exists) {
        $expectedQuoted = '"' + $script:TargetServicePath + '"'
        $fixedPathMatch = ($scm.BinaryPath -ceq $expectedQuoted) -or $scm.BinaryPath.Equals($script:TargetServicePath, [StringComparison]::OrdinalIgnoreCase)
        if ($scm.ServiceType -ne 16 -or -not $fixedPathMatch) {
            $script:Result = New-BaseResult 'failed' "Refusing to stop or delete service '$($script:ServiceName)': SCM registration does not match the fixed service binary path and OWN_PROCESS type (binaryPath='$($scm.BinaryPath)', serviceType=$($scm.ServiceType)). Service and binaries left untouched." -ServiceInstalled $true -ServiceRunning ($scm.State -eq 'Running')
            $script:Result.refusedForeignRegistration = $true
            $script:Result.binariesRemoved = $false
            $script:ExitCode = 21
            return
        }
        if ($scm.State -ne 'Stopped') {
            try {
                Invoke-ScmStop
            } catch {
                $after = Get-ScmInfo
                $script:Result = New-BaseResult 'failed' "Service stop failed; service remains installed (state=$($after.State)): $($_.Exception.Message)" -ServiceInstalled $after.Exists -ServiceRunning ($after.State -eq 'Running')
                $script:ExitCode = 50
                return
            }
            if (-not (Wait-ScmState 'Stopped' $StopTimeoutSec)) {
                $after = Get-ScmInfo
                $script:Result = New-BaseResult 'failed' "Timed out waiting for service stop; service remains installed (state=$($after.State)). Core/TUN cleanup not confirmed." -ServiceInstalled $after.Exists -ServiceRunning ($after.State -ne 'Stopped')
                $script:ExitCode = 50
                return
            }
        }
        if (-not (Wait-ServiceCoreExit 5)) {
            $script:Result = New-BaseResult 'failed' 'Service SCM entry stopped or stop requested, but fixed-path service mihomo.exe is still running; TUN cleanup unconfirmed and service not removed.' -ServiceInstalled $true -ServiceRunning $false
            $script:ExitCode = 50
            return
        }
        try {
            Invoke-ScmDelete
        } catch {
            $script:Result = New-BaseResult 'uninstall_partial' "DeleteService failed; service remains installed: $($_.Exception.Message)" -ServiceInstalled $true -ServiceRunning $false
            $script:ExitCode = 53
            return
        }
        if (-not (Wait-ScmState 'Absent' $DeleteTimeoutSec)) {
            $after = Get-ScmInfo
            $script:Result = New-BaseResult 'deletion_pending' 'Service deletion is still pending (open handles or active process). Binaries left in place; service is still present in SCM and NOT reported as uninstalled.' -ServiceInstalled $true -ServiceRunning ($after.State -eq 'Running')
            $script:Result.deletionPending = $true
            $script:ExitCode = 53
            return
        }
    }

    $fileErrors = New-Object System.Collections.ArrayList
    foreach ($p in @($script:TargetServicePath, $script:TargetCorePath)) {
        try {
            if (Test-Path -LiteralPath $p -PathType Leaf) {
                Assert-NoReparseChain $p | Out-Null
                Remove-Item -LiteralPath $p -Force -ErrorAction Stop
            }
        } catch { [void]$fileErrors.Add("remove $p`: $($_.Exception.Message)") }
    }
    foreach ($pattern in @('.staging-*', '.backup-*')) {
        foreach ($d in @(Get-ChildItem -LiteralPath $script:InstallDir -Force -Directory -Filter $pattern -ErrorAction SilentlyContinue)) {
            if (Test-IsUnderDirectory $d.FullName $script:InstallDir) {
                Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    $serviceDataRemoved = $false
    if ($RemoveServiceData) {
        foreach ($sub in @('runtime', 'providers')) {
            $subPath = Join-Path $script:DataDir $sub
            if (Test-Path -LiteralPath $subPath -PathType Container) {
                Assert-NoReparseChain $subPath | Out-Null
                Remove-Item -LiteralPath $subPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        if (Test-Path -LiteralPath $script:SettingsPath -PathType Leaf) {
            Remove-Item -LiteralPath $script:SettingsPath -Force -ErrorAction SilentlyContinue
        }
        $serviceDataRemoved = (-not (Test-Path -LiteralPath $script:SettingsPath))
    }

    $after = Get-ScmInfo
    if ($fileErrors.Count -gt 0 -or ($after.Exists)) {
        $msg = if ($fileErrors.Count -gt 0) { ($fileErrors -join '; ') } else { 'Service still visible in SCM after removal.' }
        $script:Result = New-BaseResult 'uninstall_partial' $msg -ServiceInstalled $after.Exists -ServiceRunning ($after.State -eq 'Running')
        $script:Result.binariesRemoved = ($fileErrors.Count -eq 0)
        $script:ExitCode = 54
        return
    }

    $script:Result = New-BaseResult 'uninstalled' 'Service stopped, TUN/core shutdown confirmed and SCM registration removed. User data and service runtime data preserved by default.' -ServiceInstalled $false -ServiceRunning $false
    $script:Result.binariesRemoved = $true
    $script:Result.serviceDataPreserved = (-not $serviceDataRemoved)
    $script:ExitCode = 0
}

function New-BaseResult([string]$Status, [string]$Message, [bool]$ServiceInstalled, [bool]$ServiceRunning) {
    $r = [ordered]@{
        action = $Action
        status = $Status
        exitCode = 0
        message = $Message
        serviceInstalled = $ServiceInstalled
        serviceRunning = $ServiceRunning
        rolledBack = $false
        partialInstall = $false
        userDataPreserved = $true
        serviceDataPreserved = $true
        timestampUtc = [DateTime]::UtcNow.ToString('o')
    }
    return $r
}

function Save-Result {
    if ($null -eq $script:Result) {
        $scm = $null
        try { $scm = Get-ScmInfo } catch { }
        $inst = ($null -ne $scm -and $scm.Exists)
        $run = ($inst -and $scm.State -eq 'Running')
        $script:Result = New-BaseResult 'failed' 'Operation terminated without result details.' $inst $run
    }
    $script:Result.exitCode = $script:ExitCode
    $json = $script:Result | ConvertTo-Json -Depth 5 -Compress
    if ($ResultPath) {
        try {
            $dir = Split-Path -Parent $ResultPath
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
            [IO.File]::WriteAllText([IO.Path]::GetFullPath($ResultPath), $json, (New-Object Text.UTF8Encoding($false)))
        } catch { Write-Warning "Could not write ResultPath: $($_.Exception.Message)" }
    }
    if ($script:LogsDirForResult -and (Test-Path -LiteralPath $script:LogsDirForResult -PathType Container)) {
        try {
            $logFile = Join-Path $script:LogsDirForResult 'last-service-setup.json'
            [IO.File]::WriteAllText($logFile, $json + "`r`n", (New-Object Text.UTF8Encoding($false)))
            if ($script:LogsDirForResult -eq (Join-Path $script:DataDir 'logs')) {
                Apply-ProtectedSddl $logFile 'RuntimeFile'
            }
        } catch { }
    }
    [Console]::Out.WriteLine("SERVICE_SETUP_RESULT $json")
}

$script:StageDir = ''
$script:BackupDir = ''
$script:AppDir = ''
$script:InstallDir = ''
$script:TargetServicePath = ''
$script:TargetCorePath = ''
$script:DataRoot = ''
$script:DataDir = ''
$script:SettingsPath = ''
$mutex = $null
$mutexHeld = $false

try {
    if (-not $TestMode -and ($ProgramFilesRoot -or $ProgramDataRoot -or $MockScmStatePath -or $FailAt -ne 'None' -or $Action -eq 'VerifyAcl')) {
        $script:ExitCode = 64
        throw 'Test-only parameters (roots, mock SCM, fault injection, VerifyAcl) are forbidden outside -TestMode.'
    }

    if ($TestMode) {
        $tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
        foreach ($p in @($ProgramFilesRoot, $ProgramDataRoot, $MockScmStatePath)) {
            if ([string]::IsNullOrWhiteSpace($p)) { throw '-TestMode requires ProgramFilesRoot, ProgramDataRoot and MockScmStatePath.' }
            if (-not (Test-IsUnderDirectory $p $tempBase)) { throw "-TestMode path must be inside user temp directory: $p" }
            Assert-NoReparseChain ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($p))) | Out-Null
        }
        $script:TestOwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $script:TrustedWriterSids = @('S-1-5-18', 'S-1-5-32-544', $script:TestOwnerSid)
        $script:TrustedOwnerSids = @('S-1-5-18', 'S-1-5-32-544', $script:TestOwnerSid)
        if ($Action -eq 'VerifyAcl') {
            if (-not $TargetPath -or -not (Test-IsUnderDirectory $TargetPath $tempBase)) {
                throw 'VerifyAcl in -TestMode requires TargetPath inside temp directory.'
            }
            Assert-ProtectedAcl $TargetPath $AclKind | Out-Null
            $script:Result = New-BaseResult 'acl_verified' "ACL verified for $TargetPath ($AclKind)." $false $false
            $script:ExitCode = 0
        }
    } else {
        if (-not [Environment]::Is64BitProcess) { $script:ExitCode = 70; throw 'Elevated service installer must run in 64-bit PowerShell so fixed ProgramFiles paths match the 64-bit service.' }
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $script:ExitCode = 70
            throw 'Elevation required: service install/repair/upgrade/uninstall must run elevated. No service or file changes were made.'
        }
        [SvcSetupAclNative]::EnablePrivileges()
        $ProgramFilesRoot = [Environment]::GetFolderPath('ProgramFiles')
        $ProgramDataRoot = [Environment]::GetFolderPath('CommonApplicationData')
        $envPf = [Environment]::GetEnvironmentVariable('ProgramFiles', 'Process')
        if ($envPf -and -not ([IO.Path]::GetFullPath($envPf).TrimEnd('\')).Equals([IO.Path]::GetFullPath($ProgramFilesRoot).TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
            $script:ExitCode = 22
            throw "ProgramFiles mismatch between machine folder ($ProgramFilesRoot) and process env ($envPf); refusing to install to a path the service will not discover."
        }
        if (Test-UserWritableLocation $ProgramFilesRoot -or Test-UserWritableLocation $ProgramDataRoot) {
            $script:ExitCode = 22
            throw 'Fixed ProgramFiles/ProgramData roots must not be user-writable profile locations.'
        }
    }

    if ($Action -ne 'VerifyAcl') {
        $pfFull = Assert-NoReparseChain $ProgramFilesRoot
        $pdFull = Assert-NoReparseChain $ProgramDataRoot
        $script:AppDir = Join-Path $pfFull 'gpui-proxy'
        $script:InstallDir = Join-Path $script:AppDir 'service'
        $script:TargetServicePath = Join-Path $script:InstallDir $script:ServiceExeName
        $script:TargetCorePath = Join-Path $script:InstallDir $script:CoreExeName
        $script:DataRoot = Join-Path $pdFull 'gpui-proxy'
        $script:DataDir = Join-Path $script:DataRoot 'service'
        $script:SettingsPath = Join-Path $script:DataDir 'settings.json'
        $script:LogsDirForResult = Join-Path $script:DataDir 'logs'
    }

    if ($Action -eq 'VerifyAcl') {
        if ($script:IsTestMode) { Save-Result; exit $script:ExitCode }
        Assert-ProtectedAcl $TargetPath $AclKind | Out-Null
    } elseif ($Action -eq 'Uninstall') {
        Invoke-ServiceUninstall
    } else {
        $mutexName = $(if ($TestMode) { 'Local\' } else { 'Global\' }) + 'gpui-proxy-service-setup-' + (Get-TextSha256Hex $pfFull.ToLowerInvariant()).Substring(0, 16)
        $mutex = New-Object System.Threading.Mutex($false, $mutexName)
        $mutexHeld = $mutex.WaitOne(60000)
        if (-not $mutexHeld) { $script:ExitCode = 24; throw 'Timed out waiting for another service setup instance to finish.' }

        $script:ExitCode = 20
        $manifest = Read-ServiceManifest
        $payload = Resolve-VerifiedPayload $manifest

        $script:ExitCode = 22
        $expectedQuoted = '"' + $script:TargetServicePath + '"'
        $before = Get-ScmInfo
        if ($before.Exists -and -not [string]::IsNullOrWhiteSpace($before.BinaryPath)) {
            $bp = $before.BinaryPath
            $matchesFixed = ($bp -ceq $expectedQuoted) -or $bp.Equals($script:TargetServicePath, [StringComparison]::OrdinalIgnoreCase)
            if (-not $matchesFixed) {
                $script:ExitCode = 21
                throw "Existing SCM service registration points to unexpected binary path '$bp' (expected '$expectedQuoted'). Refusing to overwrite or hijack it."
            }
        }

        $beforeFiles = @{}
        foreach ($name in @($script:ServiceExeName, $script:CoreExeName)) {
            $tp = Join-Path $script:InstallDir $name
            if (Test-Path -LiteralPath $tp -PathType Leaf) {
                $beforeFiles[$name] = @{ Existed = $true; Sha256 = (Get-Sha256Hex $tp); Size = [int64](Get-Item -LiteralPath $tp).Length }
            } else {
                $beforeFiles[$name] = @{ Existed = $false; Sha256 = ''; Size = [int64]0 }
            }
        }
        $hadBeforeSettings = Test-Path -LiteralPath $script:SettingsPath -PathType Leaf
        [byte[]]$beforeSettingsBytes = if ($hadBeforeSettings) { [IO.File]::ReadAllBytes($script:SettingsPath) } else { $null }
        $wasRunning = ($before.Exists -and $before.State -eq 'Running')
        $commitStarted = $false

        try {
            $script:ExitCode = 30
            if ($before.Exists -and $before.State -ne 'Stopped') {
                Invoke-ScmStop
                if (-not (Wait-ScmState 'Stopped' $StopTimeoutSec)) {
                    $sNow = Get-ScmInfo
                    throw "Service did not stop within $StopTimeoutSec s (current state $($sNow.State)). Binaries were not modified."
                }
            }
            if (-not (Wait-ServiceCoreExit 5)) {
                $script:ExitCode = 31
                throw 'Service mihomo.exe is still running after SCM stop; refusing to replace binaries or bypass TUN cleanup.'
            }

            $script:ExitCode = 40
            foreach ($d in @($script:AppDir, $script:InstallDir)) {
                Apply-ProtectedSddl $d 'BinaryDir'
                Assert-ProtectedAcl $d 'BinaryDir' | Out-Null
            }
            foreach ($d in @($script:DataRoot, $script:DataDir, (Join-Path $script:DataDir 'runtime'), (Join-Path $script:DataDir 'providers'), $script:LogsDirForResult)) {
                Apply-ProtectedSddl $d 'RuntimeDir'
                Assert-ProtectedAcl $d 'RuntimeDir' | Out-Null
            }

            $script:StageDir = Join-Path $script:InstallDir ('.staging-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $script:StageDir | Out-Null
            Apply-ProtectedSddl $script:StageDir 'BinaryDir'
            Assert-ProtectedAcl $script:StageDir 'BinaryDir' | Out-Null

            $stagedSvc = Join-Path $script:StageDir $script:ServiceExeName
            $stagedCore = Join-Path $script:StageDir $script:CoreExeName
            Copy-Item -LiteralPath $payload.ServiceExe -Destination $stagedSvc -Force
            Copy-Item -LiteralPath $payload.CoreExe -Destination $stagedCore -Force
            Apply-ProtectedSddl $stagedSvc 'BinaryFile'
            Apply-ProtectedSddl $stagedCore 'BinaryFile'
            Assert-ProtectedAcl $stagedSvc 'BinaryFile' | Out-Null
            Assert-ProtectedAcl $stagedCore 'BinaryFile' | Out-Null
            Assert-FileHashAndSize $stagedSvc $manifest.ServiceSha256 $manifest.ServiceSize
            Assert-FileHashAndSize $stagedCore $manifest.CoreSha256 $manifest.CoreSize

            $sid = Resolve-InteractiveSid
            $settingsBytes = New-ServiceSettingsBytes $sid $manifest.ServiceVersion $manifest.CoreSha256
            $stagedSettings = Join-Path $script:StageDir 'settings.json'
            [IO.File]::WriteAllBytes($stagedSettings, $settingsBytes)
            Apply-ProtectedSddl $stagedSettings 'RuntimeFile'
            Assert-SettingsFile $stagedSettings $sid $manifest.ServiceVersion $manifest.CoreSha256

            if ($FailAt -eq 'AfterStaging') { throw 'Injected fault AfterStaging' }

            $script:BackupDir = Join-Path $script:InstallDir ('.backup-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $script:BackupDir | Out-Null
            Apply-ProtectedSddl $script:BackupDir 'BinaryDir'
            foreach ($name in @($script:ServiceExeName, $script:CoreExeName)) {
                if ($beforeFiles[$name].Existed) {
                    $bak = Join-Path $script:BackupDir $name
                    Copy-Item -LiteralPath (Join-Path $script:InstallDir $name) -Destination $bak -Force
                    Assert-FileHashAndSize $bak $beforeFiles[$name].Sha256 $beforeFiles[$name].Size
                }
            }

            $commitStarted = $true
            foreach ($pair in @(@($stagedSvc, $script:TargetServicePath), @($stagedCore, $script:TargetCorePath))) {
                $tmp = Join-Path $script:InstallDir ('.commit-' + [guid]::NewGuid().ToString('N') + '.tmp')
                Copy-Item -LiteralPath $pair[0] -Destination $tmp -Force
                Apply-ProtectedSddl $tmp 'BinaryFile'
                Move-FileAtomicReplace $tmp $pair[1]
                Apply-ProtectedSddl $pair[1] 'BinaryFile'
                Assert-ProtectedAcl $pair[1] 'BinaryFile' | Out-Null
            }
            Assert-FileHashAndSize $script:TargetServicePath $manifest.ServiceSha256 $manifest.ServiceSize
            Assert-FileHashAndSize $script:TargetCorePath $manifest.CoreSha256 $manifest.CoreSize

            if ($FailAt -eq 'AfterBinaryCommit') { throw 'Injected fault AfterBinaryCommit' }

            Write-BytesAtomicProtected $script:SettingsPath $settingsBytes 'RuntimeFile'
            if ($FailAt -eq 'AfterSettingsCommit') { throw 'Injected fault AfterSettingsCommit' }

            $curScm = Get-ScmInfo
            if (-not $curScm.Exists) {
                Invoke-ScmCreate $expectedQuoted
            } elseif ($curScm.BinaryPath -cne $expectedQuoted -or $curScm.ServiceType -ne 16) {
                Invoke-ScmSetConfig $expectedQuoted 2
            }
            $verifyScm = Get-ScmInfo
            if (-not $verifyScm.Exists -or $verifyScm.BinaryPath -cne $expectedQuoted -or $verifyScm.ServiceType -ne 16) {
                throw "SCM registration verification failed after register/update (binaryPath=$($verifyScm.BinaryPath))."
            }
            if ($FailAt -eq 'AfterScmRegister') { throw 'Injected fault AfterScmRegister' }
            if ($FailAt -eq 'BeforeServiceStart') { throw 'Injected fault BeforeServiceStart' }

            Invoke-ScmStart
            if (-not (Wait-ScmState 'Running' $StartTimeoutSec)) { throw "Service failed to reach Running state within $StartTimeoutSec s." }

            Assert-FinalServiceState $expectedQuoted $manifest $sid

            if ($script:StageDir -and (Test-Path -LiteralPath $script:StageDir)) { Remove-Item -LiteralPath $script:StageDir -Recurse -Force -ErrorAction SilentlyContinue }
            if ($script:BackupDir -and (Test-Path -LiteralPath $script:BackupDir)) { Remove-Item -LiteralPath $script:BackupDir -Recurse -Force -ErrorAction SilentlyContinue }

            $verbDone = switch ($Action) { 'Install' { 'installed' } 'Repair' { 'repaired' } 'Upgrade' { 'upgraded' } default { 'updated' } }
            $script:Result = New-BaseResult 'succeeded' "Service $verbDone and verified: fixed quoted SCM path, SHA-256 and protected ACLs, settings.json and running state confirmed." $true $true
            $script:Result.binaryPath = $expectedQuoted
            $script:Result.serviceSha256 = $manifest.ServiceSha256
            $script:Result.coreSha256 = $manifest.CoreSha256
            $script:Result.serviceVersion = $manifest.ServiceVersion
            $script:Result.aclVerified = $true
            $script:ExitCode = 0
        } catch {
            $originalError = $_.Exception.Message
            $preExit = $script:ExitCode
            if (-not $commitStarted) {
                if ($script:StageDir -and (Test-Path -LiteralPath $script:StageDir) -and (Test-IsUnderDirectory $script:StageDir $script:InstallDir)) {
                    Remove-Item -LiteralPath $script:StageDir -Recurse -Force -ErrorAction SilentlyContinue
                }
                if ($script:BackupDir -and (Test-Path -LiteralPath $script:BackupDir) -and (Test-IsUnderDirectory $script:BackupDir $script:InstallDir)) {
                    Remove-Item -LiteralPath $script:BackupDir -Recurse -Force -ErrorAction SilentlyContinue
                }
                $restartErr = ''
                if ($wasRunning) {
                    try {
                        $curS = Get-ScmInfo
                        if ($curS.Exists -and $curS.State -ne 'Running') {
                            Invoke-ScmStart
                            if (-not (Wait-ScmState 'Running' $StartTimeoutSec)) { $restartErr = 'prior running service failed to return to Running after abort' }
                        }
                    } catch { $restartErr = $_.Exception.Message }
                }
                $after = Get-ScmInfo
                if ($restartErr) {
                    $script:Result = New-BaseResult 'partial' "$originalError. Prior running service restart also failed: $restartErr" $after.Exists ($after.State -eq 'Running')
                    $script:Result.partialInstall = $true
                    $script:ExitCode = 43
                } else {
                    $script:Result = New-BaseResult 'failed_no_change' "Operation aborted before target binary commit; no target binaries or settings were changed. $originalError" $after.Exists ($after.State -eq 'Running')
                    $script:ExitCode = $preExit
                }
            } else {
                $rollbackErr = Restore-PreviousState $before $beforeFiles $beforeSettingsBytes $hadBeforeSettings
                $after = Get-ScmInfo
                if ([string]::IsNullOrWhiteSpace($rollbackErr)) {
                    if ($script:StageDir -and (Test-Path -LiteralPath $script:StageDir)) { Remove-Item -LiteralPath $script:StageDir -Recurse -Force -ErrorAction SilentlyContinue }
                    if ($script:BackupDir -and (Test-Path -LiteralPath $script:BackupDir)) { Remove-Item -LiteralPath $script:BackupDir -Recurse -Force -ErrorAction SilentlyContinue }
                    $script:Result = New-BaseResult 'failed_rolled_back' "Upgrade/install failed and prior verified state was restored (rolledBack=true). Original error: $originalError" $after.Exists ($after.State -eq 'Running')
                    $script:Result.rolledBack = $true
                    $script:ExitCode = 41
                } else {
                    $script:Result = New-BaseResult 'partial' "Operation failed and rollback was NOT fully verified; do not assume service is healthy. Error: $originalError. Rollback errors: $rollbackErr" $after.Exists ($after.State -eq 'Running')
                    $script:Result.partialInstall = $true
                    $script:Result.recoveryBackupDir = $script:BackupDir
                    $script:Result.recoveryStageDir = $script:StageDir
                    $script:ExitCode = 42
                }
            }
        }
    }
} catch {
    $code = $script:ExitCode
    if ($code -eq 0) { $code = 1 }
    $errMsg = $_.Exception.Message
    if ($env:GPUI_PROXY_SETUP_DEBUG -eq '1') { $errMsg = "$errMsg [line $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim()) stack=$($_.ScriptStackTrace)]" }
    $scmInfo = $null
    try { if ($script:ServiceName) { $scmInfo = Get-ScmInfo } } catch { }
    $inst = ($null -ne $scmInfo -and $scmInfo.Exists)
    $run = ($inst -and $scmInfo.State -eq 'Running')
    if ($null -eq $script:Result -or $script:Result.status -eq 'acl_verified') {
        $script:Result = New-BaseResult 'failed' $errMsg $inst $run
        $script:ExitCode = $code
    }
} finally {
    if ($mutexHeld -and $null -ne $mutex) {
        try { $mutex.ReleaseMutex() } catch { }
    }
    if ($null -ne $mutex) { $mutex.Dispose() }
}

Save-Result
exit $script:ExitCode
