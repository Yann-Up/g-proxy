<#
.SYNOPSIS
Automated safety and functionality tests for gpui-proxy packaging in temporary directories.

.DESCRIPTION
Never installs or uninstalls on the host machine and never touches real HKCU uninstall/Run keys,
real shortcuts, or real %APPDATA%/%LOCALAPPDATA% application folders. NSIS installers are compiled
and verified non-executingly (PE headers, NSIS overlay marker, size limit, build metadata hashes).
Executable helper scripts (sync-core.ps1 and process-control.ps1) run against isolated temp paths and
synthetic fixture processes. Legacy service-setup.ps1/.nsi tests run only while those files exist; native
gpui-proxy-service-setup.exe contract tests are mandatory and never pass --elevate or touch real SCM/UAC.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = '',
    [string]$MakensisPath = '',
    [string]$CoreDir = '',
    [string]$BinaryPath = '',
    [string]$BuiltInstallerPath = '',
    [string]$ServiceBinaryPath = '',
    [string]$ServiceSetupBinaryPath = '',
    [string]$PinsPath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $RepoRoot) { $RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..')) }
$RepoRoot = [System.IO.Path]::GetFullPath($RepoRoot)
. (Join-Path $RepoRoot 'scripts\lib\core-utils.ps1')
if ([string]::IsNullOrWhiteSpace($PinsPath)) { $PinsPath = Join-Path $RepoRoot 'packaging\core-pins.json' }
$script:CorePins = Read-CorePins -PinsPath $PinsPath
$script:GeoSourceBaseUrl = ([string]$script:CorePins.geo.sourceBaseUrl).TrimEnd('/')

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('gpui-proxy-pkg-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $script:TempRoot | Out-Null

$script:Passed = 0
$script:Failed = 0
$script:Skipped = 0
$script:Failures = New-Object System.Collections.ArrayList
$script:FixturePids = New-Object System.Collections.ArrayList

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "Assert failed: $Message" }
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -ne $Actual) {
        throw "Assert equal failed: $Message (expected='$Expected', actual='$Actual')"
    }
}

function Invoke-TestCase([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:Passed++
        [Console]::Out.WriteLine("[PASS] $Name")
    } catch {
        $script:Failed++
        $msg = $_.Exception.Message
        [void]$script:Failures.Add("${Name}: $msg")
        [Console]::Out.WriteLine("[FAIL] $Name -> $msg")
    }
}

function Invoke-ChildScript {
    param(
        [string]$ScriptPath,
        [string[]]$ExtraArgs = @(),
        [int]$TimeoutSec = 180,
        [string]$WorkingDirectory = ''
    )
    $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe)) { $psExe = (Get-Command powershell.exe).Source }
    $allArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + $ExtraArgs
    $parts = foreach ($a in $allArgs) {
        if ($a -eq '' -or $a -match '[\s"]') {
            $needsTrailingEscape = $a.EndsWith('\')
            $escaped = $a.Replace('"', '\"')
            if ($needsTrailingEscape) { $escaped += '\' }
            '"' + $escaped + '"'
        } else { $a }
    }
    $argLine = ($parts -join ' ')

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = $argLine
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            throw "Child script timed out after $TimeoutSec s: $ScriptPath"
        }
        $code = $proc.ExitCode
        if ($null -eq $code) { throw "Failed to read child exit code for $ScriptPath" }
        return [pscustomobject]@{
            ExitCode = [int]$code
            StdOut   = $outTask.Result
            StdErr   = $errTask.Result
        }
    } finally {
        $proc.Dispose()
    }
}

function Invoke-SilentSyntheticExe([string]$Path, [int]$TimeoutSec = 30) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Path
    $psi.Arguments = '/S'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = Split-Path -Parent $Path
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    try {
        [void]$p.Start()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            throw "Timed out running synthetic NSIS probe $Path"
        }
        return [int]$p.ExitCode
    } finally {
        $p.Dispose()
    }
}

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function New-StubPeExe([string]$Path, [int]$Seed = 1) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    $bytes = New-Object byte[] 1024
    $rng = New-Object System.Random($Seed)
    $rng.NextBytes($bytes)
    $bytes[0] = 0x4D
    $bytes[1] = 0x5A
    $bytes[0x3C] = 0x80
    $bytes[0x3D] = 0
    $bytes[0x3E] = 0
    $bytes[0x3F] = 0
    $bytes[0x80] = 0x50
    $bytes[0x81] = 0x45
    $bytes[0x82] = 0
    $bytes[0x83] = 0
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Write-TestGeoProvenance([string]$Dir, [string]$BaseUrl = '') {
    $base = if ([string]::IsNullOrWhiteSpace($BaseUrl)) { $script:GeoSourceBaseUrl } else { $BaseUrl }
    $files = [ordered]@{}
    foreach ($name in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        $p = Join-Path $Dir $name
        $files[$name] = [ordered]@{
            sha256 = (Get-Sha256Hex $p)
            size = [int64](Get-Item -LiteralPath $p -Force).Length
            url = "$base/$name"
            verifiedBy = 'test-fixture'
        }
    }
    $obj = [ordered]@{ schemaVersion = 1; sourceBaseUrl = $base; files = $files }
    [IO.File]::WriteAllText((Join-Path $Dir 'geo-provenance.json'), ($obj | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
}

function New-TestCoreSource([string]$Dir, [string]$Seed) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $sizes = @{ 'mihomo.exe' = 65536; 'geoip.metadb' = 16384; 'geosite.dat' = 12288; 'country.mmdb' = 8192 }
    foreach ($k in $sizes.Keys) {
        $bytes = New-Object byte[] $sizes[$k]
        $rng = New-Object System.Random(($Seed.GetHashCode() -bxor $k.GetHashCode()))
        $rng.NextBytes($bytes)
        [System.IO.File]::WriteAllBytes((Join-Path $Dir $k), $bytes)
    }
}

function Write-TestManifest([string]$SourceDir, [string]$ManifestPath) {
    $files = [ordered]@{}
    foreach ($name in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        $p = Join-Path $SourceDir $name
        $files[$name] = [ordered]@{ sha256 = (Get-Sha256Hex $p); size = [int64](Get-Item -LiteralPath $p).Length }
    }
    $obj = [ordered]@{ schemaVersion = 1; mihomoVersion = 'test'; files = $files }
    [System.IO.File]::WriteAllText($ManifestPath, ($obj | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
}

function Get-TargetHashes([string]$TargetDir) {
    $h = @{}
    foreach ($name in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        $p = Join-Path $TargetDir $name
        $h[$name] = if (Test-Path -LiteralPath $p) { Get-Sha256Hex $p } else { '' }
    }
    return $h
}

function Assert-NoLeftoverSyncArtifacts([string]$TargetDir) {
    $leftovers = @(Get-ChildItem -LiteralPath $TargetDir -Force | Where-Object {
        $_.Name -like '.staging-*' -or $_.Name -like '.tmp-*' -or $_.Name -eq 'core-sync-intent.json' -or $_.Name -like '*.part'
    })
    Assert-Equal 0 $leftovers.Count "TargetDir must have no leftover staging/tmp/intent/part files in $TargetDir"
}

$syncScript = Join-Path $RepoRoot 'packaging\sync-core.ps1'
$procScript = Join-Path $RepoRoot 'packaging\process-control.ps1'
$nsiScriptPath = Join-Path $RepoRoot 'packaging\nsis\gpui-proxy.nsi'
$serviceNsiScriptPath = Join-Path $RepoRoot 'packaging\nsis\gpui-proxy-service-setup.nsi'
$serviceSetupScript = Join-Path $RepoRoot 'packaging\service-setup.ps1'
$serviceUninstallScript = Join-Path $RepoRoot 'packaging\service-uninstall.ps1'
$packageScript = Join-Path $RepoRoot 'scripts\package.ps1'

Invoke-TestCase 'SyncCore: fresh sync into path with spaces/unicode and manifest record' {
    $src = Join-Path $script:TempRoot 'sync fresh\source + data'
    $dst = Join-Path $script:TempRoot 'sync fresh\target 数据 dir'
    New-TestCoreSource $src 'v1'
    $manifest = Join-Path $src 'manifest.json'
    Write-TestManifest $src $manifest
    $r = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $manifest)
    Assert-Equal 0 $r.ExitCode "sync exit code: $($r.StdOut) $($r.StdErr)"
    foreach ($name in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        Assert-Equal (Get-Sha256Hex (Join-Path $src $name)) (Get-Sha256Hex (Join-Path $dst $name)) "hash for $name"
    }
    Assert-True (Test-Path -LiteralPath (Join-Path $dst 'core-manifest.json')) 'committed core-manifest.json written'
    Assert-NoLeftoverSyncArtifacts $dst
}

Invoke-TestCase 'SyncCore: idempotent second run skips all matching files and preserves mtimes' {
    $src = Join-Path $script:TempRoot 'sync-idem\src'
    $dst = Join-Path $script:TempRoot 'sync-idem\dst'
    New-TestCoreSource $src 'idem1'
    $manifest = Join-Path $src 'manifest.json'
    Write-TestManifest $src $manifest
    $r1 = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $manifest)
    Assert-Equal 0 $r1.ExitCode $r1.StdErr
    $mtimeBefore = (Get-Item -LiteralPath (Join-Path $dst 'mihomo.exe')).LastWriteTimeUtc
    Start-Sleep -Milliseconds 200
    $r2 = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $manifest)
    Assert-Equal 0 $r2.ExitCode $r2.StdErr
    Assert-True ($r2.StdOut -match 'CORE_SYNC_OK updated=0 skipped=4') "expected updated=0 skipped=4, got $($r2.StdOut)"
    Assert-Equal $mtimeBefore (Get-Item -LiteralPath (Join-Path $dst 'mihomo.exe')).LastWriteTimeUtc 'mtime preserved when skipped'
    Assert-NoLeftoverSyncArtifacts $dst
}

Invoke-TestCase 'SyncCore: unverified source hash mismatch leaves existing target untouched' {
    $src = Join-Path $script:TempRoot 'sync-badhash\src'
    $dst = Join-Path $script:TempRoot 'sync-badhash\dst'
    New-TestCoreSource $src 'good1'
    $manifest = Join-Path $src 'manifest.json'
    Write-TestManifest $src $manifest
    $r1 = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $manifest)
    Assert-Equal 0 $r1.ExitCode $r1.StdErr
    $before = Get-TargetHashes $dst

    $sameSizeCorrupt = New-Object byte[] 65536
    for ($i = 0; $i -lt $sameSizeCorrupt.Length; $i++) { $sameSizeCorrupt[$i] = 0xAA }
    [System.IO.File]::WriteAllBytes((Join-Path $src 'mihomo.exe'), $sameSizeCorrupt)
    $bad = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $manifest)
    Assert-True ($bad.ExitCode -ne 0) 'corrupted mihomo source must fail'
    Assert-True ($bad.StdErr -match 'SHA-256 mismatch') "expected SHA-256 mismatch error, got $($bad.StdErr)"
    $after = Get-TargetHashes $dst
    foreach ($k in $before.Keys) { Assert-Equal $before[$k] $after[$k] "target $k unchanged after rejected source" }
    Assert-NoLeftoverSyncArtifacts $dst

    # Corrupt geo file too (geo must also be verified, not just mihomo).
    New-TestCoreSource $src 'good1'
    [System.IO.File]::WriteAllBytes((Join-Path $src 'geosite.dat'), [byte[]](9, 9, 9))
    $badGeo = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $manifest)
    Assert-True ($badGeo.ExitCode -ne 0) 'corrupted geo source must fail'
    $afterGeo = Get-TargetHashes $dst
    foreach ($k in $before.Keys) { Assert-Equal $before[$k] $afterGeo[$k] "target $k unchanged after rejected geo" }
}

Invoke-TestCase 'SyncCore: manifest path traversal, unknown names and invalid hashes are rejected' {
    $src = Join-Path $script:TempRoot 'sync-traversal\src'
    $dst = Join-Path $script:TempRoot 'sync-traversal\dst'
    New-TestCoreSource $src 'trav1'
    $badManifestPath = Join-Path $src 'bad.json'

    $evilJson = '{"schemaVersion":1,"files":{"../evil.txt":{"sha256":"' + ('a' * 64) + '","size":10},"mihomo.exe":{"sha256":"' + ('b' * 64) + '","size":65536}}}'
    [System.IO.File]::WriteAllText($badManifestPath, $evilJson)
    $r1 = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $badManifestPath)
    Assert-True ($r1.ExitCode -ne 0) 'path traversal name rejected'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $dst) 'evil.txt'))) 'no file written outside target'

    $noCore = '{"schemaVersion":1,"files":{"geoip.metadb":{"sha256":"' + ('b' * 64) + '","size":16384}}}'
    [System.IO.File]::WriteAllText($badManifestPath, $noCore)
    $r2 = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $badManifestPath)
    Assert-True ($r2.ExitCode -ne 0) 'manifest without mihomo.exe rejected'

    $badSha = '{"schemaVersion":1,"files":{"mihomo.exe":{"sha256":"nothex","size":65536}}}'
    [System.IO.File]::WriteAllText($badManifestPath, $badSha)
    $r3 = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $badManifestPath)
    Assert-True ($r3.ExitCode -ne 0) 'invalid sha256 format rejected'
}

Invoke-TestCase 'SyncCore: interrupted-after-staging recovery leaves old targets intact then rolls forward' {
    $src = Join-Path $script:TempRoot 'sync-int-stage\src'
    $dst = Join-Path $script:TempRoot 'sync-int-stage\dst'
    $mPath = Join-Path $src 'manifest.json'
    New-TestCoreSource $src 'old1'
    Write-TestManifest $src $mPath
    Assert-Equal 0 (Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath)).ExitCode 'initial sync'
    $oldHashes = Get-TargetHashes $dst

    New-TestCoreSource $src 'new1'
    Write-TestManifest $src $mPath
    $newHashes = @{}
    foreach ($name in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) { $newHashes[$name] = Get-Sha256Hex (Join-Path $src $name) }

    $fail = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath, '-FailAfterStaging')
    Assert-True ($fail.ExitCode -ne 0) 'fault injection run must return non-zero'
    Assert-True (Test-Path -LiteralPath (Join-Path $dst 'core-sync-intent.json')) 'intent journal written before interruption'
    Assert-Equal 1 (@(Get-ChildItem -LiteralPath $dst -Force | Where-Object { $_.Name -like '.staging-*' })).Count 'staging dir left for inspection/recovery'
    $mid = Get-TargetHashes $dst
    foreach ($k in $oldHashes.Keys) { Assert-Equal $oldHashes[$k] $mid[$k] "target $k still old before commit" }

    $recover = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath)
    Assert-Equal 0 $recover.ExitCode "recovery failed: $($recover.StdErr)"
    Assert-True ($recover.StdOut -match 'CORE_SYNC_RECOVER') 'recovery pass detected prior intent'
    $final = Get-TargetHashes $dst
    foreach ($k in $newHashes.Keys) { Assert-Equal $newHashes[$k] $final[$k] "target $k converged to new manifest" }
    Assert-NoLeftoverSyncArtifacts $dst
}

Invoke-TestCase 'SyncCore: interrupted-during-commit recovery keeps atomic files and converges' {
    $src = Join-Path $script:TempRoot 'sync-int-commit\src'
    $dst = Join-Path $script:TempRoot 'sync-int-commit\dst'
    $mPath = Join-Path $src 'manifest.json'
    New-TestCoreSource $src 'old2'
    Write-TestManifest $src $mPath
    Assert-Equal 0 (Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath)).ExitCode 'initial sync'
    $oldHashes = Get-TargetHashes $dst

    New-TestCoreSource $src 'new2'
    Write-TestManifest $src $mPath
    $newHashes = @{}
    foreach ($name in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) { $newHashes[$name] = Get-Sha256Hex (Join-Path $src $name) }

    $fail = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath, '-FailAfterFirstCommit')
    Assert-True ($fail.ExitCode -ne 0) 'mid-commit fault injection must return non-zero'
    Assert-True (Test-Path -LiteralPath (Join-Path $dst 'core-sync-intent.json')) 'intent journal still present after mid-commit interruption'
    $mid = Get-TargetHashes $dst
    $newCount = 0
    foreach ($k in $newHashes.Keys) {
        Assert-True (($mid[$k] -eq $oldHashes[$k]) -or ($mid[$k] -eq $newHashes[$k])) "target $k must be a complete old or new file (atomic move), never torn"
        if ($mid[$k] -eq $newHashes[$k]) { $newCount++ }
    }
    Assert-True ($newCount -ge 1) 'at least one file was committed atomically before interruption'

    # Also leave a stale .tmp-* file to verify cleanup of interrupted atomic writes.
    [System.IO.File]::WriteAllText((Join-Path $dst '.tmp-stale'), 'partial write')
    $recover = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath)
    Assert-Equal 0 $recover.ExitCode "recovery failed: $($recover.StdErr)"
    $final = Get-TargetHashes $dst
    foreach ($k in $newHashes.Keys) { Assert-Equal $newHashes[$k] $final[$k] "target $k converged to new manifest" }
    Assert-NoLeftoverSyncArtifacts $dst
}

Invoke-TestCase 'SyncCore: concurrent lock blocks second writer until released' {
    $src = Join-Path $script:TempRoot 'sync-lock\src'
    $dst = Join-Path $script:TempRoot 'sync-lock\dst'
    New-TestCoreSource $src 'lock1'
    $mPath = Join-Path $src 'manifest.json'
    Write-TestManifest $src $mPath
    $dstFull = [System.IO.Path]::GetFullPath($dst).TrimEnd('\')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hashBytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($dstFull.ToLowerInvariant()))
    $sha.Dispose()
    $key = ([BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant().Substring(0, 16)
    $mutex = New-Object System.Threading.Mutex($false, "Local\gpui-proxy-core-sync-$key")
    $locked = $false
    try {
        $locked = $mutex.WaitOne()
        Assert-True $locked 'test acquired sync mutex'
        $busy = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath, '-LockTimeoutSec', '2')
        Assert-True ($busy.ExitCode -ne 0) 'second writer should time out while lock held'
        Assert-True ($busy.StdErr -match 'Timed out') "expected lock timeout message, got $($busy.StdErr)"
        $mutex.ReleaseMutex()
        $locked = $false
        $after = Invoke-ChildScript $syncScript @('-SourceDir', $src, '-TargetDir', $dst, '-ManifestPath', $mPath)
        Assert-Equal 0 $after.ExitCode 'sync succeeds after lock released'
    } finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

$guiFixtureCode = @'
using System;
using System.Windows.Forms;
using System.Threading;
using System.IO;
public static class FixtureProgram {
    private static string EventName() {
        string p = (Application.ExecutablePath ?? "").ToLowerInvariant();
        uint h = 2166136261u;
        foreach (char c in p) { h ^= (uint)c; h *= 16777619u; }
        return "Local\\gpui-proxy-fixture-exit-" + h.ToString("x8");
    }
    [STAThread]
    public static void Main(string[] args) {
        string evName = EventName();
        if (args != null && Array.IndexOf(args, "--exit") >= 0) {
            EventWaitHandle sig = new EventWaitHandle(false, EventResetMode.ManualReset, evName);
            sig.Set();
            sig.Dispose();
            return;
        }
        string marker = args.Length > 0 ? args[0] : "";
        EventWaitHandle waitEv = new EventWaitHandle(false, EventResetMode.ManualReset, evName);
        var form = new Form();
        form.Width = 200; form.Height = 100;
        form.Text = "gpui-proxy-test-fixture";
        form.FormClosed += delegate { if (marker.Length > 0) File.WriteAllText(marker, "graceful-close"); };
        form.Shown += delegate { form.Hide(); };
        System.Threading.Timer t = new System.Threading.Timer(delegate {
            try {
                if (waitEv.WaitOne(100)) {
                    try { form.BeginInvoke((MethodInvoker)delegate { form.Close(); }); } catch {}
                }
            } catch {}
        }, null, 0, 150);
        Application.Run(form);
        GC.KeepAlive(t);
    }
}
'@

$compiledGuiFixture = Join-Path $script:TempRoot 'fixture-bin\gpui-proxy.exe'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $compiledGuiFixture) | Out-Null
$guiCompilerReady = $false
try {
    Add-Type -TypeDefinition $guiFixtureCode -ReferencedAssemblies System.Windows.Forms, System.Drawing -OutputAssembly $compiledGuiFixture -OutputType WindowsApplication -ErrorAction Stop
    $guiCompilerReady = Test-Path -LiteralPath $compiledGuiFixture -PathType Leaf
} catch {
    [Console]::Out.WriteLine("[INFO] GUI fixture compile failed: $($_.Exception.Message)")
    $guiCompilerReady = $false
}

Invoke-TestCase 'ProcessControl: StopUi gracefully closes only UI under InstallDir (system proxy safe)' {
    Assert-True $guiCompilerReady 'C# compiler available for GUI fixture'
    $installDir = Join-Path $script:TempRoot 'proc-test\install dir'
    $coreDir = Join-Path $script:TempRoot 'proc-test\appdata\core'
    $outsideDir = Join-Path $script:TempRoot 'proc-test\outside dir'
    New-Item -ItemType Directory -Force -Path $installDir, $coreDir, $outsideDir | Out-Null

    $uiExe = Join-Path $installDir 'gpui-proxy.exe'
    $outsideUiExe = Join-Path $outsideDir 'gpui-proxy.exe'
    Copy-Item -LiteralPath $compiledGuiFixture -Destination $uiExe
    Copy-Item -LiteralPath $compiledGuiFixture -Destination $outsideUiExe

    $markerIn = Join-Path $installDir 'closed.txt'
    $markerOut = Join-Path $outsideDir 'closed.txt'
    $pIn = Start-Process -FilePath $uiExe -ArgumentList ('"' + $markerIn + '"') -PassThru
    $pOut = Start-Process -FilePath $outsideUiExe -ArgumentList ('"' + $markerOut + '"') -PassThru
    [void]$script:FixturePids.Add($pIn.Id)
    [void]$script:FixturePids.Add($pOut.Id)
    Start-Sleep -Seconds 2

    $r = Invoke-ChildScript $procScript @('-Action', 'StopUi', '-InstallDir', $installDir, '-CoreDir', $coreDir, '-GracefulTimeoutSec', '10')
    Assert-Equal 0 $r.ExitCode "StopUi exit: $($r.StdOut) $($r.StdErr)"
    Assert-True $pIn.WaitForExit(3000) 'target UI exited within timeout'
    Assert-True (Test-Path -LiteralPath $markerIn) 'target UI closed gracefully (FormClosed marker written), enabling system proxy restore'
    Assert-True (-not $pOut.HasExited) 'UI outside InstallDir was NOT touched'
    Assert-True (-not (Test-Path -LiteralPath $markerOut)) 'decoy UI outside InstallDir did not close gracefully'
    if (-not $pOut.HasExited) { Stop-Process -Id $pOut.Id -Force -ErrorAction SilentlyContinue }
    $ptok = $null; $perr = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($procScript, [ref]$ptok, [ref]$perr)
    $procCodeOnly = (@($ptok | Where-Object { $_.Kind -ne 'Comment' -and $_.Kind -ne 'EndOfInput' } | ForEach-Object { $_.Text }) -join ' ')
    Assert-True ($procCodeOnly -notmatch 'CloseMainWindow') 'process-control code never calls CloseMainWindow'
    Assert-True ((Get-Content -LiteralPath $procScript -Raw) -notmatch 'CloseMainWindow') 'process-control script contains no CloseMainWindow reference at all'
    Assert-True ($procCodeOnly -match "'--exit'") 'process-control code passes --exit to gpui-proxy.exe'
}

Invoke-TestCase 'ProcessControl: StopUi closes UI under PreviousInstallDir before install dir changes' {
    Assert-True $guiCompilerReady 'C# compiler available for GUI fixture'
    $oldInstall = Join-Path $script:TempRoot 'proc-old-dir\old install'
    $newInstall = Join-Path $script:TempRoot 'proc-old-dir\new install'
    $coreDir = Join-Path $script:TempRoot 'proc-old-dir\core'
    New-Item -ItemType Directory -Force -Path $oldInstall, $newInstall, $coreDir | Out-Null
    $oldExe = Join-Path $oldInstall 'gpui-proxy.exe'
    Copy-Item -LiteralPath $compiledGuiFixture -Destination $oldExe
    $marker = Join-Path $oldInstall 'old-closed.txt'
    $pOld = Start-Process -FilePath $oldExe -ArgumentList ('"' + $marker + '"') -PassThru
    [void]$script:FixturePids.Add($pOld.Id)
    Start-Sleep -Seconds 2

    $r = Invoke-ChildScript $procScript @('-Action', 'StopUi', '-InstallDir', $newInstall, '-PreviousInstallDir', $oldInstall, '-CoreDir', $coreDir, '-GracefulTimeoutSec', '10')
    Assert-Equal 0 $r.ExitCode "StopUi for old install dir exit: $($r.StdOut) $($r.StdErr)"
    Assert-True $pOld.WaitForExit(5000) 'UI from previous install directory exited after --exit'
    Assert-True (Test-Path -LiteralPath $marker) 'old install UI shut down gracefully via --exit'
}

Invoke-TestCase 'ProcessControl: StopUi refuses to force-kill non-responsive UI (exit 10)' {
    $installDir = Join-Path $script:TempRoot 'proc-stubborn\install'
    $coreDir = Join-Path $script:TempRoot 'proc-stubborn\core'
    New-Item -ItemType Directory -Force -Path $installDir, $coreDir | Out-Null
    $psCopy = Join-Path $installDir 'gpui-proxy.exe'
    Copy-Item -LiteralPath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -Destination $psCopy
    $p = Start-Process -FilePath $psCopy -ArgumentList '-NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 60"' -PassThru
    [void]$script:FixturePids.Add($p.Id)
    Start-Sleep -Milliseconds 500
    try {
        $r = Invoke-ChildScript $procScript @('-Action', 'StopUi', '-InstallDir', $installDir, '-CoreDir', $coreDir, '-GracefulTimeoutSec', '1')
        Assert-Equal 10 $r.ExitCode "expected exit 10 for non-responsive UI, got $($r.ExitCode) $($r.StdOut) $($r.StdErr)"
        $alive = Get-Process -Id $p.Id -ErrorAction SilentlyContinue
        Assert-True ($null -ne $alive) 'process must not be force-killed by StopUi'
    } finally {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
}

Invoke-TestCase 'ProcessControl: StopCore stops only mihomo under CoreDir/install bundle and spares decoys' {
    $installDir = Join-Path $script:TempRoot 'core-proc\install'
    $coreDir = Join-Path $script:TempRoot 'core-proc\appdata\core'
    $outsideDir = Join-Path $script:TempRoot 'core-proc\unrelated-core'
    New-Item -ItemType Directory -Force -Path $installDir, $coreDir, $outsideDir | Out-Null
    $psSrc = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $coreExe = Join-Path $coreDir 'mihomo.exe'
    $decoyExe = Join-Path $outsideDir 'mihomo.exe'
    Copy-Item -LiteralPath $psSrc -Destination $coreExe
    Copy-Item -LiteralPath $psSrc -Destination $decoyExe

    $pCore = Start-Process -FilePath $coreExe -ArgumentList '-NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 60"' -PassThru
    $pDecoy = Start-Process -FilePath $decoyExe -ArgumentList '-NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 60"' -PassThru
    [void]$script:FixturePids.Add($pCore.Id)
    [void]$script:FixturePids.Add($pDecoy.Id)
    Start-Sleep -Milliseconds 500
    try {
        $r = Invoke-ChildScript $procScript @('-Action', 'StopCore', '-InstallDir', $installDir, '-CoreDir', $coreDir)
        Assert-Equal 0 $r.ExitCode "StopCore exit: $($r.StdOut) $($r.StdErr)"
        Assert-True ($null -eq (Get-Process -Id $pCore.Id -ErrorAction SilentlyContinue)) 'mihomo under CoreDir stopped'
        Assert-True ($null -ne (Get-Process -Id $pDecoy.Id -ErrorAction SilentlyContinue)) 'unrelated mihomo outside CoreDir left untouched'
    } finally {
        Stop-Process -Id $pCore.Id -Force -ErrorAction SilentlyContinue
        Stop-Process -Id $pDecoy.Id -Force -ErrorAction SilentlyContinue
    }
}

function Assert-FatalStopCoreBeforeSideEffects([string]$SectionText, [string]$RetryLabel, [string[]]$SideEffectPatterns) {
    $lines = @($SectionText -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $labelIdx = [Array]::IndexOf([string[]]$lines, "${RetryLabel}:")
    Assert-True ($labelIdx -ge 0) "retry label ${RetryLabel}: must exist in section"

    $stopLineIdx = -1
    for ($i = $labelIdx + 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -like '*-Action StopCore*') { $stopLineIdx = $i; break }
    }
    Assert-True ($stopLineIdx -gt $labelIdx -and ($stopLineIdx - $labelIdx) -le 3) 'StopCore command line must immediately follow retry label'
    Assert-Equal 'nsExec::ExecToLog $R1' $lines[$stopLineIdx + 1] 'StopCore runs via nsExec::ExecToLog'
    Assert-Equal 'Pop $0' $lines[$stopLineIdx + 2] 'StopCore exit code captured into $0'

    Assert-Equal '${If} $0 != 0' $lines[$stopLineIdx + 3] 'any nonzero StopCore result triggers fatal branch'
    Assert-Equal '${If} ${Silent}' $lines[$stopLineIdx + 4] 'silent branch must be checked first'
    Assert-True ($lines[$stopLineIdx + 5].StartsWith('Abort ')) 'silent StopCore failure must Abort'
    Assert-Equal '${Else}' $lines[$stopLineIdx + 6] 'interactive branch after silent Abort'
    Assert-True ($lines[$stopLineIdx + 7].StartsWith('MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION ')) 'interactive StopCore failure offers Retry/Cancel'
    Assert-True ($lines[$stopLineIdx + 7].EndsWith("/SD IDCANCEL IDRETRY ${RetryLabel}")) 'interactive StopCore Retry loops back to retry label with Cancel as silent default'
    Assert-True ($lines[$stopLineIdx + 8].StartsWith('Abort ')) 'interactive StopCore Cancel must fall through to Abort'
    Assert-Equal '${EndIf}' $lines[$stopLineIdx + 9] 'inner If EndIf closes failure handling'
    Assert-Equal '${EndIf}' $lines[$stopLineIdx + 10] 'outer If EndIf closes failure branch before side effects'

    $blockText = ($lines[$stopLineIdx .. ($stopLineIdx + 10)] -join ' ')
    Assert-True ($blockText -notmatch 'DetailPrint|Warning:') 'StopCore failure must never be warning-only DetailPrint'

    $sideEffectIndices = @()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        foreach ($pattern in $SideEffectPatterns) {
            if ($lines[$i] -like $pattern) { $sideEffectIndices += $i; break }
        }
    }
    Assert-True ($sideEffectIndices.Count -gt 0) "section must contain expected side effects for ordering check ($RetryLabel)"
    $minSideEffect = ($sideEffectIndices | Measure-Object -Minimum).Minimum
    Assert-True ($minSideEffect -gt ($stopLineIdx + 10)) "every extraction, registry write/delete, file delete, RMDir and sync side effect must come AFTER confirmed StopCore (minSideEffect=$minSideEffect, stopEnd=$($stopLineIdx + 10))"
}

Invoke-TestCase 'NsisScript: static safety invariants (per-user, quoting, P3 isolation, uninstall preservation)' {
    $raw = Get-Content -LiteralPath $nsiScriptPath -Raw -Encoding UTF8
    $codeLines = @($raw -split "`r?`n" | Where-Object { $_ -notmatch '^\s*(;|#)' })
    $code = $codeLines -join "`n"

    Assert-True ($code -match 'RequestExecutionLevel user') 'RequestExecutionLevel user required'
    Assert-True ($code -notmatch 'RequestExecutionLevel\s+(admin|highest)') 'no elevated execution level'
    Assert-True ($code.Contains('InstallDir "$LOCALAPPDATA\Programs\gpui-proxy"')) 'InstallDir is per-user LocalAppData Programs path'
    Assert-True ($code -match 'SetShellVarContext current') 'SetShellVarContext current required'
    Assert-True ($code -notmatch 'HKLM|HKEY_LOCAL_MACHINE|HKCR\b') 'only HKCU registry writes allowed'
    Assert-True ($code -notmatch '\$PROGRAMFILES|\$PROGRAMDATA|ProgramData|ProgramFiles|CreateService|DeleteService|sc\.exe') 'P2 per-user NSIS never touches ProgramFiles/ProgramData or directly creates/deletes SCM services'
    Assert-True ($code.Contains('File /oname=gpui-proxy-service-setup.exe "${SERVICE_SETUP_EXE_PATH}"')) 'P2 bundles sibling gpui-proxy-service-setup.exe for M24 discovery'
    Assert-True ($code.Contains('File /oname=gpui-proxy-service.exe "${SERVICE_BINARY_PATH}"')) 'P2 bundles gpui-proxy-service.exe payload for elevated native setup'
    Assert-True ($code.Contains('File /oname=service-manifest.json "${SERVICE_MANIFEST_BUNDLE_PATH}"')) 'P2 bundles service-manifest.json for native setup hash verification'
    foreach ($line in $codeLines) {
        if ($line -match 'gpui-proxy-service\.exe') {
            Assert-True ($line.Contains('File /oname=gpui-proxy-service.exe') -or $line.Contains('Delete "$INSTDIR\gpui-proxy-service.exe"')) "P2 NSIS never executes gpui-proxy-service.exe or registers it as a service: $line"
        }
    }
    Assert-True ($code.Contains('Software\Classes\clash\shell\open\command')) 'clash:// command registry path configured under HKCU Software\Classes'
    Assert-True ($code.Contains('WriteRegStr HKCU "${CLASH_COMMAND_KEY}" ""') -and $code.Contains('"%1"')) 'clash:// open command includes quoted exe and %1 placeholder'
    Assert-True ($code -match 'StrCpy \$OptRegisterClash \$\{BST_UNCHECKED\}') 'clash:// registration is optional and default unchecked per design 10.3'
    Assert-True ($code.Contains('DeleteRegKey /ifempty HKCU "${CLASH_KEY}"')) 'clash:// HKCU registration cleaned up only via /ifempty'
    Assert-True (-not $code.Contains('DeleteRegKey HKCU "${CLASH_KEY}"')) 'clash:// root key is never recursively/non-ifempty deleted'
    Assert-True ($code -notmatch '-InstallDir "\$INSTDIR"') 'raw $INSTDIR not used in -InstallDir (drive root trailing backslash would escape quote)'
    Assert-True ($code.Contains('-InstallDir "$InstDirArg"') -and $code.Contains('StrCpy ${DestVar} "${DestVar}\"')) 'CmdDirArg doubles trailing backslash before closing quote for drive root paths'

    $uninstallLine = ($codeLines | Where-Object { $_ -match '"UninstallString"' }) -join ' '
    $quietUninstallLine = ($codeLines | Where-Object { $_ -match '"QuietUninstallString"' }) -join ' '
    $singleQuote = [string][char]39
    Assert-True ($uninstallLine.Contains($singleQuote + '"$INSTDIR\Uninstall.exe"' + $singleQuote)) 'quoted UninstallString'
    Assert-True ($quietUninstallLine.Contains($singleQuote + '"$INSTDIR\Uninstall.exe" /S' + $singleQuote)) 'quoted QuietUninstallString'
    Assert-True ($code.Contains('"$INSTDIR\gpui-proxy.exe"')) 'quoted HKCU Run value present'
    Assert-True ($code -match 'nsExec::ExecToLog') 'PowerShell helpers executed via nsExec'
    Assert-True ($code -notmatch 'nsExec::Exec(?!ToLog)') 'no unlogged Exec for helper scripts'
    foreach ($line in $codeLines) {
        if ($line -match '-File\s+([^ ]+)') {
            Assert-True ($line.Contains('-File "$')) "PowerShell -File argument must be quoted: $line"
        }
        if ($line -match '-SourceDir\s+([^ ]+)') {
            Assert-True ($line.Contains('-SourceDir "$')) "SourceDir must be quoted: $line"
        }
        if ($line -match '-TargetDir\s+([^ ]+)') {
            Assert-True ($line.Contains('-TargetDir "$')) "TargetDir must be quoted: $line"
        }
    }

    Assert-True ($code -match 'StrCpy \$UnDeleteUserData \$\{BST_UNCHECKED\}') 'user data preserved by default on uninstall'
    Assert-True ($code -match 'StrCpy \$UnRemoveAutoLaunch \$\{BST_CHECKED\}') 'auto-launch removal selected by default on uninstall'
    Assert-True ($code -match '\$\{If\} \$UnDeleteUserData == \$\{BST_CHECKED\}\s*\$\{If\} \$AppHome != ""') 'user data deletion gated by explicit opt-in and non-empty AppHome check'
    $appHomeIdx = $code.IndexOf('System::Call ''kernel32::GetFileAttributesW(t "$AppHome") i .r0''')
    Assert-True ($appHomeIdx -ge 0) 'AppHome GetFileAttributesW reparse check located'
    $appHomeGuardEnd = $code.IndexOf('DetailPrint "Removed owned user data items under $AppHome', $appHomeIdx)
    Assert-True ($appHomeGuardEnd -gt $appHomeIdx) 'user data removal runs after AppHome reparse guard'
    $appHomeBlock = $code.Substring($appHomeIdx, $appHomeGuardEnd - $appHomeIdx)
    Assert-True ($appHomeBlock.Contains('IntOp $1 $0 & 1024') -and $appHomeBlock.Contains('reparse point or NTFS junction')) 'AppHome reparse point/junction check precedes deletion and logs refusal'
    Assert-True ($appHomeBlock.Contains('Delete "$AppHome\settings.json"') -and $appHomeBlock.Contains('Delete "$AppHome\profiles.json"')) 'explicit user data files deleted on opt-in'
    Assert-True ($code -notmatch 'GetFileAttributesW\(w |\.rR\d+') 'System::Call never uses WORD param w or invalid .rRn register target'
    Assert-Equal 1 ([regex]::Matches($code, 'RMDir /r')).Count 'only one RMDir /r template exists (inside CleanUserDataSubdir macro)'
    Assert-True ($code.Contains('RMDir /r "$AppHome\${Name}"')) 'recursive removal only targets fixed named subdirectories under AppHome'
    Assert-True (-not $code.Contains('RMDir /r "$AppHome"')) 'never recursive-delete whole AppHome/install dir'
    Assert-True ($code -notmatch 'RMDir /r "\$INSTDIR"') 'never recursive-delete arbitrary INSTDIR on uninstall'
    $runDeleteMatches = [regex]::Matches($code, 'DeleteRegValue HKCU "\$\{RUN_KEY\}"')
    Assert-True ($runDeleteMatches.Count -gt 0) 'Run deletion exists'
    Assert-True ($code.Contains('${If} $0 == ' + $singleQuote + '"$AppExePath"' + $singleQuote)) 'Run value deleted only if it points to this AppExePath'

    $installStart = $code.IndexOf('Section "-Prepare" SecPrepare')
    $installEnd = $code.IndexOf('SectionEnd', $installStart)
    Assert-True ($installStart -ge 0 -and $installEnd -gt $installStart) 'install section located'
    $installSec = $code.Substring($installStart, $installEnd - $installStart)
    Assert-FatalStopCoreBeforeSideEffects -SectionText $installSec -RetryLabel 'stop_core_retry' -SideEffectPatterns @(
        'SetOutPath "$INSTDIR*"',
        'File "${APP_EXE_PATH}"',
        'File "${CORE_DIR}*',
        '*-SourceDir "$INSTDIR\resources\core"*',
        'CreateShortcut *',
        'WriteRegStr *',
        'WriteRegDWORD *',
        'WriteUninstaller *',
        'DeleteReg*',
        'Delete "$*',
        'RMDir *'
    )

    $uninstallStart = $code.IndexOf('Section "Uninstall"')
    $uninstallEnd = $code.LastIndexOf('SectionEnd')
    Assert-True ($uninstallStart -ge 0 -and $uninstallEnd -gt $uninstallStart) 'uninstall section located'
    $uninstallSec = $code.Substring($uninstallStart, $uninstallEnd - $uninstallStart)
    Assert-FatalStopCoreBeforeSideEffects -SectionText $uninstallSec -RetryLabel 'un_stop_core_retry' -SideEffectPatterns @(
        'DeleteRegValue *',
        'DeleteRegKey *',
        'Delete "$*',
        'RMDir *',
        'SetOutPath "$INSTDIR*"',
        'WriteRegStr *',
        'CreateShortcut *',
        'File /oname=service-uninstall.ps1*'
    )

    Assert-True ($code -match 'StrCpy \$UnRemoveService \$\{BST_CHECKED\}') 'service removal selected by default for complete uninstall'
    Assert-True ($code.Contains('File /oname=service-uninstall.ps1 "${SERVICE_UNINSTALL_SCRIPT_PATH}"')) 'uninstall launcher extracted during uninstall'
    Assert-True ($code.Contains('-InstallerPath "$UnServiceInstaller"') -and $code.Contains('StrCpy $UnServiceInstaller "$PLUGINSDIR\gpui-proxy-service-setup.exe"')) 'elevated uninstall uses quoted extracted service setup path with fallback'
    Assert-True ($installSec.Contains('-Action QueryService') -and $installSec.Contains('${ElseIf} $0 == 4') -and $installSec.IndexOf('service_query_retry:') -lt $installSec.IndexOf('SetOutPath "$INSTDIR"')) 'install/upgrade queries SCM service state and rejects unsafe user-writable service binary path before file side effects'
    Assert-True ($installSec.Contains('-Action InvokeServiceSetup') -and $installSec.Contains('$0 == 1223')) 'opt-in service install/upgrade checks exit code including UAC cancel'
    $uStopUi = $uninstallSec.IndexOf('-Action StopUi')
    $uStopCore = $uninstallSec.IndexOf('-Action StopCore')
    $uSvcLabel = $uninstallSec.IndexOf('un_svc_uninstall_retry:')
    $uFirstDelete = [regex]::Match($uninstallSec, '(?m)^\s*(DeleteReg|Delete |RMDir )').Index
    Assert-True ($uStopUi -ge 0 -and $uStopCore -gt $uStopUi -and $uSvcLabel -gt $uStopCore -and $uFirstDelete -gt $uSvcLabel) 'uninstall order: StopUi -> StopCore -> service shutdown/removal -> UI registry/file deletion'

    $uacIdx = $uninstallSec.IndexOf('${If} $0 == 1223')
    $partialIdx = $uninstallSec.IndexOf('${ElseIf} $0 != 0', $uacIdx)
    Assert-True ($uacIdx -gt $uSvcLabel -and $partialIdx -gt $uacIdx) 'explicit 1223 UAC cancel branch before generic non-zero service removal branch'
    $uacBlock = $uninstallSec.Substring($uacIdx, $partialIdx - $uacIdx)
    Assert-True ($uacBlock.Contains('SetErrorLevel 1223') -and $uacBlock.Contains('Abort ') -and $uacBlock.Contains('still installed')) 'UAC cancel preserves non-zero 1223 exit and states service still installed'
    Assert-True ($uacBlock -notmatch 'DeleteReg|Delete "\$INSTDIR|RMDir') 'UAC cancel branch performs no file/registry deletion before Abort'
    $partEnd = [Math]::Min($uninstallSec.Length, $partialIdx + 2400)
    $partBlock = $uninstallSec.Substring($partialIdx, $partEnd - $partialIdx)
    Assert-True ($partBlock.Contains('SetErrorLevel 20') -and $partBlock.Contains('Abort ') -and $partBlock.Contains('NOT a complete uninstall')) 'partial service removal never claims complete uninstall and exits non-zero'
    Assert-True ($code.Contains('Privileged TUN service kept by user choice')) 'explicit opt-out keeps service with honest log note'
}

Invoke-TestCase 'PackageScript: refuses unverified mihomo in -Offline mode and missing geo offline' {
    $fakeCore = Join-Path $script:TempRoot 'unverified-core'
    $outDir = Join-Path $script:TempRoot 'unverified-out'
    New-Item -ItemType Directory -Force -Path $fakeCore | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $fakeCore 'mihomo.exe'), [byte[]](77, 90, 1, 2, 3))
    foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) { [System.IO.File]::WriteAllText((Join-Path $fakeCore $n), 'x') }
    $fakeApp = Join-Path $script:TempRoot 'fake-gpui-proxy.exe'
    New-StubPeExe $fakeApp 17

    $r = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $fakeApp, '-CoreDir', $fakeCore, '-OutputDir', $outDir)
    Assert-True ($r.ExitCode -ne 0) 'unverified mihomo must fail offline packaging'
    Assert-True ($r.StdErr -match 'Offline|pinned SHA-256') "expected offline/pin error, got $($r.StdErr)"
    Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outDir -Filter '*.exe' -ErrorAction SilentlyContinue)).Count 'no installer emitted for unverified core'

    $realMihomo = $null
    if ($CoreDir -and (Test-Path -LiteralPath (Join-Path $CoreDir 'mihomo.exe'))) {
        $realMihomo = Join-Path $CoreDir 'mihomo.exe'
    } elseif (Test-Path -LiteralPath (Join-Path $RepoRoot 'resources\core\mihomo.exe')) {
        $realMihomo = Join-Path $RepoRoot 'resources\core\mihomo.exe'
    }
    if ($realMihomo) {
        $noGeoCore = Join-Path $script:TempRoot 'no-geo-core'
        New-Item -ItemType Directory -Force -Path $noGeoCore | Out-Null
        Copy-Item -LiteralPath $realMihomo -Destination (Join-Path $noGeoCore 'mihomo.exe')
        $outDir2 = Join-Path $script:TempRoot 'no-geo-out'
        $r2 = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $fakeApp, '-CoreDir', $noGeoCore, '-OutputDir', $outDir2)
        Assert-True ($r2.ExitCode -ne 0) 'missing geo files in -Offline must fail'
        Assert-True ($r2.StdErr -match 'Missing Geo') "expected Missing Geo message, got $($r2.StdErr)"
    }
}

function Resolve-TestMakensis {
    $pkgPath = Join-Path $RepoRoot 'scripts\package.ps1'
    $pkgTokens = $null; $pkgErrors = $null
    $pkgAst = [System.Management.Automation.Language.Parser]::ParseFile($pkgPath, [ref]$pkgTokens, [ref]$pkgErrors)
    if ($pkgErrors.Count -gt 0) { throw "package.ps1 failed to parse: $($pkgErrors[0].Message)" }
    $wantedFns = @('Get-MakensisVersion', 'Assert-MakensisMinVersion', 'Resolve-Makensis')
    $foundFns = @{}
    foreach ($fnAst in $pkgAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        if ($wantedFns -contains $fnAst.Name) {
            Invoke-Expression $fnAst.Extent.Text
            $foundFns[$fnAst.Name] = $true
        }
    }
    foreach ($fnName in $wantedFns) {
        if (-not $foundFns.ContainsKey($fnName)) { throw "Required resolver function $fnName missing in $pkgPath" }
    }

    $NsVersion = [string]$script:CorePins.nsis.version
    $NsZipSha256 = ([string]$script:CorePins.nsis.zipSha256).ToLowerInvariant()
    $NsZipUrls = @($script:CorePins.nsis.zipUrls | ForEach-Object { [string]$_ })
    $stageRoot = Join-Path $script:TempRoot 'makensis-tool'
    New-Item -ItemType Directory -Force -Path $stageRoot | Out-Null
    $resolved = Resolve-Makensis -ExplicitPath $MakensisPath -StageRoot $stageRoot -OfflineMode $false -LocalZipPath '' -MinVersion $NsVersion
    if ([string]::IsNullOrWhiteSpace($resolved) -or -not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "makensis.exe resolver returned no usable executable: '$resolved'"
    }
    [void](Assert-MakensisMinVersion -Path $resolved -MinVersion $NsVersion)
    return [System.IO.Path]::GetFullPath($resolved)
}

function Test-PinnedCoreDir([string]$Dir) {
    if (-not $Dir -or -not (Test-Path -LiteralPath $Dir -PathType Container)) { return $false }
    $m = Join-Path $Dir 'mihomo.exe'
    if (-not (Test-Path -LiteralPath $m -PathType Leaf)) { return $false }
    if ((Get-Sha256Hex $m) -ne ([string]$script:CorePins.mihomo.exeSha256).ToLowerInvariant()) { return $false }
    return (@(Get-UnverifiedGeoFiles -Dir $Dir -Pins $script:CorePins).Count -eq 0)
}

function Resolve-TestCoreDir {
    foreach ($cand in @($CoreDir, (Join-Path $RepoRoot 'resources\core'))) {
        if (Test-PinnedCoreDir $cand) { return [System.IO.Path]::GetFullPath($cand) }
    }
    $fetchScript = Join-Path $RepoRoot 'scripts\fetch-core.ps1'
    if (Test-Path -LiteralPath $fetchScript -PathType Leaf) {
        $cacheCore = Join-Path $script:TempRoot 'pinned-core-cache'
        $r = Invoke-ChildScript $fetchScript @('-OutputDir', $cacheCore, '-PinsPath', $PinsPath) -TimeoutSec 300
        if ($r.ExitCode -eq 0 -and (Test-PinnedCoreDir $cacheCore)) { return $cacheCore }
        [Console]::Out.WriteLine("[INFO] Pinned core fetch into temp cache failed: $($r.StdErr)")
    }
    return $null
}

$resolvedMakensis = try {
    Resolve-TestMakensis
} catch {
    if (Test-Path -LiteralPath $script:TempRoot) { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue }
    throw
}
$resolvedCore = Resolve-TestCoreDir

Invoke-TestCase 'MakensisResolver: resolves pinned makensis >= min version and rejects invalid explicit path without skipping' {
    Assert-True ($null -ne $resolvedMakensis -and (Test-Path -LiteralPath $resolvedMakensis -PathType Leaf)) "resolved makensis exists: $resolvedMakensis"
    $verRaw = (& $resolvedMakensis /VERSION 2>&1 | Out-String)
    $verMatch = [regex]::Match($verRaw, '\d+\.\d+(?:\.\d+){0,2}')
    Assert-True $verMatch.Success "makensis /VERSION output parseable: $verRaw"
    Assert-True ([version]$verMatch.Value -ge [version]([string]$script:CorePins.nsis.version)) "resolved makensis version $($verMatch.Value) >= $($script:CorePins.nsis.version)"

    $savedMakensisParam = $MakensisPath
    try {
        $MakensisPath = Join-Path $script:TempRoot ('explicit-missing-makensis-' + [guid]::NewGuid().ToString('N') + '.exe')
        $explicitThrew = $false
        try { $null = Resolve-TestMakensis } catch { $explicitThrew = ($_.Exception.Message -match 'Specified makensis\.exe not found') }
        Assert-True $explicitThrew 'nonexistent explicit MakensisPath throws validation error rather than falling back or returning null'
    } finally {
        $MakensisPath = $savedMakensisParam
    }
}

Invoke-TestCase 'PackageScript: Get-AppVersion uses multiline section-scoped regex and package.ps1 builds native service setup via manifest-path' {
    $pkgRaw = Get-Content -LiteralPath $packageScript -Raw -Encoding UTF8
    $tokens = $null; $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($pkgRaw, [ref]$tokens, [ref]$parseErrors)
    Assert-Equal 0 $parseErrors.Count 'package.ps1 parses cleanly'
    $fnAst = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AppVersion' }, $true) | Select-Object -First 1
    Assert-True ($null -ne $fnAst) 'Get-AppVersion function found in package.ps1 AST'
    Invoke-Expression $fnAst.Extent.Text
    $vReal = Get-AppVersion $RepoRoot
    Assert-True ($vReal -match '^\d+\.\d+\.\d+') "workspace version parsed correctly, got $vReal"
    $verDir = Join-Path $script:TempRoot 'version-regex-fixture'
    New-Item -ItemType Directory -Force -Path $verDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $verDir 'Cargo.toml'), "[package]`r`nversion = `"9.9.9`"`r`n`r`n[workspace.package]`r`n  version = `"2.3.4`"`r`n`r`n[dependencies]`r`nversion = `"1.0.0`"`r`n")
    Assert-Equal '2.3.4' (Get-AppVersion $verDir) 'Get-AppVersion multiline regex matches version inside [workspace.package] only'
    $codeOnly = @(Get-Content -LiteralPath $packageScript -Encoding UTF8 | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    Assert-True ($codeOnly -match '--manifest-path') 'cargo invocation passes --manifest-path'
    Assert-True ($codeOnly -match 'gpui-proxy-service-setup') 'native service setup bin is built/packaged'
    Assert-True ($codeOnly -match "'-p',\s*'gpui-proxy-service',\s*'--bin',\s*'gpui-proxy-service'") 'service payload is built from gpui-proxy-service package'
    Assert-True ($codeOnly -match "'-p',\s*'gpui-proxy-service-setup',\s*'--bin',\s*'gpui-proxy-service-setup'") 'service setup is built from its own gpui-proxy-service-setup package'
    Assert-True ($codeOnly -notmatch 'gpui-proxy-service-setup\.nsi') 'NSIS wrapper is not used to fabricate gpui-proxy-service-setup.exe'
}

Invoke-TestCase 'WorkspaceTree: full normal+build trees exclude tokio from service-setup and base64/subscription from service' {
    $cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if (-not $cargoCmd) { $cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue }
    Assert-True ($null -ne $cargoCmd) 'cargo found on PATH'
    $cargoPath = if ($cargoCmd.Source) { $cargoCmd.Source } else { $cargoCmd.Path }
    $cargoManifest = Join-Path $RepoRoot 'Cargo.toml'
    $treeTmp = Join-Path $script:TempRoot 'cargo-tree-checks'
    New-Item -ItemType Directory -Force -Path $treeTmp | Out-Null
    $seq = 0
    function Invoke-TreeCapture([string[]]$TreeArgs) {
        $script:TreeSeq++
        $outFile = Join-Path $treeTmp ("tree-{0}.log" -f $script:TreeSeq)
        $quoted = ($TreeArgs | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
        $cmdLine = 'cd /d "' + $RepoRoot + '" && set GPUI_PROXY_TEST_CORE= && set GPUI_PROXY_TEST_CORE_PATH= && set GPUI_PROXY_CORE_PATH= && "' + $cargoPath + '" ' + $quoted + ' > "' + $outFile + '" 2>&1'
        & $env:ComSpec /d /c $cmdLine | Out-Null
        $code = $LASTEXITCODE
        $text = if (Test-Path -LiteralPath $outFile) { Get-Content -LiteralPath $outFile -Raw } else { '' }
        return [pscustomobject]@{ Code = $code; Text = $text }
    }
    $script:TreeSeq = $seq

    $setupFull = Invoke-TreeCapture @('tree', '-p', 'gpui-proxy-service-setup', '-e', 'normal,build', '--locked', '--manifest-path', $cargoManifest)
    Assert-Equal 0 $setupFull.Code "service-setup full cargo tree failed: $($setupFull.Text)"
    Assert-True ($setupFull.Text -match 'gpui-proxy-service-setup') 'service-setup full tree output non-empty'
    Assert-True (-not ($setupFull.Text -match 'tokio|reqwest|rustls|serde_norway')) 'service-setup full normal+build tree must contain no tokio/reqwest/rustls/serde_norway'

    $setupInv = Invoke-TreeCapture @('tree', '-p', 'gpui-proxy-service-setup', '-e', 'normal,build', '--target', 'all', '--locked', '--manifest-path', $cargoManifest, '-i', 'tokio')
    Assert-True ($setupInv.Text -notmatch 'tokio v\d+\.\d+') "inverse tokio query must list zero tokio package nodes: $($setupInv.Text)"

    $svcFull = Invoke-TreeCapture @('tree', '-p', 'gpui-proxy-service', '-e', 'normal,build', '--locked', '--manifest-path', $cargoManifest)
    Assert-Equal 0 $svcFull.Code "service full cargo tree failed: $($svcFull.Text)"
    Assert-True ($svcFull.Text -match 'gpui-proxy-service') 'service full tree output non-empty'
    Assert-True (-not ($svcFull.Text -match 'base64|subscription')) 'service full normal+build tree must contain no base64 or subscription'

    foreach ($spec in @('base64', 'base64@0.22.1', 'base64@0.23.1')) {
        $svcInv = Invoke-TreeCapture @('tree', '-p', 'gpui-proxy-service', '-e', 'normal,build', '--target', 'all', '--locked', '--manifest-path', $cargoManifest, '-i', $spec)
        Assert-True ($svcInv.Text -notmatch 'base64 v\d+\.\d+') "inverse $spec query must list zero base64 package nodes: $($svcInv.Text)"
    }
}

if ($resolvedCore) {
    Invoke-TestCase 'PackageScript: Geo files must pass format and provenance checks before manifest, even offline with Length>0' {
        $stubApp = Join-Path $script:TempRoot 'geo-check-app\gpui-proxy.exe'
        $stubSvc = Join-Path $script:TempRoot 'geo-check-svc\gpui-proxy-service.exe'
        $stubSetup = Join-Path $script:TempRoot 'geo-check-setup\gpui-proxy-service-setup.exe'
        New-StubPeExe $stubApp 21
        New-StubPeExe $stubSvc 22
        New-StubPeExe $stubSetup 23

        $badFmtCore = Join-Path $script:TempRoot 'bad-geo-format-core'
        New-Item -ItemType Directory -Force -Path $badFmtCore | Out-Null
        Copy-Item -LiteralPath (Join-Path $resolvedCore 'mihomo.exe') -Destination (Join-Path $badFmtCore 'mihomo.exe')
        $rng = New-Object System.Random(5)
        foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
            $b = New-Object byte[] 8192
            $rng.NextBytes($b)
            [IO.File]::WriteAllBytes((Join-Path $badFmtCore $n), $b)
        }
        Write-TestGeoProvenance $badFmtCore
        $outBadFmt = Join-Path $script:TempRoot 'bad-geo-format-out'
        $r1 = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $stubApp, '-ServiceBinaryPath', $stubSvc, '-ServiceSetupBinaryPath', $stubSetup, '-CoreDir', $badFmtCore, '-OutputDir', $outBadFmt, '-MakensisPath', $resolvedMakensis)
        Assert-True ($r1.ExitCode -ne 0) 'random non-Geo bytes with forged provenance must fail format validation offline'
        Assert-True ($r1.StdErr -match 'Geo') "error mentions Geo validation: $($r1.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outBadFmt 'core-manifest.json'))) 'core-manifest.json never written for invalid Geo files'
        Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outBadFmt -Filter '*.exe' -ErrorAction SilentlyContinue)).Count 'no installers emitted for invalid Geo files'

        $noProvCore = Join-Path $script:TempRoot 'geo-no-provenance-core'
        New-Item -ItemType Directory -Force -Path $noProvCore | Out-Null
        foreach ($n in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) {
            Copy-Item -LiteralPath (Join-Path $resolvedCore $n) -Destination (Join-Path $noProvCore $n)
        }
        $outNoProv = Join-Path $script:TempRoot 'geo-no-provenance-out'
        $r2 = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $stubApp, '-ServiceBinaryPath', $stubSvc, '-ServiceSetupBinaryPath', $stubSetup, '-CoreDir', $noProvCore, '-OutputDir', $outNoProv, '-MakensisPath', $resolvedMakensis)
        Assert-True ($r2.ExitCode -ne 0) 'real Geo files without source provenance must fail offline verification'
        Assert-True ($r2.StdErr -match 'provenance|Missing Geo') "provenance failure explained: $($r2.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outNoProv 'core-manifest.json'))) 'manifest not written without Geo source provenance'
    }

    Invoke-TestCase 'GeoProvenance: asset URL exact binding and malformed entries return false without throwing' {
        $pkgRaw = Get-Content -LiteralPath $packageScript -Raw -Encoding UTF8
        $base = $script:GeoSourceBaseUrl
        $GeoSourceBaseUrl = $base
        $h = 'a' * 64
        $goodEntry = [pscustomobject]@{ sha256 = $h; size = 12345; url = "$base/geoip.metadb" }
        $goodProv = [pscustomobject]@{ schemaVersion = 1; sourceBaseUrl = $base; files = [pscustomobject]@{ 'geoip.metadb' = $goodEntry } }
        Assert-True (Test-GeoSourceVerified 'geoip.metadb' $h 12345 $goodProv $base) 'valid exact provenance entry accepted'

        $wrongAssetProv = [pscustomobject]@{ schemaVersion = 1; sourceBaseUrl = $base; files = [pscustomobject]@{ 'geoip.metadb' = [pscustomobject]@{ sha256 = $h; size = 12345; url = "$base/country.mmdb" } } }
        Assert-True (-not (Test-GeoSourceVerified 'geoip.metadb' $h 12345 $wrongAssetProv $base)) 'URL from same release for country.mmdb must NOT verify geoip.metadb'

        foreach ($badUrl in @("$base/geoip.metadb/", "$base/GEOIP.METADB", "$base/geoip.metadb?x=1", "$base/geoip.metadb-extra")) {
            $p = [pscustomobject]@{ files = [pscustomobject]@{ 'geoip.metadb' = [pscustomobject]@{ sha256 = $h; size = 12345; url = $badUrl } } }
            Assert-True (-not (Test-GeoSourceVerified 'geoip.metadb' $h 12345 $p $base)) "non-exact/case-different URL rejected: $badUrl"
        }

        foreach ($badSize in @('bad', '99999999999999999999999999', '-5', '0', '12345.5')) {
            $p = [pscustomobject]@{ files = [pscustomobject]@{ 'geoip.metadb' = [pscustomobject]@{ sha256 = $h; size = $badSize; url = "$base/geoip.metadb" } } }
            $threw = $false; $res = $true
            try { $res = Test-GeoSourceVerified 'geoip.metadb' $h 12345 $p } catch { $threw = $true }
            Assert-True (-not $threw) "malformed size '$badSize' must not throw"
            Assert-True (-not $res) "malformed size '$badSize' must return false"
        }
        foreach ($weirdProv in @($null, [pscustomobject]@{ files = $null }, [pscustomobject]@{ files = 'not-an-object' }, 'scalar-json-string')) {
            $threw = $false; $res = $true
            try { $res = Test-GeoSourceVerified 'geoip.metadb' $h 12345 $weirdProv } catch { $threw = $true }
            Assert-True (-not $threw -and -not $res) 'structurally malformed provenance returns false without throwing'
        }
        $missingFieldProv = [pscustomobject]@{ files = [pscustomobject]@{ 'geoip.metadb' = [pscustomobject]@{ sha256 = $h; size = 12345 } } }
        Assert-True (-not (Test-GeoSourceVerified 'geoip.metadb' $h 12345 $missingFieldProv $base)) 'entry missing url returns false without throwing'

        $provDir = Join-Path $script:TempRoot 'malformed-prov-file'
        New-Item -ItemType Directory -Force -Path $provDir | Out-Null
        [IO.File]::WriteAllText((Join-Path $provDir 'geo-provenance.json'), '{not valid json')
        Assert-True ($null -eq (Read-GeoProvenance $provDir)) 'broken JSON provenance returns null without throwing'
        [IO.File]::WriteAllText((Join-Path $provDir 'geo-provenance.json'), '[]')
        Assert-True ($null -eq (Read-GeoProvenance $provDir)) 'array JSON provenance returns null without throwing'

        $mutCore = Join-Path $script:TempRoot 'geo-bad-size-core'
        New-Item -ItemType Directory -Force -Path $mutCore | Out-Null
        foreach ($n in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) {
            Copy-Item -LiteralPath (Join-Path $resolvedCore $n) -Destination (Join-Path $mutCore $n)
        }
        Write-TestGeoProvenance $mutCore
        $provJson = Get-Content -LiteralPath (Join-Path $mutCore 'geo-provenance.json') -Raw | ConvertFrom-Json
        $provJson.files.'geoip.metadb'.size = 'bad'
        [IO.File]::WriteAllText((Join-Path $mutCore 'geo-provenance.json'), ($provJson | ConvertTo-Json -Depth 5))
        $stubApp = Join-Path $script:TempRoot 'geo-bad-size-app\gpui-proxy.exe'
        $stubSvc = Join-Path $script:TempRoot 'geo-bad-size-svc\gpui-proxy-service.exe'
        $stubSetup = Join-Path $script:TempRoot 'geo-bad-size-setup\gpui-proxy-service-setup.exe'
        New-StubPeExe $stubApp 24; New-StubPeExe $stubSvc 25; New-StubPeExe $stubSetup 26
        $outMut = Join-Path $script:TempRoot 'geo-bad-size-out'
        $rm = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $stubApp, '-ServiceBinaryPath', $stubSvc, '-ServiceSetupBinaryPath', $stubSetup, '-CoreDir', $mutCore, '-OutputDir', $outMut, '-MakensisPath', $resolvedMakensis)
        Assert-True ($rm.ExitCode -ne 0) 'offline packaging with size="bad" provenance must fail closed'
        Assert-True ($rm.StdErr -match 'Missing Geo|provenance' -and $rm.StdErr -notmatch 'Cannot convert value') "error is a clean provenance rejection, not an int conversion crash: $($rm.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outMut 'core-manifest.json'))) 'manifest not written when provenance size malformed'

        # Also wrong-asset URL in provenance must fail offline
        Write-TestGeoProvenance $mutCore
        $provJson2 = Get-Content -LiteralPath (Join-Path $mutCore 'geo-provenance.json') -Raw | ConvertFrom-Json
        $provJson2.files.'geoip.metadb'.url = 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb'
        [IO.File]::WriteAllText((Join-Path $mutCore 'geo-provenance.json'), ($provJson2 | ConvertTo-Json -Depth 5))
        $rm2 = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $stubApp, '-ServiceBinaryPath', $stubSvc, '-ServiceSetupBinaryPath', $stubSetup, '-CoreDir', $mutCore, '-OutputDir', (Join-Path $script:TempRoot 'geo-bad-url-out'), '-MakensisPath', $resolvedMakensis)
        Assert-True ($rm2.ExitCode -ne 0 -and -not (Test-Path -LiteralPath (Join-Path $script:TempRoot 'geo-bad-url-out\core-manifest.json'))) 'wrong-asset official URL rejected offline'
    }
}

if ($resolvedMakensis) {
    Invoke-TestCase 'GeoProvenance: online mode triggers fetch recovery on malformed provenance (deterministic offline-network fake fetch)' {
        $fakeRepo = Join-Path $script:TempRoot 'recovery-fake-repo'
        New-Item -ItemType Directory -Force -Path (Join-Path $fakeRepo 'scripts\lib'), (Join-Path $fakeRepo 'packaging\nsis') | Out-Null
        Copy-Item -LiteralPath $packageScript -Destination (Join-Path $fakeRepo 'scripts\package.ps1')
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'scripts\lib\core-utils.ps1') -Destination (Join-Path $fakeRepo 'scripts\lib\core-utils.ps1')
        Copy-Item -LiteralPath $nsiScriptPath -Destination (Join-Path $fakeRepo 'packaging\nsis\gpui-proxy.nsi')
        foreach ($rel in @('sync-core.ps1', 'process-control.ps1', 'service-uninstall.ps1')) {
            Copy-Item -LiteralPath (Join-Path $RepoRoot "packaging\$rel") -Destination (Join-Path $fakeRepo "packaging\$rel")
        }
        [IO.File]::WriteAllText((Join-Path $fakeRepo 'Cargo.toml'), "[workspace.package]`nversion = `"0.1.0`"`n")

        $fixtureTag = '4444444444444444444444444444444444444444'
        $fixtureBase = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/$fixtureTag"
        $seedCore = Join-Path $script:TempRoot 'recovery-seed-core'
        $goodGeoDir = Join-Path $fakeRepo 'good-geo'
        New-Item -ItemType Directory -Force -Path $seedCore, $goodGeoDir | Out-Null
        $mihomoBytes = New-Object byte[] 8192
        $rng = New-Object System.Random(77); $rng.NextBytes($mihomoBytes)
        [IO.File]::WriteAllBytes((Join-Path $seedCore 'mihomo.exe'), $mihomoBytes)
        $mihomoSha = (Get-Sha256Hex (Join-Path $seedCore 'mihomo.exe'))

        $geoPinFiles = [ordered]@{}
        $idx = 0
        foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
            $buf = New-Object byte[] 8192
            $rngG = New-Object System.Random(900 + $idx); $idx++
            $rngG.NextBytes($buf)
            $markerBytes = [byte[]]@(0xAB,0xCD,0xEF) + [Text.Encoding]::ASCII.GetBytes('MaxMind.com')
            if ($n -eq 'geosite.dat') { $buf[0] = 0x0A; $buf[1] = 100 } else { [Array]::Copy($markerBytes, 0, $buf, 8192 - 64, $markerBytes.Length) }
            $gp = Join-Path $goodGeoDir $n
            [IO.File]::WriteAllBytes($gp, $buf)
            Copy-Item -LiteralPath $gp -Destination (Join-Path $seedCore $n) -Force
            $geoPinFiles[$n] = [ordered]@{ sha256 = (Get-Sha256Hex $gp); size = [int64]$buf.Length }
        }
        $pinsObj = [ordered]@{
            schemaVersion = 1
            mihomo = [ordered]@{
                version = 'v1.19.35'; assetName = 'mihomo-windows-amd64-compatible-v1.19.35.zip'
                zipUrl = 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip'
                zipSha256 = ('a' * 64); innerExeName = 'mihomo-windows-amd64-compatible.exe'; exeSha256 = $mihomoSha
            }
            geo = [ordered]@{ releaseTag = $fixtureTag; sourceBaseUrl = $fixtureBase; files = $geoPinFiles }
            nsis = [ordered]@{ version = '3.11'; zipSha256 = ('b' * 64); zipUrls = @('https://example.test/nsis.zip') }
        }
        [IO.File]::WriteAllText((Join-Path $fakeRepo 'packaging\core-pins.json'), ($pinsObj | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))

        Write-TestGeoProvenance $seedCore -BaseUrl $fixtureBase
        $provP = Join-Path $seedCore 'geo-provenance.json'
        $provObj = Get-Content -LiteralPath $provP -Raw | ConvertFrom-Json
        $provObj.files.'geoip.metadb'.size = 'bad'
        [IO.File]::WriteAllText($provP, ($provObj | ConvertTo-Json -Depth 5))

        $marker = Join-Path $fakeRepo 'fake-fetch-invoked.txt'
        $fakeFetch = @"
param([string]`$OutputDir = '', [switch]`$SkipGeoData, [int]`$TimeoutSec = 60, [switch]`$Force, [string]`$PinsPath = '')
if (`$SkipGeoData) { return }
[IO.File]::WriteAllText('$marker', "called")
`$base = '$fixtureBase'
`$srcDir = '$goodGeoDir'
`$files = [ordered]@{}
foreach (`$n in @('geoip.metadb','geosite.dat','country.mmdb')) {
    `$target = Join-Path `$OutputDir `$n
    Copy-Item -LiteralPath (Join-Path `$srcDir `$n) -Destination `$target -Force
    `$files[`$n] = [ordered]@{ sha256 = (Get-FileHash -LiteralPath `$target -Algorithm SHA256).Hash.ToLowerInvariant(); size = [int64](Get-Item -LiteralPath `$target).Length; url = "`$base/`$n"; verifiedBy = 'pinned-sha256' }
}
`$obj = [ordered]@{ schemaVersion = 1; sourceBaseUrl = `$base; files = `$files }
[IO.File]::WriteAllText((Join-Path `$OutputDir 'geo-provenance.json'), (`$obj | ConvertTo-Json -Depth 5))
"@
        [IO.File]::WriteAllText((Join-Path $fakeRepo 'scripts\fetch-core.ps1'), $fakeFetch, (New-Object Text.UTF8Encoding($false)))

        $stubApp = Join-Path $script:TempRoot 'recovery-app\gpui-proxy.exe'
        $stubSvc = Join-Path $script:TempRoot 'recovery-svc\gpui-proxy-service.exe'
        $stubSetup = Join-Path $script:TempRoot 'recovery-setup\gpui-proxy-service-setup.exe'
        New-StubPeExe $stubApp 51; New-StubPeExe $stubSvc 52; New-StubPeExe $stubSetup 53

        $onlineOut = Join-Path $script:TempRoot 'recovery-online-out'
        $ro = Invoke-ChildScript (Join-Path $fakeRepo 'scripts\package.ps1') @('-BinaryPath', $stubApp, '-ServiceBinaryPath', $stubSvc, '-ServiceSetupBinaryPath', $stubSetup, '-CoreDir', $seedCore, '-OutputDir', $onlineOut, '-MakensisPath', $resolvedMakensis, '-Version', '0.1.0') -TimeoutSec 180
        Assert-Equal 0 $ro.ExitCode "online recovery failed: $($ro.StdOut) $($ro.StdErr)"
        Assert-True ($ro.StdOut -match 'PACKAGE_BUILD_OK') 'online recovery reached PACKAGE_BUILD_OK'
        Assert-True (Test-Path -LiteralPath $marker) 'online recovery invoked fetch-core.ps1'
        Assert-True (Test-Path -LiteralPath (Join-Path $onlineOut 'core-manifest.json')) 'core-manifest.json written after recovered Geo verified'

        Remove-Item -LiteralPath $marker -Force
        $offOut = Join-Path $script:TempRoot 'recovery-offline-out'
        $rf = Invoke-ChildScript (Join-Path $fakeRepo 'scripts\package.ps1') @('-Offline', '-BinaryPath', $stubApp, '-ServiceBinaryPath', $stubSvc, '-ServiceSetupBinaryPath', $stubSetup, '-CoreDir', $seedCore, '-OutputDir', $offOut, '-MakensisPath', $resolvedMakensis, '-Version', '0.1.0') -TimeoutSec 120
        Assert-True ($rf.ExitCode -ne 0 -and -not (Test-Path -LiteralPath $marker)) 'offline mode rejects malformed provenance without invoking fetch'
    }
}

if (Test-Path -LiteralPath $serviceNsiScriptPath -PathType Leaf) {
Invoke-TestCase 'NsisServiceScript: static elevated invariants, exact verbs and truthful failure exit' {
    $raw = Get-Content -LiteralPath $serviceNsiScriptPath -Raw -Encoding UTF8
    $codeLines = @($raw -split "`r?`n" | Where-Object { $_ -notmatch '^\s*(;|#)' })
    $code = $codeLines -join "`n"

    Assert-True ($code -match 'RequestExecutionLevel admin') 'service installer manifest requires admin elevation (UAC handled by Windows before run)'
    Assert-True ($code -notmatch 'RequestExecutionLevel\s+(user|highest)') 'service installer never runs unelevated or highest-available'
    Assert-True ($code -notmatch '\$PROGRAMFILES\b|\$PROGRAMFILES32') 'service installer never uses 32-bit NSIS PROGRAMFILES (fixed roots resolved by 64-bit helper)'
    Assert-True ($code -notmatch 'CreateService|DeleteService|sc\.exe|HKLM') 'service NSIS delegates SCM operations to verified PowerShell engine, no raw sc/HKLM shortcuts'

    Assert-True ($code.Contains('"--install-service"') -and $code.Contains('StrCpy $SetupAction "Install"')) 'exact --install-service verb supported'
    Assert-True ($code.Contains('"--repair-service"') -and $code.Contains('StrCpy $SetupAction "Repair"')) 'exact --repair-service verb supported'
    Assert-True ($code.Contains('"--upgrade-service"') -and $code.Contains('StrCpy $SetupAction "Upgrade"')) 'exact --upgrade-service verb supported'
    Assert-True ($code.Contains('"--uninstall-service"') -and $code.Contains('StrCpy $SetupAction "Uninstall"')) 'explicit --uninstall-service verb supported for complete uninstall'
    Assert-True ($code.Contains('SetErrorLevel 64') -and $code.Contains('No changes were made')) 'unknown arguments rejected with exit code 64 and no changes message'

    Assert-True ($code -match 'nsExec::ExecToLog') 'PowerShell engine executed via nsExec::ExecToLog'
    Assert-True ($code -notmatch 'nsExec::Exec(?!ToLog)') 'no unlogged nsExec::Exec'
    foreach ($line in $codeLines) {
        if ($line -match '-File\s+([^ ]+)') { Assert-True ($line.Contains('-File "$')) "PowerShell -File quoted: $line" }
        if ($line -match '-PayloadDir\s+([^ ]+)') { Assert-True ($line.Contains('-PayloadDir "$')) "PayloadDir quoted: $line" }
        if ($line -match '-ManifestPath\s+([^ ]+)') { Assert-True ($line.Contains('-ManifestPath "$')) "ManifestPath quoted: $line" }
        if ($line -match '-CoreSourceDir\s+([^ ]+)') { Assert-True ($line.Contains('-CoreSourceDir "$')) "CoreSourceDir quoted: $line" }
        if ($line -match '-ResultPath\s+([^ ]+)') { Assert-True ($line.Contains('-ResultPath "$')) "ResultPath quoted: $line" }
    }

    $okIdx = $code.IndexOf('${If} $0 == 0')
    $errIdx = $code.IndexOf('${ElseIf} $0 == error', $okIdx)
    $toIdx = $code.IndexOf('${ElseIf} $0 == timeout', $errIdx)
    $failIdx = $code.IndexOf('${Else}', $toIdx)
    Assert-True ($okIdx -gt 0 -and $errIdx -gt $okIdx -and $toIdx -gt $errIdx -and $failIdx -gt $toIdx) 'zero/error/timeout/numeric failure branch order located'
    $okBlock = $code.Substring($okIdx, $errIdx - $okIdx)
    Assert-True ($okBlock.Contains('SetErrorLevel 0') -and -not $okBlock.Contains('MessageBox')) 'success branch only exits 0 after verified helper exit 0, UI confirms via service status'
    $errBlock = $code.Substring($errIdx, $toIdx - $errIdx)
    Assert-True ($errBlock.Contains('SetErrorLevel 71') -and $errBlock.Contains('Quit') -and $errBlock.Contains('NOT a complete success')) 'nsExec error launch failure maps to fixed nonzero exit 71 and Quit'
    $toBlock = $code.Substring($toIdx, $failIdx - $toIdx)
    Assert-True ($toBlock.Contains('SetErrorLevel 72') -and $toBlock.Contains('Quit') -and $toBlock.Contains('NOT a complete success')) 'nsExec timeout maps to fixed nonzero exit 72 and Quit'
    $failBlock = $code.Substring($failIdx)
    $mbIdx = $failBlock.IndexOf('MessageBox MB_OK|MB_ICONEXCLAMATION')
    $seIdx = $failBlock.IndexOf('SetErrorLevel $0')
    $qIdx = $failBlock.IndexOf('Quit')
    Assert-True ($mbIdx -ge 0 -and $seIdx -gt $mbIdx -and $qIdx -gt $seIdx) 'failure branch reports message box then sets helper exit code before Quit'
    Assert-True ($failBlock.Contains('NOT a complete success')) 'failure dialog explicitly states outcome is NOT a complete success'
}

if ($resolvedMakensis) {
    Invoke-TestCase 'NsisServiceScript: compiled nsExec launch-failure/timeout exit-code regression' {
        $probeRoot = Join-Path $script:TempRoot 'nsis-launch-exit-probes'
        New-Item -ItemType Directory -Force -Path $probeRoot | Out-Null
        $rawLines = @(Get-Content -LiteralPath $serviceNsiScriptPath -Encoding UTF8)
        $nsIdx = -1
        for ($i = 0; $i -lt $rawLines.Count; $i++) {
            if ($rawLines[$i].Trim() -eq 'nsExec::ExecToLog $R1') { $nsIdx = $i; break }
        }
        Assert-True ($nsIdx -ge 0) 'located nsExec line in real service NSIS script'
        $popIdx = $nsIdx + 1
        Assert-Equal 'Pop $0' ($rawLines[$popIdx].Trim()) 'line immediately after nsExec is Pop $0'
        $endIdx = -1
        for ($i = $popIdx + 1; $i -lt $rawLines.Count; $i++) {
            if ($rawLines[$i].Trim() -eq 'SectionEnd') { $endIdx = $i; break }
        }
        Assert-True ($endIdx -gt $popIdx) 'SectionEnd after exit handling located'
        $afterPop = @($rawLines[($popIdx + 1)..($endIdx - 1)])

        function Invoke-BranchProbe([string]$Name, [string[]]$PreLines, [bool]$IncludePop) {
            $exe = Join-Path $probeRoot ($Name + '.exe')
            $nsi = Join-Path $probeRoot ($Name + '.nsi')
            $lines = @(
                'Unicode true',
                'RequestExecutionLevel user',
                '!include "LogicLib.nsh"',
                '!include "FileFunc.nsh"',
                ('OutFile "' + $exe + '"'),
                'Var /GLOBAL SetupAction',
                'Section "-SyntheticProbe"',
                '  StrCpy $SetupAction "Install"'
            ) + $PreLines
            if ($IncludePop) { $lines += $rawLines[$popIdx] }
            $lines += $afterPop
            $lines += 'SectionEnd'
            [IO.File]::WriteAllLines($nsi, $lines, (New-Object Text.UTF8Encoding($true)))
            $mkOut = & $resolvedMakensis /WX /V2 $nsi 2>&1 | Out-String
            Assert-Equal 0 $LASTEXITCODE "makensis failed for probe ${Name}: $mkOut"
            return (Invoke-SilentSyntheticExe $exe)
        }

        $missingExe = Join-Path $probeRoot 'definitely-missing-powershell.exe'
        $realMissingLine = ("  StrCpy `$R1 '" + '"' + $missingExe + '"' + " -NoProfile'")
        $codeLaunchMissing = Invoke-BranchProbe 'real-missing-exe' @($realMissingLine, '  nsExec::ExecToLog $R1') $true
        Assert-Equal 71 $codeLaunchMissing 'real nsExec missing-executable launch failure exits fixed nonzero 71, never 0'

        $codeSimError = Invoke-BranchProbe 'sim-error' @('  StrCpy $0 error') $false
        Assert-Equal 71 $codeSimError 'synthetic nsExec error string exits 71'

        $codeTimeout = Invoke-BranchProbe 'sim-timeout' @('  StrCpy $0 timeout') $false
        Assert-Equal 72 $codeTimeout 'synthetic nsExec timeout string exits fixed 72, never 0'

        $codeNum = Invoke-BranchProbe 'sim-numeric-37' @('  StrCpy $0 37') $false
        Assert-Equal 37 $codeNum 'numeric helper exit code 37 propagates unchanged'

        $codeZero = Invoke-BranchProbe 'sim-zero' @('  StrCpy $0 0') $false
        Assert-Equal 0 $codeZero 'helper exit code 0 still exits 0'
    }
} else {
    $script:Skipped++
    [Console]::Out.WriteLine('[SKIP] Compiled nsExec exit-code regression skipped (makensis not resolved)')
}

}

if (Test-Path -LiteralPath $serviceSetupScript -PathType Leaf) {
Invoke-TestCase 'ServiceScripts: static SCM/hash/ACL/elevation boundary invariants' {
    $setup = Get-Content -LiteralPath $serviceSetupScript -Raw -Encoding UTF8
    $uninstall = Get-Content -LiteralPath $serviceUninstallScript -Raw -Encoding UTF8

    Assert-True ($setup -notmatch '\bsc\.exe\b') 'service-setup.ps1 never shells out to sc.exe'
    Assert-True ($setup.Contains('$expectedQuoted = ') -and $setup.Contains('$script:TargetServicePath')) 'expected SCM binary path derived from fixed service executable'
    Assert-True ($setup.Contains('ServiceType') -and $setup.Contains('-ne 16')) 'verifies SERVICE_WIN32_OWN_PROCESS type 16'
    Assert-True ($setup.Contains('BinaryPath -cne $expectedQuoted') -or $setup.Contains('$scm.BinaryPath -cne $ExpectedQuoted')) 'uses case-sensitive exact binary path comparison like platform verifier'
    Assert-True ($setup.Contains('0x1000') -and $setup.Contains('$Script:WriteAccessMask')) 'ACL verifier checks DaclProtected flag and write-capable ACE masks'
    Assert-True ($setup.Contains('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)') -and $setup.Contains('FRFX;;;BU')) 'runtime DACL grants BA/SY only while binary DACL grants BU FRFX read/execute'
    Assert-True ($setup.IndexOf('Test-only parameters (roots, mock SCM, fault injection, VerifyAcl) are forbidden outside -TestMode.') -lt $setup.IndexOf('IsInRole')) 'test-only parameters rejected before elevation and before any real root resolution'
    $elevIdx = $setup.IndexOf('Elevation required: service install/repair/upgrade/uninstall must run elevated.')
    $privIdx = $setup.IndexOf('[SvcSetupAclNative]::EnablePrivileges()')
    Assert-True ($elevIdx -gt 0 -and $privIdx -gt $elevIdx) 'production elevation check runs before privilege enablement and path creation'
    Assert-True ($setup.Contains('Join-Path $script:InstallDir $script:ServiceExeName') -and -not $setup.Contains('RMDir /r')) 'binary removal limited to exact fixed file paths without recursive wildcards on roots'
    Assert-True ($setup.Contains('-not (Wait-ServiceCoreExit 5)')) 'uninstall confirms fixed-path mihomo exit for TUN/core cleanup before DeleteService'
    Assert-True ($setup.IndexOf('Wait-ServiceCoreExit 5', $setup.IndexOf('function Invoke-ServiceUninstall')) -lt $setup.IndexOf('Invoke-ScmDelete', $setup.IndexOf('function Invoke-ServiceUninstall'))) 'service core exit confirmed before DeleteService in Uninstall flow'
    $uFnIdx = $setup.IndexOf('function Invoke-ServiceUninstall')
    $foreignGuardIdx = $setup.IndexOf('refusedForeignRegistration', $uFnIdx)
    $firstUninstallStop = $setup.IndexOf('Invoke-ScmStop', $uFnIdx)
    Assert-True ($foreignGuardIdx -gt $uFnIdx -and $foreignGuardIdx -lt $firstUninstallStop) 'Uninstall validates fixed SCM identity before any Invoke-ScmStop/DeleteService'

    Assert-True ($uninstall.Contains("'-Verb'") -or $uninstall.Contains('-Verb RunAs')) 'uninstall launcher elevates explicitly with runas verb'
    Assert-True ($uninstall.Contains("'--uninstall-service'")) 'uninstall launcher passes exact --uninstall-service flag'
    Assert-True ($uninstall.Contains('if ($childExit -eq 0 -and -not $presentAfter)')) 'uninstall success requires both child exit 0 and SCM absence'
    $qIdx2 = $uninstall.IndexOf("if (`$Action -eq 'QueryService')")
    $runasIdx2 = $uninstall.IndexOf('Start-Process -FilePath $full')
    Assert-True ($qIdx2 -ge 0 -and $runasIdx2 -gt $qIdx2 -and $uninstall.IndexOf('exit 3', $qIdx2) -lt $runasIdx2) 'QueryService read-only branch exits before any RunAs elevation'
}

}

Invoke-TestCase 'ServiceScripts: helper classification tests without UAC or SCM changes' {
    $q = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService') -TimeoutSec 60
    Assert-True ($q.ExitCode -eq 0 -or $q.ExitCode -eq 3) "read-only QueryService returns 0 or 3 on host (got $($q.ExitCode): $($q.StdErr))"
    Assert-True ($q.StdOut -match 'SERVICE_QUERY present=(true|false)') 'QueryService prints machine-readable presence'

    $bad1 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeUninstall', '-InstallerPath', (Join-Path $script:TempRoot 'missing\gpui-proxy-service-setup.exe'))
    Assert-Equal 64 $bad1.ExitCode 'missing service setup exe rejected before any UAC prompt'
    $bad2 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeUninstall', '-InstallerPath', (Join-Path $script:TempRoot 'other.exe'))
    Assert-Equal 64 $bad2.ExitCode 'non-standard filename rejected before any UAC prompt'

    $cancel = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeUninstall', '-TestMode', '-SimulatedLaunchError', '1223')
    Assert-Equal 1223 $cancel.ExitCode 'full Win32 exit code 1223 preserved for UAC cancel'
    Assert-True ($cancel.StdOut -match 'UAC_CANCELLED' -and $cancel.StdOut -match 'completeUninstall=false') 'UAC cancel output explicit and not complete'

    $launchFail = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeUninstall', '-TestMode', '-SimulatedLaunchError', '5')
    Assert-Equal 25 $launchFail.ExitCode 'non-cancel elevation launch failure distinct from UAC cancel (exit 25)'

    $stillThere = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeUninstall', '-TestMode', '-SimulatedChildExit', '0', '-SimulatedServiceAfter', 'true')
    Assert-Equal 26 $stillThere.ExitCode 'child exit 0 with service still in SCM is never reported as success'
    Assert-True ($stillThere.StdErr -match 'SERVICE_UNINSTALL_INCOMPLETE' -and $stillThere.StdErr -notmatch 'VERIFIED') 'incomplete uninstall explicitly labeled incomplete'

    $verified = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeUninstall', '-TestMode', '-SimulatedChildExit', '0', '-SimulatedServiceAfter', 'false')
    Assert-Equal 0 $verified.ExitCode 'child exit 0 and confirmed SCM absence returns 0'
    Assert-True ($verified.StdOut -match 'SERVICE_UNINSTALL_VERIFIED') 'verified uninstall marker printed only when SCM absent'
}

Invoke-TestCase 'ServiceQuery: fail-closed on query failure, empty path and unquoted paths with spaces' {
    $uninstallRaw = Get-Content -LiteralPath $serviceUninstallScript -Raw -Encoding UTF8
    $tokens = $null; $perr = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($uninstallRaw, [ref]$tokens, [ref]$perr)
    Assert-True ($uninstallRaw -match 'QueryServiceConfigW') 'service path obtained from SCM QueryServiceConfigW rather than CIM'
    $parserAst = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Resolve-ServiceExecutablePath' }, $true) | Select-Object -First 1
    $detailsAst = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-GpServiceDetails' }, $true) | Select-Object -First 1
    Invoke-Expression $parserAst.Extent.Text
    Assert-True ($detailsAst.Extent.Text -notmatch 'Get-CimInstance') 'Get-GpServiceDetails does not rely on CIM PathName'

    $u = 'C:\Users\Jane Doe\AppData\Local\Programs\gpui-proxy\gpui-proxy-service.exe'
    Assert-Equal $u (Resolve-ServiceExecutablePath $u) 'unquoted path with spaces resolved in full, not truncated at first space'
    Assert-Equal $u (Resolve-ServiceExecutablePath ('"' + $u + '" --flag value')) 'quoted path with arguments resolves exact quoted path'
    Assert-Equal 'C:\tools\foo.exe\bar\svc.exe' (Resolve-ServiceExecutablePath 'C:\tools\foo.exe\bar\svc.exe') '.exe directory segment does not confuse unquoted boundary parser'

    $uncPath = '\\server\svc share\bin\gpui-proxy-service.exe'
    Assert-Equal $uncPath (Resolve-ServiceExecutablePath $uncPath) 'valid UNC path resolves'
    Assert-Equal $uncPath (Resolve-ServiceExecutablePath ('"' + $uncPath + '" --arg')) 'quoted valid UNC path with args resolves'

    $rootRel = '\Users\Jane Doe\AppData\Local\Programs\gpui-proxy\gpui-proxy-service.exe'
    foreach ($badRaw in @(
        '', '   ', $null, 'unavailable', 'relative-path\svc.exe', '"C:\unterminated.exe', 'C:\foo.exe bar\baz.exe',
        'C:service.exe', 'C:gpui-proxy-service.exe', 'C:Users\Jane Doe\gpui-proxy-service.exe', 'd:dir\svc.exe',
        '"C:service.exe"', '"C:dir\gpui-proxy-service.exe"',
        '\gpui-proxy-service.exe', $rootRel, ('"' + $rootRel + '"'), '":\gpui-proxy-service.exe"',
        '\\server', '\\server\', '\\?\C:\dir\gpui-proxy-service.exe', '\\.\pipe\x\gpui-proxy-service.exe', '\\\\share.exe'
    )) {
        Assert-True ([string]::IsNullOrWhiteSpace((Resolve-ServiceExecutablePath $badRaw))) "unparseable/ambiguous/non-fully-qualified input returns null: '$badRaw'"
    }

    # Simulate underlying config query throwing (type absent in test process so native call fails) -> QueryFailed=$true
    & {
        param($detText, $ServiceName)
        $TestMode = $false; $SimulatedConfigQueryFail = $false; $SimulatedBinaryPath = $null
        Invoke-Expression $detText
        $det = Get-GpServiceDetails
        Assert-True ($det.QueryFailed -and [string]::IsNullOrWhiteSpace($det.RawBinaryPath)) 'native config query exception yields QueryFailed=true instead of unavailable pseudo-path'
    } $detailsAst.Extent.Text 'gpui-proxy-service'

    $childCases = @(
        @{ exp = 2; args = @('-TestMode', '-SimulatedConfigQueryFail', '-InstallDir', 'C:\Users\Jane Doe\AppData\Local\Programs\gpui-proxy') },
        @{ exp = 2; args = @('-TestMode', '-SimulatedBinaryPath', '', '-InstallDir', 'C:\Users\Jane Doe\AppData\Local\Programs\gpui-proxy') },
        @{ exp = 2; args = @('-TestMode', '-SimulatedBinaryPath', '   ') },
        @{ exp = 2; args = @('-TestMode', '-SimulatedBinaryPath', 'unavailable') },
        @{ exp = 2; args = @('-TestMode', '-SimulatedBinaryPath', 'C:\foo.exe bar\baz.exe') }
    )
    foreach ($c in $childCases) {
        $r = Invoke-ChildScript $serviceUninstallScript (@('-Action', 'QueryService') + $c.args) -TimeoutSec 60
        Assert-Equal $c.exp $r.ExitCode "fail-closed QueryService case $($c.args -join ' ') exit: $($r.StdOut) $($r.StdErr)"
    }

    $unsafeDir = 'C:\Users\Jane Doe\AppData\Local\Programs\gpui-proxy'
    $unquotedUnsafe = "$unsafeDir\gpui-proxy-service.exe"
    $r4 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService', '-TestMode', '-SimulatedBinaryPath', $unquotedUnsafe, '-InstallDir', $unsafeDir) -TimeoutSec 60
    Assert-Equal 4 $r4.ExitCode "unquoted-with-spaces path under InstallDir must be exit 4: $($r4.StdOut) $($r4.StdErr)"
    Assert-True (($r4.StdErr + $r4.StdOut) -match [regex]::Escape($unquotedUnsafe)) 'full untruncated unquoted path appears in unsafe report'

    $coreUnsafe = Join-Path $script:TempRoot 'svc-core-dir'
    $coreSvc = Join-Path $coreUnsafe 'svc\gpui-proxy-service.exe'
    $rc4 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService', '-TestMode', '-SimulatedBinaryPath', $coreSvc, '-CoreDir', $coreUnsafe) -TimeoutSec 60
    Assert-Equal 4 $rc4.ExitCode 'unquoted service path under CoreDir must be exit 4'

    $safeDir = 'C:\Users\Jane Doe\CustomBin'
    $r0 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService', '-TestMode', '-SimulatedBinaryPath', "$safeDir\gpui-proxy-service.exe", '-InstallDir', $unsafeDir) -TimeoutSec 60
    Assert-Equal 0 $r0.ExitCode "unquoted-with-spaces path outside user install/core dirs still verified (got $($r0.ExitCode): $($r0.StdErr))"

    # Simulation flags forbidden outside -TestMode
    $ns1 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService', '-SimulatedBinaryPath', $unquotedUnsafe) -TimeoutSec 60
    Assert-Equal 64 $ns1.ExitCode 'SimulatedBinaryPath rejected outside TestMode'
    $ns2 = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService', '-SimulatedConfigQueryFail') -TimeoutSec 60
    Assert-Equal 64 $ns2.ExitCode 'SimulatedConfigQueryFail rejected outside TestMode'

    # R2 regression: drive-relative and root-relative paths (quoted or not) must exit 2, even when cwd is another drive root.
    $driveRelList = @(
        'C:service.exe',
        '"C:service.exe"',
        'C:Users\Jane Doe\gpui-proxy-service.exe',
        ('"' + 'C:Users\Jane Doe\gpui-proxy-service.exe' + '"'),
        '\gpui-proxy-service.exe',
        $rootRel,
        ('"' + $rootRel + '"')
    )
    foreach ($rawP in $driveRelList) {
        $rd = Invoke-ChildScript $serviceUninstallScript @('-Action', 'QueryService', '-TestMode', '-SimulatedBinaryPath', $rawP, '-InstallDir', $unsafeDir) -TimeoutSec 60 -WorkingDirectory 'D:\'
        Assert-Equal 2 $rd.ExitCode "non-fully-qualified path must fail closed with exit 2 from D:\ cwd (got $($rd.ExitCode) for '$rawP': $($rd.StdOut) $($rd.StdErr))"
        Assert-True ($rd.StdOut -notmatch 'SERVICE_QUERY present=true') "non-fully-qualified path must not print present=true ($rawP)"
    }

    # NSIS install gate must not treat query failure (exit 2) or unsafe path (exit 4) as safe.
    $nsiRaw = Get-Content -LiteralPath $nsiScriptPath -Raw -Encoding UTF8
    $installStart = $nsiRaw.IndexOf('Section "-Prepare" SecPrepare')
    $installEnd = $nsiRaw.IndexOf('SectionEnd', $installStart)
    $installSec = $nsiRaw.Substring($installStart, $installEnd - $installStart)
    $qIdx = $installSec.IndexOf('service_query_retry:')
    $qEnd = $installSec.IndexOf('SetOutPath "$INSTDIR"', $qIdx)
    Assert-True ($qIdx -ge 0 -and $qEnd -gt $qIdx) 'install service query block located before INSTDIR writes'
    $qBlock = $installSec.Substring($qIdx, $qEnd - $qIdx)
    Assert-True ($qBlock.Contains('${If} $0 == 0') -and $qBlock.Contains('${ElseIf} $0 == 4') -and $qBlock.Contains('${Else}') -and $qBlock.Contains('IDRETRY service_query_retry') -and $qBlock.Contains('Abort ')) 'NSIS only proceeds on exit 0; exit 2/query failure falls into Retry-or-Abort branch'
}

$script:ServiceFixtureSeq = 0
function New-ServiceTestFixture([string]$Name, [string]$Tag = 'v1') {
    $script:ServiceFixtureSeq++
    $base = Join-Path $script:TempRoot ("svc-fx\{0}-{1}" -f $Name, $script:ServiceFixtureSeq)
    $payload = Join-Path $base 'payload dir'
    $pf = Join-Path $base 'Program Files Test'
    $pd = Join-Path $base 'ProgramData Test'
    New-Item -ItemType Directory -Force -Path $payload, $pf, $pd | Out-Null
    $fx = [pscustomobject]@{
        Base = $base; Payload = $payload; PF = $pf; PD = $pd
        Mock = (Join-Path $base 'mock-scm.json')
        Result = (Join-Path $base 'result.json')
        InstallDir = (Join-Path $pf 'gpui-proxy\service')
        DataDir = (Join-Path $pd 'gpui-proxy\service')
    }
    Set-ServiceFixtureBinaries $fx $Tag
    return $fx
}

function Set-ServiceFixtureBinaries($Fx, [string]$Tag) {
    $svcBytes = [Text.Encoding]::UTF8.GetBytes(('MZ service binary payload ' + $Tag + ' ') * 50)
    $coreBytes = [Text.Encoding]::UTF8.GetBytes(('MZ mihomo core payload ' + $Tag + ' ') * 80)
    [IO.File]::WriteAllBytes((Join-Path $Fx.Payload 'gpui-proxy-service.exe'), $svcBytes)
    [IO.File]::WriteAllBytes((Join-Path $Fx.Payload 'mihomo.exe'), $coreBytes)
    $svcSha = Get-Sha256Hex (Join-Path $Fx.Payload 'gpui-proxy-service.exe')
    $coreSha = Get-Sha256Hex (Join-Path $Fx.Payload 'mihomo.exe')
    $m = [ordered]@{
        schemaVersion = 1
        serviceVersion = '0.1.0'
        mihomoVersion = 'test'
        pinnedCoreSha256 = $coreSha
        files = [ordered]@{
            'gpui-proxy-service.exe' = [ordered]@{ sha256 = $svcSha; size = [int64]$svcBytes.Length }
            'mihomo.exe' = [ordered]@{ sha256 = $coreSha; size = [int64]$coreBytes.Length }
        }
    }
    [IO.File]::WriteAllText((Join-Path $Fx.Payload 'service-manifest.json'), ($m | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
}

function Set-MockServiceState($Fx, [hashtable]$Patch) {
    $m = @{}
    if (Test-Path -LiteralPath $Fx.Mock -PathType Leaf) {
        $old = Get-Content -LiteralPath $Fx.Mock -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $old.PSObject.Properties) { $m[$p.Name] = $p.Value }
    } else {
        $m = @{ exists = $false; binaryPath = ''; serviceType = 0; startType = 0; state = 'Stopped'; processId = 0 }
    }
    foreach ($k in $Patch.Keys) { $m[$k] = $Patch[$k] }
    [IO.File]::WriteAllText($Fx.Mock, ($m | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
}

function Invoke-ServiceSetup($Fx, [string]$SvcAction, [string[]]$Extra = @(), [bool]$OmitSid = $false, [int]$TimeoutSec = 120) {
    if (Test-Path -LiteralPath $Fx.Result) { Remove-Item -LiteralPath $Fx.Result -Force }
    $args = @(
        '-Action', $SvcAction, '-PayloadDir', $Fx.Payload, '-ProgramFilesRoot', $Fx.PF, '-ProgramDataRoot', $Fx.PD,
        '-MockScmStatePath', $Fx.Mock, '-TestMode', '-ResultPath', $Fx.Result,
        '-StopTimeoutSec', '5', '-StartTimeoutSec', '5', '-DeleteTimeoutSec', '2'
    )
    if (-not $OmitSid) { $args += @('-AuthorizedUserSid', 'S-1-5-21-100200300-400500-600700-1001') }
    if ($Extra.Count -gt 0) { $args += $Extra }
    $r = Invoke-ChildScript $serviceSetupScript $args -TimeoutSec $TimeoutSec
    $json = if (Test-Path -LiteralPath $Fx.Result) { Get-Content -LiteralPath $Fx.Result -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    $mock = if (Test-Path -LiteralPath $Fx.Mock) { Get-Content -LiteralPath $Fx.Mock -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    return [pscustomobject]@{ ExitCode = $r.ExitCode; StdOut = $r.StdOut; StdErr = $r.StdErr; Json = $json; Mock = $mock }
}

if (Test-Path -LiteralPath $serviceSetupScript -PathType Leaf) {
Invoke-TestCase 'ServiceSetup: fresh Install verifies fixed paths, quoted SCM, hashes, ACLs and settings' {
    $fx = New-ServiceTestFixture 'install-ok' 'v1'
    $r = Invoke-ServiceSetup $fx 'Install'
    Assert-Equal 0 $r.ExitCode "Install failed: $($r.StdOut) $($r.StdErr)"
    Assert-Equal 'succeeded' $r.Json.status 'result status succeeded'
    Assert-True ([bool]$r.Json.serviceInstalled -and [bool]$r.Json.aclVerified -and [bool]$r.Json.serviceRunning) 'result flags installed/aclVerified/running true'

    $expectedQuoted = '"' + (Join-Path $fx.InstallDir 'gpui-proxy-service.exe') + '"'
    Assert-Equal $expectedQuoted ([string]$r.Mock.binaryPath) 'SCM binaryPath is exact quoted absolute path with no extra args'
    Assert-Equal 16 ([int]$r.Mock.serviceType) 'SCM serviceType OWN_PROCESS (16)'
    Assert-Equal 'Running' ([string]$r.Mock.state) 'mock service Running after install'

    $tSvc = Join-Path $fx.InstallDir 'gpui-proxy-service.exe'
    $tCore = Join-Path $fx.InstallDir 'mihomo.exe'
    Assert-Equal (Get-Sha256Hex (Join-Path $fx.Payload 'gpui-proxy-service.exe')) (Get-Sha256Hex $tSvc) 'installed service binary hash matches manifest'
    Assert-Equal (Get-Sha256Hex (Join-Path $fx.Payload 'mihomo.exe')) (Get-Sha256Hex $tCore) 'installed core binary hash matches manifest'
    $st = Get-Content -LiteralPath (Join-Path $fx.DataDir 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal 1 ([int]$st.version) 'settings.json version 1'
    Assert-Equal 'S-1-5-21-100200300-400500-600700-1001' ([string]$st.authorized_user_sid) 'settings authorized_user_sid recorded'
    Assert-Equal (Get-Sha256Hex $tCore) ([string]$st.core_sha256) 'settings core_sha256 matches installed core'

    $leftovers = @(Get-ChildItem -LiteralPath $fx.InstallDir -Force -Directory | Where-Object { $_.Name -like '.staging-*' -or $_.Name -like '.backup-*' })
    Assert-Equal 0 $leftovers.Count 'no staging/backup dirs left after verified install'

    $va1 = Invoke-ChildScript $serviceSetupScript @('-Action', 'VerifyAcl', '-TargetPath', $tSvc, '-AclKind', 'BinaryFile', '-TestMode', '-ProgramFilesRoot', $fx.PF, '-ProgramDataRoot', $fx.PD, '-MockScmStatePath', $fx.Mock)
    Assert-Equal 0 $va1.ExitCode 'VerifyAcl confirms installed service binary ACL'
    $va2 = Invoke-ChildScript $serviceSetupScript @('-Action', 'VerifyAcl', '-TargetPath', (Join-Path $fx.DataDir 'settings.json'), '-AclKind', 'RuntimeFile', '-TestMode', '-ProgramFilesRoot', $fx.PF, '-ProgramDataRoot', $fx.PD, '-MockScmStatePath', $fx.Mock)
    Assert-Equal 0 $va2.ExitCode 'VerifyAcl confirms runtime settings ACL'

    $rawSddl = (Get-Acl -LiteralPath $tSvc).Sddl
    Assert-True ($rawSddl -match 'D:P') 'installed service binary DACL protected'
    $rtSddl = (Get-Acl -LiteralPath (Join-Path $fx.DataDir 'settings.json')).Sddl
    Assert-True ($rtSddl -notmatch 'S-1-5-32-545') 'runtime settings DACL does not grant Builtin Users access'
}

Invoke-TestCase 'ServiceSetup: payload hash mismatch aborts before creating files or SCM entry' {
    foreach ($targetName in @('mihomo.exe', 'gpui-proxy-service.exe')) {
        $fx = New-ServiceTestFixture ('hash-bad-' + $targetName) 'v1'
        $p = Join-Path $fx.Payload $targetName
        [IO.File]::WriteAllBytes($p, [byte[]](77, 90, 222, 173, 190, 239))
        $r = Invoke-ServiceSetup $fx 'Install'
        Assert-Equal 20 $r.ExitCode "expected hash mismatch exit 20 for $targetName, got $($r.ExitCode) $($r.StdOut)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $fx.InstallDir $targetName))) "unverified $targetName never copied into ProgramFiles target"
        $scmInstalled = ($null -ne $r.Mock -and [bool]$r.Mock.exists)
        Assert-True (-not $scmInstalled) 'no SCM mock service created on payload hash mismatch'
        Assert-True ($r.Json.message -match 'mismatch|Size mismatch') 'error explains hash/size mismatch'
    }
}

Invoke-TestCase 'ServiceSetup: ACL verifier rejects untrusted write ACE and non-protected DACL' {
    $fx = New-ServiceTestFixture 'acl-negative' 'v1'
    $testFile = Join-Path $fx.Base 'acl-test.bin'
    [IO.File]::WriteAllBytes($testFile, [byte[]](1, 2, 3))
    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    & icacls.exe $testFile /inheritance:r /grant "*$curSid`:F" /grant "*S-1-1-0:F" | Out-Null
    Assert-Equal 0 $LASTEXITCODE 'icacls granted Everyone write fixture ACL'
    $badWrite = Invoke-ChildScript $serviceSetupScript @('-Action', 'VerifyAcl', '-TargetPath', $testFile, '-AclKind', 'BinaryFile', '-TestMode', '-ProgramFilesRoot', $fx.PF, '-ProgramDataRoot', $fx.PD, '-MockScmStatePath', $fx.Mock)
    Assert-True ($badWrite.ExitCode -ne 0) 'ACL verifier rejects Everyone write ACE'
    Assert-True (($badWrite.StdOut + $badWrite.StdErr) -match 'write-capable|S-1-1-0') 'error names untrusted write principal'

    & icacls.exe $testFile /inheritance:e | Out-Null
    Assert-Equal 0 $LASTEXITCODE 'icacls re-enabled DACL inheritance for fixture'
    $badProt = Invoke-ChildScript $serviceSetupScript @('-Action', 'VerifyAcl', '-TargetPath', $testFile, '-AclKind', 'BinaryFile', '-TestMode', '-ProgramFilesRoot', $fx.PF, '-ProgramDataRoot', $fx.PD, '-MockScmStatePath', $fx.Mock)
    Assert-True ($badProt.ExitCode -ne 0) 'ACL verifier rejects non-protected (inherited) DACL'
}

Invoke-TestCase 'ServiceSetup: Install refuses foreign SCM registration and enforces TestMode root/elevation guards' {
    $fx = New-ServiceTestFixture 'foreign-scm' 'v1'
    Set-MockServiceState $fx @{ exists = $true; binaryPath = '"C:\foreign\other-service.exe"'; serviceType = 16; startType = 2; state = 'Running' }
    $r = Invoke-ServiceSetup $fx 'Install'
    Assert-Equal 21 $r.ExitCode 'foreign SCM binary path refused with exit 21'
    Assert-Equal '"C:\foreign\other-service.exe"' ([string]$r.Mock.binaryPath) 'foreign SCM registration untouched'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $fx.InstallDir 'gpui-proxy-service.exe'))) 'no binaries written when refusing foreign registration'

    # Outside -TestMode, test-only root overrides are rejected with exit 64 even if host is elevated.
    $notest = Invoke-ChildScript $serviceSetupScript @('-Action', 'Install', '-PayloadDir', $fx.Payload, '-ProgramFilesRoot', $fx.PF)
    Assert-Equal 64 $notest.ExitCode 'test-only root override outside TestMode rejected before real root/SCM work'
    Assert-True ($notest.StdOut -match 'forbidden outside -TestMode') 'rejection message explicit about TestMode boundary'

    # Inside -TestMode, roots outside user temp are rejected before directory creation.
    $outside = Join-Path ([IO.Path]::GetPathRoot([IO.Path]::GetTempPath())) ('gpui-outside-temp-' + [guid]::NewGuid().ToString('N'))
    $fx2 = New-ServiceTestFixture 'outside-temp' 'v1'
    $outR = Invoke-ChildScript $serviceSetupScript @('-Action', 'Install', '-PayloadDir', $fx2.Payload, '-ProgramFilesRoot', $outside, '-ProgramDataRoot', $fx2.PD, '-MockScmStatePath', $fx2.Mock, '-TestMode')
    Assert-True ($outR.ExitCode -ne 0) 'TestMode root outside temp rejected'
    Assert-True (-not (Test-Path -LiteralPath $outside)) 'outside-temp directory was never created'
}

Invoke-TestCase 'ServiceSetup: Repair fixes unquoted registration and preserves existing authorized SID' {
    $fx = New-ServiceTestFixture 'repair-ok' 'v1'
    $r1 = Invoke-ServiceSetup $fx 'Install'
    Assert-Equal 0 $r1.ExitCode $r1.StdOut
    $unquoted = Join-Path $fx.InstallDir 'gpui-proxy-service.exe'
    Set-MockServiceState $fx @{ binaryPath = $unquoted; state = 'Stopped' }
    $r2 = Invoke-ServiceSetup $fx 'Repair' @() $true
    Assert-Equal 0 $r2.ExitCode "Repair failed: $($r2.StdOut)"
    Assert-Equal ('"' + $unquoted + '"') ([string]$r2.Mock.binaryPath) 'Repair re-quotes SCM binaryPath to exact fixed path'
    Assert-Equal 'Running' ([string]$r2.Mock.state) 'Repair starts service and verifies Running'
    $st = Get-Content -LiteralPath (Join-Path $fx.DataDir 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal 'S-1-5-21-100200300-400500-600700-1001' ([string]$st.authorized_user_sid) 'existing authorized_user_sid preserved on Repair without explicit SID'
}

Invoke-TestCase 'ServiceSetup: mid-commit and post-settings faults roll back binaries, settings and running state' {
    foreach ($fault in @('AfterBinaryCommit', 'AfterSettingsCommit')) {
        $fx = New-ServiceTestFixture ('rollback-' + $fault) 'v1'
        $r1 = Invoke-ServiceSetup $fx 'Install'
        Assert-Equal 0 $r1.ExitCode $r1.StdOut
        $oldSvcSha = Get-Sha256Hex (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')
        $oldCoreSha = Get-Sha256Hex (Join-Path $fx.InstallDir 'mihomo.exe')
        Set-ServiceFixtureBinaries $fx 'v2'

        $r2 = Invoke-ServiceSetup $fx 'Upgrade' @('-FailAt', $fault)
        Assert-Equal 41 $r2.ExitCode "expected rollback exit 41 for $fault, got $($r2.ExitCode) $($r2.StdOut)"
        Assert-Equal 'failed_rolled_back' $r2.Json.status 'status failed_rolled_back'
        Assert-True ([bool]$r2.Json.rolledBack -and -not [bool]$r2.Json.partialInstall) 'rolledBack=true and partialInstall=false'
        Assert-Equal $oldSvcSha (Get-Sha256Hex (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')) 'service binary restored to v1 hash'
        Assert-Equal $oldCoreSha (Get-Sha256Hex (Join-Path $fx.InstallDir 'mihomo.exe')) 'core binary restored to v1 hash'
        Assert-Equal 'Running' ([string]$r2.Mock.state) 'prior running service restarted after rollback'
        $st = Get-Content -LiteralPath (Join-Path $fx.DataDir 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        Assert-Equal $oldCoreSha ([string]$st.core_sha256) 'settings core_sha256 restored to v1'
        $leftovers = @(Get-ChildItem -LiteralPath $fx.InstallDir -Force -Directory | Where-Object { $_.Name -like '.staging-*' -or $_.Name -like '.backup-*' })
        Assert-Equal 0 $leftovers.Count 'staging and backup dirs cleaned after verified rollback'
    }
}

Invoke-TestCase 'ServiceSetup: transient start failure rolls back and persistent rollback failure reports partial state' {
    $fx = New-ServiceTestFixture 'start-fail' 'v1'
    $r1 = Invoke-ServiceSetup $fx 'Install'
    Assert-Equal 0 $r1.ExitCode $r1.StdOut
    $oldSvcSha = Get-Sha256Hex (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')
    Set-ServiceFixtureBinaries $fx 'v2'
    Set-MockServiceState $fx @{ failStartOnce = $true }
    $r2 = Invoke-ServiceSetup $fx 'Upgrade'
    Assert-Equal 41 $r2.ExitCode "start-once failure should roll back with exit 41: $($r2.StdOut) $($r2.Json.message)"
    Assert-True ([bool]$r2.Json.rolledBack) 'rollback verified after start failure'
    Assert-Equal $oldSvcSha (Get-Sha256Hex (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')) 'old binary restored after failed start'
    Assert-Equal 'Running' ([string]$r2.Mock.state) 'old service running again after rollback'

    $fx2 = New-ServiceTestFixture 'partial-state' 'v1'
    $p1 = Invoke-ServiceSetup $fx2 'Install'
    Assert-Equal 0 $p1.ExitCode $p1.StdOut
    Set-ServiceFixtureBinaries $fx2 'v2'
    Set-MockServiceState $fx2 @{ failRollbackRestore = $true }
    $p2 = Invoke-ServiceSetup $fx2 'Upgrade' @('-FailAt', 'AfterBinaryCommit')
    Assert-Equal 42 $p2.ExitCode "failed rollback must exit 42 (partial), got $($p2.ExitCode)"
    Assert-Equal 'partial' $p2.Json.status 'partial status reported'
    Assert-True ([bool]$p2.Json.partialInstall -and -not [bool]$p2.Json.rolledBack) 'partialInstall=true and rolledBack=false never hidden'
    Assert-True ($null -ne $p2.Json.recoveryBackupDir -and (Test-Path -LiteralPath ([string]$p2.Json.recoveryBackupDir))) 'recovery backup retained and reported for manual recovery'
    Assert-True ($p2.Json.message -match 'rollback was NOT fully verified') 'partial message explicitly warns rollback not verified'
}

Invoke-TestCase 'ServiceSetup: stop failure leaves prior binaries intact and reports no-change state' {
    $fx = New-ServiceTestFixture 'stop-fail' 'v1'
    $r1 = Invoke-ServiceSetup $fx 'Install'
    Assert-Equal 0 $r1.ExitCode $r1.StdOut
    $oldSvcSha = Get-Sha256Hex (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')
    Set-ServiceFixtureBinaries $fx 'v2'
    Set-MockServiceState $fx @{ failStop = $true }
    $r2 = Invoke-ServiceSetup $fx 'Upgrade'
    Assert-Equal 30 $r2.ExitCode 'stop failure exits 30 before binary commit'
    Assert-Equal 'failed_no_change' $r2.Json.status 'stop failure status failed_no_change'
    Assert-Equal $oldSvcSha (Get-Sha256Hex (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')) 'prior service binary untouched after stop failure'
    Assert-True ([bool]$r2.Json.serviceInstalled) 'service still reported installed'
}

Invoke-TestCase 'ServiceSetup: Uninstall stops, removes SCM/binaries, preserves runtime by default' {
    $fx = New-ServiceTestFixture 'uninstall-ok' 'v1'
    $r1 = Invoke-ServiceSetup $fx 'Install'
    Assert-Equal 0 $r1.ExitCode $r1.StdOut
    $r2 = Invoke-ServiceSetup $fx 'Uninstall'
    Assert-Equal 0 $r2.ExitCode "Uninstall failed: $($r2.StdOut)"
    Assert-Equal 'uninstalled' $r2.Json.status 'uninstalled status'
    Assert-True (-not [bool]$r2.Json.serviceInstalled -and -not [bool]$r2.Json.serviceRunning -and -not [bool]$r2.Mock.exists) 'service absent in SCM and result flags false'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $fx.InstallDir 'gpui-proxy-service.exe')) -and -not (Test-Path -LiteralPath (Join-Path $fx.InstallDir 'mihomo.exe'))) 'fixed ProgramFiles binaries removed'
    Assert-True ([bool]$r2.Json.serviceDataPreserved -and (Test-Path -LiteralPath (Join-Path $fx.DataDir 'settings.json'))) 'service settings/runtime preserved by default'
    Assert-True ([bool]$r2.Json.userDataPreserved) 'user data preserved flag true'
}

Invoke-TestCase 'ServiceSetup: Uninstall stop failure and deletion-pending never claim complete success' {
    $fxStop = New-ServiceTestFixture 'uninstall-stopfail' 'v1'
    Assert-Equal 0 (Invoke-ServiceSetup $fxStop 'Install').ExitCode 'seed install ok'
    Set-MockServiceState $fxStop @{ failStop = $true }
    $rStop = Invoke-ServiceSetup $fxStop 'Uninstall'
    Assert-Equal 50 $rStop.ExitCode 'stop failure during uninstall exits 50'
    Assert-True ([bool]$rStop.Json.serviceInstalled -and [bool]$rStop.Json.serviceRunning) 'service truthfully reported still installed/running'
    Assert-True (Test-Path -LiteralPath (Join-Path $fxStop.InstallDir 'gpui-proxy-service.exe')) 'binaries not removed when service failed to stop'
    Assert-True ($rStop.Json.message -match 'remains installed') 'message states service remains installed'

    $fxDel = New-ServiceTestFixture 'uninstall-delpend' 'v1'
    Assert-Equal 0 (Invoke-ServiceSetup $fxDel 'Install').ExitCode 'seed install ok'
    Set-MockServiceState $fxDel @{ failDeletePending = $true }
    $rDel = Invoke-ServiceSetup $fxDel 'Uninstall'
    Assert-Equal 53 $rDel.ExitCode 'deletion-pending uninstall exits non-zero 53, never 0'
    Assert-Equal 'deletion_pending' $rDel.Json.status 'status deletion_pending'
    Assert-True ([bool]$rDel.Json.serviceInstalled -and [bool]$rDel.Json.deletionPending) 'serviceInstalled and deletionPending truthfully reported'
    Assert-True (Test-Path -LiteralPath (Join-Path $fxDel.InstallDir 'gpui-proxy-service.exe')) 'binaries retained while SCM deletion still pending'
}

Invoke-TestCase 'ServiceSetup: Uninstall refuses foreign SCM path or type and leaves service and files untouched' {
    $fx = New-ServiceTestFixture 'uninstall-foreign' 'v1'
    New-Item -ItemType Directory -Force -Path $fx.InstallDir | Out-Null
    $tSvc = Join-Path $fx.InstallDir 'gpui-proxy-service.exe'
    $tCore = Join-Path $fx.InstallDir 'mihomo.exe'
    [IO.File]::WriteAllBytes($tSvc, [Text.Encoding]::UTF8.GetBytes('MZ preexisting service marker'))
    [IO.File]::WriteAllBytes($tCore, [Text.Encoding]::UTF8.GetBytes('MZ preexisting core marker'))
    $svcHashBefore = Get-Sha256Hex $tSvc
    $coreHashBefore = Get-Sha256Hex $tCore
    $expectedFixedQuoted = '"' + $tSvc + '"'

    $foreignBin = '"C:\foreign\other-service.exe"'
    Set-MockServiceState $fx @{ exists = $true; binaryPath = $foreignBin; serviceType = 16; startType = 2; state = 'Running'; processId = 999 } | Out-Null
    $r1 = Invoke-ServiceSetup $fx 'Uninstall'
    Assert-Equal 21 $r1.ExitCode "foreign binaryPath uninstall must exit 21, got $($r1.ExitCode)"
    Assert-True ([bool]$r1.Json.refusedForeignRegistration -and -not [bool]$r1.Json.binariesRemoved) 'result explicitly flags refused foreign registration and binariesRemoved=false'
    Assert-Equal $foreignBin ([string]$r1.Mock.binaryPath) 'foreign SCM binaryPath unchanged'
    Assert-Equal 'Running' ([string]$r1.Mock.state) 'foreign running service was never stopped'
    Assert-True ([bool]$r1.Mock.exists -and [bool]$r1.Json.serviceInstalled) 'foreign SCM entry still installed'
    Assert-Equal $svcHashBefore (Get-Sha256Hex $tSvc) 'target service binary file untouched on foreign refusal'
    Assert-Equal $coreHashBefore (Get-Sha256Hex $tCore) 'target core binary file untouched on foreign refusal'

    # Correct fixed path but wrong (non-OWN_PROCESS) ServiceType must also be refused before stop/delete.
    Set-MockServiceState $fx @{ exists = $true; binaryPath = $expectedFixedQuoted; serviceType = 32; state = 'Running' } | Out-Null
    $r2 = Invoke-ServiceSetup $fx 'Uninstall'
    Assert-Equal 21 $r2.ExitCode 'non-OWN_PROCESS serviceType uninstall refused with exit 21'
    Assert-Equal 'Running' ([string]$r2.Mock.state) 'wrong-type running service was not stopped'
    Assert-Equal 32 ([int]$r2.Mock.serviceType) 'wrong-type SCM serviceType untouched'
    Assert-Equal $svcHashBefore (Get-Sha256Hex $tSvc) 'binaries still untouched on type-mismatch refusal'
}

Invoke-TestCase 'ServiceSetup: fresh Install and Repair never trust unprotected or reparse preseeded settings SID' {
    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $attackerSid = 'S-1-5-21-111-222-333-1001'
    Assert-True ($curSid -ne $attackerSid) 'test user SID differs from attacker SID'
    $attackerSettings = [ordered]@{ version = 1; authorized_user_sid = $attackerSid; service_version = '0.1.0'; core_sha256 = $null } | ConvertTo-Json -Compress

    # 1. Fresh Install with pre-existing unprotected settings.json must derive SID, never trust file SID.
    $fxFresh = New-ServiceTestFixture 'sid-fresh-preseed' 'v1'
    New-Item -ItemType Directory -Force -Path $fxFresh.DataDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $fxFresh.DataDir 'settings.json'), $attackerSettings, (New-Object Text.UTF8Encoding($false)))
    $rf = Invoke-ServiceSetup $fxFresh 'Install' @() $true
    Assert-Equal 0 $rf.ExitCode "fresh Install failed: $($rf.StdOut) $($rf.Json.message)"
    $stF = Get-Content -LiteralPath (Join-Path $fxFresh.DataDir 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal $curSid ([string]$stF.authorized_user_sid) 'fresh Install used derived SID rather than preseeded SID'
    Assert-True ([string]$stF.authorized_user_sid -ne $attackerSid) 'fresh Install did not authorize preseed attacker SID'

    # 2. Repair on UNPROTECTED pre-existing settings.json (inherited DACL) must not preserve its SID.
    $fxRep = New-ServiceTestFixture 'sid-repair-unprotected' 'v1'
    New-Item -ItemType Directory -Force -Path $fxRep.DataDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $fxRep.DataDir 'settings.json'), $attackerSettings, (New-Object Text.UTF8Encoding($false)))
    $rr = Invoke-ServiceSetup $fxRep 'Repair' @() $true
    Assert-Equal 0 $rr.ExitCode "Repair over unprotected preseed failed: $($rr.StdOut) $($rr.Json.message)"
    $stR = Get-Content -LiteralPath (Join-Path $fxRep.DataDir 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal $curSid ([string]$stR.authorized_user_sid) 'Repair rejected SID from unprotected settings and derived current user SID'
    Assert-True ([string]$stR.authorized_user_sid -ne $attackerSid) 'unprotected preseed SID not preserved by Repair'

    # 3. Reparse point (directory junction, no elevation needed) preseeded on data path must fail closed.
    $fxRepPt = New-ServiceTestFixture 'sid-repair-junction' 'v1'
    $externalDir = Join-Path $fxRepPt.Base 'external-untrusted-store'
    New-Item -ItemType Directory -Force -Path $externalDir | Out-Null
    $extSettings = Join-Path $externalDir 'settings.json'
    [IO.File]::WriteAllText($extSettings, $attackerSettings, (New-Object Text.UTF8Encoding($false)))
    $extBefore = [Convert]::ToBase64String([IO.File]::ReadAllBytes($extSettings))
    New-Item -ItemType Directory -Force -Path (Join-Path $fxRepPt.PD 'gpui-proxy') | Out-Null
    New-Item -ItemType Junction -Path $fxRepPt.DataDir -Value $externalDir | Out-Null
    $rj = Invoke-ServiceSetup $fxRepPt 'Repair' @() $true
    Assert-True ($rj.ExitCode -ne 0) "junction/reparse preseed must fail closed (got exit $($rj.ExitCode))"
    $extAfter = [Convert]::ToBase64String([IO.File]::ReadAllBytes($extSettings))
    Assert-Equal $extBefore $extAfter 'external settings behind junction never modified'
    Assert-True ($rj.Json.message -match 'Reparse point' -or $rj.StdOut -match 'Reparse point') 'failure reason identifies reparse point rejection'
}

}

if ($resolvedMakensis -and $resolvedCore) {
    $stubServiceExe = Join-Path $script:TempRoot 'stub-service-input\gpui-proxy-service.exe'
    $stubServiceSetupExe = Join-Path $script:TempRoot 'stub-service-setup-input\gpui-proxy-service-setup.exe'
    New-StubPeExe $stubServiceExe 31
    New-StubPeExe $stubServiceSetupExe 32

    Invoke-TestCase 'PackageScript: missing -ServiceBinaryPath fails specific validation without emitting installers or success metadata' {
        $missingSvc = Join-Path $script:TempRoot 'does-not-exist-service.exe'
        $outMiss = Join-Path $script:TempRoot 'missing-service-out'
        $stubApp2 = Join-Path $script:TempRoot 'stub-app-for-missing-svc\gpui-proxy.exe'
        New-StubPeExe $stubApp2 33
        Assert-True (Test-Path -LiteralPath $stubApp2 -PathType Leaf) 'app binary fixture exists before invoking package.ps1'
        $rMiss = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $stubApp2, '-ServiceBinaryPath', $missingSvc, '-ServiceSetupBinaryPath', $stubServiceSetupExe, '-CoreDir', $resolvedCore, '-OutputDir', $outMiss, '-MakensisPath', $resolvedMakensis) -TimeoutSec 120
        Assert-True ($rMiss.ExitCode -ne 0) 'missing service binary must fail packaging'
        Assert-True ($rMiss.StdErr -match 'ServiceBinaryPath not found' -and $rMiss.StdErr -notmatch '-BinaryPath not found') "expected explicit ServiceBinaryPath validation error, got stderr=$($rMiss.StdErr) stdout=$($rMiss.StdOut)"
        Assert-True ($rMiss.StdOut -notmatch 'PACKAGE_BUILD_OK') 'no PACKAGE_BUILD_OK marker printed for missing service binary'
        Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outMiss -Filter '*.exe' -File -ErrorAction SilentlyContinue)).Count 'no installer emitted when service binary missing'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outMiss 'build-info.json'))) 'no build-info.json on failed package'
    }

    Invoke-TestCase 'PackageScript: missing -ServiceSetupBinaryPath fails specific validation without emitting installers' {
        $missingSetup = Join-Path $script:TempRoot 'missing-dir\gpui-proxy-service-setup.exe'
        $outMissSetup = Join-Path $script:TempRoot 'missing-service-setup-out'
        $stubApp3 = Join-Path $script:TempRoot 'stub-app-for-missing-setup\gpui-proxy.exe'
        New-StubPeExe $stubApp3 34
        $rMissSetup = Invoke-ChildScript $packageScript @('-Offline', '-BinaryPath', $stubApp3, '-ServiceBinaryPath', $stubServiceExe, '-ServiceSetupBinaryPath', $missingSetup, '-CoreDir', $resolvedCore, '-OutputDir', $outMissSetup, '-MakensisPath', $resolvedMakensis) -TimeoutSec 120
        Assert-True ($rMissSetup.ExitCode -ne 0) 'missing native service setup binary must fail packaging'
        Assert-True ($rMissSetup.StdErr -match 'ServiceSetupBinaryPath not found') "expected explicit ServiceSetupBinaryPath validation error, got $($rMissSetup.StdErr)"
        Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outMissSetup -Filter '*.exe' -File -ErrorAction SilentlyContinue)).Count 'no installer emitted when service setup binary missing'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outMissSetup 'build-info.json'))) 'no build-info.json on failed package'
    }

    Invoke-TestCase 'PackageBuild: end-to-end offline build, verification and metadata in temp output dir' {
        $outDir = Join-Path $script:TempRoot 'e2e output with spaces'
        $testApp = Join-Path $script:TempRoot 'stub-app\gpui-proxy.exe'
        New-StubPeExe $testApp 35

        $r = Invoke-ChildScript $packageScript @(
            '-Offline', '-BinaryPath', $testApp, '-ServiceBinaryPath', $stubServiceExe, '-ServiceSetupBinaryPath', $stubServiceSetupExe,
            '-CoreDir', $resolvedCore, '-OutputDir', $outDir,
            '-MakensisPath', $resolvedMakensis, '-Version', '0.1.0'
        ) -TimeoutSec 300
        Assert-Equal 0 $r.ExitCode "package build failed: $($r.StdOut) $($r.StdErr)"
        Assert-True ($r.StdOut -match 'PACKAGE_BUILD_OK') 'PACKAGE_BUILD_OK marker printed'

        $infoPath = Join-Path $outDir 'build-info.json'
        Assert-True (Test-Path -LiteralPath $infoPath) 'build-info.json written'
        $info = Get-Content -LiteralPath $infoPath -Raw -Encoding UTF8 | ConvertFrom-Json
        Assert-True ([int64]$info.installerBytes -le [int64]$info.maxInstallerBytes) 'installer within size limit'
        Assert-True ([bool]$info.sizeLimitPassed) 'sizeLimitPassed flag true'
        $installerFile = Join-Path $outDir $info.installerFile
        Assert-Equal $info.installerSha256 (Get-Sha256Hex $installerFile) 'installer sha256 matches build-info.json'
        Assert-Equal (Get-Sha256Hex $testApp) $info.bundledSha256.'gpui-proxy.exe' 'bundled gpui-proxy hash recorded matches input'
        Assert-Equal (Get-Sha256Hex $stubServiceExe) ([string]$info.bundledSha256.'gpui-proxy-service.exe') 'bundled gpui-proxy-service.exe hash recorded matches input'
        Assert-Equal (Get-Sha256Hex $stubServiceSetupExe) ([string]$info.bundledSha256.'gpui-proxy-service-setup.exe') 'bundled native gpui-proxy-service-setup.exe hash recorded matches input'
        Assert-Equal (Get-Sha256Hex $stubServiceExe) (Get-Sha256Hex (Join-Path $outDir 'gpui-proxy-service.exe')) 'service payload binary emitted beside service setup in OutputDir'
        Assert-Equal (Get-Sha256Hex (Join-Path $resolvedCore 'mihomo.exe')) $info.bundledSha256.'mihomo.exe' 'bundled mihomo hash matches verified source'

        $svcInstallerFile = Join-Path $outDir 'gpui-proxy-service-setup.exe'
        Assert-Equal 'gpui-proxy-service-setup.exe' ([string]$info.serviceInstallerFile) 'service installer filename recorded beside main installer'
        Assert-True (Test-Path -LiteralPath $svcInstallerFile -PathType Leaf) 'gpui-proxy-service-setup.exe emitted into OutputDir'
        Assert-Equal $info.serviceInstallerSha256 (Get-Sha256Hex $svcInstallerFile) 'service installer sha256 matches build-info.json'
        Assert-Equal (Get-Sha256Hex $stubServiceExe) $info.serviceBundledSha256.'gpui-proxy-service.exe' 'bundled service binary hash recorded matches input'
        Assert-Equal (Get-Sha256Hex (Join-Path $resolvedCore 'mihomo.exe')) $info.serviceBundledSha256.'mihomo.exe' 'service manifest core hash matches verified core'
        $svcManifest = Get-Content -LiteralPath (Join-Path $outDir 'service-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        Assert-Equal (Get-Sha256Hex (Join-Path $resolvedCore 'mihomo.exe')) ([string]$svcManifest.pinnedCoreSha256) 'service manifest pinnedCoreSha256 matches verified core pin'

        $sumsText = Get-Content -LiteralPath (Join-Path $outDir 'SHA256SUMS.txt') -Raw
        Assert-True ($sumsText.Contains($info.installerSha256) -and $sumsText.Contains($info.serviceInstallerSha256)) 'SHA256SUMS.txt contains both installer hashes'

        $v = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $installerFile, '-OutputDir', $outDir) -TimeoutSec 60
        Assert-Equal 0 $v.ExitCode "VerifyOnly failed: $($v.StdOut) $($v.StdErr)"
        Assert-True ($v.StdOut -match 'PACKAGE_VERIFY_OK') 'PACKAGE_VERIFY_OK marker printed'

        $vSvc = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $svcInstallerFile, '-OutputDir', $outDir) -TimeoutSec 60
        Assert-Equal 0 $vSvc.ExitCode "Service VerifyOnly failed: $($vSvc.StdOut) $($vSvc.StdErr)"
        Assert-True ($vSvc.StdOut -match 'PACKAGE_VERIFY_OK') 'service installer passes VerifyOnly hash check'

        # Corrupt one byte of an installer copy and verify -VerifyOnly rejects it via build-info hash mismatch.
        $vCorruptDir = Join-Path $script:TempRoot 'corrupt-verify-dir'
        New-Item -ItemType Directory -Force -Path $vCorruptDir | Out-Null
        $corruptCopy2 = Join-Path $vCorruptDir 'gpui-proxy-0.1.0-win-x64.exe'
        Copy-Item -LiteralPath $installerFile -Destination $corruptCopy2
        $origInfo = Get-Content -LiteralPath $infoPath -Raw
        [System.IO.File]::WriteAllText((Join-Path $vCorruptDir 'build-info.json'), $origInfo)
        $bytes2 = [System.IO.File]::ReadAllBytes($corruptCopy2)
        $bytes2[$bytes2.Length - 60] = ($bytes2[$bytes2.Length - 60] -bxor 0xFF)
        [System.IO.File]::WriteAllBytes($corruptCopy2, $bytes2)
        $vBad = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $corruptCopy2, '-OutputDir', $vCorruptDir) -TimeoutSec 60
        Assert-True ($vBad.ExitCode -ne 0) 'tampered installer fails VerifyOnly against build-info.json'

        $vMissingSib = Join-Path $script:TempRoot 'verify-missing-sibling'
        New-Item -ItemType Directory -Force -Path $vMissingSib | Out-Null
        Copy-Item -LiteralPath $installerFile -Destination (Join-Path $vMissingSib ([string]$info.installerFile))
        Copy-Item -LiteralPath $infoPath -Destination (Join-Path $vMissingSib 'build-info.json')
        $vNoSib = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', (Join-Path $vMissingSib ([string]$info.installerFile)), '-OutputDir', $vMissingSib) -TimeoutSec 60
        Assert-True ($vNoSib.ExitCode -ne 0) 'VerifyOnly fails when required sibling gpui-proxy-service-setup.exe is missing'
        Assert-True ($vNoSib.StdErr -match 'service installer missing|gpui-proxy-service-setup') "missing sibling service installer reported: $($vNoSib.StdErr)"

        $vBadSvcDir = Join-Path $script:TempRoot 'verify-corrupt-service-setup'
        New-Item -ItemType Directory -Force -Path $vBadSvcDir | Out-Null
        $badSvcCopy = Join-Path $vBadSvcDir 'gpui-proxy-service-setup.exe'
        Copy-Item -LiteralPath $svcInstallerFile -Destination $badSvcCopy
        Copy-Item -LiteralPath $infoPath -Destination (Join-Path $vBadSvcDir 'build-info.json')
        $sb = [IO.File]::ReadAllBytes($badSvcCopy)
        $sb[900] = ($sb[900] -bxor 0x7F)
        [IO.File]::WriteAllBytes($badSvcCopy, $sb)
        $vBadSvc = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $badSvcCopy, '-OutputDir', $vBadSvcDir) -TimeoutSec 60
        Assert-True ($vBadSvc.ExitCode -ne 0) 'tampered native service setup fails VerifyOnly SHA-256 check'

        # Staging dirs must be cleaned up.
        Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outDir -Force -Directory | Where-Object { $_.Name -like '.stage-*' })).Count 'temporary stage dirs cleaned after build'
    }

    Invoke-TestCase 'PackageBuild: 45 MiB size limit actually blocks oversized installer' {
        $bigCore = Join-Path $script:TempRoot 'oversize-core'
        New-Item -ItemType Directory -Force -Path $bigCore | Out-Null
        Copy-Item -LiteralPath (Join-Path $resolvedCore 'mihomo.exe') -Destination (Join-Path $bigCore 'mihomo.exe')
        # Incompressible random payloads keep format signatures (MMDB marker / geosite protobuf tag) so the size gate itself is tested.
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        $mmdbMarker = [byte[]]@(0xAB, 0xCD, 0xEF) + [Text.Encoding]::ASCII.GetBytes('MaxMind.com')
        $geoSpecs = @(
            [pscustomobject]@{ Name = 'geoip.metadb'; Size = 22MB },
            [pscustomobject]@{ Name = 'geosite.dat'; Size = 22MB },
            [pscustomobject]@{ Name = 'country.mmdb'; Size = 12MB }
        )
        foreach ($spec in $geoSpecs) {
            $buf = New-Object byte[] $spec.Size
            $rng.GetBytes($buf)
            if ($spec.Name -eq 'geosite.dat') {
                $buf[0] = 0x0A
                $buf[1] = 100
            } else {
                [Array]::Copy($mmdbMarker, 0, $buf, $buf.Length - 4096, $mmdbMarker.Length)
            }
            [System.IO.File]::WriteAllBytes((Join-Path $bigCore $spec.Name), $buf)
        }
        $rng.Dispose()
        Write-TestGeoProvenance $bigCore
        $bigTag = '6666666666666666666666666666666666666666'
        $bigBase = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/$bigTag"
        $bigProvObj = Get-Content -LiteralPath (Join-Path $bigCore 'geo-provenance.json') -Raw | ConvertFrom-Json
        $bigProvObj.sourceBaseUrl = $bigBase
        foreach ($prop in $bigProvObj.files.PSObject.Properties) { $prop.Value.url = "$bigBase/$($prop.Name)" }
        [IO.File]::WriteAllText((Join-Path $bigCore 'geo-provenance.json'), ($bigProvObj | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
        $bigGeoPins = [ordered]@{}
        foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
            $gp = Join-Path $bigCore $n
            $bigGeoPins[$n] = [ordered]@{ sha256 = (Get-Sha256Hex $gp); size = [int64](Get-Item -LiteralPath $gp).Length }
        }
        $bigPinsPath = Join-Path $script:TempRoot 'oversize-pins.json'
        $bigPinsObj = [ordered]@{
            schemaVersion = 1
            mihomo = [ordered]@{
                version = [string]$script:CorePins.mihomo.version; assetName = [string]$script:CorePins.mihomo.assetName
                zipUrl = [string]$script:CorePins.mihomo.zipUrl; zipSha256 = [string]$script:CorePins.mihomo.zipSha256
                innerExeName = [string]$script:CorePins.mihomo.innerExeName; exeSha256 = (Get-Sha256Hex (Join-Path $bigCore 'mihomo.exe'))
            }
            geo = [ordered]@{ releaseTag = $bigTag; sourceBaseUrl = $bigBase; files = $bigGeoPins }
            nsis = $script:CorePins.nsis
        }
        [IO.File]::WriteAllText($bigPinsPath, ($bigPinsObj | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
        $outDir = Join-Path $script:TempRoot 'oversize-out'
        $testApp = Join-Path $script:TempRoot 'stub-app\gpui-proxy.exe'
        $r = Invoke-ChildScript $packageScript @(
            '-Offline', '-BinaryPath', $testApp, '-ServiceBinaryPath', $stubServiceExe, '-ServiceSetupBinaryPath', $stubServiceSetupExe,
            '-CoreDir', $bigCore, '-OutputDir', $outDir, '-PinsPath', $bigPinsPath,
            '-MakensisPath', $resolvedMakensis
        ) -TimeoutSec 300
        Assert-True ($r.ExitCode -ne 0) 'oversized installer must fail build'
        Assert-True ($r.StdErr -match 'exceeds the 45 MiB limit') "expected 45 MiB limit error, got $($r.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outDir 'build-info.json'))) 'no success build-info.json for oversized installer'
    }

    Invoke-TestCase 'PackageBuild: package.ps1 succeeds from an arbitrary caller cwd using relative paths' {
        $callerDir = Join-Path $script:TempRoot 'caller arbitrary cwd 中文'
        New-Item -ItemType Directory -Force -Path $callerDir | Out-Null
        New-StubPeExe (Join-Path $callerDir 'in\app.exe') 41
        New-StubPeExe (Join-Path $callerDir 'in\svc.exe') 42
        New-StubPeExe (Join-Path $callerDir 'in\setup.exe') 43
        $r = Invoke-ChildScript $packageScript @(
            '-Offline',
            '-BinaryPath', '.\in\app.exe',
            '-ServiceBinaryPath', '.\in\svc.exe',
            '-ServiceSetupBinaryPath', '.\in\setup.exe',
            '-CoreDir', $resolvedCore,
            '-OutputDir', '.\out dir',
            '-MakensisPath', $resolvedMakensis
        ) -TimeoutSec 300 -WorkingDirectory $callerDir
        Assert-Equal 0 $r.ExitCode "package.ps1 failed from arbitrary cwd: $($r.StdOut) $($r.StdErr)"
        Assert-True ($r.StdOut -match 'PACKAGE_BUILD_OK') 'PACKAGE_BUILD_OK printed from arbitrary cwd'
        $outBuildInfo = Join-Path $callerDir 'out dir\build-info.json'
        Assert-True (Test-Path -LiteralPath $outBuildInfo -PathType Leaf) 'build-info.json written under relative -OutputDir resolved against caller cwd'
        $info = Get-Content -LiteralPath $outBuildInfo -Raw -Encoding UTF8 | ConvertFrom-Json
        Assert-Equal (Get-Sha256Hex (Join-Path $callerDir 'in\app.exe')) ([string]$info.bundledSha256.'gpui-proxy.exe') 'relative -BinaryPath resolved against caller cwd'
    }
} else {
    $script:Skipped += 2
    [Console]::Out.WriteLine("[SKIP] PackageBuild end-to-end/size tests skipped (makensis resolved: $($null -ne $resolvedMakensis), verified core resolved: $($null -ne $resolvedCore))")
}

Invoke-TestCase 'VerifyOnly: release mode enforces complete metadata and sibling setup; PeSmokeOnly explicit' {
    $vRoot = Join-Path $script:TempRoot 'verify-only-metadata-gate'
    New-Item -ItemType Directory -Force -Path $vRoot | Out-Null
    $mainExe = Join-Path $vRoot 'gpui-proxy-0.1.0-win-x64.exe'
    $bytes = New-Object byte[] 4096
    $bytes[0] = 0x4D; $bytes[1] = 0x5A; $bytes[0x3C] = 0x80
    $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
    $nsMarker = [Text.Encoding]::ASCII.GetBytes('NullsoftInst')
    [Array]::Copy($nsMarker, 0, $bytes, 256, $nsMarker.Length)
    [IO.File]::WriteAllBytes($mainExe, $bytes)
    $mainSha = Get-Sha256Hex $mainExe

    # 1. Reviewer reproduction: valid MZ/PE + NullsoftInst main only, no build-info.json, no setup -> must fail release VerifyOnly.
    $rNoMeta = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
    Assert-True ($rNoMeta.ExitCode -ne 0 -and $rNoMeta.StdOut -notmatch 'PACKAGE_VERIFY_OK') "missing build-info.json must fail release VerifyOnly (got $($rNoMeta.ExitCode))"
    Assert-True ($rNoMeta.StdErr -match 'build-info.json') "missing metadata error named: $($rNoMeta.StdErr)"

    # 2. Explicit low-assurance mode passes PE-only check and never prints PACKAGE_VERIFY_OK.
    $rSmoke = Invoke-ChildScript $packageScript @('-PeSmokeOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
    Assert-Equal 0 $rSmoke.ExitCode "PeSmokeOnly on valid PE fixture should pass: $($rSmoke.StdErr)"
    Assert-True ($rSmoke.StdOut -match 'PE_SMOKE_OK' -and $rSmoke.StdOut -notmatch 'PACKAGE_VERIFY_OK') 'PeSmokeOnly prints distinct marker and never PACKAGE_VERIFY_OK'
    $rBoth = Invoke-ChildScript $packageScript @('-VerifyOnly', '-PeSmokeOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
    Assert-True ($rBoth.ExitCode -ne 0 -and $rBoth.StdOut -notmatch 'PACKAGE_VERIFY_OK') 'combining -VerifyOnly and -PeSmokeOnly rejected'

    # 3. Empty or empty-object metadata fails.
    foreach ($content in @('', '{}', 'null', '{not-json')) {
        [IO.File]::WriteAllText((Join-Path $vRoot 'build-info.json'), $content)
        $r = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
        Assert-True ($r.ExitCode -ne 0 -and $r.StdOut -notmatch 'PACKAGE_VERIFY_OK') "build-info content '$content' must fail release VerifyOnly"
    }

    $sibSetup = Join-Path $vRoot 'gpui-proxy-service-setup.exe'
    New-StubPeExe $sibSetup 61
    $sibSha = Get-Sha256Hex $sibSetup
    $fullMeta = [ordered]@{
        installerFile = (Split-Path -Leaf $mainExe)
        installerSha256 = $mainSha
        serviceInstallerFile = 'gpui-proxy-service-setup.exe'
        serviceInstallerSha256 = $sibSha
    }

    # 4. Missing individual required fields all fail even when other fields are valid.
    foreach ($dropField in @('installerFile', 'installerSha256', 'serviceInstallerFile', 'serviceInstallerSha256')) {
        $m = [ordered]@{}
        foreach ($k in $fullMeta.Keys) { if ($k -ne $dropField) { $m[$k] = $fullMeta[$k] } }
        [IO.File]::WriteAllText((Join-Path $vRoot 'build-info.json'), ($m | ConvertTo-Json))
        $r = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
        Assert-True ($r.ExitCode -ne 0 -and $r.StdOut -notmatch 'PACKAGE_VERIFY_OK') "missing field $dropField must fail release VerifyOnly"
    }

    # 5. Complete metadata with missing sibling setup fails; adding matching sibling setup passes.
    [IO.File]::WriteAllText((Join-Path $vRoot 'build-info.json'), ($fullMeta | ConvertTo-Json))
    Remove-Item -LiteralPath $sibSetup -Force
    $rNoSib = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
    Assert-True ($rNoSib.ExitCode -ne 0 -and $rNoSib.StdOut -notmatch 'PACKAGE_VERIFY_OK') 'complete metadata with missing sibling setup fails release VerifyOnly'

    New-StubPeExe $sibSetup 61
    $rOk = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
    Assert-Equal 0 $rOk.ExitCode "complete metadata with matching sibling passes: $($rOk.StdErr)"
    Assert-True ($rOk.StdOut -match 'PACKAGE_VERIFY_OK') 'valid release fixture prints PACKAGE_VERIFY_OK'

    # 6. Sibling tampered while metadata has wrong expected hash fails.
    [IO.File]::WriteAllText((Join-Path $vRoot 'build-info.json'), (([ordered]@{ installerFile = $fullMeta.installerFile; installerSha256 = $mainSha; serviceInstallerFile = 'gpui-proxy-service-setup.exe'; serviceInstallerSha256 = ('0' * 64) }) | ConvertTo-Json))
    $rBadSibHash = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vRoot) -TimeoutSec 60
    Assert-True ($rBadSibHash.ExitCode -ne 0 -and $rBadSibHash.StdOut -notmatch 'PACKAGE_VERIFY_OK') 'sibling setup hash mismatch against metadata fails'

    # 7. Verifying native service setup itself also requires metadata hash in release mode.
    $soloDir = Join-Path $script:TempRoot 'verify-solo-setup-no-meta'
    New-Item -ItemType Directory -Force -Path $soloDir | Out-Null
    $soloSetup = Join-Path $soloDir 'gpui-proxy-service-setup.exe'
    Copy-Item -LiteralPath $sibSetup -Destination $soloSetup
    $rSvcNoMeta = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $soloSetup, '-OutputDir', $soloDir) -TimeoutSec 60
    Assert-True ($rSvcNoMeta.ExitCode -ne 0 -and $rSvcNoMeta.StdOut -notmatch 'PACKAGE_VERIFY_OK') 'service target without metadata cannot pass release VerifyOnly'
    [IO.File]::WriteAllText((Join-Path $soloDir 'build-info.json'), ([ordered]@{ serviceInstallerFile = 'gpui-proxy-service-setup.exe'; serviceInstallerSha256 = (Get-Sha256Hex $soloSetup) } | ConvertTo-Json))
    $rSvcOk = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $soloSetup, '-OutputDir', $soloDir) -TimeoutSec 60
    Assert-Equal 0 $rSvcOk.ExitCode "service target with matching metadata passes: $($rSvcOk.StdErr)"
}

if ($BuiltInstallerPath) {
    Invoke-TestCase 'VerifyOnly: caller-supplied installer passes verification and 45 MiB gate' {
        Assert-True (Test-Path -LiteralPath $BuiltInstallerPath -PathType Leaf) "installer exists: $BuiltInstallerPath"
        $r = Invoke-ChildScript $packageScript @(
            '-VerifyOnly', '-InstallerPath', $BuiltInstallerPath, '-OutputDir', (Split-Path -Parent $BuiltInstallerPath)
        ) -TimeoutSec 60
        Assert-Equal 0 $r.ExitCode "VerifyOnly failed: $($r.StdOut) $($r.StdErr)"
        Assert-True ($r.StdOut -match 'PACKAGE_VERIFY_OK') 'PACKAGE_VERIFY_OK printed'
    }
}

Invoke-TestCase 'ProcessControl: Get-PreviousInstallDirFromRegistry uses Software\gpui-proxy key + InstallDir value (mocked registry)' {
    $procRaw = Get-Content -LiteralPath $procScript -Raw -Encoding UTF8
    $tokens = $null; $perr = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($procRaw, [ref]$tokens, [ref]$perr)
    Assert-Equal 0 $perr.Count 'process-control.ps1 parses cleanly'
    $fnAst = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-PreviousInstallDirFromRegistry' }, $true) | Select-Object -First 1
    Assert-True ($null -ne $fnAst) 'Get-PreviousInstallDirFromRegistry function found in AST'
    $fnText = $fnAst.Extent.Text
    Assert-True ($fnText.Contains("[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\gpui-proxy', 'InstallDir', `$null)")) 'Registry::GetValue receives key HKEY_CURRENT_USER\Software\gpui-proxy and value InstallDir'
    Assert-True (-not $fnText.Contains("HKEY_CURRENT_USER\Software\gpui-proxy\InstallDir")) 'InstallDir is never concatenated into the registry key path'
    Assert-True ($procRaw.Contains('Get-NormalizedRootList @($InstallDir, $PreviousInstallDir, (Get-PreviousInstallDirFromRegistry))')) 'InstallRoots still includes PreviousInstallDir and registry InstallDir'

    $mockBody = $fnText.Replace("[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\gpui-proxy', 'InstallDir', `$null)", "Invoke-MockRegGetValue 'HKEY_CURRENT_USER\Software\gpui-proxy' 'InstallDir' `$null")
    Assert-True ($mockBody -ne $fnText) 'mock call substitution applied to extracted function body'
    & {
        param($body)
        $script:MockCalls = New-Object System.Collections.ArrayList
        $script:MockReturn = 'D:\Previous Install Dir\gpui-proxy'
        $script:MockThrow = $false
        function Invoke-MockRegGetValue {
            param($Key, $ValueName, $Default)
            [void]$script:MockCalls.Add([pscustomobject]@{ Key = $Key; ValueName = $ValueName; Default = $Default })
            if ($script:MockThrow) { throw 'simulated registry read error' }
            return $script:MockReturn
        }
        Invoke-Expression $body

        $got = Get-PreviousInstallDirFromRegistry
        Assert-Equal 'D:\Previous Install Dir\gpui-proxy' $got 'returns mocked registry InstallDir string'
        Assert-Equal 1 $script:MockCalls.Count 'mock registry called exactly once'
        Assert-Equal 'HKEY_CURRENT_USER\Software\gpui-proxy' $script:MockCalls[0].Key 'first arg is registry key, not key\value'
        Assert-Equal 'InstallDir' $script:MockCalls[0].ValueName 'second arg is InstallDir value name'
        Assert-True ($null -eq $script:MockCalls[0].Default) 'third arg default is $null'

        $script:MockReturn = $null
        Assert-Equal '' (Get-PreviousInstallDirFromRegistry) 'null registry value returns empty string'
        $script:MockReturn = 12345
        Assert-Equal '' (Get-PreviousInstallDirFromRegistry) 'non-string registry value returns empty string'
        $script:MockThrow = $true
        Assert-Equal '' (Get-PreviousInstallDirFromRegistry) 'registry exception is caught and returns empty string'
    } $mockBody
}

Invoke-TestCase 'ServiceUninstall: pre-elevation SID propagation, Windows argument quoting and TestMode guards' {
    if (-not ('ArgParseNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ArgParseNative {
    [DllImport("shell32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
    public static string[] Parse(string commandLine) {
        int num = 0;
        IntPtr ptr = CommandLineToArgvW(commandLine, out num);
        if (ptr == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            string[] result = new string[num];
            for (int i = 0; i < num; i++) {
                IntPtr item = Marshal.ReadIntPtr(ptr, i * IntPtr.Size);
                result[i] = Marshal.PtrToStringUni(item);
            }
            return result;
        } finally {
            LocalFree(ptr);
        }
    }
}
'@
    }

    $unRaw = Get-Content -LiteralPath $serviceUninstallScript -Raw -Encoding UTF8
    $tokens = $null; $parseErrors = $null
    $ast2 = [System.Management.Automation.Language.Parser]::ParseInput($unRaw, [ref]$tokens, [ref]$parseErrors)
    Assert-Equal 0 $parseErrors.Count 'service-uninstall.ps1 parses cleanly'
    $fnNames = @('Format-WindowsQuotedArg', 'Format-WindowsArgLine', 'Get-PreElevationUserSid')
    $fnTexts = @{}
    foreach ($fnName in $fnNames) {
        $fAst = $ast2.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true) | Select-Object -First 1
        Assert-True ($null -ne $fAst) "$fnName found in service-uninstall.ps1 AST"
        $fnTexts[$fnName] = $fAst.Extent.Text
    }

    & {
        param($quoteText, $lineText)
        Invoke-Expression $quoteText
        Invoke-Expression $lineText

        $cases = @(
            @('--install-service', '--authorized-user-sid', 'S-1-5-21-1000-2000-3000-1001'),
            @('C:\Dir With Space\sub\', '--flag-with-spaces', 'value with spaces'),
            @('D:\', 'C:\', 'C:\Dir With Space\\'),
            @('a "quoted" value', '', 'trailing-backslash \')
        )
        foreach ($tc in $cases) {
            $allArgs = @('setup.exe') + $tc
            $line = Format-WindowsArgLine $allArgs
            $parsed = [ArgParseNative]::Parse($line)
            Assert-Equal ($tc.Count + 1) $parsed.Length "round-trip arg count for line: $line"
            for ($i = 0; $i -lt $tc.Count; $i++) {
                Assert-Equal $tc[$i] $parsed[$i + 1] "round-trip arg[$i] for line: $line"
            }
        }
        Assert-Equal 'S-1-5-21-1000-2000-3000-1001' (Format-WindowsQuotedArg 'S-1-5-21-1000-2000-3000-1001') 'plain SID is not unnecessarily quoted'
    } $fnTexts['Format-WindowsQuotedArg'] $fnTexts['Format-WindowsArgLine']

    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rInstall = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeServiceSetup', '-TestMode', '-ServiceVerb', 'install') -TimeoutSec 60
    Assert-Equal 0 $rInstall.ExitCode "TestMode InvokeServiceSetup install failed: $($rInstall.StdOut) $($rInstall.StdErr)"
    Assert-True ($rInstall.StdOut -match 'SERVICE_SETUP_PLAN verb=--install-service') 'TestMode plan records --install-service verb'
    Assert-True ($rInstall.StdOut.Contains("--authorized-user-sid $curSid")) "TestMode plan includes pre-elevation SID $curSid"

    $rUpgrade = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeServiceSetup', '-TestMode', '-ServiceVerb', 'upgrade') -TimeoutSec 60
    Assert-Equal 0 $rUpgrade.ExitCode $rUpgrade.StdErr
    Assert-True ($rUpgrade.StdOut -match 'SERVICE_SETUP_PLAN verb=--upgrade-service') 'TestMode plan records --upgrade-service verb'

    $rNoSid = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeServiceSetup', '-TestMode', '-SimulatedUserSid', '') -TimeoutSec 60
    Assert-Equal 27 $rNoSid.ExitCode 'unresolvable pre-elevation SID fails with exit 27 before launch'
    Assert-True ($rNoSid.StdErr -match 'PRE_ELEVATION_SID_RESOLVE_FAILED') 'SID resolution failure prints explicit error'
    Assert-True ($rNoSid.StdOut -notmatch 'SERVICE_SETUP_PLAN') 'SID resolution failure never emits launch plan'

    $rOutside = Invoke-ChildScript $serviceUninstallScript @('-Action', 'InvokeServiceSetup', '-InstallerPath', (Join-Path $script:TempRoot 'nope\gpui-proxy-service-setup.exe'), '-SimulatedUserSid', $curSid) -TimeoutSec 60
    Assert-Equal 64 $rOutside.ExitCode 'SimulatedUserSid rejected outside TestMode (no UAC invoked)'

    $setupIfAst = $ast2.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] }, $true) | Where-Object { $_.Extent.Text.StartsWith("if (`$Action -eq 'InvokeServiceSetup')") } | Select-Object -First 1
    Assert-True ($null -ne $setupIfAst) 'InvokeServiceSetup branch AST located'
    $setupBlock = $setupIfAst.Extent.Text
    Assert-True ($setupBlock.Contains('Get-PreElevationUserSid')) 'InvokeServiceSetup resolves SID via Get-PreElevationUserSid'
    Assert-True ($setupBlock.Contains('Format-WindowsArgLine')) 'InvokeServiceSetup formats arguments via Format-WindowsArgLine'
    Assert-True ($setupBlock.Contains("'--authorized-user-sid'")) 'InvokeServiceSetup passes --authorized-user-sid flag'
    Assert-True ($setupBlock.Contains('-ArgumentList $setupArgLine')) 'Start-Process receives pre-quoted $setupArgLine string'
    $sidResolvePos = $setupBlock.IndexOf('Get-PreElevationUserSid')
    $startProcPos = $setupBlock.IndexOf('Start-Process -FilePath $full')
    Assert-True ($sidResolvePos -ge 0 -and $startProcPos -gt $sidResolvePos) 'pre-elevation SID resolved before Start-Process RunAs launch'
}

Invoke-TestCase 'NsisClashAndAppHome: static retention, non-recursive cleanup, and reparse safety invariants' {
    $raw = Get-Content -LiteralPath $nsiScriptPath -Raw -Encoding UTF8
    $codeLines = @($raw -split "`r?`n" | Where-Object { $_ -notmatch '^\s*(;|#)' })
    $code = $codeLines -join "`n"

    $macroStart = $code.IndexOf('!macro CleanOwnedClashRegistration')
    $macroEnd = $code.IndexOf('!macroend', $macroStart)
    Assert-True ($macroStart -ge 0 -and $macroEnd -gt $macroStart) 'CleanOwnedClashRegistration macro located'
    $macro = $code.Substring($macroStart, $macroEnd - $macroStart)
    Assert-True ($macro -notmatch 'DeleteRegKey(?!\s+/ifempty)') 'macro contains no DeleteRegKey without /ifempty'
    Assert-True ($macro.Contains('DeleteRegValue HKCU "${CLASH_COMMAND_KEY}" ""')) 'owned command default value deleted'
    Assert-True ($macro.Contains('DeleteRegValue HKCU "${CLASH_KEY}" "URL Protocol"')) 'owned URL Protocol value deleted'
    Assert-True ($macro.Contains('DeleteRegValue HKCU "${CLASH_KEY}" ""')) 'owned default friendly name value deleted'
    $kCommand = $macro.IndexOf('DeleteRegKey /ifempty HKCU "${CLASH_COMMAND_KEY}"')
    $kOpen = $macro.IndexOf('DeleteRegKey /ifempty HKCU "${CLASH_OPEN_KEY}"')
    $kShell = $macro.IndexOf('DeleteRegKey /ifempty HKCU "${CLASH_SHELL_KEY}"')
    $kRoot = $macro.IndexOf('DeleteRegKey /ifempty HKCU "${CLASH_KEY}"')
    Assert-True ($kCommand -ge 0 -and $kOpen -gt $kCommand -and $kShell -gt $kOpen -and $kRoot -gt $kShell) '/ifempty deletion order is command -> open -> shell -> clash'
    Assert-True ($macro.Contains('${If} "${ExePath2}" != ""')) 'old exe candidate guarded non-empty'

    $onInitStart = $code.IndexOf('Function .onInit')
    $onInitEnd = $code.IndexOf('FunctionEnd', $onInitStart)
    Assert-True ($onInitStart -ge 0 -and $onInitEnd -gt $onInitStart) '.onInit located'
    $onInit = $code.Substring($onInitStart, $onInitEnd - $onInitStart)
    $uncheckPos = $onInit.IndexOf('StrCpy $OptRegisterClash ${BST_UNCHECKED}')
    $clashReadPos = $onInit.IndexOf('ReadRegStr $0 HKCU "${CLASH_COMMAND_KEY}" ""')
    Assert-True ($uncheckPos -ge 0 -and $clashReadPos -gt $uncheckPos) 'OptRegisterClash defaults unchecked before owned command check'
    Assert-True ($onInit.Contains('${If} $0 == ''"$AppExePath" "%1"''')) '.onInit checks exact current AppExePath command'
    Assert-True ($onInit.Contains('${If} $0 == ''"$OldAppExePath" "%1"''')) '.onInit checks exact OldAppExePath command'
    Assert-True ($onInit.Contains('StrCpy $OptRegisterClash ${BST_CHECKED}')) '.onInit sets OptRegisterClash checked on owned match'

    Assert-True ($code.Contains('WriteRegStr HKCU "${CLASH_KEY}" "" "${CLASH_FRIENDLY_NAME}"') -and $code.Contains('!define CLASH_FRIENDLY_NAME "URL:clash subscription protocol"')) 'friendly name aligned to URL:clash subscription protocol'
    Assert-True (-not $code.Contains('WriteRegStr HKCU "${APP_KEY}" "ClashProtocolRegistered"')) 'obsolete ClashProtocolRegistered write removed'
    Assert-True ($code.Contains('DeleteRegValue HKCU "${APP_KEY}" "ClashProtocolRegistered"')) 'stale ClashProtocolRegistered value cleaned in owned APP_KEY'
}

function Invoke-MakensisForProbe([string]$Makensis, [string]$ScriptPath) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Makensis
    $psi.Arguments = '/WX /V2 "' + $ScriptPath + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    try {
        [void]$p.Start()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(60000)) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            throw "makensis probe compile timed out: $ScriptPath"
        }
        $p.WaitForExit()
        return [pscustomobject]@{ ExitCode = [int]$p.ExitCode; Output = ($outTask.Result + "`n" + $errTask.Result) }
    } finally {
        $p.Dispose()
    }
}

if ($resolvedMakensis) {
    Invoke-TestCase 'NsisClash: compiled synthetic probes for mock cleanup and .onInit retention' {
        $nsiRawLines = @(Get-Content -LiteralPath $nsiScriptPath -Encoding UTF8)
        $probeDir = Join-Path $script:TempRoot 'nsis-clash-probes'
        New-Item -ItemType Directory -Force -Path $probeDir | Out-Null

        $defineLines = @($nsiRawLines | Where-Object { $_ -match '^!define CLASH_' })
        $bStart = [Array]::FindIndex($nsiRawLines, [Predicate[string]]{ param($l) $l.Trim() -eq '!macro BuildFileInDir DirValue FileName DestVar' })
        $bEnd = -1
        for ($i = $bStart + 1; $i -lt $nsiRawLines.Count; $i++) { if ($nsiRawLines[$i].Trim() -eq '!macroend') { $bEnd = $i; break } }
        $cStart = [Array]::FindIndex($nsiRawLines, [Predicate[string]]{ param($l) $l.Trim() -eq '!macro CleanOwnedClashRegistration ExePath1 ExePath2' })
        $cEnd = -1
        for ($i = $cStart + 1; $i -lt $nsiRawLines.Count; $i++) { if ($nsiRawLines[$i].Trim() -eq '!macroend') { $cEnd = $i; break } }
        Assert-True ($bStart -ge 0 -and $bEnd -gt $bStart -and $cStart -gt $bEnd -and $cEnd -gt $cStart) 'macro boundaries located'
        $buildMacroLines = $nsiRawLines[$bStart..$bEnd]

        $tagMap = @{
            'DeleteRegValue HKCU "${CLASH_COMMAND_KEY}" ""' = 'DEL_CMD'
            'DeleteRegValue HKCU "${CLASH_KEY}" "URL Protocol"' = 'DEL_URLPROTO'
            'DeleteRegValue HKCU "${CLASH_KEY}" ""' = 'DEL_NAME'
            'DeleteRegKey /ifempty HKCU "${CLASH_COMMAND_KEY}"' = 'IFEMPTY_CMD'
            'DeleteRegKey /ifempty HKCU "${CLASH_OPEN_KEY}"' = 'IFEMPTY_OPEN'
            'DeleteRegKey /ifempty HKCU "${CLASH_SHELL_KEY}"' = 'IFEMPTY_SHELL'
            'DeleteRegKey /ifempty HKCU "${CLASH_KEY}"' = 'IFEMPTY_ROOT'
        }
        $mockCleanLines = New-Object System.Collections.Generic.List[string]
        $mockCleanLines.Add('!macro CleanOwnedClashRegistration ExePath1 ExePath2')
        for ($i = $cStart + 1; $i -lt $cEnd; $i++) {
            $t = $nsiRawLines[$i].Trim()
            if ($t -eq 'ReadRegStr $0 HKCU "${CLASH_COMMAND_KEY}" ""') {
                $mockCleanLines.Add('  StrCpy $0 $MockCommand')
            } elseif ($tagMap.ContainsKey($t)) {
                $mockCleanLines.Add('  !insertmacro MockRecord ' + $tagMap[$t])
            } else {
                $mockCleanLines.Add($nsiRawLines[$i])
            }
        }
        $mockCleanLines.Add('!macroend')

        $onStart = [Array]::FindIndex($nsiRawLines, [Predicate[string]]{ param($l) $l.Trim() -eq 'Function .onInit' })
        $onEnd = -1
        for ($i = $onStart + 1; $i -lt $nsiRawLines.Count; $i++) { if ($nsiRawLines[$i].Trim() -eq 'FunctionEnd') { $onEnd = $i; break } }
        $clashBlock = New-Object System.Collections.Generic.List[string]
        $collecting = $false
        for ($i = $onStart + 1; $i -lt $onEnd; $i++) {
            $t = $nsiRawLines[$i].Trim()
            if ($t -eq 'StrCpy $OldAppExePath ""') { $collecting = $true }
            if ($t.StartsWith('ReadRegStr $0 HKCU "${RUN_KEY}"')) { break }
            if ($collecting) {
                if ($t -eq 'ReadRegStr $0 HKCU "${CLASH_COMMAND_KEY}" ""') {
                    $clashBlock.Add('  StrCpy $0 $MockClashCommand')
                } else {
                    $clashBlock.Add($nsiRawLines[$i])
                }
            }
        }
        Assert-True ($clashBlock.Count -gt 0) 'extracted .onInit clash retention block'

        $dq = [string][char]34
        $sq = [string][char]39
        $oldExe = 'D:\Old Dir\gpui-proxy.exe'
        $newExe = 'C:\New Dir\gpui-proxy.exe'
        $oldCmd = $dq + $oldExe + $dq + ' ' + $dq + '%1' + $dq
        $newCmd = $dq + $newExe + $dq + ' ' + $dq + '%1' + $dq
        $foreignCmd = $dq + 'C:\foreign\foo.exe' + $dq + ' ' + $dq + '%1' + $dq
        $expectedOps = 'DEL_CMD|DEL_URLPROTO|DEL_NAME|IFEMPTY_CMD|IFEMPTY_OPEN|IFEMPTY_SHELL|IFEMPTY_ROOT'

        $probeResultPath = Join-Path $probeDir 'clash-result.txt'
        $clashExe = Join-Path $probeDir 'clash-probe.exe'
        $clashNsi = Join-Path $probeDir 'clash-probe.nsi'

        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($h in @('Unicode true', 'RequestExecutionLevel user', '!include "LogicLib.nsh"', '!include "WinMessages.nsh"', ('OutFile "' + $clashExe + '"'), 'Var /GLOBAL MockCommand', 'Var /GLOBAL MockClashCommand', 'Var /GLOBAL MockOps', 'Var /GLOBAL OptRegisterClash', 'Var /GLOBAL OldInstDir', 'Var /GLOBAL AppExePath', 'Var /GLOBAL OldAppExePath', 'Var /GLOBAL R9Result')) {
            $lines.Add($h)
        }
        $lines.AddRange([string[]]$defineLines)
        foreach ($l in @('!macro MockRecord Tag', '  ${If} $MockOps == ""', '    StrCpy $MockOps "${Tag}"', '  ${Else}', '    StrCpy $MockOps "$MockOps|${Tag}"', '  ${EndIf}', '!macroend')) {
            $lines.Add($l)
        }
        $lines.AddRange([string[]]$buildMacroLines)
        $lines.AddRange([string[]]$mockCleanLines.ToArray())
        $lines.Add('!macro RunOnInitClash')
        $lines.Add('  StrCpy $OptRegisterClash ${BST_UNCHECKED}')
        $lines.Add('  StrCpy $OldInstDir "D:\Old Dir"')
        $lines.Add(('  StrCpy $AppExePath "' + $newExe + '"'))
        $lines.AddRange([string[]]$clashBlock.ToArray())
        $lines.Add('!macroend')
        $lines.Add('Section "-Probe"')
        $lines.Add('  StrCpy $R9Result 0')
        $lines.Add('  StrCpy $MockOps ""')
        $lines.Add('  StrCpy $MockCommand ' + $sq + $foreignCmd + $sq)
        $lines.Add('  !insertmacro CleanOwnedClashRegistration "' + $newExe + '" "' + $oldExe + '"')
        $lines.Add('  ${If} $MockOps != ""')
        $lines.Add('    StrCpy $R9Result 11')
        $lines.Add('  ${EndIf}')
        $lines.Add('  ${If} $R9Result == 0')
        $lines.Add('    StrCpy $MockOps ""')
        $lines.Add('    StrCpy $MockCommand ' + $sq + $oldCmd + $sq)
        $lines.Add('    !insertmacro CleanOwnedClashRegistration "' + $newExe + '" "' + $oldExe + '"')
        $lines.Add('    ${If} $MockOps != "' + $expectedOps + '"')
        $lines.Add('      StrCpy $R9Result 12')
        $lines.Add('    ${EndIf}')
        $lines.Add('  ${EndIf}')
        $lines.Add('  ${If} $R9Result == 0')
        $lines.Add('    StrCpy $MockClashCommand ' + $sq + $oldCmd + $sq)
        $lines.Add('    !insertmacro RunOnInitClash')
        $lines.Add('    ${If} $OptRegisterClash != ${BST_CHECKED}')
        $lines.Add('      StrCpy $R9Result 21')
        $lines.Add('    ${EndIf}')
        $lines.Add('  ${EndIf}')
        $lines.Add('  ${If} $R9Result == 0')
        $lines.Add('    StrCpy $MockClashCommand ' + $sq + $newCmd + $sq)
        $lines.Add('    !insertmacro RunOnInitClash')
        $lines.Add('    ${If} $OptRegisterClash != ${BST_CHECKED}')
        $lines.Add('      StrCpy $R9Result 22')
        $lines.Add('    ${EndIf}')
        $lines.Add('  ${EndIf}')
        $lines.Add('  ${If} $R9Result == 0')
        $lines.Add('    StrCpy $MockClashCommand ' + $sq + $foreignCmd + $sq)
        $lines.Add('    !insertmacro RunOnInitClash')
        $lines.Add('    ${If} $OptRegisterClash != ${BST_UNCHECKED}')
        $lines.Add('      StrCpy $R9Result 23')
        $lines.Add('    ${EndIf}')
        $lines.Add('  ${EndIf}')
        $lines.Add('  FileOpen $R8 "' + $probeResultPath + '" w')
        $lines.Add('  FileWrite $R8 "code=$R9Result"')
        $lines.Add('  FileClose $R8')
        $lines.Add('  SetErrorLevel $R9Result')
        $lines.Add('SectionEnd')

        [IO.File]::WriteAllLines($clashNsi, $lines.ToArray(), (New-Object Text.UTF8Encoding($true)))
        $mkOut = Invoke-MakensisForProbe $resolvedMakensis $clashNsi
        Assert-Equal 0 $mkOut.ExitCode "makensis failed for clash probe: $($mkOut.Output)"
        Assert-Equal 0 (Invoke-SilentSyntheticExe $clashExe) 'compiled clash cleanup/retention probe exit code'
        Assert-Equal 'code=0' ([IO.File]::ReadAllText($probeResultPath)) 'all clash retention and mock cleanup cases passed'
    }

    Invoke-TestCase 'NsisAppHome: compiled junction refusals and selective cleanup preserving program files' {
        $raw = Get-Content -LiteralPath $nsiScriptPath -Raw -Encoding UTF8
        $dataIfIdx = $raw.LastIndexOf('${If} $UnDeleteUserData == ${BST_CHECKED}')
        $secEndIdx = $raw.LastIndexOf('SectionEnd')
        Assert-True ($dataIfIdx -ge 0 -and $secEndIdx -gt $dataIfIdx) 'user data deletion block located'
        $dataLines = @(($raw.Substring($dataIfIdx, $secEndIdx - $dataIfIdx).Trim()) -split "`r?`n")
        $mStart = $raw.IndexOf('!macro CleanUserDataSubdir')
        $mEnd = $raw.IndexOf('!macroend', $mStart)
        Assert-True ($mStart -ge 0 -and $mEnd -gt $mStart) 'CleanUserDataSubdir macro located'
        $macroLines = @(($raw.Substring($mStart, $mEnd + '!macroend'.Length - $mStart)) -split "`r?`n")

        $fxRoot = Join-Path $script:TempRoot 'apphome-junction-fx'
        foreach ($mode in @('junction', 'normal', 'subjunction')) {
            $modeRoot = Join-Path $fxRoot $mode
            $externalTarget = Join-Path $modeRoot 'external-target'
            $appDataFake = Join-Path $modeRoot 'FakeInstallParent'
            New-Item -ItemType Directory -Force -Path $externalTarget, $appDataFake | Out-Null
            [IO.File]::WriteAllText((Join-Path $externalTarget 'sentinel.txt'), 'keep-me')
            [IO.File]::WriteAllText((Join-Path $externalTarget 'settings.json'), 'external-settings')
            $appHomePath = Join-Path $appDataFake 'gpui-proxy'
            New-Item -ItemType Junction -Path $appHomePath -Value $externalTarget | Out-Null

            if ($mode -eq 'normal') {
                (Get-Item -LiteralPath $appHomePath -Force).Delete()
                New-Item -ItemType Directory -Force -Path $appHomePath | Out-Null
                foreach ($f in @('settings.json', 'profiles.json', 'ui-state.json', 'global-merge.yaml', 'gpui-proxy.exe')) {
                    [IO.File]::WriteAllText((Join-Path $appHomePath $f), "content-$f")
                }
                foreach ($d in @('profiles', 'runtime', 'logs', 'staging', 'geo-update-staging', 'data')) {
                    $sub = Join-Path $appHomePath $d
                    New-Item -ItemType Directory -Force -Path $sub | Out-Null
                    [IO.File]::WriteAllText((Join-Path $sub 'item.txt'), 'user-item')
                }
            } elseif ($mode -eq 'subjunction') {
                (Get-Item -LiteralPath $appHomePath -Force).Delete()
                New-Item -ItemType Directory -Force -Path $appHomePath | Out-Null
                New-Item -ItemType Junction -Path (Join-Path $appHomePath 'profiles') -Value $externalTarget | Out-Null
            }

            $exe = Join-Path $modeRoot "probe-$mode.exe"
            $nsi = Join-Path $modeRoot "probe-$mode.nsi"
            $lines = New-Object System.Collections.Generic.List[string]
            foreach ($l in @('Unicode true', 'RequestExecutionLevel user', '!include "LogicLib.nsh"', '!include "WinMessages.nsh"', ('OutFile "' + $exe + '"'), 'Var /GLOBAL AppHome', 'Var /GLOBAL UnDeleteUserData', 'Var /GLOBAL ProbeAppData')) {
                $lines.Add($l)
            }
            $lines.AddRange([string[]]$macroLines)
            $lines.Add('Section "-Probe"')
            foreach ($l in @(('  StrCpy $ProbeAppData "' + $appDataFake + '"'), ('  StrCpy $AppHome "' + $appHomePath + '"'), '  StrCpy $UnDeleteUserData ${BST_CHECKED}')) {
                $lines.Add($l)
            }
            $lines.AddRange([string[]]$dataLines)
            $lines.Add('SectionEnd')
            [IO.File]::WriteAllLines($nsi, $lines.ToArray(), (New-Object Text.UTF8Encoding($true)))
            $mkOut = Invoke-MakensisForProbe $resolvedMakensis $nsi
            Assert-Equal 0 $mkOut.ExitCode "makensis failed for AppHome probe ${mode}: $($mkOut.Output)"
            Assert-Equal 0 (Invoke-SilentSyntheticExe $exe) "AppHome probe $mode exit code"

            if ($mode -eq 'junction') {
                Assert-True (Test-Path -LiteralPath $appHomePath) 'junction link still exists after uninstall probe'
                $attrAfter = (Get-Item -LiteralPath $appHomePath -Force).Attributes
                Assert-True (($attrAfter -band [IO.FileAttributes]::ReparsePoint) -ne 0) 'junction still has ReparsePoint attribute'
                Assert-Equal 'keep-me' ([IO.File]::ReadAllText((Join-Path $externalTarget 'sentinel.txt'))) 'external junction target sentinel untouched'
                Assert-Equal 'external-settings' ([IO.File]::ReadAllText((Join-Path $externalTarget 'settings.json'))) 'external junction target user file untouched'
            } elseif ($mode -eq 'subjunction') {
                Assert-True (Test-Path -LiteralPath (Join-Path $appHomePath 'profiles')) 'subdirectory junction preserved (not followed/deleted)'
                Assert-Equal 'keep-me' ([IO.File]::ReadAllText((Join-Path $externalTarget 'sentinel.txt'))) 'subdirectory junction target untouched'
            } else {
                Assert-True (Test-Path -LiteralPath $appHomePath) 'AppHome install directory itself preserved'
                foreach ($f in @('settings.json', 'profiles.json', 'ui-state.json', 'global-merge.yaml')) {
                    Assert-True (-not (Test-Path -LiteralPath (Join-Path $appHomePath $f))) "user config file removed: $f"
                }
                foreach ($d in @('profiles', 'runtime', 'logs', 'staging', 'geo-update-staging', 'data')) {
                    Assert-True (-not (Test-Path -LiteralPath (Join-Path $appHomePath $d))) "user data subdir removed: $d"
                }
                Assert-True (Test-Path -LiteralPath (Join-Path $appHomePath 'gpui-proxy.exe')) 'program exe in AppHome preserved'
            }
        }
    }
}

function Invoke-NativeCapture {
    param(
        [string]$ExePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutSec = 60,
        [string]$WorkingDirectory = ''
    )
    $parts = foreach ($a in $Arguments) {
        if ($a -eq '' -or $a -match '[\s"]') {
            $escaped = $a.Replace('"', '\"')
            if ($a.EndsWith('\')) { $escaped += '\' }
            '"' + $escaped + '"'
        } else { $a }
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = ($parts -join ' ')
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            throw "Process timed out after $TimeoutSec s: $ExePath"
        }
        return [pscustomobject]@{ ExitCode = [int]$proc.ExitCode; StdOut = $outTask.Result; StdErr = $errTask.Result }
    } finally {
        $proc.Dispose()
    }
}

function New-SmallPinnedFixture {
    param([string]$Name, [string]$Version = '0.1.0', [int]$Seed = 300)
    $base = Join-Path $script:TempRoot $Name
    $coreDir = Join-Path $base 'core'
    $pinsPath = Join-Path $base 'core-pins.json'
    New-Item -ItemType Directory -Force -Path $coreDir | Out-Null

    $mBytes = New-Object byte[] 16384
    (New-Object Random($Seed)).NextBytes($mBytes)
    [IO.File]::WriteAllBytes((Join-Path $coreDir 'mihomo.exe'), $mBytes)
    $mSha = Get-Sha256Hex (Join-Path $coreDir 'mihomo.exe')

    $tag = '5555555555555555555555555555555555555555'
    $gBase = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/$tag"
    $markerBytes = [byte[]]@(0xAB,0xCD,0xEF) + [Text.Encoding]::ASCII.GetBytes('MaxMind.com')
    $geoPins = [ordered]@{}
    $provFiles = [ordered]@{}
    $idx = 0
    foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        $buf = New-Object byte[] 8192
        (New-Object Random($Seed + 10 + $idx)).NextBytes($buf); $idx++
        if ($n -eq 'geosite.dat') { $buf[0] = 0x0A; $buf[1] = 100 } else { [Array]::Copy($markerBytes, 0, $buf, 8192 - 64, $markerBytes.Length) }
        $pFile = Join-Path $coreDir $n
        [IO.File]::WriteAllBytes($pFile, $buf)
        $sha = Get-Sha256Hex $pFile
        $geoPins[$n] = [ordered]@{ sha256 = $sha; size = [int64]$buf.Length }
        $provFiles[$n] = [ordered]@{ sha256 = $sha; size = [int64]$buf.Length; url = "$gBase/$n"; verifiedBy = 'pinned-sha256' }
    }
    $prov = [ordered]@{ schemaVersion = 1; sourceBaseUrl = $gBase; releaseTag = $tag; files = $provFiles }
    [IO.File]::WriteAllText((Join-Path $coreDir 'geo-provenance.json'), ($prov | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))

    $pinsObj = [ordered]@{
        schemaVersion = 1
        mihomo = [ordered]@{
            version = 'v1.19.35'; assetName = 'mihomo-windows-amd64-compatible-v1.19.35.zip'
            zipUrl = 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip'
            zipSha256 = ('c' * 64); innerExeName = 'mihomo-windows-amd64-compatible.exe'; exeSha256 = $mSha
        }
        geo = [ordered]@{ releaseTag = $tag; sourceBaseUrl = $gBase; files = $geoPins }
        nsis = [ordered]@{ version = '3.11'; zipSha256 = ('d' * 64); zipUrls = @('https://example.test/nsis.zip') }
    }
    [IO.File]::WriteAllText($pinsPath, ($pinsObj | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $pins = Read-CorePins -PinsPath $pinsPath

    $binDir = Join-Path $base 'bin'
    $appExe = Join-Path $binDir 'gpui-proxy.exe'
    $svcExe = Join-Path $binDir 'gpui-proxy-service.exe'
    $setupExe = Join-Path $binDir 'gpui-proxy-service-setup.exe'
    New-StubPeExe $appExe ($Seed + 1); New-StubPeExe $svcExe ($Seed + 2); New-StubPeExe $setupExe ($Seed + 3)

    return [pscustomobject]@{
        Base = $base; CoreDir = $coreDir; PinsPath = $pinsPath; Pins = $pins
        AppExe = $appExe; SvcExe = $svcExe; SetupExe = $setupExe
    }
}

function Invoke-SmallFixturePackage {
    param($Fixture, [string]$OutDir, [string[]]$ExtraArgs = @(), [string]$RepoScript = '')
    $pkg = if ($RepoScript) { $RepoScript } else { $packageScript }
    $args = @(
        '-Offline', '-BinaryPath', $Fixture.AppExe, '-ServiceBinaryPath', $Fixture.SvcExe,
        '-ServiceSetupBinaryPath', $Fixture.SetupExe, '-CoreDir', $Fixture.CoreDir,
        '-OutputDir', $OutDir, '-PinsPath', $Fixture.PinsPath, '-MakensisPath', $resolvedMakensis
    ) + $ExtraArgs
    return (Invoke-ChildScript $pkg $args -TimeoutSec 180)
}

Invoke-TestCase 'CorePins: schema, immutable commit ref and single-source pins in fetch/package scripts' {
    $realPinsPath = Join-Path $RepoRoot 'packaging\core-pins.json'
    $realPins = Read-CorePins -PinsPath $realPinsPath
    Assert-Equal 'v1.19.35' ([string]$realPins.mihomo.version) 'mihomo version pinned'
    Assert-True ($realPins.mihomo.exeSha256 -match '^[0-9a-f]{64}$') 'mihomo exe sha256 pinned'
    Assert-Equal '3.11' ([string]$realPins.nsis.version) 'portable NSIS version pinned'
    Assert-True ($realPins.nsis.zipSha256 -match '^[0-9a-f]{64}$') 'portable NSIS sha256 pinned'
    Assert-True ($realPins.geo.releaseTag -match '^[0-9a-f]{40}$' -and $realPins.geo.releaseTag -cne 'latest') 'geo releaseTag is immutable commit SHA, not latest'
    Assert-True (Test-ImmutableGeoBaseUrl ([string]$realPins.geo.sourceBaseUrl) ([string]$realPins.geo.releaseTag)) 'geo sourceBaseUrl immutable and contains commit ref'
    Assert-True ($realPins.geo.sourceBaseUrl.Contains($realPins.geo.releaseTag)) 'geo base URL bound to releaseTag'
    foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        $e = $realPins.geo.files.PSObject.Properties[$n].Value
        Assert-True ($null -ne $e -and $e.sha256 -match '^[0-9a-f]{64}$' -and [int64]$e.size -gt 0) "geo pin sha256+size for $n"
    }

    $fetchRaw = Get-Content -LiteralPath (Join-Path $RepoRoot 'scripts\fetch-core.ps1') -Raw -Encoding UTF8
    $pkgRaw = Get-Content -LiteralPath $packageScript -Raw -Encoding UTF8
    $fetchAstT = $null; $fetchAstE = $null
    $fetchAst = [System.Management.Automation.Language.Parser]::ParseInput($fetchRaw, [ref]$fetchAstT, [ref]$fetchAstE)
    $fetchCodeTokens = (@($fetchAstT | Where-Object { $_.Kind -notin @('Comment', 'EndOfInput') } | ForEach-Object { $_.Text }) -join ' ')
    Assert-True ($fetchCodeTokens -notmatch 'releases/download/latest' -and $fetchCodeTokens -notmatch '\.sha256sum') 'fetch-core code never resolves mutable latest or live sha256sum'
    Assert-True ($fetchRaw -match 'lib\\core-utils\.ps1') 'fetch-core dot-sources shared core-utils.ps1'
    Assert-True ($pkgRaw -match 'lib\\core-utils\.ps1') 'package dot-sources shared core-utils.ps1'
    Assert-True ($pkgRaw -notmatch 'ExpectedExeSha256' -and $pkgRaw -notmatch 'Test-GeoFileFormat') 'package has no regex-scraped fetch pins or duplicated Geo format function'
    Assert-True ($pkgRaw -match 'core-pins\.json') 'package reads core-pins.json'

    # Verify Invoke-RestMethod receives -Proxy via Get-ApiAssetUri and IWR path passes -Proxy
    $pkgText2 = $fetchRaw
    $tokens = $null; $perr = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($pkgText2, [ref]$tokens, [ref]$perr)
    $fnAst = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-ApiAssetUri' }, $true) | Select-Object -First 1
    Assert-True ($null -ne $fnAst) 'Get-ApiAssetUri found'
    $mockProxySeen = & {
        param($fnText)
        $Proxy = 'http://proxy.example.test:8080'
        $script:ReleaseAssetCache = @{}
        $script:SeenProxy = ''
        function Invoke-RestMethod {
            param($Uri, $TimeoutSec, $Headers, $Proxy)
            $script:SeenProxy = $Proxy
            return [pscustomobject]@{ assets = @([pscustomobject]@{ name = 'mihomo.zip'; url = 'https://api.github.com/repos/x/y/releases/assets/1' }) }
        }
        Invoke-Expression $fnText
        $u = Get-ApiAssetUri 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo.zip'
        Assert-Equal 'https://api.github.com/repos/x/y/releases/assets/1' $u 'API asset URL resolved from mocked release'
        return $script:SeenProxy
    } $fnAst.Extent.Text
    Assert-Equal 'http://proxy.example.test:8080' $mockProxySeen 'Get-ApiAssetUri passes -Proxy to Invoke-RestMethod'
    Assert-True ($fetchRaw -match '\$params\["Proxy"\]\s*=\s*\$Proxy') 'Invoke-DownloadOnce passes -Proxy to Invoke-WebRequest'

    # Read-CorePins rejects mutable latest geo pins
    $badPins = Join-Path $script:TempRoot 'bad-mutable-pins.json'
    $badObj = Get-Content -LiteralPath $realPinsPath -Raw | ConvertFrom-Json
    $badObj.geo.releaseTag = 'latest'
    $badObj.geo.sourceBaseUrl = 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest'
    [IO.File]::WriteAllText($badPins, ($badObj | ConvertTo-Json -Depth 8))
    $threw = $false
    try { $null = Read-CorePins -PinsPath $badPins } catch { $threw = $true }
    Assert-True $threw 'Read-CorePins rejects mutable latest geo source'
}

Invoke-TestCase 'FetchCore: skips verified core/Geo offline and never corrupts targets on failed download' {
    $fetchScript = Join-Path $RepoRoot 'scripts\fetch-core.ps1'
    $fx = New-SmallPinnedFixture 'fetch-skip-fixture' '0.1.0' 401
    # Unreachable local proxy guarantees failure if any network download is attempted.
    $deadProxy = 'http://127.0.0.1:1'
    $r1 = Invoke-ChildScript $fetchScript @('-OutputDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-Proxy', $deadProxy) -TimeoutSec 60
    Assert-Equal 0 $r1.ExitCode "pre-verified fetch must skip all downloads: $($r1.StdOut) $($r1.StdErr)"
    Assert-True ($r1.StdOut -match 'downloaded=0 skipped=3') "all 3 Geo files skipped, got $($r1.StdOut)"
    $provPath = Join-Path $fx.CoreDir 'geo-provenance.json'
    $mtime1 = (Get-Item -LiteralPath $provPath).LastWriteTimeUtc
    Start-Sleep -Milliseconds 250
    $r2 = Invoke-ChildScript $fetchScript @('-OutputDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-Proxy', $deadProxy) -TimeoutSec 60
    Assert-Equal 0 $r2.ExitCode $r2.StdErr
    Assert-Equal $mtime1 (Get-Item -LiteralPath $provPath).LastWriteTimeUtc 'provenance mtime unchanged on fully idempotent re-run'
    Assert-Equal 0 (@(Get-ChildItem -LiteralPath $fx.CoreDir -Force | Where-Object { $_.Name -like '*.tmp' })).Count 'no leftover temp files in OutputDir'

    # Tamper one Geo byte: fetch tries download (fails on dead proxy) and must leave existing target untouched.
    $targetG = Join-Path $fx.CoreDir 'geosite.dat'
    $beforeBytes = [IO.File]::ReadAllBytes($targetG)
    [IO.File]::WriteAllBytes($targetG, ($beforeBytes + [byte]0x7F))
    $tamperedSha = Get-Sha256Hex $targetG
    $rf = Invoke-ChildScript $fetchScript @('-OutputDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-Proxy', $deadProxy, '-TimeoutSec', '5') -TimeoutSec 90
    Assert-True ($rf.ExitCode -ne 0) 'fetch fails when tampered Geo cannot be re-downloaded'
    Assert-Equal $tamperedSha (Get-Sha256Hex $targetG) 'existing Geo file untouched after failed re-download (atomic replace only after verification)'
    Assert-Equal 0 (@(Get-ChildItem -LiteralPath $fx.CoreDir -Force | Where-Object { $_.Name -like '*.tmp' })).Count 'no partial temp artifacts left behind'
}

Invoke-TestCase 'PackageVersion: rejects -Version drift without AllowVersionOverride and leaves no output artifacts' {
    $fx = New-SmallPinnedFixture 'version-drift-fixture' '0.1.0' 411
    $outDir = Join-Path $fx.Base 'out-drift'
    $r = Invoke-ChildScript $packageScript @(
        '-Offline', '-BinaryPath', $fx.AppExe, '-ServiceBinaryPath', $fx.SvcExe, '-ServiceSetupBinaryPath', $fx.SetupExe,
        '-CoreDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-OutputDir', $outDir, '-Version', '9.9.9'
    ) -TimeoutSec 60
    Assert-True ($r.ExitCode -ne 0 -and $r.StdErr -match 'Version drift') "expected version drift rejection, got exit=$($r.ExitCode) stderr=$($r.StdErr)"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $outDir 'build-info.json'))) 'no build-info.json on version drift'
    Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outDir -Filter '*.exe' -File -ErrorAction SilentlyContinue)).Count 'no exe emitted on version drift'
}

Invoke-TestCase 'PackagePins: offline packaging enforces immutable Geo SHA pins over forged provenance and mutable URLs' {
    $fx = New-SmallPinnedFixture 'pin-enforce-fixture' '0.1.0' 421
    # Forge provenance to match tampered content hash/size but pins stay original.
    $gPath = Join-Path $fx.CoreDir 'geosite.dat'
    $bytes = [IO.File]::ReadAllBytes($gPath)
    $bytes[50] = ($bytes[50] -bxor 0xFF)
    [IO.File]::WriteAllBytes($gPath, $bytes)
    $badSha = Get-Sha256Hex $gPath
    $provPath = Join-Path $fx.CoreDir 'geo-provenance.json'
    $prov = Get-Content -LiteralPath $provPath -Raw | ConvertFrom-Json
    $prov.files.'geosite.dat'.sha256 = $badSha
    [IO.File]::WriteAllText($provPath, ($prov | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))

    $outBad = Join-Path $fx.Base 'out-bad-pin'
    $r = Invoke-ChildScript $packageScript @(
        '-Offline', '-BinaryPath', $fx.AppExe, '-ServiceBinaryPath', $fx.SvcExe, '-ServiceSetupBinaryPath', $fx.SetupExe,
        '-CoreDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-OutputDir', $outBad
    ) -TimeoutSec 60
    Assert-True ($r.ExitCode -ne 0 -and $r.StdErr -match 'Missing Geo|pin|provenance') "forged provenance with unpinned hash must fail offline: $($r.StdErr)"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $outBad 'core-manifest.json'))) 'core-manifest never written for pin-mismatch Geo'

    # Restore original Geo via fresh fixture, then bind provenance to mutable latest URL.
    $fx2 = New-SmallPinnedFixture 'pin-mutable-url-fixture' '0.1.0' 421
    $p2 = Join-Path $fx2.CoreDir 'geo-provenance.json'
    $o2 = Get-Content -LiteralPath $p2 -Raw | ConvertFrom-Json
    $o2.sourceBaseUrl = 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest'
    foreach ($prop in $o2.files.PSObject.Properties) {
        $prop.Value.url = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/$($prop.Name)"
    }
    [IO.File]::WriteAllText($p2, ($o2 | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    $outMut = Join-Path $fx2.Base 'out-mutable'
    $rm = Invoke-ChildScript $packageScript @(
        '-Offline', '-BinaryPath', $fx2.AppExe, '-ServiceBinaryPath', $fx2.SvcExe, '-ServiceSetupBinaryPath', $fx2.SetupExe,
        '-CoreDir', $fx2.CoreDir, '-PinsPath', $fx2.PinsPath, '-OutputDir', $outMut
    ) -TimeoutSec 60
    Assert-True ($rm.ExitCode -ne 0 -and -not (Test-Path -LiteralPath (Join-Path $outMut 'core-manifest.json'))) 'mutable latest provenance URL rejected even with correct Geo bytes'
}

if ($resolvedMakensis) {
    Invoke-TestCase 'PackageVersion: -AllowVersionOverride builds and passes VerifyOnly with override version' {
        $fx = New-SmallPinnedFixture 'version-override-fixture' '0.1.0' 431
        $outDir = Join-Path $fx.Base 'out-override'
        $r = Invoke-SmallFixturePackage $fx $outDir @('-Version', '2.4.6', '-AllowVersionOverride')
        Assert-Equal 0 $r.ExitCode "override build failed: $($r.StdOut) $($r.StdErr)"
        $info = Get-Content -LiteralPath (Join-Path $outDir 'build-info.json') -Raw | ConvertFrom-Json
        Assert-Equal '2.4.6' ([string]$info.appVersion) 'build-info appVersion uses override'
        $svcM = Get-Content -LiteralPath (Join-Path $outDir 'service-manifest.json') -Raw | ConvertFrom-Json
        Assert-Equal '2.4.6' ([string]$svcM.serviceVersion) 'service-manifest serviceVersion uses override'
        Assert-Equal $true ([bool]$info.signed -eq $false) 'unsigned build has signed=false'
        $v = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', (Join-Path $outDir 'gpui-proxy-2.4.6-win-x64.exe'), '-OutputDir', $outDir) -TimeoutSec 60
        Assert-Equal 0 $v.ExitCode "override VerifyOnly failed: $($v.StdOut) $($v.StdErr)"
        Assert-True ($v.StdOut -match 'PACKAGE_VERIFY_OK') 'override VerifyOnly marker printed'
    }

    Invoke-TestCase 'Makensis: package.ps1 rejects makensis older than 3.11 and accepts >=3.11 gate' {
        $fakeDir = Join-Path $script:TempRoot 'fake-old-makensis'
        New-Item -ItemType Directory -Force -Path $fakeDir | Out-Null
        $verFile = Join-Path $fakeDir 'version.txt'
        [IO.File]::WriteAllText($verFile, 'v3.08')
        $fakeMk = Join-Path $fakeDir 'makensis.exe'
        $mkCode = @"
public static class FakeMkMain {
    public static int Main(string[] args) {
        if (args.Length > 0 && args[0] == "/VERSION") { System.Console.WriteLine(System.IO.File.ReadAllText(@"$verFile").Trim()); return 0; }
        return 9;
    }
}
"@
        Add-Type -TypeDefinition $mkCode -OutputAssembly $fakeMk -OutputType ConsoleApplication -ErrorAction Stop

        $fx = New-SmallPinnedFixture 'makensis-ver-fixture' '0.1.0' 441
        $outOld = Join-Path $fx.Base 'out-old'
        $rOld = Invoke-ChildScript $packageScript @(
            '-Offline', '-BinaryPath', $fx.AppExe, '-ServiceBinaryPath', $fx.SvcExe, '-ServiceSetupBinaryPath', $fx.SetupExe,
            '-CoreDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-OutputDir', $outOld, '-MakensisPath', $fakeMk
        ) -TimeoutSec 90
        Assert-True ($rOld.ExitCode -ne 0 -and $rOld.StdErr -match 'below the required >= 3.11') "makensis 3.08 must be rejected: $($rOld.StdErr)"

        [IO.File]::WriteAllText($verFile, 'v3.11')
        $rNew = Invoke-ChildScript $packageScript @(
            '-Offline', '-BinaryPath', $fx.AppExe, '-ServiceBinaryPath', $fx.SvcExe, '-ServiceSetupBinaryPath', $fx.SetupExe,
            '-CoreDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-OutputDir', $outOld, '-MakensisPath', $fakeMk
        ) -TimeoutSec 90
        Assert-True ($rNew.StdErr -notmatch 'below the required' -and $rNew.StdErr -match 'makensis failed with exit code 9') "makensis 3.11 passes version gate and fails later at fake compile: $($rNew.StdErr)"
    }

    Invoke-TestCase 'PackageSigning: signing order internal -> uninstfinalize -> installer, SHA256SUMS and VerifyOnly policy' {
        $signDir = Join-Path $script:TempRoot 'fake-signtool'
        New-Item -ItemType Directory -Force -Path $signDir | Out-Null
        $fakeSign = Join-Path $signDir 'signtool.exe'
        $signCode = @'
using System;
using System.IO;
using System.Linq;
public static class FakeSignMain {
    public static int Main(string[] args) {
        if (args.Length < 2 || args[0] != "sign") return 5;
        if (Array.IndexOf(args, "/sha1") < 0 || Array.IndexOf(args, "/fd") < 0) return 6;
        string log = Environment.GetEnvironmentVariable("WP17_FAKE_SIGN_LOG");
        string target = args[args.Length - 1];
        if (!File.Exists(target)) return 7;
        if (!string.IsNullOrEmpty(log)) { File.AppendAllText(log, target + "\n"); }
        return 0;
    }
}
'@
        Add-Type -TypeDefinition $signCode -OutputAssembly $fakeSign -OutputType ConsoleApplication -ErrorAction Stop

        $thumb = '0123456789ABCDEF0123456789ABCDEF01234567'
        $tsUrl = 'https://timestamp.example.test/rfc3161'
        $fx = New-SmallPinnedFixture 'sign-order-fixture' '0.1.0' 451
        $outDir = Join-Path $fx.Base 'out-signed-sim'
        $logPath = Join-Path $fx.Base 'sign-order.log'

        $oldEnv = $env:WP17_FAKE_SIGN_LOG
        try {
            $env:WP17_FAKE_SIGN_LOG = $logPath
            $r = Invoke-SmallFixturePackage $fx $outDir @('-SignToolPath', $fakeSign, '-SignCertThumbprint', $thumb, '-TimestampUrl', $tsUrl)
        } finally {
            $env:WP17_FAKE_SIGN_LOG = $oldEnv
        }
        Assert-Equal 0 $r.ExitCode "simulated signing build failed: $($r.StdOut) $($r.StdErr)"
        $lines = @(Get-Content -LiteralPath $logPath | Where-Object { $_.Trim() -ne '' })
        Assert-Equal 5 $lines.Count "expected exactly 5 signing invocations, got $($lines.Count): $($lines -join '; ')"
        Assert-True ($lines[0].EndsWith('gpui-proxy.exe') -and $lines[0].Contains('.stage-')) '1st signature is internal gpui-proxy.exe in staging'
        Assert-True ($lines[1].EndsWith('gpui-proxy-service.exe') -and $lines[1].Contains('.stage-')) '2nd signature is internal gpui-proxy-service.exe in staging'
        Assert-True ($lines[2].EndsWith('gpui-proxy-service-setup.exe') -and $lines[2].Contains('.stage-')) '3rd signature is internal gpui-proxy-service-setup.exe in staging'
        Assert-True ($lines[3] -notlike '*\.stage-*') '4th signature is NSIS uninstfinalize uninstaller build temp file (outside package staging)'
        $expectedFinal = Join-Path $outDir 'gpui-proxy-0.1.0-win-x64.exe'
        Assert-Equal $expectedFinal $lines[4] '5th (last) signature is final installer after NSIS compile'

        $infoPath = Join-Path $outDir 'build-info.json'
        $info = Get-Content -LiteralPath $infoPath -Raw | ConvertFrom-Json
        Assert-Equal $true ([bool]$info.signed) 'build-info signed=true'
        Assert-Equal $false ([bool]$info.requireSigned) 'build-info requireSigned=false when switch omitted'
        Assert-Equal $thumb.ToLowerInvariant() ([string]$info.signCertThumbprint) 'build-info records signer thumbprint'
        Assert-Equal $info.installerSha256 (Get-Sha256Hex $expectedFinal) 'installer hash recorded after signing'

        $sumsRaw = Get-Content -LiteralPath (Join-Path $outDir 'SHA256SUMS.txt') -Raw
        $sumLines = @($sumsRaw -split "`r?`n" | Where-Object { $_ -ne '' })
        Assert-Equal 6 $sumLines.Count 'SHA256SUMS.txt has 6 artifact entries'
        $sumMap = @{}
        foreach ($l in $sumLines) {
            Assert-True ($l -match '^([0-9a-f]{64})  ([^/\\]+)$') "SHA256SUMS line format: $l"
            $sumMap[$Matches[2]] = $Matches[1]
        }
        foreach ($name in @('gpui-proxy-0.1.0-win-x64.exe', 'gpui-proxy-service-setup.exe', 'gpui-proxy-service.exe', 'core-manifest.json', 'service-manifest.json', 'build-info.json')) {
            Assert-True ($sumMap.ContainsKey($name)) "SHA256SUMS contains $name"
            Assert-Equal (Get-Sha256Hex (Join-Path $outDir $name)) $sumMap[$name] "SHA256SUMS hash matches $name"
        }

        # VerifyOnly must verify Authenticode because metadata records signed=true; fake signer leaves no real signature.
        $vFake = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $expectedFinal, '-OutputDir', $outDir) -TimeoutSec 60
        Assert-True ($vFake.ExitCode -ne 0 -and $vFake.StdErr -match 'Authenticode signature validation failed') "VerifyOnly must reject fake signature on signed=true build: $($vFake.StdErr)"

        # Also uninstfinalize without timestamp works via direct NSIS config compile (already covered above with timestamp path).
        $outNoTs = Join-Path $fx.Base 'out-sign-no-ts'
        try {
            $env:WP17_FAKE_SIGN_LOG = Join-Path $fx.Base 'sign-no-ts.log'
            $rNoTs = Invoke-SmallFixturePackage $fx $outNoTs @('-SignToolPath', $fakeSign, '-SignCertThumbprint', $thumb)
        } finally {
            $env:WP17_FAKE_SIGN_LOG = $oldEnv
        }
        Assert-Equal 0 $rNoTs.ExitCode "no-timestamp signing branch failed: $($rNoTs.StdOut) $($rNoTs.StdErr)"

        # -RequireSigned rejects fake signer that cannot produce a real Authenticode signature.
        $outReq = Join-Path $fx.Base 'out-require-signed-fake'
        $rReq = Invoke-SmallFixturePackage $fx $outReq @('-SignToolPath', $fakeSign, '-SignCertThumbprint', $thumb, '-RequireSigned')
        Assert-True ($rReq.ExitCode -ne 0 -and $rReq.StdErr -match 'Authenticode signature validation failed') "-RequireSigned must reject fake unsigned output: $($rReq.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outReq 'build-info.json'))) 'failed -RequireSigned build writes no success build-info.json'
    }
}

Invoke-TestCase 'VerifyOnly: -RequireSigned rejects unsigned installer with complete metadata' {
    $vDir = Join-Path $script:TempRoot 'verify-require-signed-unsigned'
    New-Item -ItemType Directory -Force -Path $vDir | Out-Null
    $mainExe = Join-Path $vDir 'gpui-proxy-0.1.0-win-x64.exe'
    $sibExe = Join-Path $vDir 'gpui-proxy-service-setup.exe'
    New-StubPeExe $mainExe 71
    $mBytes = [IO.File]::ReadAllBytes($mainExe) + [Text.Encoding]::ASCII.GetBytes('NullsoftInst')
    [IO.File]::WriteAllBytes($mainExe, $mBytes)
    New-StubPeExe $sibExe 72
    $meta = [ordered]@{
        installerFile = (Split-Path -Leaf $mainExe); installerSha256 = (Get-Sha256Hex $mainExe)
        serviceInstallerFile = 'gpui-proxy-service-setup.exe'; serviceInstallerSha256 = (Get-Sha256Hex $sibExe)
        signed = $false; requireSigned = $false
    }
    [IO.File]::WriteAllText((Join-Path $vDir 'build-info.json'), ($meta | ConvertTo-Json))
    $rPlain = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $mainExe, '-OutputDir', $vDir) -TimeoutSec 60
    Assert-Equal 0 $rPlain.ExitCode "unsigned metadata verify passes without RequireSigned: $($rPlain.StdErr)"
    $rReq = Invoke-ChildScript $packageScript @('-VerifyOnly', '-RequireSigned', '-InstallerPath', $mainExe, '-OutputDir', $vDir) -TimeoutSec 60
    Assert-True ($rReq.ExitCode -ne 0 -and $rReq.StdErr -match 'Authenticode') "-VerifyOnly -RequireSigned must fail on unsigned installer: $($rReq.StdErr)"
}

Invoke-TestCase 'PackageSigning: parameter validation fails closed before compiling' {
    $fx = New-SmallPinnedFixture 'sign-param-fixture' '0.1.0' 461
    $outBase = Join-Path $fx.Base 'out-param'
    $cases = @(
        @{ Extra = @('-RequireSigned'); Match = 'requires both' },
        @{ Extra = @('-SignToolPath', $packageScript, '-SignCertThumbprint', 'zzzz'); Match = '40-character' },
        @{ Extra = @('-SignToolPath', (Join-Path $fx.Base 'missing-signtool.exe'), '-SignCertThumbprint', ('a' * 40)); Match = 'SignToolPath not found' }
    )
    $i = 0
    foreach ($c in $cases) {
        $outDir = $outBase + "-$i"; $i++
        $args = @('-Offline', '-BinaryPath', $fx.AppExe, '-ServiceBinaryPath', $fx.SvcExe, '-ServiceSetupBinaryPath', $fx.SetupExe, '-CoreDir', $fx.CoreDir, '-PinsPath', $fx.PinsPath, '-OutputDir', $outDir) + $c.Extra
        $r = Invoke-ChildScript $packageScript $args -TimeoutSec 60
        Assert-True ($r.ExitCode -ne 0 -and $r.StdErr -match $c.Match) "sign param case failed as expected ($($c.Match)): exit=$($r.ExitCode) stderr=$($r.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outDir 'build-info.json'))) 'no build-info.json for rejected sign params'
    }
}

Invoke-TestCase 'NsisBrandingAndSwitches: static GProxy external brand, internal IDs, bilingual LangStrings and silent UAC safety' {
    $raw = [IO.File]::ReadAllText($nsiScriptPath, (New-Object Text.UTF8Encoding($false)))
    $codeLines = @($raw -split "`r?`n" | Where-Object { $_ -notmatch '^\s*(;|#)' })
    $code = $codeLines -join "`n"

    Assert-True ($code.Contains('Name "GProxy"') -and $code.Contains('BrandingText "GProxy"')) 'installer Name and BrandingText are GProxy'
    Assert-True ($code.Contains('"ProductName" "GProxy"') -and $code.Contains('"DisplayName" "GProxy"')) 'ProductName and Add/Remove DisplayName are GProxy'
    Assert-True ($code.Contains('CreateShortcut "$SMPROGRAMS\GProxy.lnk"') -and $code.Contains('CreateShortcut "$DESKTOP\GProxy.lnk"')) 'GProxy shortcuts created'
    Assert-True ($code.Contains('Delete "$SMPROGRAMS\gpui-proxy.lnk"') -and $code.Contains('Delete "$DESKTOP\gpui-proxy.lnk"')) 'legacy gpui-proxy shortcuts cleaned for compatibility'

    # Internal technical identifiers strictly unchanged
    Assert-True ($code.Contains('InstallDir "$LOCALAPPDATA\Programs\gpui-proxy"')) 'internal InstallDir unchanged'
    Assert-True ($code.Contains('!define APP_KEY "Software\gpui-proxy"')) 'internal HKCU Software\gpui-proxy key unchanged'
    Assert-True ($code.Contains('!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\gpui-proxy"')) 'internal Uninstall registry key unchanged'
    Assert-True ($code.Contains('!define RUN_VALUE_NAME "gpui-proxy"')) 'internal Run value name unchanged'
    Assert-True ($code.Contains('StrCpy $AppHome "$INSTDIR"')) 'AppHome data root follows install directory'
    Assert-True ($code.Contains('StrCpy $AppCoreDir "$INSTDIR\core"')) 'AppCoreDir follows install directory ($INSTDIR\core)'
    Assert-True (-not $code.Contains('StrCpy $AppCoreDir "$AppHome\core"')) 'AppCoreDir no longer pinned to AppData AppHome'
    Assert-True ([regex]::Matches($code, '!insertmacro RefreshInstDirPaths').Count -ge 3) 'RefreshInstDirPaths refreshes AppCoreDir, AppExePath and ServiceSetupExePath in init, options page and install section'
    $prepStart = $code.IndexOf('Section "-Prepare" SecPrepare')
    $prepRefresh = $code.IndexOf('!insertmacro RefreshInstDirPaths', $prepStart)
    $prepStopCore = $code.IndexOf('stop_core_retry:', $prepStart)
    Assert-True ($prepRefresh -gt $prepStart -and $prepRefresh -lt $prepStopCore) 'SecPrepare refreshes ServiceSetupExePath and AppExePath from final INSTDIR before helpers run'
    Assert-True ($code.IndexOf('!insertmacro MUI_PAGE_DIRECTORY') -ge 0 -and $code.IndexOf('!insertmacro MUI_PAGE_DIRECTORY') -lt $code.IndexOf('Page custom PageOptions PageOptionsLeave')) 'directory page precedes options page so options page shows final core sync directory'
    Assert-True ($code.Contains('Delete "$AppCoreDir\mihomo.exe"') -and $code.Contains('RMDir "$AppCoreDir"')) 'uninstall removes synced core files and empty core dir without recursive INSTDIR deletion'
    Assert-True ($code.Contains('File "${APP_EXE_PATH}"') -and $code.Contains('"$INSTDIR\gpui-proxy.exe"')) 'internal executable filename unchanged'
    Assert-True ($code.Contains('!define CLASH_KEY "Software\Classes\clash"')) 'clash:// handler key unchanged'

    foreach ($sw in @('/KEEP_SERVICE', '/DELETE_DATA', '/REGISTER_CLASH', '/AUTOLAUNCH')) {
        Assert-True ($code.Contains('"' + $sw + '"')) "silent switch documented/handled in NSIS: $sw"
    }
    Assert-True ($code.Contains('!include "FileFunc.nsh"') -and $code.Contains('${GetOptions}')) 'GetOptions from FileFunc used for switches'

    Assert-True ($code.Contains('!insertmacro MUI_LANGUAGE "English"') -and $code.Contains('!insertmacro MUI_LANGUAGE "SimpChinese"')) 'English and Simplified Chinese language tables included'
    $enCount = [regex]::Matches($code, 'LangString\s+\w+\s+\$\{LANG_ENGLISH\}').Count
    $zhCount = [regex]::Matches($code, 'LangString\s+\w+\s+\$\{LANG_SIMPCHINESE\}').Count
    Assert-True ($enCount -ge 10 -and $zhCount -ge 10 -and $enCount -eq $zhCount) "matched bilingual LangString counts (en=$enCount zh=$zhCount)"
    Assert-True ($code.Contains('$(OptionsHeader)') -and $code.Contains('$(UnHeader)') -and $code.Contains('$(FinishRunText)')) 'LangStrings used in pages and finish page'

    $unInitStart = $code.IndexOf('Function un.onInit')
    $unInitEnd = $code.IndexOf('FunctionEnd', $unInitStart)
    Assert-True ($unInitStart -ge 0 -and $unInitEnd -gt $unInitStart) 'un.onInit located'
    $unInit = $code.Substring($unInitStart, $unInitEnd - $unInitStart)
    $silIdx = $unInit.IndexOf('${If} ${Silent}')
    $unChkIdx = $unInit.IndexOf('StrCpy $UnRemoveService ${BST_UNCHECKED}')
    $keepIdx = $unInit.IndexOf('"/KEEP_SERVICE"')
    Assert-True ($silIdx -ge 0 -and $unChkIdx -gt $silIdx -and $keepIdx -gt $unChkIdx) 'silent uninstall defaults UnRemoveService unchecked before switches (no UAC)'
    Assert-True ($code.Contains('!uninstfinalize') -and $code.Contains('UNINST_SIGN_ENABLED') -and $code.Contains('"%1"')) 'NSIS !uninstfinalize signing hook configured with quoted %1'
}

if ($resolvedMakensis) {
    Invoke-TestCase 'NsisSilentSwitches: compiled probes verify exact /S and switch combinations without touching registry' {
        $probeDir = Join-Path $script:TempRoot 'nsis-switch-probes'
        New-Item -ItemType Directory -Force -Path $probeDir | Out-Null
        $nsiRaw = [IO.File]::ReadAllText($nsiScriptPath, (New-Object Text.UTF8Encoding($false)))
        $mStart = $nsiRaw.IndexOf('!macro ParseFlagSwitch ')
        $mEnd = $nsiRaw.IndexOf('!macroend', $mStart)
        Assert-True ($mStart -ge 0 -and $mEnd -gt $mStart) 'ParseFlagSwitch macro located'
        $macroLines = @($nsiRaw.Substring($mStart, $mEnd + 9 - $mStart) -split "`r?`n")

        $unInitStart = $nsiRaw.IndexOf('Function un.onInit')
        $unBodyStart = $nsiRaw.IndexOf('StrCpy $UnRemoveService ${BST_CHECKED}', $unInitStart)
        $unInitEnd = $nsiRaw.IndexOf('FunctionEnd', $unInitStart)
        Assert-True ($unBodyStart -gt $unInitStart -and $unInitEnd -gt $unBodyStart) 'un.onInit switch body located'
        $unBodyLines = @($nsiRaw.Substring($unBodyStart, $unInitEnd - $unBodyStart).Trim() -split "`r?`n")

        function Build-SwitchProbe([string]$Name, [string[]]$BodyLines, [string]$VarList) {
            $exe = Join-Path $probeDir "$Name.exe"
            $nsi = Join-Path $probeDir "$Name.nsi"
            $res = Join-Path $probeDir "$Name.txt"
            $lines = New-Object System.Collections.Generic.List[string]
            foreach ($h in @('Unicode true', 'RequestExecutionLevel user', '!include "LogicLib.nsh"', '!include "FileFunc.nsh"', '!include "WinMessages.nsh"', ('OutFile "' + $exe + '"'), ('Var /GLOBAL ' + $VarList.Split(',')[0]))) {
                $lines.Add($h)
            }
            $restVars = $VarList.Split(',') | Select-Object -Skip 1
            foreach ($v in $restVars) { $lines.Add("Var /GLOBAL $v") }
            foreach ($m in $macroLines) { $lines.Add($m) }
            $lines.Add('Section "-Probe"')
            foreach ($b in $BodyLines) { $lines.Add('  ' + $b) }
            $lines.Add(('  FileOpen $0 "' + $res + '" w'))
            $vals = $VarList.Split(',') | ForEach-Object { ('$' + $_) }
            $joined = ($vals -join '|')
            $lines.Add(('  FileWrite $0 "' + $joined + '"'))
            $lines.Add('  FileClose $0')
            $lines.Add('  ClearErrors')
            $lines.Add('  SetErrorLevel 0')
            $lines.Add('  Quit')
            $lines.Add('SectionEnd')
            [IO.File]::WriteAllLines($nsi, $lines.ToArray(), (New-Object Text.UTF8Encoding($true)))
            $mkOut = Invoke-MakensisForProbe $resolvedMakensis $nsi
            Assert-Equal 0 $mkOut.ExitCode "probe makensis failed for ${Name}: $($mkOut.Output)"
            return [pscustomobject]@{ Exe = $exe; Res = $res }
        }

        function Run-SwitchProbe($Probe, [string]$ArgLine, [string]$Expected) {
            if (Test-Path -LiteralPath $Probe.Res) { Remove-Item -LiteralPath $Probe.Res -Force }
            if ($ArgLine -ne '') { $p = Start-Process -FilePath $Probe.Exe -ArgumentList $ArgLine -PassThru -WindowStyle Hidden }
            else { $p = Start-Process -FilePath $Probe.Exe -PassThru -WindowStyle Hidden }
            if (-not $p.WaitForExit(30000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; throw "switch probe timed out: $ArgLine" }
            $p.Refresh()
            Assert-Equal 0 $p.ExitCode "probe exit code ($ArgLine)"
            Assert-True (Test-Path -LiteralPath $Probe.Res -PathType Leaf) "probe result file written ($ArgLine)"
            $got = [IO.File]::ReadAllText($Probe.Res).Trim()
            Assert-Equal $Expected $got "probe result for args '$ArgLine'"
        }

        $unInitBodyLines = @('StrCpy $UnDeleteUserData ${BST_UNCHECKED}') + $unBodyLines
        $up = Build-SwitchProbe 'un-probe' $unInitBodyLines 'UnRemoveService,UnDeleteUserData'
        Run-SwitchProbe $up '/S' '0|0'
        Run-SwitchProbe $up '/S /KEEP_SERVICE' '0|0'
        Run-SwitchProbe $up '/S /DELETE_DATA' '0|1'
        Run-SwitchProbe $up '/S /DELETE_DATA /KEEP_SERVICE' '0|1'
        Run-SwitchProbe $up '' '1|0'

        $inBody = @('StrCpy $OptAutoLaunch ${BST_UNCHECKED}', 'StrCpy $OptRegisterClash ${BST_UNCHECKED}', 'StrCpy $OptUpgradeService ${BST_UNCHECKED}',
            '!insertmacro ParseFlagSwitch "/AUTOLAUNCH" $OptAutoLaunch ${BST_CHECKED}',
            '!insertmacro ParseFlagSwitch "/REGISTER_CLASH" $OptRegisterClash ${BST_CHECKED}')
        $ip = Build-SwitchProbe 'in-probe' $inBody 'OptAutoLaunch,OptRegisterClash,OptUpgradeService'
        Run-SwitchProbe $ip '/S' '0|0|0'
        Run-SwitchProbe $ip '/S /AUTOLAUNCH /REGISTER_CLASH' '1|1|0'
        Run-SwitchProbe $ip '/S /AUTOLAUNCH' '1|0|0'
        Run-SwitchProbe $ip '/S /REGISTER_CLASH' '0|1|0'
    }
} else {
    $script:Skipped++
    [Console]::Out.WriteLine('[SKIP] NsisSilentSwitches compiled probes skipped (makensis not resolved)')
}

Invoke-TestCase 'DevWatch: no silent cargo install, prints manual command and reuses sanitized build PATH' {
    $devScript = Join-Path $RepoRoot 'scripts\dev-watch.ps1'
    $raw = Get-Content -LiteralPath $devScript -Raw -Encoding UTF8
    $tokens = $null; $perr = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($raw, [ref]$tokens, [ref]$perr)
    Assert-Equal 0 $perr.Count 'dev-watch.ps1 parses cleanly'
    $cmdAsts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
    foreach ($c in $cmdAsts) {
        $cmdText = $c.Extent.Text
        $isCargoInstall = ($cmdText -match '^\s*(cargo|cargo\.exe)\b' -and $cmdText -match '^\s*(cargo|cargo\.exe)\s+install\b')
        Assert-True (-not $isCargoInstall) "dev-watch must never invoke cargo install automatically: $cmdText"
    }
    Assert-True ($raw.Contains('cargo install cargo-watch --locked')) 'manual cargo-watch install command printed as guidance'
    Assert-True ($raw.Contains('core-utils.ps1') -and $raw.Contains('Get-SanitizedBuildPath')) 'dev-watch dot-sources core-utils and uses Get-SanitizedBuildPath'
    Assert-True ($raw.Contains('$env:GPUI_PROXY_SANDBOX = "1"')) 'dev-watch enables sandbox dev mode by default'
    Assert-True ($raw.Contains('$env:GPUI_PROXY_HOME')) 'dev-watch sets isolated sandbox GPUI_PROXY_HOME when unset'

    # Verify Get-SanitizedBuildPath strips directories containing non-Microsoft link.exe
    $fakeLinkDir = Join-Path $script:TempRoot 'fake-git-link-dir'
    New-Item -ItemType Directory -Force -Path $fakeLinkDir | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $fakeLinkDir 'link.exe'), [byte[]](1, 2, 3, 4))
    $oldPath = $env:PATH
    try {
        $env:PATH = "$fakeLinkDir;$oldPath"
        $san = Get-SanitizedBuildPath
        Assert-True (-not $san.Contains($fakeLinkDir)) 'sanitized PATH removes non-MSVC link.exe directory'
        Assert-True ($san.Length -gt 0) 'sanitized PATH retains remaining entries'
    } finally {
        $env:PATH = $oldPath
    }
}

Invoke-TestCase 'NativeServiceSetup: mandatory CLI contract and non-elevated safety without UAC or host mutation' {
    $nativeExe = $null
    if ($ServiceSetupBinaryPath -and (Test-Path -LiteralPath $ServiceSetupBinaryPath -PathType Leaf)) {
        $nativeExe = [System.IO.Path]::GetFullPath($ServiceSetupBinaryPath)
    } elseif (${env:CARGO_BIN_EXE_gpui-proxy-service-setup} -and (Test-Path -LiteralPath ${env:CARGO_BIN_EXE_gpui-proxy-service-setup} -PathType Leaf)) {
        $nativeExe = ${env:CARGO_BIN_EXE_gpui-proxy-service-setup}
    } else {
        foreach ($cand in @((Join-Path $RepoRoot 'target\release\gpui-proxy-service-setup.exe'), (Join-Path $RepoRoot 'target\debug\gpui-proxy-service-setup.exe'))) {
            if (Test-Path -LiteralPath $cand -PathType Leaf) { $nativeExe = $cand; break }
        }
    }
    if (-not $nativeExe) {
        $cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
        if (-not $cargoCmd) { $cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue }
        Assert-True ($null -ne $cargoCmd) 'cargo found to build mandatory native service-setup test binary'
        $cargoPath = if ($cargoCmd.Source) { $cargoCmd.Source } else { $cargoCmd.Path }
        $oldPath = $env:PATH
        try {
            $env:PATH = Get-SanitizedBuildPath
            $cmdLine = 'set GPUI_PROXY_TEST_CORE= && set GPUI_PROXY_TEST_CORE_PATH= && set GPUI_PROXY_CORE_PATH= && "' + $cargoPath + '" build -p gpui-proxy-service-setup --bin gpui-proxy-service-setup --locked --manifest-path "' + (Join-Path $RepoRoot 'Cargo.toml') + '"'
            $rB = Invoke-NativeCapture -ExePath $env:ComSpec -Arguments @('/d', '/c', $cmdLine) -TimeoutSec 600 -WorkingDirectory $RepoRoot
            Assert-Equal 0 $rB.ExitCode "native service-setup cargo build failed: $($rB.StdOut) $($rB.StdErr)"
        } finally {
            $env:PATH = $oldPath
        }
        $nativeExe = Join-Path $RepoRoot 'target\debug\gpui-proxy-service-setup.exe'
    }
    Assert-True (Test-Path -LiteralPath $nativeExe -PathType Leaf) "native gpui-proxy-service-setup.exe resolved/built: $nativeExe"

    # Invalid flags and invalid value combinations are rejected with exit 64 before elevation or side effects.
    $bad1 = Invoke-NativeCapture $nativeExe @('--definitely-invalid-switch') -TimeoutSec 60
    Assert-Equal 64 $bad1.ExitCode "unknown switch exits 64: $($bad1.StdOut) $($bad1.StdErr)"
    $bad2 = Invoke-NativeCapture $nativeExe @('--elevate=1') -TimeoutSec 60
    Assert-Equal 64 $bad2.ExitCode '--elevate=value rejected with exit 64 without elevation'
    $bad3 = Invoke-NativeCapture $nativeExe @('--install-service', '--stop-timeout-sec', '0') -TimeoutSec 60
    Assert-Equal 64 $bad3.ExitCode 'out-of-range timeout rejected with exit 64'
    $bad4 = Invoke-NativeCapture $nativeExe @('--install-service', '--result-path', 'relative-report.json') -TimeoutSec 60
    Assert-Equal 64 $bad4.ExitCode 'relative --result-path rejected with exit 64'

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    $isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        $reportPath = Join-Path $script:TempRoot 'native-setup-non-elevated\result.json'
        $rNe = Invoke-NativeCapture $nativeExe @('--install-service', '--result-path', $reportPath) -TimeoutSec 60
        Assert-Equal 70 $rNe.ExitCode "non-elevated run without --elevate exits 70 and never self-elevates: $($rNe.StdOut) $($rNe.StdErr)"
        Assert-True ($rNe.StdOut -match 'SERVICE_SETUP_RESULT ') 'stdout emits SERVICE_SETUP_RESULT JSON line'
        Assert-True (Test-Path -LiteralPath $reportPath -PathType Leaf) '--result-path JSON file written on non-elevated report'
        $repObj = Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
        Assert-Equal 'not_elevated' ([string]$repObj.status) 'report status is not_elevated'
        Assert-Equal $false ([bool]$repObj.serviceInstalled) 'nothing installed during non-elevated check'
    } else {
        [Console]::Out.WriteLine('[INFO] Test host is elevated; non-elevated exit-70 check skipped (exit-64 checks already verified).')
    }
}

# Verify binaries/installers stay out of Git tracking.
Invoke-TestCase 'GitIgnore: build outputs and packaging binaries are ignored by Git' {
    $git = (Get-Command git.exe -ErrorAction SilentlyContinue).Source
    if (-not $git) { $git = (Get-Command git -ErrorAction SilentlyContinue).Source }
    if ($git) {
        & $git -C $RepoRoot check-ignore -q 'target/package/Release/gpui-proxy-0.1.0-win-x64.exe'
        Assert-Equal 0 $LASTEXITCODE 'default target/package installer is gitignored'
        & $git -C $RepoRoot check-ignore -q 'packaging/dist/gpui-proxy-test.exe'
        Assert-Equal 0 $LASTEXITCODE 'packaging/*.exe build output is gitignored'
    }
}

try {
    foreach ($procId in $script:FixturePids) {
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($null -ne $p) { Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue
} catch { }

[Console]::Out.WriteLine("TESTS_SUMMARY passed=$($script:Passed) failed=$($script:Failed) skipped=$($script:Skipped)")
if ($script:Failed -gt 0) {
    [Console]::Error.WriteLine(($script:Failures -join "`n"))
    exit 1
}
exit 0
