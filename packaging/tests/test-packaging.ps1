<#
.SYNOPSIS
Automated safety and functionality tests for gpui-proxy packaging in temporary directories.

.DESCRIPTION
Never installs or uninstalls on the host machine and never touches real HKCU uninstall/Run keys,
real shortcuts, or real %APPDATA%/%LOCALAPPDATA% application folders. NSIS installers are compiled
and verified non-executingly (PE headers, NSIS overlay marker, size limit, build metadata hashes).
Executable helper scripts (sync-core.ps1 and process-control.ps1) run against isolated temp paths and
synthetic fixture processes.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = '',
    [string]$MakensisPath = '',
    [string]$CoreDir = '',
    [string]$BinaryPath = '',
    [string]$BuiltInstallerPath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $RepoRoot) { $RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..')) }
$RepoRoot = [System.IO.Path]::GetFullPath($RepoRoot)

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
        [int]$TimeoutSec = 180
    )
    $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe)) { $psExe = (Get-Command powershell.exe).Source }
    $allArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + $ExtraArgs
    $parts = foreach ($a in $allArgs) {
        if ($a -match '[\s"]') { '"' + $a.Replace('"', '\"') + '"' } else { $a }
    }
    $argLine = ($parts -join ' ')

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = $argLine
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

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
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
using System.IO;
public static class FixtureProgram {
    [STAThread]
    public static void Main(string[] args) {
        var form = new Form();
        form.Width = 200; form.Height = 100;
        form.Text = "gpui-proxy-test-fixture";
        string marker = args.Length > 0 ? args[0] : "";
        form.FormClosed += delegate { if (marker.Length > 0) File.WriteAllText(marker, "graceful-close"); };
        form.Load += delegate { form.Location = new System.Drawing.Point(-3200, -3200); };
        Application.Run(form);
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
    $pOut.CloseMainWindow() | Out-Null
    [void]$pOut.WaitForExit(5000)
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
    Assert-True ($code -notmatch '\$PROGRAMFILES|\$PROGRAMDATA|ProgramData|ProgramFiles|CreateService|DeleteService|sc\.exe|gpui-proxy-service') 'no P3 service/program-files references in NSIS code'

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
    Assert-True ($code -match '\$\{If\} \$UnDeleteUserData == \$\{BST_CHECKED\}\s*\$\{If\} \$AppHome == "\$APPDATA\\gpui-proxy"\s*RMDir /r "\$AppHome"') 'RMDir /r user data only when explicitly chosen and path verified'
    Assert-True ($code -notmatch 'RMDir /r "\$INSTDIR"') 'never recursive-delete arbitrary INSTDIR on uninstall'
    $runDeleteMatches = [regex]::Matches($code, 'DeleteRegValue HKCU "\$\{RUN_KEY\}"')
    Assert-True ($runDeleteMatches.Count -gt 0) 'Run deletion exists'
    Assert-True ($code.Contains('${If} $0 == ' + $singleQuote + '"$INSTDIR\gpui-proxy.exe"' + $singleQuote)) 'Run value deleted only if it points to this INSTDIR'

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
        'CreateShortcut *'
    )
}

Invoke-TestCase 'PackageScript: refuses unverified mihomo in -Offline mode and missing geo offline' {
    $fakeCore = Join-Path $script:TempRoot 'unverified-core'
    $outDir = Join-Path $script:TempRoot 'unverified-out'
    New-Item -ItemType Directory -Force -Path $fakeCore | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $fakeCore 'mihomo.exe'), [byte[]](77, 90, 1, 2, 3))
    foreach ($n in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) { [System.IO.File]::WriteAllText((Join-Path $fakeCore $n), 'x') }
    $fakeApp = Join-Path $script:TempRoot 'fake-gpui-proxy.exe'
    [System.IO.File]::WriteAllBytes($fakeApp, [byte[]](77, 90, 0, 0))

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
    if ($MakensisPath -and (Test-Path -LiteralPath $MakensisPath -PathType Leaf)) { return [System.IO.Path]::GetFullPath($MakensisPath) }
    $cmd = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @((Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'), (Join-Path $env:ProgramFiles 'NSIS\makensis.exe'))) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { return [System.IO.Path]::GetFullPath($p) }
    }
    return $null
}

function Resolve-TestCoreDir {
    if ($CoreDir -and (Test-Path -LiteralPath (Join-Path $CoreDir 'mihomo.exe') -PathType Leaf)) { return [System.IO.Path]::GetFullPath($CoreDir) }
    $repoCore = Join-Path $RepoRoot 'resources\core'
    $allPresent = $true
    foreach ($n in @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        if (-not (Test-Path -LiteralPath (Join-Path $repoCore $n) -PathType Leaf)) { $allPresent = $false }
    }
    if ($allPresent) { return $repoCore }
    return $null
}

$resolvedMakensis = Resolve-TestMakensis
$resolvedCore = Resolve-TestCoreDir

if ($resolvedMakensis -and $resolvedCore) {
    Invoke-TestCase 'PackageBuild: end-to-end offline build, verification and metadata in temp output dir' {
        $outDir = Join-Path $script:TempRoot 'e2e output with spaces'
        $testApp = Join-Path $script:TempRoot 'stub-app\gpui-proxy.exe'
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $testApp) | Out-Null
        [System.IO.File]::WriteAllBytes($testApp, [byte[]](0x4D, 0x5A, 0, 0))

        $r = Invoke-ChildScript $packageScript @(
            '-Offline', '-BinaryPath', $testApp, '-CoreDir', $resolvedCore, '-OutputDir', $outDir,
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
        Assert-Equal (Get-Sha256Hex (Join-Path $resolvedCore 'mihomo.exe')) $info.bundledSha256.'mihomo.exe' 'bundled mihomo hash matches verified source'

        $sumsText = Get-Content -LiteralPath (Join-Path $outDir 'SHA256SUMS.txt') -Raw
        Assert-True ($sumsText.Contains($info.installerSha256)) 'SHA256SUMS.txt contains installer hash'

        $v = Invoke-ChildScript $packageScript @('-VerifyOnly', '-InstallerPath', $installerFile, '-OutputDir', $outDir) -TimeoutSec 60
        Assert-Equal 0 $v.ExitCode "VerifyOnly failed: $($v.StdOut) $($v.StdErr)"
        Assert-True ($v.StdOut -match 'PACKAGE_VERIFY_OK') 'PACKAGE_VERIFY_OK marker printed'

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

        # Staging dirs must be cleaned up.
        Assert-Equal 0 (@(Get-ChildItem -LiteralPath $outDir -Force -Directory | Where-Object { $_.Name -like '.stage-*' })).Count 'temporary stage dirs cleaned after build'
    }

    Invoke-TestCase 'PackageBuild: 45 MiB size limit actually blocks oversized installer' {
        $bigCore = Join-Path $script:TempRoot 'oversize-core'
        New-Item -ItemType Directory -Force -Path $bigCore | Out-Null
        Copy-Item -LiteralPath (Join-Path $resolvedCore 'mihomo.exe') -Destination (Join-Path $bigCore 'mihomo.exe')
        # Incompressible random geo data forces the compressed installer above 45 MiB without touching mihomo's pin.
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        $geoSpecs = @(
            [pscustomobject]@{ Name = 'geoip.metadb'; Size = 22MB },
            [pscustomobject]@{ Name = 'geosite.dat'; Size = 22MB },
            [pscustomobject]@{ Name = 'country.mmdb'; Size = 12MB }
        )
        foreach ($spec in $geoSpecs) {
            $buf = New-Object byte[] $spec.Size
            $rng.GetBytes($buf)
            [System.IO.File]::WriteAllBytes((Join-Path $bigCore $spec.Name), $buf)
        }
        $rng.Dispose()
        $outDir = Join-Path $script:TempRoot 'oversize-out'
        $testApp = Join-Path $script:TempRoot 'stub-app\gpui-proxy.exe'
        $r = Invoke-ChildScript $packageScript @(
            '-Offline', '-BinaryPath', $testApp, '-CoreDir', $bigCore, '-OutputDir', $outDir,
            '-MakensisPath', $resolvedMakensis
        ) -TimeoutSec 300
        Assert-True ($r.ExitCode -ne 0) 'oversized installer must fail build'
        Assert-True ($r.StdErr -match 'exceeds the 45 MiB limit') "expected 45 MiB limit error, got $($r.StdErr)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outDir 'build-info.json'))) 'no success build-info.json for oversized installer'
    }
} else {
    $script:Skipped += 2
    [Console]::Out.WriteLine("[SKIP] PackageBuild end-to-end/size tests skipped (makensis resolved: $($null -ne $resolvedMakensis), verified core resolved: $($null -ne $resolvedCore))")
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
