<#
.SYNOPSIS
Atomically syncs verified bundled mihomo core and Geo resources into a per-user core directory.

.DESCRIPTION
Verifies every manifest entry and source file SHA-256 before touching TargetDir, stages files in a
staging directory on the same volume as TargetDir, verifies staged hashes, records an atomic
core-sync-intent.json journal, then replaces target files atomically via ReplaceFile/MoveFile.
An interrupted run leaves complete target files (never half-written files), staging artifacts, and
the intent journal. The next invocation cleans stale staging artifacts and rolls forward idempotently
to the manifest-verified state. mihomo.exe is committed after the Geo data files.

.PARAMETER SourceDir
Directory containing the bundled resource files to read.

.PARAMETER TargetDir
Per-user writable core directory (normally $INSTDIR\core, i.e. <install dir>\core). Tests must pass a temp path.

.PARAMETER ManifestPath
JSON manifest produced by scripts/package.ps1 with schemaVersion=1 and files.<name>.{sha256,size}.

.PARAMETER LockTimeoutSec
Maximum seconds to wait for the per-TargetDir named mutex.

.PARAMETER FailAfterStaging
Test-only fault injection: abort after staging and intent write but before committing any file.

.PARAMETER FailAfterFirstCommit
Test-only fault injection: abort after committing the first file to simulate mid-commit interruption.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourceDir,
    [Parameter(Mandatory = $true)][string]$TargetDir,
    [Parameter(Mandatory = $true)][string]$ManifestPath,
    [ValidateRange(1, 3600)][int]$LockTimeoutSec = 60,
    [switch]$FailAfterStaging,
    [switch]$FailAfterFirstCommit
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$AllowedNames = @('geoip.metadb', 'geosite.dat', 'country.mmdb', 'mihomo.exe')
$CommitOrder = @('geoip.metadb', 'geosite.dat', 'country.mmdb', 'mihomo.exe')

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-BytesSha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Write-BytesFlushed([string]$Path, [byte[]]$Bytes) {
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $fs.Write($Bytes, 0, $Bytes.Length)
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
}

function Invoke-FlushFile([string]$Path) {
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
    try {
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
}

function Move-FileAtomic([string]$Source, [string]$Destination) {
    $lastError = $null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            if ([System.IO.File]::Exists($Destination)) {
                [System.IO.File]::Replace($Source, $Destination, [NullString]::Value)
            } else {
                [System.IO.File]::Move($Source, $Destination)
            }
            return
        } catch [System.IO.IOException] {
            $lastError = $_
        } catch [System.UnauthorizedAccessException] {
            $lastError = $_
        }
        Start-Sleep -Milliseconds 300
    }
    throw "Atomic replace failed for '$Destination': $($lastError.Exception.Message)"
}

function Write-BytesAtomic([string]$Path, [byte[]]$Bytes) {
    $dir = Split-Path -Parent $Path
    $tmp = Join-Path $dir ('.tmp-' + [guid]::NewGuid().ToString('N'))
    try {
        Write-BytesFlushed -Path $tmp -Bytes $Bytes
        Move-FileAtomic -Source $tmp -Destination $Path
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

$mutex = $null
$mutexHeld = $false
$exitCode = 0

try {
    $manifestFull = [System.IO.Path]::GetFullPath($ManifestPath)
    if (-not [System.IO.File]::Exists($manifestFull)) {
        throw "Manifest not found: $manifestFull"
    }
    $manifestBytes = [System.IO.File]::ReadAllBytes($manifestFull)
    $manifestHash = Get-BytesSha256Hex $manifestBytes
    $manifest = (Get-Content -LiteralPath $manifestFull -Raw -Encoding UTF8 | ConvertFrom-Json)

    if ($manifest.schemaVersion -ne 1 -or $null -eq $manifest.files) {
        throw "Unsupported or missing core manifest schema in $manifestFull"
    }

    $entries = @{}
    foreach ($prop in $manifest.files.PSObject.Properties) {
        $name = $prop.Name
        if ($AllowedNames -notcontains $name) {
            throw "Manifest contains disallowed file name '$name'."
        }
        $sha = ([string]$prop.Value.sha256).ToLowerInvariant()
        if ($sha -notmatch '^[0-9a-f]{64}$') {
            throw "Manifest entry '$name' has an invalid sha256."
        }
        $size = [int64]$prop.Value.size
        if ($size -le 0) {
            throw "Manifest entry '$name' has an invalid size."
        }
        $entries[$name] = [pscustomobject]@{ Name = $name; Sha256 = $sha; Size = $size }
    }
    if (-not $entries.ContainsKey('mihomo.exe')) {
        throw "Manifest must include mihomo.exe."
    }

    $sourceFull = [System.IO.Path]::GetFullPath($SourceDir)
    foreach ($name in $CommitOrder) {
        if (-not $entries.ContainsKey($name)) { continue }
        $entry = $entries[$name]
        $srcPath = Join-Path $sourceFull $name
        if (-not [System.IO.File]::Exists($srcPath)) {
            throw "Bundled resource is missing: $srcPath"
        }
        $srcItem = Get-Item -LiteralPath $srcPath -Force
        if (($srcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Bundled resource must not be a reparse point: $srcPath"
        }
        if ($srcItem.Length -ne $entry.Size) {
            throw "Bundled resource size mismatch for $name`: expected $($entry.Size), got $($srcItem.Length)."
        }
        $actualSrcHash = Get-Sha256Hex $srcPath
        if ($actualSrcHash -ne $entry.Sha256) {
            throw "Bundled resource SHA-256 mismatch for $name`: expected $($entry.Sha256), got $actualSrcHash. Refusing to sync unverified data."
        }
    }

    $targetFull = [System.IO.Path]::GetFullPath($TargetDir)
    if ($targetFull.Length -gt 3) {
        $targetFull = $targetFull.TrimEnd('\')
    }

    $mutexKeyBytes = [Text.Encoding]::UTF8.GetBytes($targetFull.ToLowerInvariant())
    $mutexKey = (Get-BytesSha256Hex $mutexKeyBytes).Substring(0, 16)
    $mutexName = "Local\gpui-proxy-core-sync-$mutexKey"
    $mutex = New-Object System.Threading.Mutex($false, $mutexName)
    try {
        $mutexHeld = $mutex.WaitOne([TimeSpan]::FromSeconds($LockTimeoutSec))
    } catch [System.Threading.AbandonedMutexException] {
        $mutexHeld = $true
    }
    if (-not $mutexHeld) {
        throw "Timed out after $LockTimeoutSec seconds waiting for core sync lock on $targetFull"
    }

    New-Item -ItemType Directory -Force -Path $targetFull | Out-Null

    $intentPath = Join-Path $targetFull 'core-sync-intent.json'
    $recoveredPriorIntent = [System.IO.File]::Exists($intentPath)
    if ($recoveredPriorIntent) {
        [Console]::Out.WriteLine("CORE_SYNC_RECOVER intent=$intentPath")
    }

    Get-ChildItem -LiteralPath $targetFull -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like '.staging-*' -or $_.Name -like '.tmp-*' } |
        ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }

    $toUpdate = @()
    $skipped = 0
    foreach ($name in $CommitOrder) {
        if (-not $entries.ContainsKey($name)) { continue }
        $entry = $entries[$name]
        $dstPath = Join-Path $targetFull $name
        $needsSync = $true
        if ([System.IO.File]::Exists($dstPath)) {
            $dstItem = Get-Item -LiteralPath $dstPath -Force
            if ($dstItem.Length -eq $entry.Size -and ($dstItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                if ((Get-Sha256Hex $dstPath) -eq $entry.Sha256) {
                    $needsSync = $false
                }
            }
        }
        if ($needsSync) {
            $entry | Add-Member -NotePropertyName SourcePath -NotePropertyValue (Join-Path $sourceFull $name) -Force
            $entry | Add-Member -NotePropertyName TargetPath -NotePropertyValue $dstPath -Force
            $entry | Add-Member -NotePropertyName StagedPath -NotePropertyValue '' -Force
            $toUpdate += $entry
        } else {
            $skipped++
        }
    }

    $stageDir = $null
    if ($toUpdate.Count -gt 0) {
        $stageDir = Join-Path $targetFull ('.staging-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

        foreach ($item in $toUpdate) {
            $partPath = Join-Path $stageDir ($item.Name + '.part')
            $stagedPath = Join-Path $stageDir $item.Name
            [System.IO.File]::Copy($item.SourcePath, $partPath, $false)
            Invoke-FlushFile -Path $partPath
            if ((Get-Item -LiteralPath $partPath).Length -ne $item.Size -or (Get-Sha256Hex $partPath) -ne $item.Sha256) {
                throw "Staged file failed verification for $($item.Name); aborting before touching targets."
            }
            [System.IO.File]::Move($partPath, $stagedPath)
            $item.StagedPath = $stagedPath
        }

        $intentObj = [ordered]@{
            schemaVersion = 1
            manifestSha256 = $manifestHash
            state = 'committing'
            files = [ordered]@{}
        }
        foreach ($item in $toUpdate) {
            $intentObj.files[$item.Name] = $item.Sha256
        }
        $intentJson = $intentObj | ConvertTo-Json -Depth 5 -Compress
        Write-BytesAtomic -Path $intentPath -Bytes ([Text.Encoding]::UTF8.GetBytes($intentJson))

        if ($FailAfterStaging) {
            throw "Fault injection: simulated interruption after staging before commit."
        }

        $committed = 0
        foreach ($item in $toUpdate) {
            if ((Get-Sha256Hex $item.StagedPath) -ne $item.Sha256) {
                throw "Staged file hash changed before commit for $($item.Name)."
            }
            Move-FileAtomic -Source $item.StagedPath -Destination $item.TargetPath
            if ((Get-Item -LiteralPath $item.TargetPath).Length -ne $item.Size -or (Get-Sha256Hex $item.TargetPath) -ne $item.Sha256) {
                throw "Post-commit verification failed for $($item.TargetPath)."
            }
            $committed++
            if ($FailAfterFirstCommit) {
                throw "Fault injection: simulated interruption during commit after first file."
            }
        }
    }

    $committedManifestPath = Join-Path $targetFull 'core-manifest.json'
    Write-BytesAtomic -Path $committedManifestPath -Bytes $manifestBytes

    if ([System.IO.File]::Exists($intentPath)) {
        Remove-Item -LiteralPath $intentPath -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $stageDir -and (Test-Path -LiteralPath $stageDir)) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    [Console]::Out.WriteLine("CORE_SYNC_OK updated=$($toUpdate.Count) skipped=$skipped target=$targetFull")
} catch {
    [Console]::Error.WriteLine("CORE_SYNC_ERROR $($_.Exception.Message)")
    $exitCode = 1
} finally {
    if ($null -ne $mutex) {
        if ($mutexHeld) {
            try { $mutex.ReleaseMutex() } catch { }
        }
        $mutex.Dispose()
    }
}

exit $exitCode
