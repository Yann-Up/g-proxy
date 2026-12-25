<#
.SYNOPSIS
Builds, verifies, and packages gpui-proxy (ordinary-user P2 NSIS installer), the cargo native
gpui-proxy-service.exe and gpui-proxy-service-setup.exe, and the bundled service manifest.

.DESCRIPTION
- Resolves Cargo.toml from the repository root via --manifest-path and runs cargo from the repo
  root so it works from any caller cwd; supports -BinaryPath / -ServiceBinaryPath /
  -ServiceSetupBinaryPath / -SkipBuild for prebuilt binaries.
- Uses existing resources/core files when present; mihomo.exe must match the pinned SHA-256 from
  scripts/fetch-core.ps1. Geo files must pass format validation (MaxMind DB metadata marker or
  geosite protobuf framing) and official-source SHA-256 provenance (geo-provenance.json written
  by fetch-core.ps1 from meta-rules-dat + .sha256sum) before core-manifest.json is written.
  Missing or unverified resources are fetched through scripts/fetch-core.ps1 into a temporary
  staging directory. Use -Offline to forbid all downloads.
- Runs NSIS (makensis.exe) to produce a per-user current-user installer for $LOCALAPPDATA\Programs\gpui-proxy.
  If makensis.exe is not installed, downloads the official portable NSIS 3.11 zip to a temp path,
  verifies its pinned SHA-256 before extracting, and runs it without installing anything on the machine.
- Bundles native gpui-proxy-service-setup.exe, gpui-proxy-service.exe (payload, verified via
  service-manifest.json) and service-manifest.json beside gpui-proxy.exe, and emits native
  gpui-proxy-service-setup.exe + gpui-proxy-service.exe in OutputDir as well.
- Checks NSIS installer size against 45 MiB (47,185,920 bytes), verifies PE headers and NSIS
  marker on the UI installer and PE headers + SHA-256 on native service binaries without executing
  installers, and writes build-info.json + SHA256SUMS.txt for audit.
- Never installs or uninstalls anything on the machine.

.PARAMETER Configuration
Release (default) or Debug cargo profile.

.PARAMETER BinaryPath
Use an existing gpui-proxy.exe binary instead of building with cargo.

.PARAMETER ServiceBinaryPath
Use an existing gpui-proxy-service.exe binary instead of building with cargo (or finding it in target).

.PARAMETER ServiceSetupBinaryPath
Use an existing native gpui-proxy-service-setup.exe binary instead of building with cargo.

.PARAMETER SkipBuild
Use target/<Configuration>/{gpui-proxy,gpui-proxy-service,gpui-proxy-service-setup}.exe (or explicit binary paths) without running cargo build.

.PARAMETER CoreDir
Directory containing existing core resources (default: <repo>\resources\core).

.PARAMETER OutputDir
Output directory for the installer and verification metadata (default: <repo>\target\package\<Configuration>).
/target is gitignored.

.PARAMETER Offline
Forbid all network downloads; fail with an actionable error if any required file is missing or unverified.

.PARAMETER VerifyOnly
Release verification on an existing installer (see -InstallerPath): requires build-info.json beside the
target with complete installer/serviceInstaller file and sha256 fields, matching target SHA-256 and a
present, hash-matching native gpui-proxy-service-setup.exe sibling (or serviceInstallerSha256 match when
verifying the service setup itself). Never passes without complete metadata.

.PARAMETER PeSmokeOnly
Explicit low-assurance standalone PE header check (MZ + PE signature) of -InstallerPath only, without
metadata or sibling requirements. Prints PE_SMOKE_OK and never substitutes for release -VerifyOnly.

.PARAMETER SelfTest
After packaging and verification, run packaging/tests/test-packaging.ps1 in temporary directories.

.PARAMETER NsZipPath
Optional local copy of the pinned nsis-3.11.zip archive. Its SHA-256 is verified before extraction.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
    [switch]$SkipBuild,
    [string]$BinaryPath = '',
    [string]$CoreDir = '',
    [string]$OutputDir = '',
    [string]$MakensisPath = '',
    [string]$Version = '',
    [switch]$Offline,
    [switch]$RefreshGeoData,
    [string]$LocalZipPath = '',
    [int]$TimeoutSec = 900,
    [switch]$SkipSizeCheck,
    [switch]$VerifyOnly,
    [switch]$PeSmokeOnly,
    [string]$InstallerPath = '',
    [switch]$SelfTest,
    [string]$NsZipPath = '',
    [string]$ServiceBinaryPath = '',
    [string]$ServiceSetupBinaryPath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$MaxInstallerBytes = 45 * 1024 * 1024
$NsVersion = '3.11'
$NsZipSha256 = 'c7d27f780ddb6cffb4730138cd1591e841f4b7edb155856901cdf5f214394fa1'
$NsZipUrls = @(
    'https://sourceforge.net/projects/nsis/files/NSIS%203/3.11/nsis-3.11.zip/download',
    'https://master.dl.sourceforge.net/project/nsis/NSIS%203/3.11/nsis-3.11.zip?viasf=1',
    'https://netix.dl.sourceforge.net/project/nsis/NSIS%203/3.11/nsis-3.11.zip?viasf=1'
)
$CoreFileNames = @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')

$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-PeExecutableHeader([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Executable artifact not found: $Path"
    }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($stream.Length -lt 512) { throw "Artifact is not a valid MZ executable: $Path" }
        $head = New-Object byte[] 256
        $read = $stream.Read($head, 0, 256)
        if ($read -lt 64 -or $head[0] -ne 0x4D -or $head[1] -ne 0x5A) {
            throw "Artifact is not a valid MZ executable: $Path"
        }
        $peOffset = [BitConverter]::ToInt32($head, 0x3C)
        if ($peOffset -lt 0 -or ($peOffset + 4) -gt $stream.Length) {
            throw "Artifact has an invalid PE header offset: $Path"
        }
        [void]$stream.Seek($peOffset, [System.IO.SeekOrigin]::Begin)
        $sig = New-Object byte[] 4
        $sigRead = $stream.Read($sig, 0, 4)
        if ($sigRead -ne 4 -or $sig[0] -ne 0x50 -or $sig[1] -ne 0x45 -or $sig[2] -ne 0 -or $sig[3] -ne 0) {
            throw "Artifact is missing the PE signature: $Path"
        }
    } finally {
        $stream.Dispose()
    }
}

function Read-InstallerMetadata([string]$Path) {
    Assert-PeExecutableHeader -Path $Path
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $ascii = [Text.Encoding]::ASCII.GetString($bytes)
    if (-not $ascii.Contains('NullsoftInst')) {
        throw "Installer does not contain the NSIS overlay signature (NullsoftInst): $Path"
    }
}

function Test-ServiceSetupArtifact {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Service setup artifact must not be a reparse point: $Path"
    }
    Assert-PeExecutableHeader -Path $Path | Out-Null
    return [pscustomobject]@{
        Path   = $item.FullName
        Bytes  = $item.Length
        MiB    = [Math]::Round($item.Length / 1MB, 2)
        Sha256 = (Get-Sha256Hex $item.FullName)
    }
}

function Test-GeoFileFormat([string]$Path, [string]$FileName) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $len = (Get-Item -LiteralPath $Path -Force).Length
    if ($len -lt 4096) { return $false }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($FileName -eq 'geosite.dat') {
            $head = New-Object byte[] 8
            $read = $stream.Read($head, 0, 8)
            if ($read -lt 2 -or $head[0] -ne 0x0A) { return $false }
            [int64]$fieldLen = 0
            [int]$shift = 0
            for ($i = 1; $i -lt $read; $i++) {
                [int64]$b = [int64]$head[$i]
                $fieldLen = $fieldLen -bor (($b -band 0x7F) -shl $shift)
                $shift += 7
                if (($b -band 0x80) -eq 0) {
                    return ($fieldLen -gt 0 -and ($fieldLen + $i + 1) -le $len)
                }
                if ($shift -gt 35) { return $false }
            }
            return $false
        }
        $tailCount = [int][Math]::Min([int64]262144, $len)
        [void]$stream.Seek($len - $tailCount, [System.IO.SeekOrigin]::Begin)
        $tail = New-Object byte[] $tailCount
        $offset = 0
        while ($offset -lt $tailCount) {
            $n = $stream.Read($tail, $offset, $tailCount - $offset)
            if ($n -le 0) { break }
            $offset += $n
        }
        $marker = [byte[]]@(0xAB, 0xCD, 0xEF) + [Text.Encoding]::ASCII.GetBytes('MaxMind.com')
        for ($i = 0; $i -le ($offset - $marker.Length); $i++) {
            $match = $true
            for ($j = 0; $j -lt $marker.Length; $j++) {
                if ($tail[$i + $j] -ne $marker[$j]) { $match = $false; break }
            }
            if ($match) { return $true }
        }
        return $false
    } finally {
        $stream.Dispose()
    }
}

$GeoSourceBaseUrl = 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest'
$GeoFileNames = @('geoip.metadb', 'geosite.dat', 'country.mmdb')

function Read-GeoProvenance([string]$Dir) {
    try {
        $p = Join-Path $Dir 'geo-provenance.json'
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
        $obj = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $obj -or $obj -isnot [PSCustomObject]) { return $null }
        $baseProp = $obj.PSObject.Properties['sourceBaseUrl']
        $filesProp = $obj.PSObject.Properties['files']
        if ($obj.schemaVersion -ne 1 -or $null -eq $baseProp -or $null -eq $filesProp -or $null -eq $filesProp.Value) { return $null }
        if ([string]$baseProp.Value -ceq $GeoSourceBaseUrl) { return $obj }
    } catch { }
    return $null
}

function Test-GeoSourceVerified([string]$Name, [string]$Hash, [int64]$Size, $Provenance) {
    try {
        if ($null -eq $Provenance -or $null -eq $Provenance.files) { return $false }
        $prop = $Provenance.files.PSObject.Properties[$Name]
        if ($null -eq $prop -or $null -eq $prop.Value) { return $false }
        $entry = $prop.Value
        if ($null -eq $entry.PSObject.Properties['sha256'] -or $null -eq $entry.PSObject.Properties['size'] -or $null -eq $entry.PSObject.Properties['url']) {
            return $false
        }
        $entryHash = ([string]$entry.sha256).ToLowerInvariant()
        if ($entryHash -notmatch '^[0-9a-f]{64}$' -or $entryHash -ne $Hash.ToLowerInvariant()) { return $false }
        [int64]$parsedSize = 0
        if (-not [int64]::TryParse([string]$entry.size, [ref]$parsedSize)) { return $false }
        if ($parsedSize -le 0 -or $parsedSize -ne $Size) { return $false }
        $entryUrl = $entry.url
        if ($entryUrl -isnot [string]) { return $false }
        return ([string]$entryUrl).Equals("$GeoSourceBaseUrl/$Name", [StringComparison]::Ordinal)
    } catch {
        return $false
    }
}

function Get-UnverifiedGeoFiles([string]$Dir) {
    $prov = Read-GeoProvenance $Dir
    $bad = @()
    foreach ($name in $GeoFileNames) {
        try {
            $p = Join-Path $Dir $name
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $bad += $name; continue }
            $hash = Get-Sha256Hex $p
            $size = [int64](Get-Item -LiteralPath $p -Force).Length
            if (-not (Test-GeoFileFormat -Path $p -FileName $name) -or -not (Test-GeoSourceVerified $name $hash $size $prov)) {
                $bad += $name
            }
        } catch {
            $bad += $name
        }
    }
    return $bad
}

function Get-BuildInfoStringField($Obj, [string]$Name) {
    try {
        if ($null -eq $Obj -or $Obj -isnot [PSCustomObject]) { return '' }
        $prop = $Obj.PSObject.Properties[$Name]
        if ($null -eq $prop -or $prop.Value -isnot [string]) { return '' }
        return [string]$prop.Value
    } catch {
        return ''
    }
}

function Test-InstallerArtifact {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$CheckSize
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Installer file not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    $mib = [Math]::Round($item.Length / 1MB, 2)
    if ($CheckSize -and $item.Length -gt $MaxInstallerBytes) {
        throw ("Installer size {0} bytes ({1} MiB) exceeds the 45 MiB limit ({2} bytes)." -f $item.Length, $mib, $MaxInstallerBytes)
    }
    Read-InstallerMetadata -Path $Path
    return [pscustomobject]@{
        Path   = $item.FullName
        Bytes  = $item.Length
        MiB    = $mib
        Sha256 = (Get-Sha256Hex $item.FullName)
    }
}

function Get-AppVersion([string]$RepoRoot) {
    $cargoToml = Join-Path $RepoRoot 'Cargo.toml'
    $text = Get-Content -LiteralPath $cargoToml -Raw
    $m = [regex]::Match($text, '(?ms)^\[workspace\.package\][ \t]*\r?\n(?:(?!^[ \t]*\[)[^\r\n]*\r?\n)*?[ \t]*version[ \t]*=[ \t]*"([^"]+)"')
    if ($m.Success) { return $m.Groups[1].Value }
    return '0.1.0'
}

function Get-ViVersion([string]$Version) {
    $nums = @()
    foreach ($part in $Version.Split('.')) {
        if ($part -match '^\d+$') { $nums += [int]$Matches[0] }
        if ($nums.Count -eq 4) { break }
    }
    while ($nums.Count -lt 4) { $nums += 0 }
    return ($nums -join '.')
}

function ConvertTo-NsDefineString([string]$Value) {
    return $Value.Replace('$', '$$')
}

function Get-SanitizedBuildPath {
    $kept = @()
    foreach ($entry in ($env:PATH -split ';')) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        $linkPath = Join-Path $entry 'link.exe'
        if (Test-Path -LiteralPath $linkPath -ErrorAction SilentlyContinue) {
            try {
                $company = (Get-Item -LiteralPath $linkPath -Force).VersionInfo.CompanyName
                if ($company -notlike '*Microsoft*') { continue }
            } catch {
                continue
            }
        }
        $kept += $entry
    }
    return ($kept -join ';')
}

function Invoke-CargoBuild([string[]]$CargoExtraArgs, [string]$ManifestPath, [string]$TargetDir, [string]$Configuration, [string]$RepoRoot) {
    $cargoArgs = @('build', '--locked', '--manifest-path', $ManifestPath, '--target-dir', $TargetDir) + $CargoExtraArgs
    if ($Configuration -eq 'Release') { $cargoArgs += '--release' }
    $oldPath = $env:PATH
    Push-Location $RepoRoot
    try {
        $env:PATH = Get-SanitizedBuildPath
        if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
            throw "cargo.exe was not found on PATH for building ($($CargoExtraArgs -join ' '))."
        }
        Write-Host "Running cargo $($cargoArgs -join ' ') (cwd=$RepoRoot)..."
        & cargo.exe @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build ($($CargoExtraArgs -join ' ')) failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
        $env:PATH = $oldPath
    }
}

function New-AppIcon([string]$RepoRoot, [string]$IcoPath) {
    $candidates = @(
        (Join-Path $RepoRoot 'crates\app\assets\gpui-proxy-logo.png'),
        (Join-Path $RepoRoot 'generated-images\gpui-proxy-logo.png')
    )
    $pngPath = $null
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $pngPath = $candidate; break }
    }
    if ($null -eq $pngPath) { return $false }

    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        $src = [System.Drawing.Bitmap]::FromFile($pngPath)
        try {
            $sizes = @(16, 24, 32, 48, 64, 128, 256)
            $pngs = @()
            foreach ($size in $sizes) {
                $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
                try {
                    $g = [System.Drawing.Graphics]::FromImage($bmp)
                    try {
                        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
                        $g.DrawImage($src, 0, 0, $size, $size)
                    } finally { $g.Dispose() }
                    $ms = New-Object System.IO.MemoryStream
                    try {
                        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
                        $pngs += , $ms.ToArray()
                    } finally { $ms.Dispose() }
                } finally { $bmp.Dispose() }
            }
        } finally { $src.Dispose() }

        $out = New-Object System.IO.MemoryStream
        try {
            $bw = New-Object System.IO.BinaryWriter($out)
            try {
                $bw.Write([uint16]0)
                $bw.Write([uint16]1)
                $bw.Write([uint16]$sizes.Count)
                $offset = 6 + (16 * $sizes.Count)
                for ($i = 0; $i -lt $sizes.Count; $i++) {
                    $s = $sizes[$i]
                    $bw.Write([byte]($s -band 0xFF))
                    $bw.Write([byte]($s -band 0xFF))
                    $bw.Write([byte]0)
                    $bw.Write([byte]0)
                    $bw.Write([uint16]1)
                    $bw.Write([uint16]32)
                    $bw.Write([uint32]$pngs[$i].Length)
                    $bw.Write([uint32]$offset)
                    $offset += $pngs[$i].Length
                }
                foreach ($p in $pngs) { $bw.Write($p) }
                $bw.Flush()
            } finally { $bw.Dispose() }
            [System.IO.File]::WriteAllBytes($IcoPath, $out.ToArray())
        } finally { $out.Dispose() }
        return $true
    } catch {
        Write-Warning "Could not generate custom icon ($($_.Exception.Message)); using NSIS default icon."
        return $false
    }
}

function Resolve-Makensis {
    param(
        [string]$ExplicitPath,
        [string]$StageRoot,
        [bool]$OfflineMode,
        [string]$LocalZipPath
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $candidate = $ExplicitPath
        if ((Test-Path -LiteralPath $candidate -PathType Container)) {
            $candidate = Join-Path $candidate 'makensis.exe'
        }
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw "Specified makensis.exe not found: $candidate"
        }
        return [System.IO.Path]::GetFullPath($candidate)
    }

    $cmd = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and $cmd.Source) {
        return $cmd.Source
    }

    $wellKnown = @(
        (Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'),
        (Join-Path $env:ProgramFiles 'NSIS\makensis.exe'),
        (Join-Path $env:USERPROFILE 'scoop\apps\nsis\current\makensis.exe'),
        (Join-Path $env:ProgramData 'chocolatey\bin\makensis.exe')
    )
    foreach ($p in $wellKnown) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { return [System.IO.Path]::GetFullPath($p) }
    }

    $portableRoot = Join-Path $StageRoot 'nsis-tool'
    $portableExe = Join-Path $portableRoot "nsis-$NsVersion\makensis.exe"
    $zipPath = Join-Path $StageRoot "nsis-$NsVersion.zip"

    if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) {
        Copy-Item -LiteralPath $LocalZipPath -Destination $zipPath -Force
        $actualZipHash = Get-Sha256Hex $zipPath
        if ($actualZipHash -ne $NsZipSha256) {
            throw "NSIS zip SHA-256 mismatch for $LocalZipPath`: expected $NsZipSha256, got $actualZipHash. Refusing to run unverified makensis."
        }
    } elseif (-not $OfflineMode) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
        if (-not (Test-Path -LiteralPath $curlExe -PathType Leaf)) {
            $curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
            if ($null -ne $curlCmd) { $curlExe = $curlCmd.Source } else { $curlExe = $null }
        }

        $hashMatched = $false
        $hashLog = @()
        foreach ($url in $NsZipUrls) {
            if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue }
            Write-Host "Downloading portable NSIS ${NsVersion}: $url"
            $downloaded = $false
            if ($null -ne $curlExe) {
                # SourceForge serves an HTML mirror page to default Invoke-WebRequest UA; curl.exe gets the zip directly.
                & $curlExe -fsSL --retry 2 --connect-timeout 20 --max-time 180 -o $zipPath $url
                $downloaded = ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $zipPath -PathType Leaf))
            } else {
                try {
                    Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing -TimeoutSec 180
                    $downloaded = Test-Path -LiteralPath $zipPath -PathType Leaf
                } catch {
                    Write-Warning "Invoke-WebRequest failed for $url`: $($_.Exception.Message)"
                }
            }
            if (-not $downloaded) {
                $hashLog += "$url -> download failed"
                continue
            }
            $actualZipHash = Get-Sha256Hex $zipPath
            $hashLog += "$url -> $actualZipHash"
            if ($actualZipHash -eq $NsZipSha256) {
                $hashMatched = $true
                break
            }
            Write-Warning "Downloaded NSIS archive hash mismatch from $url (got $actualZipHash); trying next mirror."
        }
        if (-not $hashMatched) {
            throw "Could not obtain verified NSIS $NsVersion zip (expected SHA-256 $NsZipSha256). Attempts: $($hashLog -join '; '). Pass -MakensisPath or -NsZipPath to use a local copy."
        }
    } else {
        throw "makensis.exe was not found and -Offline forbids downloading portable NSIS $NsVersion. Pass -MakensisPath or -NsZipPath."
    }

    New-Item -ItemType Directory -Force -Path $portableRoot | Out-Null
    Expand-Archive -LiteralPath $zipPath -DestinationPath $portableRoot -Force
    if (-not (Test-Path -LiteralPath $portableExe -PathType Leaf)) {
        throw "Verified NSIS archive did not contain expected makensis.exe at $portableExe"
    }
    return [System.IO.Path]::GetFullPath($portableExe)
}

if (-not $Version) { $Version = Get-AppVersion $RepoRoot }
if (-not $OutputDir) {
    $OutputDir = Join-Path $RepoRoot "target\package\$Configuration"
}
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
foreach ($pathParam in @('BinaryPath', 'ServiceBinaryPath', 'ServiceSetupBinaryPath', 'InstallerPath', 'NsZipPath', 'LocalZipPath', 'MakensisPath', 'CoreDir')) {
    $val = Get-Variable -Name $pathParam -ValueOnly
    if (-not [string]::IsNullOrWhiteSpace($val)) {
        $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($val)
        Set-Variable -Name $pathParam -Value $resolved
    }
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

if ($VerifyOnly -or $PeSmokeOnly) {
    try {
        if ($VerifyOnly -and $PeSmokeOnly) {
            throw "Specify either -VerifyOnly (release metadata/hash verification) or -PeSmokeOnly (low-assurance PE smoke), not both."
        }
        $targetInstaller = $InstallerPath
        if ([string]::IsNullOrWhiteSpace($targetInstaller)) {
            $found = Get-ChildItem -LiteralPath $OutputDir -Filter 'gpui-proxy-*-win-x64.exe' -File |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
            if ($null -eq $found) {
                throw "No gpui-proxy-*-win-x64.exe found in $OutputDir for verification."
            }
            $targetInstaller = $found.FullName
        }
        $targetInstaller = [System.IO.Path]::GetFullPath($targetInstaller)

        if ($PeSmokeOnly) {
            if (-not (Test-Path -LiteralPath $targetInstaller -PathType Leaf)) {
                throw "Artifact not found for -PeSmokeOnly: $targetInstaller"
            }
            Assert-PeExecutableHeader -Path $targetInstaller
            $item = Get-Item -LiteralPath $targetInstaller -Force
            [Console]::Out.WriteLine("PE_SMOKE_OK path=$($item.FullName) bytes=$($item.Length) sha256=$(Get-Sha256Hex $item.FullName)")
            exit 0
        }

        $targetLeaf = Split-Path -Leaf $targetInstaller
        $buildInfoPath = Join-Path (Split-Path -Parent $targetInstaller) 'build-info.json'
        $buildInfo = $null
        if (Test-Path -LiteralPath $buildInfoPath -PathType Leaf) {
            $rawInfo = Get-Content -LiteralPath $buildInfoPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($rawInfo)) {
                $buildInfo = $rawInfo | ConvertFrom-Json
            }
        }
        if ($null -eq $buildInfo -or $buildInfo -isnot [PSCustomObject]) {
            throw "Release VerifyOnly requires a non-empty build-info.json JSON object beside the target: $buildInfoPath"
        }

        $isServiceTarget = ($targetLeaf -eq 'gpui-proxy-service-setup.exe')
        $metaSvcFile = Get-BuildInfoStringField $buildInfo 'serviceInstallerFile'
        if ($metaSvcFile -ne '' -and $targetLeaf -eq $metaSvcFile) { $isServiceTarget = $true }

        if ($isServiceTarget) {
            $info = Test-ServiceSetupArtifact -Path $targetInstaller
            $expectedSvcSha = Get-BuildInfoStringField $buildInfo 'serviceInstallerSha256'
            if ($expectedSvcSha -notmatch '^[0-9a-fA-F]{64}$') {
                throw "build-info.json is missing a valid 64-hex serviceInstallerSha256 field."
            }
            if ($metaSvcFile -ne $targetLeaf) {
                throw "build-info.json serviceInstallerFile '$metaSvcFile' does not match verified file '$targetLeaf'."
            }
            if ($info.Sha256 -ne $expectedSvcSha.ToLowerInvariant()) {
                throw "Service installer SHA-256 does not match build-info.json in $(Split-Path -Parent $targetInstaller)."
            }
        } else {
            $info = Test-InstallerArtifact -Path $targetInstaller -CheckSize:(-not $SkipSizeCheck)
            $metaInstallerFile = Get-BuildInfoStringField $buildInfo 'installerFile'
            $expectedInstallerSha = Get-BuildInfoStringField $buildInfo 'installerSha256'
            $expectedSibSha = Get-BuildInfoStringField $buildInfo 'serviceInstallerSha256'

            if ($metaInstallerFile -eq '' -or $metaInstallerFile -ne $targetLeaf) {
                throw "build-info.json missing installerFile or installerFile '$metaInstallerFile' does not match '$targetLeaf'."
            }
            if ($expectedInstallerSha -notmatch '^[0-9a-fA-F]{64}$') {
                throw "build-info.json is missing a valid 64-hex installerSha256 field."
            }
            if ($info.Sha256 -ne $expectedInstallerSha.ToLowerInvariant()) {
                throw "Installer SHA-256 does not match build-info.json in $(Split-Path -Parent $targetInstaller)."
            }
            if ($metaSvcFile -eq '' -or $metaSvcFile -match '[\\/]' -or $metaSvcFile -eq '.' -or $metaSvcFile -eq '..' -or $metaSvcFile -notmatch '(?i)\.exe$') {
                throw "build-info.json is missing a valid leaf serviceInstallerFile field."
            }
            if ($expectedSibSha -notmatch '^[0-9a-fA-F]{64}$') {
                throw "build-info.json is missing a valid 64-hex serviceInstallerSha256 field."
            }
            $siblingService = Join-Path (Split-Path -Parent $targetInstaller) $metaSvcFile
            if (-not (Test-Path -LiteralPath $siblingService -PathType Leaf)) {
                throw "Required bundled service installer missing beside main installer: $siblingService"
            }
            $sibInfo = Test-ServiceSetupArtifact -Path $siblingService
            if ($sibInfo.Sha256 -ne $expectedSibSha.ToLowerInvariant()) {
                throw "Bundled service installer $metaSvcFile SHA-256 does not match build-info.json."
            }
        }

        [Console]::Out.WriteLine("PACKAGE_VERIFY_OK path=$($info.Path) bytes=$($info.Bytes) mib=$($info.MiB) maxBytes=$MaxInstallerBytes sha256=$($info.Sha256)")
        exit 0
    } catch {
        [Console]::Error.WriteLine("PACKAGE_VERIFY_ERROR $($_.Exception.Message)")
        exit 1
    }
}

$StageRoot = Join-Path $OutputDir ('.stage-' + [guid]::NewGuid().ToString('N'))
$exitCode = 0
try {
    New-Item -ItemType Directory -Force -Path $StageRoot | Out-Null

    $explicitBinaries = @(
        @{ Name = 'BinaryPath'; Value = $BinaryPath },
        @{ Name = 'ServiceBinaryPath'; Value = $ServiceBinaryPath },
        @{ Name = 'ServiceSetupBinaryPath'; Value = $ServiceSetupBinaryPath }
    )
    foreach ($b in $explicitBinaries) {
        if (-not [string]::IsNullOrWhiteSpace($b.Value)) {
            if (-not (Test-Path -LiteralPath $b.Value -PathType Leaf)) {
                throw "Specified -$($b.Name) not found: $($b.Value)"
            }
            Assert-PeExecutableHeader -Path $b.Value | Out-Null
        }
    }

    $fetchScript = Join-Path $RepoRoot 'scripts\fetch-core.ps1'
    if (-not (Test-Path -LiteralPath $fetchScript -PathType Leaf)) {
        throw "Required scripts/fetch-core.ps1 not found at $fetchScript"
    }
    $fetchText = Get-Content -LiteralPath $fetchScript -Raw
    $exePinMatch = [regex]::Match($fetchText, '\$ExpectedExeSha256\s*=\s*"([0-9a-fA-F]{64})"')
    $verPinMatch = [regex]::Match($fetchText, '\$MihomoVersion\s*=\s*"([^"]+)"')
    if (-not $exePinMatch.Success -or -not $verPinMatch.Success) {
        throw "Could not read pinned mihomo version/SHA-256 from scripts/fetch-core.ps1."
    }
    $pinnedExeSha256 = $exePinMatch.Groups[1].Value.ToLowerInvariant()
    $mihomoVersion = $verPinMatch.Groups[1].Value

    if (-not $CoreDir) { $CoreDir = Join-Path $RepoRoot 'resources\core' }
    $CoreDir = [System.IO.Path]::GetFullPath($CoreDir)

    $stageCore = Join-Path $StageRoot 'core'
    New-Item -ItemType Directory -Force -Path $stageCore | Out-Null
    foreach ($name in $CoreFileNames) {
        $existing = Join-Path $CoreDir $name
        if (Test-Path -LiteralPath $existing -PathType Leaf) {
            Copy-Item -LiteralPath $existing -Destination (Join-Path $stageCore $name) -Force
        }
    }
    $existingProv = Join-Path $CoreDir 'geo-provenance.json'
    if (Test-Path -LiteralPath $existingProv -PathType Leaf) {
        Copy-Item -LiteralPath $existingProv -Destination (Join-Path $stageCore 'geo-provenance.json') -Force
    }

    $stageMihomo = Join-Path $stageCore 'mihomo.exe'
    $coreUsable = $false
    if (Test-Path -LiteralPath $stageMihomo -PathType Leaf) {
        $coreUsable = ((Get-Sha256Hex $stageMihomo) -eq $pinnedExeSha256)
        if (-not $coreUsable) {
            Remove-Item -LiteralPath $stageMihomo -Force
            Write-Warning "Existing mihomo.exe in $CoreDir did not match pinned SHA-256; fetching pinned official core."
        }
    }

    if (-not $coreUsable) {
        if ($Offline -and [string]::IsNullOrWhiteSpace($LocalZipPath)) {
            throw "Pinned mihomo.exe is missing or unverified in $CoreDir (expected $pinnedExeSha256) and -Offline was specified."
        }
        $coreFetchArgs = @{ OutputDir = $stageCore; SkipGeoData = $true; TimeoutSec = $TimeoutSec }
        if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) { $coreFetchArgs.LocalZipPath = $LocalZipPath }
        & $fetchScript @coreFetchArgs
        if (-not (Test-Path -LiteralPath $stageMihomo -PathType Leaf) -or (Get-Sha256Hex $stageMihomo) -ne $pinnedExeSha256) {
            throw "mihomo.exe after fetch-core.ps1 does not match pinned SHA-256 $pinnedExeSha256."
        }
    }

    $missingGeo = @(Get-UnverifiedGeoFiles -Dir $stageCore)
    if ($missingGeo.Count -gt 0 -or $RefreshGeoData) {
        if ($Offline) {
            $reason = if ($missingGeo.Count -gt 0) { "Missing Geo or format/provenance-unverified Geo resource(s) [$($missingGeo -join ', ')] in $CoreDir" } else { 'RefreshGeoData requested' }
            throw "$reason and -Offline forbids downloading them via fetch-core.ps1."
        }
        Write-Host "Fetching SHA-256- and format-verified Geo data from official meta-rules-dat via scripts/fetch-core.ps1..."
        & $fetchScript -OutputDir $stageCore -TimeoutSec $TimeoutSec
        $missingGeo = @(Get-UnverifiedGeoFiles -Dir $stageCore)
        if ($missingGeo.Count -gt 0) {
            throw "Geo resource(s) [$($missingGeo -join ', ')] still fail format or source verification after fetch-core.ps1."
        }
    }
    foreach ($name in $CoreFileNames) {
        $p = Join-Path $stageCore $name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or (Get-Item -LiteralPath $p -Force).Length -le 0) {
            throw "Required core resource missing or empty after preparation: $p"
        }
        if ($name -eq 'mihomo.exe' -and (Get-Sha256Hex $p) -ne $pinnedExeSha256) {
            throw "Core mihomo.exe hash does not match pinned SHA-256 after preparation: $p"
        }
    }

    $manifestFiles = [ordered]@{}
    foreach ($name in $CoreFileNames) {
        $p = Join-Path $stageCore $name
        $entry = [ordered]@{
            sha256 = (Get-Sha256Hex $p)
            size   = [int64](Get-Item -LiteralPath $p).Length
        }
        if ($GeoFileNames -contains $name) {
            $entry['sourceUrl'] = "$GeoSourceBaseUrl/$name"
        }
        $manifestFiles[$name] = $entry
    }
    $manifestObj = [ordered]@{
        schemaVersion = 1
        mihomoVersion = $mihomoVersion
        geoSourceBaseUrl = $GeoSourceBaseUrl
        files         = $manifestFiles
    }
    $manifestPath = Join-Path $StageRoot 'core-manifest.json'
    $manifestJson = $manifestObj | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($manifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

    $stageAppDir = Join-Path $StageRoot 'app'
    New-Item -ItemType Directory -Force -Path $stageAppDir | Out-Null
    $stageAppExe = Join-Path $stageAppDir 'gpui-proxy.exe'
    $stageServiceExe = Join-Path $stageAppDir 'gpui-proxy-service.exe'
    $stageServiceSetupExe = Join-Path $stageAppDir 'gpui-proxy-service-setup.exe'

    $targetDir = if ($env:CARGO_TARGET_DIR) {
        if ([System.IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR) } else { [System.IO.Path]::GetFullPath((Join-Path $RepoRoot $env:CARGO_TARGET_DIR)) }
    } else { Join-Path $RepoRoot 'target' }
    $cargoManifestPath = Join-Path $RepoRoot 'Cargo.toml'
    if (-not (Test-Path -LiteralPath $cargoManifestPath -PathType Leaf)) {
        throw "Workspace manifest not found at $cargoManifestPath"
    }
    $profileDir = $Configuration.ToLowerInvariant()

    if (-not $SkipBuild -and ([string]::IsNullOrWhiteSpace($BinaryPath))) {
        Invoke-CargoBuild -CargoExtraArgs @('-p', 'gpui-proxy', '--bin', 'gpui-proxy') -ManifestPath $cargoManifestPath -TargetDir $targetDir -Configuration $Configuration -RepoRoot $RepoRoot
    }
    if (-not $SkipBuild -and ([string]::IsNullOrWhiteSpace($ServiceBinaryPath) -or [string]::IsNullOrWhiteSpace($ServiceSetupBinaryPath))) {
        Invoke-CargoBuild -CargoExtraArgs @('-p', 'gpui-proxy-service', '--bin', 'gpui-proxy-service', '--bin', 'gpui-proxy-service-setup') -ManifestPath $cargoManifestPath -TargetDir $targetDir -Configuration $Configuration -RepoRoot $RepoRoot
    }

    $appSource = if ($BinaryPath) { $BinaryPath } else { Join-Path $targetDir "$profileDir\gpui-proxy.exe" }
    if (-not (Test-Path -LiteralPath $appSource -PathType Leaf)) {
        throw "Required gpui-proxy.exe binary not found: $appSource"
    }
    Copy-Item -LiteralPath $appSource -Destination $stageAppExe -Force

    $svcSource = if ($ServiceBinaryPath) { $ServiceBinaryPath } else { Join-Path $targetDir "$profileDir\gpui-proxy-service.exe" }
    if (-not (Test-Path -LiteralPath $svcSource -PathType Leaf)) {
        throw "Expected gpui-proxy-service.exe not found at $svcSource (build gpui-proxy-service or pass -ServiceBinaryPath)."
    }
    Copy-Item -LiteralPath $svcSource -Destination $stageServiceExe -Force

    $svcSetupSource = if ($ServiceSetupBinaryPath) { $ServiceSetupBinaryPath } else { Join-Path $targetDir "$profileDir\gpui-proxy-service-setup.exe" }
    if (-not (Test-Path -LiteralPath $svcSetupSource -PathType Leaf)) {
        throw "Expected gpui-proxy-service-setup.exe not found at $svcSetupSource (build gpui-proxy-service --bin gpui-proxy-service-setup or pass -ServiceSetupBinaryPath)."
    }
    Copy-Item -LiteralPath $svcSetupSource -Destination $stageServiceSetupExe -Force

    foreach ($exePath in @($stageAppExe, $stageServiceExe, $stageServiceSetupExe)) {
        $item = Get-Item -LiteralPath $exePath -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Required executable artifact is a reparse point: $exePath"
        }
        Assert-PeExecutableHeader -Path $exePath | Out-Null
    }

    $svcCoreSha = $manifestFiles['mihomo.exe'].sha256
    if ($svcCoreSha -ne $pinnedExeSha256) {
        throw "Service core mihomo.exe hash $svcCoreSha does not match pinned core hash $pinnedExeSha256."
    }
    $serviceManifestPath = Join-Path $StageRoot 'service-manifest.json'
    $serviceManifestObj = [ordered]@{
        schemaVersion     = 1
        serviceVersion    = $Version
        mihomoVersion     = $mihomoVersion
        pinnedCoreSha256  = $pinnedExeSha256
        serviceName       = 'gpui-proxy-service'
        files             = [ordered]@{
            'gpui-proxy-service.exe' = [ordered]@{ sha256 = (Get-Sha256Hex $stageServiceExe); size = [int64](Get-Item -LiteralPath $stageServiceExe).Length }
            'mihomo.exe'            = [ordered]@{ sha256 = $svcCoreSha; size = [int64]$manifestFiles['mihomo.exe'].size }
        }
    }
    [System.IO.File]::WriteAllText($serviceManifestPath, ($serviceManifestObj | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

    $iconPath = Join-Path $StageRoot 'gpui-proxy.ico'
    $hasIcon = New-AppIcon -RepoRoot $RepoRoot -IcoPath $iconPath

    $makensis = Resolve-Makensis -ExplicitPath $MakensisPath -StageRoot $StageRoot -OfflineMode ([bool]$Offline) -LocalZipPath $NsZipPath
    $nsVersionText = (& $makensis /VERSION 2>&1 | Out-String).Trim()
    Write-Host "Using $makensis ($nsVersionText)"

    $serviceSetupName = 'gpui-proxy-service-setup.exe'
    $serviceSetupOut = Join-Path $OutputDir $serviceSetupName
    Copy-Item -LiteralPath $stageServiceSetupExe -Destination $serviceSetupOut -Force
    Copy-Item -LiteralPath $stageServiceExe -Destination (Join-Path $OutputDir 'gpui-proxy-service.exe') -Force
    $serviceVerified = Test-ServiceSetupArtifact -Path $serviceSetupOut

    $installerName = "gpui-proxy-$Version-win-x64.exe"
    $outFile = Join-Path $OutputDir $installerName
    if (Test-Path -LiteralPath $outFile) { Remove-Item -LiteralPath $outFile -Force }

    $defines = [ordered]@{
        APP_VERSION          = $Version
        APP_VI_VERSION       = (Get-ViVersion $Version)
        MIHOMO_VERSION       = $mihomoVersion
        MIHOMO_SHA256        = $manifestFiles['mihomo.exe'].sha256
        APP_EXE_PATH         = $stageAppExe
        CORE_DIR             = $stageCore
        CORE_MANIFEST_PATH   = $manifestPath
        SYNC_SCRIPT_PATH     = (Join-Path $RepoRoot 'packaging\sync-core.ps1')
        PROCESS_SCRIPT_PATH  = (Join-Path $RepoRoot 'packaging\process-control.ps1')
        SERVICE_SETUP_EXE_PATH         = $stageServiceSetupExe
        SERVICE_BINARY_PATH            = $stageServiceExe
        SERVICE_MANIFEST_BUNDLE_PATH   = $serviceManifestPath
        SERVICE_UNINSTALL_SCRIPT_PATH  = (Join-Path $RepoRoot 'packaging\service-uninstall.ps1')
        OUT_FILE             = $outFile
    }
    if ($hasIcon) { $defines['ICON_PATH'] = $iconPath }

    $configLines = @()
    foreach ($k in $defines.Keys) {
        $configLines += ('!define {0} "{1}"' -f $k, (ConvertTo-NsDefineString $defines[$k]))
    }
    $configPath = Join-Path $StageRoot 'nsis-config.nsh'
    [System.IO.File]::WriteAllLines($configPath, $configLines, (New-Object System.Text.UTF8Encoding($true)))

    $nsiScript = Join-Path $RepoRoot 'packaging\nsis\gpui-proxy.nsi'
    $nsisLog = Join-Path $OutputDir 'makensis.log'
    Write-Host "Compiling NSIS installer -> $outFile"
    & $makensis /WX /V3 "/DCONFIG_NSH=$configPath" $nsiScript 2>&1 | Tee-Object -FilePath $nsisLog
    if ($LASTEXITCODE -ne 0) {
        throw "makensis failed with exit code $LASTEXITCODE (see $nsisLog)."
    }

    $verified = Test-InstallerArtifact -Path $outFile -CheckSize:(-not $SkipSizeCheck)

    $bundledHashes = [ordered]@{}
    $bundledHashes['gpui-proxy.exe'] = (Get-Sha256Hex $stageAppExe)
    $bundledHashes['gpui-proxy-service.exe'] = (Get-Sha256Hex $stageServiceExe)
    $bundledHashes['gpui-proxy-service-setup.exe'] = $serviceVerified.Sha256
    foreach ($name in $CoreFileNames) { $bundledHashes[$name] = $manifestFiles[$name].sha256 }

    $buildInfo = [ordered]@{
        schemaVersion     = 1
        appVersion        = $Version
        mihomoVersion     = $mihomoVersion
        configuration     = $Configuration
        nsisVersion       = $nsVersionText
        installerFile     = $installerName
        installerBytes    = $verified.Bytes
        installerMiB      = $verified.MiB
        maxInstallerBytes = $MaxInstallerBytes
        sizeLimitPassed   = ($verified.Bytes -le $MaxInstallerBytes)
        installerSha256   = $verified.Sha256
        bundledSha256     = $bundledHashes
        serviceInstallerFile   = $serviceSetupName
        serviceInstallerBytes  = $serviceVerified.Bytes
        serviceInstallerMiB    = $serviceVerified.MiB
        serviceInstallerSha256 = $serviceVerified.Sha256
        serviceBundledSha256   = [ordered]@{
            'gpui-proxy-service.exe' = (Get-Sha256Hex $stageServiceExe)
            'mihomo.exe'            = $svcCoreSha
        }
        generatedUtc      = [DateTime]::UtcNow.ToString('o')
    }
    $buildInfoJson = $buildInfo | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText((Join-Path $OutputDir 'build-info.json'), $buildInfoJson, (New-Object System.Text.UTF8Encoding($false)))
    Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $OutputDir 'core-manifest.json') -Force
    Copy-Item -LiteralPath $serviceManifestPath -Destination (Join-Path $OutputDir 'service-manifest.json') -Force
    $servicePayloadOutHash = Get-Sha256Hex (Join-Path $OutputDir 'gpui-proxy-service.exe')
    $sumsText = "$($verified.Sha256)  $installerName`r`n$($serviceVerified.Sha256)  $serviceSetupName`r`n$servicePayloadOutHash  gpui-proxy-service.exe`r`n"
    [System.IO.File]::WriteAllText((Join-Path $OutputDir 'SHA256SUMS.txt'), $sumsText, [Text.Encoding]::ASCII)

    [Console]::Out.WriteLine("PACKAGE_BUILD_OK path=$($verified.Path) bytes=$($verified.Bytes) mib=$($verified.MiB) maxBytes=$MaxInstallerBytes sha256=$($verified.Sha256)")

    if ($SelfTest) {
        $testScript = Join-Path $RepoRoot 'packaging\tests\test-packaging.ps1'
        $psHostExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $psHostExe)) { $psHostExe = (Get-Command powershell.exe).Source }
        & $psHostExe -NoProfile -ExecutionPolicy Bypass -File $testScript -RepoRoot $RepoRoot -BuiltInstallerPath $outFile -MakensisPath $makensis -CoreDir $stageCore
        if ($LASTEXITCODE -ne 0) {
            throw "Self-tests failed with exit code $LASTEXITCODE."
        }
    }
} catch {
    [Console]::Error.WriteLine("PACKAGE_ERROR $($_.Exception.Message)")
    $exitCode = 1
} finally {
    if (Test-Path -LiteralPath $StageRoot) {
        Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

exit $exitCode
