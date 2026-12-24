<#
.SYNOPSIS
Builds, verifies, and packages gpui-proxy (ordinary-user P2 NSIS installer) and the elevated
P3 service installer gpui-proxy-service-setup.exe (bundled beside gpui-proxy.exe).

.DESCRIPTION
- Uses existing resources/core files when present; mihomo.exe must match the pinned SHA-256 from
  scripts/fetch-core.ps1. Missing resources are fetched through scripts/fetch-core.ps1 into a
  temporary staging directory with full hash verification (never unverified binaries, and
  resources/core is left untouched). Use -Offline to forbid all downloads.
- Builds gpui-proxy via cargo (default Release) or accepts -BinaryPath / -SkipBuild.
- Runs NSIS (makensis.exe) to produce a per-user current-user installer for $LOCALAPPDATA\Programs\gpui-proxy.
  If makensis.exe is not installed, downloads the official portable NSIS 3.11 zip to a temp path,
  verifies its pinned SHA-256 before extracting, and runs it without installing anything on the machine.
- Checks installer size against 45 MiB (47,185,920 bytes), verifies PE and NSIS markers without
  executing the installer, and writes build-info.json + SHA256SUMS.txt for audit.
- Builds separate elevated gpui-proxy-service-setup.exe (NSIS RequestExecutionLevel admin, embeds
  service-setup.ps1 + service manifest with verified hashes) and bundles it beside gpui-proxy.exe
  in the P2 installer so the UI's default sibling installer lookup finds it.
- Never installs or uninstalls anything on the machine.

.PARAMETER Configuration
Release (default) or Debug cargo profile.

.PARAMETER BinaryPath
Use an existing gpui-proxy.exe binary instead of building with cargo.

.PARAMETER ServiceBinaryPath
Use an existing gpui-proxy-service.exe binary instead of building with cargo (or finding it in target).

.PARAMETER SkipBuild
Use target/<Configuration>/gpui-proxy.exe without running cargo build.

.PARAMETER CoreDir
Directory containing existing core resources (default: <repo>\resources\core).

.PARAMETER OutputDir
Output directory for the installer and verification metadata (default: <repo>\target\package\<Configuration>).
/target is gitignored.

.PARAMETER Offline
Forbid all network downloads; fail with an actionable error if any required file is missing or unverified.

.PARAMETER VerifyOnly
Only run non-executing verification on an existing installer (see -InstallerPath) instead of building.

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
    [string]$InstallerPath = '',
    [switch]$SelfTest,
    [string]$NsZipPath = '',
    [string]$ServiceBinaryPath = ''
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

function Read-InstallerMetadata([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 512 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Installer is not a valid MZ executable: $Path"
    }
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 4) -gt $bytes.Length) {
        throw "Installer has an invalid PE header offset: $Path"
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "Installer is missing the PE signature: $Path"
    }
    $ascii = [Text.Encoding]::ASCII.GetString($bytes)
    if (-not $ascii.Contains('NullsoftInst')) {
        throw "Installer does not contain the NSIS overlay signature (NullsoftInst): $Path"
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
    $m = [regex]::Match($text, '(?s)\[workspace\.package\].*?^\s*version\s*=\s*"([^"]+)"')
    if (-not $m.Success) {
        $m = [regex]::Match($text, '(?m)^\s*version\s*=\s*"([^"]+)"')
    }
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
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

if ($VerifyOnly) {
    $targetInstaller = $InstallerPath
    if ([string]::IsNullOrWhiteSpace($targetInstaller)) {
        $found = Get-ChildItem -LiteralPath $OutputDir -Filter 'gpui-proxy-*-win-x64.exe' -File |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($null -eq $found) {
            throw "No gpui-proxy-*-win-x64.exe found in $OutputDir for -VerifyOnly."
        }
        $targetInstaller = $found.FullName
    }
    $targetInstaller = [System.IO.Path]::GetFullPath($targetInstaller)
    $info = Test-InstallerArtifact -Path $targetInstaller -CheckSize:(-not $SkipSizeCheck)

    $buildInfoPath = Join-Path (Split-Path -Parent $targetInstaller) 'build-info.json'
    if (Test-Path -LiteralPath $buildInfoPath -PathType Leaf) {
        $buildInfo = Get-Content -LiteralPath $buildInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $targetLeaf = Split-Path -Leaf $targetInstaller
        $isServiceTarget = ($null -ne $buildInfo.PSObject.Properties['serviceInstallerFile'] -and $buildInfo.serviceInstallerFile -and $targetLeaf -eq [string]$buildInfo.serviceInstallerFile)
        if ($isServiceTarget) {
            if ($null -ne $buildInfo.serviceInstallerSha256 -and ([string]$buildInfo.serviceInstallerSha256).ToLowerInvariant() -ne $info.Sha256) {
                throw "Service installer SHA-256 does not match build-info.json in $(Split-Path -Parent $targetInstaller)."
            }
        } elseif ($null -ne $buildInfo.installerSha256 -and ([string]$buildInfo.installerSha256).ToLowerInvariant() -ne $info.Sha256) {
            throw "Installer SHA-256 does not match build-info.json in $(Split-Path -Parent $targetInstaller)."
        }
        if (-not $isServiceTarget -and $null -ne $buildInfo.PSObject.Properties['serviceInstallerFile'] -and $buildInfo.serviceInstallerFile) {
            $siblingService = Join-Path (Split-Path -Parent $targetInstaller) ([string]$buildInfo.serviceInstallerFile)
            if (Test-Path -LiteralPath $siblingService -PathType Leaf) {
                $sibHash = Get-Sha256Hex $siblingService
                if ($null -ne $buildInfo.serviceInstallerSha256 -and ([string]$buildInfo.serviceInstallerSha256).ToLowerInvariant() -ne $sibHash) {
                    throw "Bundled service installer gpui-proxy-service-setup.exe SHA-256 does not match build-info.json."
                }
            }
        }
    }

    [Console]::Out.WriteLine("PACKAGE_VERIFY_OK path=$($info.Path) bytes=$($info.Bytes) mib=$($info.MiB) maxBytes=$MaxInstallerBytes sha256=$($info.Sha256)")
    exit 0
}

$StageRoot = Join-Path $OutputDir ('.stage-' + [guid]::NewGuid().ToString('N'))
$exitCode = 0
try {
    New-Item -ItemType Directory -Force -Path $StageRoot | Out-Null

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

    $missingGeo = @()
    foreach ($name in @('geoip.metadb', 'geosite.dat', 'country.mmdb')) {
        $p = Join-Path $stageCore $name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or (Get-Item -LiteralPath $p).Length -le 0) {
            $missingGeo += $name
        }
    }
    if ($missingGeo.Count -gt 0 -or $RefreshGeoData) {
        if ($Offline) {
            throw "Missing Geo resource(s) [$($missingGeo -join ', ')] in $CoreDir and -Offline forbids downloading them via fetch-core.ps1."
        }
        Write-Host "Fetching verified Geo data via scripts/fetch-core.ps1 conventions..."
        & $fetchScript -OutputDir $stageCore -TimeoutSec $TimeoutSec
    }
    foreach ($name in $CoreFileNames) {
        $p = Join-Path $stageCore $name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or (Get-Item -LiteralPath $p).Length -le 0) {
            throw "Required core resource missing or empty after preparation: $p"
        }
    }

    $manifestFiles = [ordered]@{}
    foreach ($name in $CoreFileNames) {
        $p = Join-Path $stageCore $name
        $manifestFiles[$name] = [ordered]@{
            sha256 = (Get-Sha256Hex $p)
            size   = [int64](Get-Item -LiteralPath $p).Length
        }
    }
    $manifestObj = [ordered]@{
        schemaVersion = 1
        mihomoVersion = $mihomoVersion
        files         = $manifestFiles
    }
    $manifestPath = Join-Path $StageRoot 'core-manifest.json'
    $manifestJson = $manifestObj | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($manifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

    $stageAppDir = Join-Path $StageRoot 'app'
    New-Item -ItemType Directory -Force -Path $stageAppDir | Out-Null
    $stageAppExe = Join-Path $stageAppDir 'gpui-proxy.exe'

    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }
    if (-not [string]::IsNullOrWhiteSpace($BinaryPath)) {
        if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
            throw "Specified -BinaryPath not found: $BinaryPath"
        }
        Copy-Item -LiteralPath $BinaryPath -Destination $stageAppExe -Force
    } elseif (-not $SkipBuild) {
        $cargoArgs = @('build', '--locked', '-p', 'gpui-proxy')
        if ($Configuration -eq 'Release') { $cargoArgs += '--release' }
        $oldPath = $env:PATH
        try {
            $env:PATH = Get-SanitizedBuildPath
            if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
                throw "cargo.exe was not found on PATH for building gpui-proxy."
            }
            Write-Host "Running cargo $($cargoArgs -join ' ')..."
            & cargo.exe @cargoArgs
            if ($LASTEXITCODE -ne 0) {
                throw "cargo build failed with exit code $LASTEXITCODE."
            }
        } finally {
            $env:PATH = $oldPath
        }
        $builtPath = Join-Path $targetDir "$($Configuration.ToLowerInvariant())\gpui-proxy.exe"
        if (-not (Test-Path -LiteralPath $builtPath -PathType Leaf)) {
            throw "Expected cargo output not found: $builtPath"
        }
        Copy-Item -LiteralPath $builtPath -Destination $stageAppExe -Force
    } else {
        $existingExe = Join-Path $targetDir "$($Configuration.ToLowerInvariant())\gpui-proxy.exe"
        if (-not (Test-Path -LiteralPath $existingExe -PathType Leaf)) {
            throw "Binary not found for -SkipBuild: $existingExe"
        }
        Copy-Item -LiteralPath $existingExe -Destination $stageAppExe -Force
    }

    $stageServiceExe = Join-Path $stageAppDir 'gpui-proxy-service.exe'
    if (-not [string]::IsNullOrWhiteSpace($ServiceBinaryPath)) {
        if (-not (Test-Path -LiteralPath $ServiceBinaryPath -PathType Leaf)) {
            throw "Specified -ServiceBinaryPath not found: $ServiceBinaryPath"
        }
        Copy-Item -LiteralPath $ServiceBinaryPath -Destination $stageServiceExe -Force
    } else {
        $existingServiceExe = Join-Path $targetDir "$($Configuration.ToLowerInvariant())\gpui-proxy-service.exe"
        if (-not $SkipBuild) {
            $svcCargoArgs = @('build', '--locked', '-p', 'gpui-proxy-service')
            if ($Configuration -eq 'Release') { $svcCargoArgs += '--release' }
            $oldSvcPath = $env:PATH
            try {
                $env:PATH = Get-SanitizedBuildPath
                if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
                    throw "cargo.exe was not found on PATH for building gpui-proxy-service."
                }
                Write-Host "Running cargo $($svcCargoArgs -join ' ')..."
                & cargo.exe @svcCargoArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo build gpui-proxy-service failed with exit code $LASTEXITCODE."
                }
            } finally {
                $env:PATH = $oldSvcPath
            }
        }
        if (-not (Test-Path -LiteralPath $existingServiceExe -PathType Leaf)) {
            throw "Expected gpui-proxy-service.exe not found at $existingServiceExe (build gpui-proxy-service or pass -ServiceBinaryPath)."
        }
        Copy-Item -LiteralPath $existingServiceExe -Destination $stageServiceExe -Force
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

    $stageServiceSetupExe = Join-Path $StageRoot 'gpui-proxy-service-setup.exe'
    $serviceSetupName = 'gpui-proxy-service-setup.exe'
    $serviceSetupOut = Join-Path $OutputDir $serviceSetupName
    $svcDefines = [ordered]@{
        APP_VERSION            = $Version
        APP_VI_VERSION         = (Get-ViVersion $Version)
        MIHOMO_VERSION         = $mihomoVersion
        SERVICE_EXE_PATH       = $stageServiceExe
        SERVICE_MANIFEST_PATH  = $serviceManifestPath
        SERVICE_SCRIPT_PATH    = (Join-Path $RepoRoot 'packaging\service-setup.ps1')
        FETCH_CORE_SCRIPT_PATH = (Join-Path $RepoRoot 'scripts\fetch-core.ps1')
        OUT_FILE               = $stageServiceSetupExe
    }
    if ($hasIcon) { $svcDefines['ICON_PATH'] = $iconPath }
    $svcConfigLines = @()
    foreach ($k in $svcDefines.Keys) { $svcConfigLines += ('!define {0} "{1}"' -f $k, (ConvertTo-NsDefineString $svcDefines[$k])) }
    $svcConfigPath = Join-Path $StageRoot 'service-nsis-config.nsh'
    [System.IO.File]::WriteAllLines($svcConfigPath, $svcConfigLines, (New-Object System.Text.UTF8Encoding($true)))
    $svcNsiScript = Join-Path $RepoRoot 'packaging\nsis\gpui-proxy-service-setup.nsi'
    $svcNsisLog = Join-Path $OutputDir 'makensis-service.log'
    Write-Host "Compiling elevated service NSIS installer -> $serviceSetupOut"
    & $makensis /WX /V3 "/DCONFIG_NSH=$svcConfigPath" $svcNsiScript 2>&1 | Tee-Object -FilePath $svcNsisLog
    if ($LASTEXITCODE -ne 0) {
        throw "service makensis failed with exit code $LASTEXITCODE (see $svcNsisLog)."
    }
    $serviceVerified = Test-InstallerArtifact -Path $stageServiceSetupExe -CheckSize:$false
    Copy-Item -LiteralPath $stageServiceSetupExe -Destination $serviceSetupOut -Force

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
    $sumsText = "$($verified.Sha256)  $installerName`r`n$($serviceVerified.Sha256)  $serviceSetupName`r`n"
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
