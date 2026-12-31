<#
.SYNOPSIS
Builds, verifies, and packages gpui-proxy (ordinary-user P2 NSIS installer), the cargo native
gpui-proxy-service.exe and gpui-proxy-service-setup.exe, and the bundled service manifest.

.DESCRIPTION
- Resolves Cargo.toml from the repository root via --manifest-path and runs cargo from the repo
  root so it works from any caller cwd; supports -BinaryPath / -ServiceBinaryPath /
  -ServiceSetupBinaryPath / -SkipBuild for prebuilt binaries.
- Validates -Version against [workspace.package] version in root Cargo.toml unless
  -AllowVersionOverride is explicitly passed. Reads all mihomo, immutable Geo and portable NSIS
  pins from packaging/core-pins.json (or -PinsPath) rather than regex-scraping fetch-core.ps1.
- Uses existing resources/core files when present; mihomo.exe must match the pinned SHA-256 in
  core-pins.json. Geo files must pass format validation, immutable pin SHA-256/size checks and
  official pinned-source provenance (geo-provenance.json written by fetch-core.ps1). Missing or
  unverified resources are fetched through scripts/fetch-core.ps1 into a temporary staging
  directory. Use -Offline to forbid all downloads.
- Runs NSIS >= 3.11 (makensis.exe) to produce a per-user current-user installer. If makensis.exe
  is missing and -Offline is not set, downloads the pinned portable NSIS zip, verifies its pinned
  SHA-256 and runs it without installing anything. Older makensis versions are rejected.
- Supports optional Authenticode signing via -SignToolPath, -SignCertThumbprint, -TimestampUrl
  and -RequireSigned: signs the three internal exes before manifest hashing, signs the NSIS
  uninstaller via !uninstfinalize during compilation, signs the final installer after NSIS
  compilation, and validates signatures in -VerifyOnly (or -RequireSigned).
- Writes build-info.json, core-manifest.json, service-manifest.json and SHA256SUMS.txt covering
  the installer, service setup, service payload and all three JSON manifests. Never installs,
  uninstalls or signs with a real certificate in tests.

.PARAMETER Version
Explicit version; must equal root Cargo.toml [workspace.package] version unless -AllowVersionOverride.
.PARAMETER AllowVersionOverride
Explicitly permit -Version to differ from Cargo.toml workspace.package version.
.PARAMETER RequireSigned
During packaging require signing parameters and valid Authenticode signatures on outputs; during
-VerifyOnly require a valid Authenticode signature on the verified target (and sibling setup).
.PARAMETER SignToolPath
Path to signtool.exe for optional Authenticode signing.
.PARAMETER SignCertThumbprint
Certificate thumbprint (40-hex SHA-1) passed to signtool /sha1.
.PARAMETER TimestampUrl
Optional RFC 3161 timestamp server URL passed to signtool /tr with /td sha256.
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
    [switch]$AllowVersionOverride,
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
    [string]$ServiceSetupBinaryPath = '',
    [string]$PinsPath = '',
    [string]$SignToolPath = '',
    [string]$SignCertThumbprint = '',
    [string]$TimestampUrl = '',
    [switch]$RequireSigned
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot 'lib\core-utils.ps1')

$MaxInstallerBytes = 45 * 1024 * 1024
$CoreFileNames = @('mihomo.exe', 'geoip.metadb', 'geosite.dat', 'country.mmdb')
$GeoFileNames = @('geoip.metadb', 'geosite.dat', 'country.mmdb')
$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))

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

function Test-BuildInfoBoolField($Obj, [string]$Name) {
    try {
        if ($null -eq $Obj -or $Obj -isnot [PSCustomObject]) { return $false }
        $prop = $Obj.PSObject.Properties[$Name]
        if ($null -eq $prop -or $prop.Value -isnot [bool]) { return $false }
        return [bool]$prop.Value
    } catch {
        return $false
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
    $text = Get-Content -LiteralPath $cargoToml -Raw -Encoding UTF8
    $m = [regex]::Match($text, '(?ms)^\[workspace\.package\][ \t]*\r?\n(?:(?!^[ \t]*\[)[^\r\n]*\r?\n)*?[ \t]*version[ \t]*=[ \t]*"([^"]+)"')
    if ($m.Success) { return $m.Groups[1].Value }
    throw "Could not find [workspace.package] version in $cargoToml"
}

function Assert-VersionMatchesCargo([string]$RequestedVersion, [string]$CargoVersion, [bool]$AllowOverride) {
    if ([string]::IsNullOrWhiteSpace($RequestedVersion)) { return $CargoVersion }
    if ($RequestedVersion -cne $CargoVersion -and -not $AllowOverride) {
        throw "Version drift: -Version '$RequestedVersion' does not match Cargo.toml workspace.package version '$CargoVersion'. Pass -AllowVersionOverride to override explicitly."
    }
    return $RequestedVersion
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
    return $Value.Replace('$', '$$').Replace('"', '$\"')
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
    $pngPath = Join-Path $RepoRoot 'crates\app\assets\gpui-proxy-logo.png'
    if (-not (Test-Path -LiteralPath $pngPath -PathType Leaf)) { return $false }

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
            Write-BytesAtomicFile -DestinationPath $IcoPath -Bytes ($out.ToArray())
        } finally { $out.Dispose() }
        return $true
    } catch {
        Write-Warning "Could not generate custom icon ($($_.Exception.Message)); using NSIS default icon."
        return $false
    }
}

function Get-MakensisVersion([string]$Path) {
    $raw = (& $Path /VERSION 2>&1 | Out-String).Trim()
    $m = [regex]::Match($raw, '(\d+\.\d+(?:\.\d+){0,2})')
    if (-not $m.Success) {
        throw "Could not parse makensis version from '$Path /VERSION' output: '$raw'"
    }
    return [pscustomobject]@{ Raw = $raw; Version = [version]$m.Groups[1].Value }
}

function Assert-MakensisMinVersion([string]$Path, [string]$MinVersion) {
    $info = Get-MakensisVersion -Path $Path
    $min = [version]$MinVersion
    if ($info.Version -lt $min) {
        throw "makensis version $($info.Version) at $Path is below the required >= $MinVersion. Pass -MakensisPath to a newer makensis.exe or use pinned portable NSIS."
    }
    return $info.Raw
}

function Resolve-Makensis {
    param(
        [string]$ExplicitPath,
        [string]$StageRoot,
        [bool]$OfflineMode,
        [string]$LocalZipPath,
        [string]$MinVersion
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $candidate = $ExplicitPath
        if ((Test-Path -LiteralPath $candidate -PathType Container)) {
            $candidate = Join-Path $candidate 'makensis.exe'
        }
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw "Specified makensis.exe not found: $candidate"
        }
        $candidate = [System.IO.Path]::GetFullPath($candidate)
        [void](Assert-MakensisMinVersion -Path $candidate -MinVersion $MinVersion)
        return $candidate
    }

    $cmd = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        try {
            [void](Assert-MakensisMinVersion -Path $cmd.Source -MinVersion $MinVersion)
            return $cmd.Source
        } catch {
            Write-Warning "PATH makensis.exe rejected ($($_.Exception.Message)); trying pinned portable NSIS."
        }
    }

    $wellKnown = @()
    foreach ($pf in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not [string]::IsNullOrWhiteSpace($pf)) { $wellKnown += (Join-Path $pf 'NSIS\makensis.exe') }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $wellKnown += (Join-Path $env:USERPROFILE 'scoop\apps\nsis\current\makensis.exe') }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) { $wellKnown += (Join-Path $env:ProgramData 'chocolatey\bin\makensis.exe') }
    foreach ($p in $wellKnown) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            try {
                [void](Assert-MakensisMinVersion -Path $p -MinVersion $MinVersion)
                return [System.IO.Path]::GetFullPath($p)
            } catch {
                Write-Warning "Installed makensis.exe at $p rejected ($($_.Exception.Message)); trying pinned portable NSIS."
            }
        }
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
        $curlExe = $null
        if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) {
            $sysCurl = Join-Path $env:SystemRoot 'System32\curl.exe'
            if (Test-Path -LiteralPath $sysCurl -PathType Leaf) { $curlExe = $sysCurl }
        }
        if ($null -eq $curlExe) {
            $curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
            if ($null -ne $curlCmd) { $curlExe = $curlCmd.Source }
        }

        $hashMatched = $false
        $hashLog = @()
        foreach ($url in $NsZipUrls) {
            if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue }
            Write-Host "Downloading portable NSIS ${NsVersion}: $url"
            $downloaded = $false
            if ($null -ne $curlExe) {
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
    $portableExe = [System.IO.Path]::GetFullPath($portableExe)
    [void](Assert-MakensisMinVersion -Path $portableExe -MinVersion $MinVersion)
    return $portableExe
}

$script:EffectiveSignTool = ''
$script:EffectiveSignThumbprint = ''
$script:EffectiveTimestampUrl = ''

function Invoke-AuthenticodeSign([string]$TargetPath, [string]$Context) {
    if (-not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
        throw "Signing target does not exist ($Context): $TargetPath"
    }
    $signArgs = @('sign', '/fd', 'sha256', '/sha1', $script:EffectiveSignThumbprint)
    if (-not [string]::IsNullOrWhiteSpace($script:EffectiveTimestampUrl)) {
        $signArgs += @('/tr', $script:EffectiveTimestampUrl, '/td', 'sha256')
    }
    $signArgs += $TargetPath
    $signOut = & $script:EffectiveSignTool @signArgs 2>&1 | Out-String
    $signExit = $LASTEXITCODE
    if (-not [string]::IsNullOrWhiteSpace($signOut)) { Write-Host $signOut.TrimEnd() }
    if ($signExit -ne 0) {
        throw "signtool failed ($Context) for $TargetPath with exit code $signExit."
    }
    Write-Host "Signed ${Context}: $TargetPath"
}

function Assert-AuthenticodeValid([string]$Path, [string]$ExpectedThumbprint = '') {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Authenticode target not found: $Path"
    }
    $sig = Get-AuthenticodeSignature -FilePath $Path
    $statusName = if ($null -ne $sig) { [string]$sig.Status } else { 'Missing' }
    if ($null -eq $sig -or $sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "Authenticode signature validation failed for $Path (status=$statusName)."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedThumbprint)) {
        $actualThumb = if ($null -ne $sig.SignerCertificate) { [string]$sig.SignerCertificate.Thumbprint } else { '' }
        if ($actualThumb -ine $ExpectedThumbprint) {
            throw "Authenticode signer thumbprint mismatch for $Path (expected $ExpectedThumbprint, got $actualThumb)."
        }
    }
}

function Test-BuildArtifactSignaturePolicy($BuildInfo, [bool]$ParamRequireSigned, [string]$ParamThumbprint, [string[]]$Paths) {
    $needSigned = $ParamRequireSigned -or (Test-BuildInfoBoolField $BuildInfo 'requireSigned') -or (Test-BuildInfoBoolField $BuildInfo 'signed')
    if (-not $needSigned) { return }
    $expectedThumb = $ParamThumbprint
    if ([string]::IsNullOrWhiteSpace($expectedThumb)) {
        $expectedThumb = Get-BuildInfoStringField $BuildInfo 'signCertThumbprint'
    }
    foreach ($p in $Paths) {
        Assert-AuthenticodeValid -Path $p -ExpectedThumbprint $expectedThumb
    }
}

$defaultPinsPath = Join-Path $RepoRoot 'packaging\core-pins.json'
if ([string]::IsNullOrWhiteSpace($PinsPath)) { $PinsPath = $defaultPinsPath }

if (-not $OutputDir) { $OutputDir = Join-Path $RepoRoot "target\package\$Configuration" }
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
foreach ($pathParam in @('BinaryPath', 'ServiceBinaryPath', 'ServiceSetupBinaryPath', 'InstallerPath', 'NsZipPath', 'LocalZipPath', 'MakensisPath', 'CoreDir', 'PinsPath')) {
    $val = Get-Variable -Name $pathParam -ValueOnly
    if (-not [string]::IsNullOrWhiteSpace($val)) {
        $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($val)
        Set-Variable -Name $pathParam -Value $resolved
    }
}
$pinsPathExplicit = $PSBoundParameters.ContainsKey('PinsPath')
$Pins = Read-CorePins -PinsPath $PinsPath
$NsVersion = [string]$Pins.nsis.version
$NsZipSha256 = ([string]$Pins.nsis.zipSha256).ToLowerInvariant()
$NsZipUrls = @($Pins.nsis.zipUrls | ForEach-Object { [string]$_ })
$GeoSourceBaseUrl = ([string]$Pins.geo.sourceBaseUrl).TrimEnd('/')
$GeoReleaseTag = [string]$Pins.geo.releaseTag
$pinnedExeSha256 = ([string]$Pins.mihomo.exeSha256).ToLowerInvariant()
$mihomoVersion = [string]$Pins.mihomo.version

$cargoVersion = Get-AppVersion $RepoRoot

if ($VerifyOnly -or $PeSmokeOnly) {
    try {
        $Version = Assert-VersionMatchesCargo -RequestedVersion $Version -CargoVersion $cargoVersion -AllowOverride ([bool]$AllowVersionOverride)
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
            Test-BuildArtifactSignaturePolicy -BuildInfo $buildInfo -ParamRequireSigned ([bool]$RequireSigned) -ParamThumbprint $SignCertThumbprint -Paths @($info.Path)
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
            if (-not (Test-SafeLeafName $metaSvcFile) -or $metaSvcFile -notmatch '(?i)\.exe$') {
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
            Test-BuildArtifactSignaturePolicy -BuildInfo $buildInfo -ParamRequireSigned ([bool]$RequireSigned) -ParamThumbprint $SignCertThumbprint -Paths @($info.Path, $sibInfo.Path)
        }

        [Console]::Out.WriteLine("PACKAGE_VERIFY_OK path=$($info.Path) bytes=$($info.Bytes) mib=$($info.MiB) maxBytes=$MaxInstallerBytes sha256=$($info.Sha256)")
        exit 0
    } catch {
        [Console]::Error.WriteLine("PACKAGE_VERIFY_ERROR $($_.Exception.Message)")
        exit 1
    }
}

$exitCode = 0
$StageRoot = $null
try {
    $Version = Assert-VersionMatchesCargo -RequestedVersion $Version -CargoVersion $cargoVersion -AllowOverride ([bool]$AllowVersionOverride)
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    $hasSignInput = (-not [string]::IsNullOrWhiteSpace($SignToolPath)) -or (-not [string]::IsNullOrWhiteSpace($SignCertThumbprint)) -or (-not [string]::IsNullOrWhiteSpace($TimestampUrl))
    $signingEnabled = $false
    $effectiveThumbprint = ''
    if ($hasSignInput -or $RequireSigned) {
        if ([string]::IsNullOrWhiteSpace($SignToolPath) -or [string]::IsNullOrWhiteSpace($SignCertThumbprint)) {
            throw "Signing requires both -SignToolPath and -SignCertThumbprint (and -RequireSigned during packaging also requires signing parameters)."
        }
        $cleanThumb = $SignCertThumbprint.Replace(' ', '')
        if ($cleanThumb -notmatch '^[0-9a-fA-F]{40}$') {
            throw "SignCertThumbprint must be a 40-character hexadecimal SHA-1 thumbprint."
        }
        if (-not (Test-Path -LiteralPath $SignToolPath -PathType Leaf)) {
            throw "SignToolPath not found: $SignToolPath"
        }
        $SignToolPath = [System.IO.Path]::GetFullPath($SignToolPath)
        $effectiveThumbprint = $cleanThumb.ToLowerInvariant()
        $signingEnabled = $true
    }
    $script:EffectiveSignTool = $SignToolPath
    $script:EffectiveSignThumbprint = $effectiveThumbprint
    $script:EffectiveTimestampUrl = $TimestampUrl

    $StageRoot = Join-Path $OutputDir ('.stage-' + [guid]::NewGuid().ToString('N'))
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
        if ($pinsPathExplicit) { $coreFetchArgs.PinsPath = $PinsPath }
        & $fetchScript @coreFetchArgs
        if (-not (Test-Path -LiteralPath $stageMihomo -PathType Leaf) -or (Get-Sha256Hex $stageMihomo) -ne $pinnedExeSha256) {
            throw "mihomo.exe after fetch-core.ps1 does not match pinned SHA-256 $pinnedExeSha256."
        }
    }

    $missingGeo = @(Get-UnverifiedGeoFiles -Dir $stageCore -Pins $Pins)
    if ($missingGeo.Count -gt 0 -or $RefreshGeoData) {
        if ($Offline) {
            $reason = if ($missingGeo.Count -gt 0) { "Missing Geo or pin/provenance-unverified Geo resource(s) [$($missingGeo -join ', ')] in $CoreDir" } else { 'RefreshGeoData requested' }
            throw "$reason and -Offline forbids downloading them via fetch-core.ps1."
        }
        Write-Host "Fetching SHA-256-pinned and format-verified Geo data from immutable meta-rules-dat ref $GeoReleaseTag via scripts/fetch-core.ps1..."
        $geoFetchArgs = @{ OutputDir = $stageCore; TimeoutSec = $TimeoutSec }
        if ($RefreshGeoData) { $geoFetchArgs.Force = $true }
        if ($pinsPathExplicit) { $geoFetchArgs.PinsPath = $PinsPath }
        & $fetchScript @geoFetchArgs
        $missingGeo = @(Get-UnverifiedGeoFiles -Dir $stageCore -Pins $Pins)
        if ($missingGeo.Count -gt 0) {
            throw "Geo resource(s) [$($missingGeo -join ', ')] still fail immutable pin or source verification after fetch-core.ps1."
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
        geoReleaseTag = $GeoReleaseTag
        geoSourceBaseUrl = $GeoSourceBaseUrl
        files         = $manifestFiles
    }
    $manifestPath = Join-Path $StageRoot 'core-manifest.json'
    Write-TextAtomicFile -DestinationPath $manifestPath -Text ($manifestObj | ConvertTo-Json -Depth 5)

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
    if (-not $SkipBuild -and [string]::IsNullOrWhiteSpace($ServiceBinaryPath)) {
        Invoke-CargoBuild -CargoExtraArgs @('-p', 'gpui-proxy-service', '--bin', 'gpui-proxy-service') -ManifestPath $cargoManifestPath -TargetDir $targetDir -Configuration $Configuration -RepoRoot $RepoRoot
    }
    if (-not $SkipBuild -and [string]::IsNullOrWhiteSpace($ServiceSetupBinaryPath)) {
        Invoke-CargoBuild -CargoExtraArgs @('-p', 'gpui-proxy-service-setup', '--bin', 'gpui-proxy-service-setup') -ManifestPath $cargoManifestPath -TargetDir $targetDir -Configuration $Configuration -RepoRoot $RepoRoot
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
        throw "Expected gpui-proxy-service-setup.exe not found at $svcSetupSource (build gpui-proxy-service-setup --bin gpui-proxy-service-setup or pass -ServiceSetupBinaryPath)."
    }
    Copy-Item -LiteralPath $svcSetupSource -Destination $stageServiceSetupExe -Force

    foreach ($exePath in @($stageAppExe, $stageServiceExe, $stageServiceSetupExe)) {
        $item = Get-Item -LiteralPath $exePath -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Required executable artifact is a reparse point: $exePath"
        }
        Assert-PeExecutableHeader -Path $exePath | Out-Null
    }

    if ($signingEnabled) {
        Invoke-AuthenticodeSign -TargetPath $stageAppExe -Context 'internal gpui-proxy.exe'
        Invoke-AuthenticodeSign -TargetPath $stageServiceExe -Context 'internal gpui-proxy-service.exe'
        Invoke-AuthenticodeSign -TargetPath $stageServiceSetupExe -Context 'internal gpui-proxy-service-setup.exe'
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
    Write-TextAtomicFile -DestinationPath $serviceManifestPath -Text ($serviceManifestObj | ConvertTo-Json -Depth 6)

    $iconPath = Join-Path $StageRoot 'gpui-proxy.ico'
    $hasIcon = New-AppIcon -RepoRoot $RepoRoot -IcoPath $iconPath

    $makensis = Resolve-Makensis -ExplicitPath $MakensisPath -StageRoot $StageRoot -OfflineMode ([bool]$Offline) -LocalZipPath $NsZipPath -MinVersion $NsVersion
    $nsVersionText = (Assert-MakensisMinVersion -Path $makensis -MinVersion $NsVersion)
    Write-Host "Using $makensis ($nsVersionText)"

    $serviceSetupName = 'gpui-proxy-service-setup.exe'
    $serviceSetupOut = Join-Path $OutputDir $serviceSetupName
    Copy-FileAtomic -SourcePath $stageServiceSetupExe -DestinationPath $serviceSetupOut
    Copy-FileAtomic -SourcePath $stageServiceExe -DestinationPath (Join-Path $OutputDir 'gpui-proxy-service.exe')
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
    if ($signingEnabled) {
        $defines['UNINST_SIGN_ENABLED'] = '1'
        $defines['UNINST_SIGN_TOOL'] = $script:EffectiveSignTool
        $defines['UNINST_SIGN_THUMBPRINT'] = $script:EffectiveSignThumbprint
        $defines['UNINST_SIGN_TIMESTAMP'] = $script:EffectiveTimestampUrl
    }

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

    if ($signingEnabled) {
        Invoke-AuthenticodeSign -TargetPath $outFile -Context 'final installer'
    }

    $verified = Test-InstallerArtifact -Path $outFile -CheckSize:(-not $SkipSizeCheck)

    if ($RequireSigned) {
        Assert-AuthenticodeValid -Path $outFile -ExpectedThumbprint $effectiveThumbprint
        Assert-AuthenticodeValid -Path $serviceSetupOut -ExpectedThumbprint $effectiveThumbprint
        Assert-AuthenticodeValid -Path $stageAppExe -ExpectedThumbprint $effectiveThumbprint
        Assert-AuthenticodeValid -Path $stageServiceExe -ExpectedThumbprint $effectiveThumbprint
    }

    $portableZipName = "gpui-proxy-$Version-win-x64.zip"
    $portableStageDir = Join-Path $StageRoot 'portable-stage'
    $portableCoreDir = Join-Path $portableStageDir 'core'
    New-Item -ItemType Directory -Path $portableCoreDir -Force | Out-Null
    Copy-Item -LiteralPath $stageAppExe -Destination (Join-Path $portableStageDir 'gpui-proxy.exe') -Force
    Copy-Item -LiteralPath $stageServiceExe -Destination (Join-Path $portableStageDir 'gpui-proxy-service.exe') -Force
    Copy-Item -LiteralPath $stageServiceSetupExe -Destination (Join-Path $portableStageDir 'gpui-proxy-service-setup.exe') -Force
    Copy-Item -LiteralPath $serviceManifestPath -Destination (Join-Path $portableStageDir 'service-manifest.json') -Force
    foreach ($name in $CoreFileNames) {
        Copy-Item -LiteralPath (Join-Path $stageCore $name) -Destination (Join-Path $portableCoreDir $name) -Force
    }
    Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $portableCoreDir 'core-manifest.json') -Force

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $portableZipStage = Join-Path $StageRoot $portableZipName
    if (Test-Path -LiteralPath $portableZipStage) { Remove-Item -LiteralPath $portableZipStage -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($portableStageDir, $portableZipStage, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $portableZipOut = Join-Path $OutputDir $portableZipName
    Copy-FileAtomic -SourcePath $portableZipStage -DestinationPath $portableZipOut
    $portableZipBytes = [int64](Get-Item -LiteralPath $portableZipOut).Length
    $portableZipSha256 = Get-Sha256Hex $portableZipOut

    $bundledHashes = [ordered]@{}
    $bundledHashes['gpui-proxy.exe'] = (Get-Sha256Hex $stageAppExe)
    $bundledHashes['gpui-proxy-service.exe'] = (Get-Sha256Hex $stageServiceExe)
    $bundledHashes['gpui-proxy-service-setup.exe'] = $serviceVerified.Sha256
    foreach ($name in $CoreFileNames) { $bundledHashes[$name] = $manifestFiles[$name].sha256 }

    $buildInfo = [ordered]@{
        schemaVersion     = 1
        appVersion        = $Version
        mihomoVersion     = $mihomoVersion
        geoReleaseTag     = $GeoReleaseTag
        configuration     = $Configuration
        nsisVersion       = $nsVersionText
        installerFile     = $installerName
        installerBytes    = $verified.Bytes
        installerMiB      = $verified.MiB
        maxInstallerBytes = $MaxInstallerBytes
        sizeLimitPassed   = ($verified.Bytes -le $MaxInstallerBytes)
        installerSha256   = $verified.Sha256
        portableZipFile   = $portableZipName
        portableZipBytes  = $portableZipBytes
        portableZipMiB    = [Math]::Round($portableZipBytes / 1MB, 2)
        portableZipSha256 = $portableZipSha256
        signed            = [bool]$signingEnabled
        requireSigned     = [bool]$RequireSigned
        signCertThumbprint = $(if ($signingEnabled) { $effectiveThumbprint } else { '' })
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

    Copy-FileAtomic -SourcePath $manifestPath -DestinationPath (Join-Path $OutputDir 'core-manifest.json')
    Copy-FileAtomic -SourcePath $serviceManifestPath -DestinationPath (Join-Path $OutputDir 'service-manifest.json')
    Write-TextAtomicFile -DestinationPath (Join-Path $OutputDir 'build-info.json') -Text ($buildInfo | ConvertTo-Json -Depth 6)

    $sumNames = @($installerName, $portableZipName, $serviceSetupName, 'gpui-proxy-service.exe', 'core-manifest.json', 'service-manifest.json', 'build-info.json')
    $sumBuilder = New-Object System.Text.StringBuilder
    foreach ($name in $sumNames) {
        $hash = Get-Sha256Hex (Join-Path $OutputDir $name)
        [void]$sumBuilder.Append("$hash  $name`r`n")
    }
    Write-BytesAtomicFile -DestinationPath (Join-Path $OutputDir 'SHA256SUMS.txt') -Bytes ([Text.Encoding]::ASCII.GetBytes($sumBuilder.ToString()))

    [Console]::Out.WriteLine("PACKAGE_BUILD_OK path=$($verified.Path) bytes=$($verified.Bytes) mib=$($verified.MiB) maxBytes=$MaxInstallerBytes sha256=$($verified.Sha256)")

    if ($SelfTest) {
        $testScript = Join-Path $RepoRoot 'packaging\tests\test-packaging.ps1'
        $psHostExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $psHostExe)) { $psHostExe = (Get-Command powershell.exe).Source }
        & $psHostExe -NoProfile -ExecutionPolicy Bypass -File $testScript -RepoRoot $RepoRoot -BuiltInstallerPath $outFile -MakensisPath $makensis -CoreDir $stageCore -ServiceSetupBinaryPath $serviceSetupOut
        if ($LASTEXITCODE -ne 0) {
            throw "Self-tests failed with exit code $LASTEXITCODE."
        }
    }
} catch {
    [Console]::Error.WriteLine("PACKAGE_ERROR $($_.Exception.Message)")
    $exitCode = 1
} finally {
    if ($StageRoot -and (Test-Path -LiteralPath $StageRoot)) {
        Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

exit $exitCode
